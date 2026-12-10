# Published Keys

A published key lets whoever has it read a set of documents, as if the key were a link. It costs each shared document one CGKA leaf, however many people hold the key. The API is in the `keyhive` crate's `published` module: `publish`, `importPublishedKey`, `canRead` and `unpublish` in JS.

## The Chain

You make _Anyone_, publish it, then share documents with Anyone. Anyone is a Keyhive group (`generate_group`) used as a [role](../keyline/patterns.md#roles): every edge in the chain is a delegation over Anyone, so whatever Anyone can reach, its members reach too, including documents shared with it later.

```certflow
title Publishing Anyone
principals: Doc, Anyone, You, Reader, Fetcher, Holder
(Doc)-[admin(Doc)]->(You)            : you create the Doc
(Anyone)-[admin(Anyone)]->(You)      : you create Anyone
(You)-[read(Anyone)]->(Reader)       : publish: the reader's prekey secret goes in the key
(Reader)-[relay(Anyone)]->(Fetcher)  : publish: the reader's signing key is dropped after this
(Fetcher)-[relay(Anyone)]->(Holder)  : import: signed with the fetcher's key from the key
(You)-[read(Doc)]->(Anyone)          : you share the Doc with Anyone
(Reader)=[[read]]=>(Doc)             : holders decrypt as the reader
(Holder)=[[relay]]=>(Doc)            : and fetch as themselves
```

| Who     | Holds over Anyone | In the key                              | Role                                                      |
|---------|-------------------|-----------------------------------------|-----------------------------------------------------------|
| You     | `Admin`           | Nothing                                 | Shares documents with Anyone; withdraws the key           |
| Reader  | `Read`            | Its prekey's secret and signed prekey op | The one CGKA member: a leaf in each shared document       |
| Fetcher | `Relay`           | Its signing key                         | Delegates `Relay` to each holder when they import the key |
| Holder  | `Relay`           | Nothing                                 | Fetches, stores and forwards as itself; reads as the reader |

_You_ are the user who made Anyone and published it. Keep that identity. Its `Admin` over Anyone is what lets you withdraw the key. If that identity is thrown away, the key can never be withdrawn.

The reader's signing key is dropped as soon as it has signed its one `Relay` edge, so nobody can act as the reader: nobody can rotate its leaf, delegate as it, or write as it. Holders only ever use its prekey secret, to decrypt.

## Publishing

```rust
let anyone = keyhive.generate_group(vec![]).await?;
let link = keyhive.publish(anyone).await?.encode_zeroizing();
```

The key holds secret keys. Hand it out as `encode_zeroizing`, which wipes its buffer when dropped, and treat the link like a password.

## Sharing a Document

Add Anyone to the document at `Read`:

```rust
keyhive.add_member(anyone, doc, Power::Read).await?;
```

That gives the reader a leaf in the document's CGKA group (its BeeKEM tree), so content written after can be decrypted with the reader's prekey secret. Holders add no leaves. Documents shared later need no new key: Anyone reaches them, and so do its holders.

Whoever can share the document can add Anyone, holders included, not only you. Giving the reader a leaf takes its signed prekey op as well as its secret, and the key carries both. The reader has a single prekey: every holder has its secret and nobody can rotate it, so more would protect nothing.

Publishing a document directly, rather than Anyone, builds the same chain with the document in its place. Anyone is the better default: one key covers every document you share with it.

## Reading

A holder imports the key, then syncs as usual:

```rust
keyhive.import_published_key(&key).await?;
```

Importing has the fetcher delegate `Relay` to the holder's own identity, and keeps the reader's prekey secret in memory. The holder's sync session pushes its `Relay`, then pulls the documents shared with Anyone as itself. `try_decrypt_content` decrypts with the holder's own keys if it can, and otherwise as the reader.

Gate what the app shows on `can_read(doc)`, not on the holder's own access. The holder has only `Relay` as itself; `can_read` also counts the readers of imported keys. It answers from the authority graph, so it holds before the document's CGKA operations arrive.

A replica that cannot read a document still relays it: it stores and forwards what it cannot decrypt. "Cannot read" never means "do not sync".

The archive does not hold the reader's secret. Keep the key, and import it again after restoring a replica. Importing again signs the same delegation, so it is safe to do on every load.

## Withdrawing

`unpublish(anyone, key.id())` revokes the reader. Every holder's access runs through the reader, so it all ends together, and the reader is removed from each document's CGKA group. Holders keep what they already read, but cannot read anything written after.

```rain warns
title Withdrawing a published key
principals: Doc, Anyone, You, Reader, Fetcher, Holder
(Doc)-[admin(Doc)]->(You)              : you create the Doc
(Anyone)-[admin(Anyone)]->(You)        : you create Anyone
(You)-[read(Doc)]->(Anyone)            : you share the Doc with Anyone
reader: (You)-[read(Anyone)]->(Reader) : publish
(Reader)-[relay(Anyone)]->(Fetcher)    : publish
(Fetcher)-[relay(Anyone)]->(Holder)    : a holder imports the key
(Reader)=[[read]]=>(Doc)               : holders read as the reader
(Holder)=[[relay]]=>(Doc)              : and fetch as themselves
(You)-<revoke>-x[reader]               : unpublish revokes the reader
(Reader)=[[read]]=>(Doc)               : refused: the reader no longer reads
(Holder)=[[relay]]=>(Doc)              : refused: the holder's Relay ran through the reader
```

Every holder can also revoke the `Reader → Fetcher` edge, because it names the fetcher, whose key they hold. That ends fetching for every holder, but grants nothing.

## What Holders Can and Cannot Do

Holders can:

- Fetch the documents shared with Anyone from peers, and store and forward them
- Read every document shared with Anyone, including ones shared later
- Delegate their `Relay` onward, for example to their own sync server
- Share their own documents with Anyone

Holders cannot:

- Write: they hold no more than `Relay`, and the reader's signing key is gone
- Rotate the reader's leaf, or disrupt it for other holders
- Add readers or writers to Anyone: they hold only `Relay` over it

## Syncing Through a Server

A peer sends a certificate only to peers it believes stand over its subject. A holder's own `Relay` therefore reaches only peers the holder already sees as tied to Anyone, and a sync server outside Anyone never learns it: the server refuses the holder. Until peers present their own credentials when they sync, give your sync server `Relay` on Anyone:

```certflow
title A holder adds its sync server to Anyone
principals: Doc, Anyone, You, Reader, Fetcher, Holder, Server
(Doc)-[admin(Doc)]->(You)            : you create the Doc
(Anyone)-[admin(Anyone)]->(You)      : you create Anyone
(You)-[read(Doc)]->(Anyone)          : you share the Doc with Anyone
(You)-[read(Anyone)]->(Reader)       : publish
(Reader)-[relay(Anyone)]->(Fetcher)  : publish
(Fetcher)-[relay(Anyone)]->(Holder)  : a holder imports the key
(Holder)-[relay(Anyone)]->(Server)   : the holder gives its sync server Relay on Anyone
(Server)=[[relay]]=>(Doc)            : the server serves the documents shared with Anyone
```

The server gains nothing it can read: `Relay` lets it store and forward ciphertext, and it holds no reader's secrets.

## Key Holders, Not the Public

A published key draws its boundary at the key. Each user who publishes their own Anyone has their own key, and a reader needs the key of each Anyone whose documents they read. That is "whoever has the link", not "public": nothing makes the documents discoverable or readable without the key.

Content meant to be public and browsable, readable by any replica of an app with no link, needs one well-known key. Its Anyone then needs a long-lived owner to hold `Admin`, such as the app's own identity, or nobody can withdraw it.

Two properties follow from every holder sharing one reader:

- _No post-compromise security for the reader._ Its leaf never rotates, so whoever has ever seen the key can read everything shared with Anyone, now and later, until the key is withdrawn.
- _No cutting off one holder._ Revoking one holder's `Relay` stops peers serving them, but they still hold the reader's secret: any ciphertext they get some other way stays readable. Withdraw the whole key instead. To give people access you can take back one at a time, add them as members.

## Issued Keys

`issue_published_key(resource, power)` is the general form: it hands out any power below `Admin`. The key's identity is granted that power and its signing key goes in the key, so every holder can act as it. At `Read` or above it is a CGKA member, and its prekey secrets and contact card go in the key too. Holders with `Edit` who want to write join the document's CGKA group with `add_self_to`. Withdraw it the same way, with `unpublish(resource, key.id())`.

Prefer `publish` for read access: its holders cannot act as the reader, so no holder can disrupt it for the others.
