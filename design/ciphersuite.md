# Cipher Suite

| Feature            | Algorithm                                                  | Where                                              |
|--------------------|------------------------------------------------------------|----------------------------------------------------|
| Hash / KDF         | [BLAKE3] (plain hash, XOF, and `derive_key` modes)         | `keyhive_crypto::digest`, `siv`, `separable`, `beekem::pcs_key`, `keyhive_content::application_secret` |
| Signatures         | [ML-DSA-65] (FIPS 204, deterministic, empty context; via `ml-dsa`) | `keyhive_crypto::identifier`, `signature`, `signer`, `verified` |
| Key encapsulation  | [ML-KEM-768] (FIPS 203; via `ml-kem`)                      | `keyhive_crypto::share_key`, BeeKEM path secrets and invitations |
| Symmetric AEAD     | [XChaCha20-Poly1305] with a BLAKE3-derived synthetic nonce | `keyhive_crypto::symmetric_key`, `siv`; `keyhive_content::encrypted` (content) |
| Content addressing | BLAKE3, 32-byte output, typed as `Digest<T>`               | `keyhive_crypto::digest`                           |

All identifiers in Keyhive (individuals, groups, documents) are ML-DSA-65 verifying keys (1952 bytes); a signature is 3309 bytes. A signing key is held as its 32-byte seed and expanded when it signs; seeds and expanded keys are wiped on drop. Read access comes from ML-KEM-768 "share keys" (prekeys and BeeKEM leaf/inner-node keys). Content, BeeKEM node secrets, invitations' root secrets, and the earlier root secrets an update wraps are encrypted with XChaCha20-Poly1305. The key is derived from an ML-KEM encapsulation (node secrets sealed to a sibling, and invitations), from a child node's secret (node secrets sealed for the child's own subtree), from a BeeKEM root secret (wrapped root secrets), or from a BeeKEM application secret (document content).

Keys read from the canonical codec are validated on decode. Every 1952-byte string is the encoding of exactly one ML-DSA-65 verifying key (`pkDecode` is total and `pkEncode` inverts it), so an `Identifier` needs only the right length. A signature is decoded when it is checked: a malformed hint or an out-of-range response is a signature that does not verify. A `ShareKey` is a 1184-byte ML-KEM-768 encapsulation key, and decoding applies FIPS 203's input check (every coefficient below q), so one key has one encoding. Every 1088-byte string is a ciphertext (`KemCiphertext`): ML-KEM rejects implicitly, so decapsulating a malformed one gives a key that opens nothing. Keys still read through serde are not checked this way.

## Domain Separation

Every key derivation is BLAKE3 `derive_key` under its own context, and every context is a constant of `keyhive_crypto::context::Context`. A context is `/keyhive/<area>/<purpose>/v<N>/<YYYY-MM-DD>`: general to specific, with the version belonging to the context and the date the day that version was introduced, so no redesign or other application reuses one by accident (BLAKE3 asks for contexts that are "hardcoded, globally unique, and application-specific"). The shape, and that no two contexts are the same, are checked at compile time, and a `clippy.toml` rule refuses a `derive_key` that does not go through `Context`.

| Context | Derives | From |
|---|---|---|
| `/keyhive/cgka/child-secret-key/v1/2026-12-02` | The key a node secret is sealed under for its child's subtree | The child's secret |
| `/keyhive/cgka/invitation-key/v2/2026-12-02` | The key an inviter seals root secrets to an invitee under | ML-KEM shared secret, ciphertext, invitee's key digest |
| `/keyhive/cgka/node-secret-key/v2/2026-12-02` | The key a node secret is sealed to a sibling-resolution node under | ML-KEM shared secret, ciphertext, recipient's key digest |
| `/keyhive/cgka/predecessor-secrets-key/v1/2026-10-31` | The key an update seals earlier root secrets under | Its root secret |
| `/keyhive/content/application-key/v1/2026-10-31` | A block's application key | Root secret, predecessors, content ref |
| `/keyhive/content/encryption-key/v1/2026-10-31` | A block's cipher key | Its application key |
| `/keyhive/content/header/v1/2026-10-31` | The header digest in each chunk's associated data | Tree ID, header |
| `/keyhive/content/nonce-key/v1/2026-10-31` | A block's synthetic-nonce key | Its application key |
| `/keyhive/prekey/selection/v1/2026-10-31` | The stream an individual's prekey for a document is drawn from | Individual, document |
| `/keyhive/seal/encryption-key/v1/2026-10-31` | A sealed blob's cipher key | The key it is sealed under |
| `/keyhive/seal/nonce-key/v1/2026-10-31` | A sealed blob's synthetic-nonce key | The key it is sealed under |
| `/keyhive/share-key/ml-kem-768-seed/v1/2026-12-02` | A share key's 64-byte ML-KEM seed (XOF output) | The 32-byte share secret |

Signed statements (Keyline certificates, prekey operations, CGKA operations, and application bytes) travel as a frame `"KH" ‖ kind ‖ version ‖ issuer ‖ payload_len ‖ payload ‖ signature`, and sign and hash the frame without its signature (`keyhive_crypto::signable`), so a statement's identity is who signed it and what it says, and two signatures over one statement are one statement; see [Keyline's implementation notes](./keyline/implementation.md#domain-separation). An event is its statement's frame, and its identity is that statement's digest, so the same statement signed twice is one event. The remaining content-addressing digests (`Digest::hash`, in local state until it leaves serde) are plain `blake3::hash` over the `bincode` encoding, without a separator; `Digest<T>` separates them at the type level.

## Synthetic Nonce and Key Commitment

> [!CAUTION]
> This construction is built from standard primitives but is not itself a standard AEAD mode. It has not been independently reviewed, and this section describes the intended construction. See [SECURITY.md](../SECURITY.md).

XChaCha20-Poly1305 has a 192-bit nonce, large enough that random nonces do not collide. Two problems remain:

1. Poly1305 is not key-committing: one ciphertext can decrypt to different valid plaintexts under different keys ([Invisible Salamanders][encryptment]).
2. The same key encrypts many payloads on many replicas, so nonce generation must not depend on a sound CSPRNG at every replica.

The nonce is therefore derived deterministically, and the recipient recomputes it after decryption. Content does this per chunk ([Content](#content)). BeeKEM node secrets, invitations' root secrets, and wrapped root secrets are sealed with `SymmetricKey::try_seal`, which authenticates its associated data `aad`. The cipher and the nonce each use their own subkey:

```
enc_key   = derive_key("/keyhive/seal/encryption-key/v1/2026-10-31", key)
nonce_key = derive_key("/keyhive/seal/nonce-key/v1/2026-10-31",      key)

nonce  = BLAKE3_keyed(nonce_key, aad_len:u64 ‖ aad ‖ plaintext)[0..24]
sealed = nonce ‖ XChaCha20-Poly1305(enc_key, nonce, aad, plaintext)
```

The nonce is BLAKE3 in keyed XOF mode, truncated to the 24 bytes XChaCha takes (`siv::synthetic_nonce`, shared with content). The length prefix keeps where the associated data ends from moving into the plaintext.

Properties:

- _Nonce uniqueness._ A nonce repeats only for an identical (key, associated data, plaintext) triple, in which case the ciphertext is identical too and only equality is revealed. The tree ID in the associated data prevents reuse across documents, and the subkeys' contexts prevent reuse across constructions.
- _Key and message commitment._ The nonce is a keyed hash of the plaintext under a subkey of the key. The recipient recomputes it after decryption and rejects a mismatch (`SymmetricKey::try_open`, and per chunk for content), so a ciphertext is committed to one key. `try_open` is the only way to open a sealed blob: `SymmetricKey` exposes no cipher of its own.

Trade-offs:

- Commitment is checked after decryption, so a malicious ciphertext costs one decryption before rejection.

## Content

A block's body is its ancestors' content refs and keys, then its payload, padded:

```
envelope = count ‖ ( content_ref ‖ key:32 )* ‖ payload
body     = envelope ‖ 0x80 ‖ 0x00*         len(body) = max(256, PADMÉ(len(envelope) + 1))
```

The refs are in ascending order of their encodings, each once, and a block with no ancestors has a count of zero, so every block has one envelope format.

A block's length is visible to anyone who stores or forwards it, such as a relay, and that observer needs to do nothing but watch. Without padding, the length would reveal the size of each edit (a keystroke, a paste, a bulk import), how a document grows, and how well a compressed payload compressed. The exact size of an attached file can identify it, if the file is known elsewhere. A distinctive size also lets an observer link the same block across relays. Exact lengths alone have been enough to recover content in other systems, for example search queries, a keystroke at a time, from the sizes of encrypted autocomplete responses ([Chen et al., 2010][TLS]), and spoken phrases from the packet sizes of encrypted VoIP calls ([Wright et al., 2008][VoIP]).

PADMÉ is a trade-off between what a length shows and what padding costs. Padding every block to one fixed size shows nothing about blocks up to that size, but costs a full block for every edit. Padding to powers of two shows only O(log log n) bits, as only the exponent varies, but can nearly double a block. [PADMÉ] (Nikitin et al., 2019, Algorithm 1) rounds a length up so that its low E − S bits are zero, where E = ⌊log₂ len⌋ and S = ⌊log₂ E⌋ + 1: only the leading bit and the S bits after it can be set. A padded length then shows O(log log n) bits about the envelope, the same order as a power of two, instead of the O(log n) an exact length shows. What PADMÉ gains is overhead: above the floor the padding adds at most a sixteenth of the envelope's length, falling to a 32nd from 64 KiB. Every envelope of at most 255 bytes pads to 256.

- _Inside the AEAD._ The padding is encrypted and authenticated with the rest of the body, so zeros serve as well as random bytes.
- _Self-describing._ A reader strips the last nonzero byte, which must be `0x80`, and everything after it, and refuses a body without that marker. It does not need to know the rule the lengths come from. Every writer must still use the same rule: a body of any other length stands out, which tells an observer which client wrote it and leaves it among fewer blocks of its length. Changing the rule is a change every writer has to make together.
- _Typed._ The raw chunk encryption, `EncryptedContent::encrypt`, takes a `PaddedBody`, which only padding builds, so an unpadded envelope cannot be encrypted by mistake.
- _Not a compression-oracle defence._ An attacker who can add chosen bytes to a compressed payload that also holds a secret, and see block lengths, can still recover the secret a guess at a time. See [T10](./threat_model.md#t10-compression-oracles) in the threat model.

[PADMÉ]: https://petsymposium.org/popets/2019/popets-2019-0056.pdf
[TLS]: https://doi.org/10.1109/SP.2010.20
[VoIP]: https://doi.org/10.1109/SP.2008.21

The body is encrypted in chunks of 64 KiB. Each chunk authenticates on its own, so the format allows a reader to stream a block of any size through bounded memory, or to decrypt only the chunks that cover a byte range; the current reader does neither, and decrypts every chunk. A range reader would find where the payload starts after decrypting the chunks that hold the ancestors, usually just the first, and where it ends, at the body's last nonzero byte (the marker), by decrypting back from the last chunk: for a large body the padding can fill several chunks. Each block's application key derives two subkeys:

```
enc_key   = derive_key("/keyhive/content/encryption-key/v1/2026-10-31", app_key)
nonce_key = derive_key("/keyhive/content/nonce-key/v1/2026-10-31",      app_key)

aad_i   = BLAKE3_derive("/keyhive/content/header/v1/2026-10-31", doc_id ‖ header) ‖ i:u64 ‖ last:u8
nonce_i = BLAKE3_keyed(nonce_key, aad_i ‖ chunk_i)[0..24]
ct_i    = XChaCha20-Poly1305(enc_key, nonce_i, aad_i, chunk_i)
```

The block travels as `"KHE" ‖ version ‖ content_ref ‖ pred_refs ‖ group_secret_hash ‖ group_secret_origin_hash ‖ ( nonce_i ‖ ct_i )+`. The version is 1, the first with padding; a reader refuses version 0, whose bodies have no padding to strip. Every chunk but the last is full, and the last holds at most a full chunk: a body whose length is a multiple of 64 KiB, as every padded length from 2 MiB is, ends in a full one. The last is empty only when the whole body is, which no padded body is; the rule only makes the chunking canonical, so each body has one.

- _Commitment per chunk._ The reader recomputes each `nonce_i` from what the chunk decrypts to and rejects a mismatch. Causal encryption hands ancestors' keys out in envelopes that any writer composes, so without the check one ciphertext could decrypt under its real key and under a key an envelope names, to two histories.
- _Bound to its header and document._ The header digest and `doc_id` are in every chunk's associated data, so editing a header field or reading a block as part of another document fails authentication.
- _Order and length._ The index and final flag are in each chunk's associated data, so reordering chunks, truncating at a chunk boundary, or appending a chunk fails authentication.
- _Overhead._ 100 bytes of header plus the encoded content ref (132 for a 32-byte ref, 133 for an Automerge change id), the ancestors (a varint count, one byte when there are none, then each one's encoded ref and 32-byte key), the marker and padding (small envelopes pad to 256 bytes in total; above that, at most a sixteenth of the envelope), and 40 bytes per chunk (nonce and tag), which is 0.06% of a full chunk.

## Key Derivation in BeeKEM

A share secret is 32 bytes from the CSPRNG; inner-node secrets are sampled independently (no ratcheting; see [`beekem/README.md`](../beekem/README.md)). The secret stands for the ML-KEM-768 key pair whose 64-byte seed (FIPS 203 `d ‖ z`) it expands to, so every stored or sealed secret stays 32 bytes:

```
seed     = BLAKE3_derive_key_xof("/keyhive/share-key/ml-kem-768-seed/v1/2026-12-02", secret)[0..64]
(ek, dk) = ML-KEM-768.KeyGen_internal(d = seed[0..32], z = seed[32..64])
```

A key is named in sealed secrets by its digest `H(ek)`, a kinded hash: BLAKE3 over `"KH" ‖ 'X' ‖ 0x00 ‖ ek` (`ShareKey::digest`).

An update seals each new node secret twice. It encapsulates to every node of the sibling's resolution, and it seals the secret for its own child's subtree under a key derived from the child's secret. A KEM is not symmetric the way a Diffie-Hellman exchange is: the encrypter cannot derive the key it encapsulated to the sibling from its own secret, so its own subtree needs the second seal. If the sibling's subtree is blank, there is no encapsulation and the child seal is the only one.

```
For each node of the sibling's resolution, with key ek:
  (ct, ss) = ML-KEM-768.Encaps(ek)
  key      = derive_key("/keyhive/cgka/node-secret-key/v2/2026-12-02", ss ‖ ct ‖ H(ek))
  sealed   = try_seal(key, secret, aad = tree_id ‖ H(ek_child) ‖ H(ek))

For the child's subtree:
  key      = derive_key("/keyhive/cgka/child-secret-key/v1/2026-12-02", child_secret)
  sealed   = try_seal(key, secret, aad = tree_id ‖ H(ek_child) ‖ H(ek_parent))
```

The encapsulation's derivation binds the ciphertext and the recipient's key, so a sealing key belongs to one encapsulation to one key. The sealed type picks the context (`beekem::encrypted::Sealable`), so a node secret never opens as an invitation's root secret, or the reverse. The tree ID in the associated data binds a secret to its tree: share keys can appear in several trees, since prekeys are shared across documents, and without it a secret sealed in one would open in another. The key digests in the associated data bind it to who encrypted for whom. Opening checks the synthetic nonce, so a node secret is committed to one key.

An add's invitation encapsulates once to the invitee's prekey and seals each root secret it wraps under that one key:

```
(ct, ss) = ML-KEM-768.Encaps(ek_invitee)
key      = derive_key("/keyhive/cgka/invitation-key/v2/2026-12-02", ss ‖ ct ‖ H(ek_invitee))
sealed_i = try_seal(key, root_secret_i, aad = tree_id ‖ H(ek_invitee) ‖ update_op_hash_i)
```

The update hash in the associated data binds each wrapped root secret to the update it names. Invitations need no key of the inviter's: the add that carries one is signed.

On the wire, an encapsulated secret (`EncryptedSecret`) is `ct ‖ sealed_len ‖ sealed ‖ H(ek)`, 1193 bytes for a node secret; a child seal (`SealedSecret`) is `sealed_len ‖ sealed`, 73 bytes; a path node is `ek ‖ count ‖ ( index ‖ EncryptedSecret )* ‖ child_seal`; and an invitation is `ct ‖ count ‖ ( update_op_hash ‖ sealed_len ‖ sealed )*`. A sealed blob shorter than its nonce and tag does not decode.

A block's application key is derived from the group secret (BeeKEM's root secret, `GroupSecret` in keyhive_content), its predecessors and its content ref:

```
app_key = derive_key("/keyhive/content/application-key/v1/2026-10-31",
                     group_secret ‖ Digest<PredecessorRefs> ‖ content_ref)
```

`Digest<PredecessorRefs>` is a kinded hash, BLAKE3 over `"KH" ‖ 'H' ‖ 0x00 ‖ count ‖ refs`, with each distinct ref once, in ascending order of their encodings, and the content ref is its canonical, self-delimiting encoding. Each block therefore gets a distinct key bound to the CGKA epoch and to its causal position; see [`causal_encryption.md`](./causal_encryption.md). The application key is what a causal envelope hands to a successor's readers.

Each update also encrypts the root secrets of earlier updates under a key derived from its own root secret. The BeeKEM tree ID is the associated data (authenticated, and an input to the nonce), and opening checks the synthetic nonce:

```
key = derive_key("/keyhive/cgka/predecessor-secrets-key/v1/2026-10-31", root_secret)
```

## Sub-Protocols

| Feature                  | Mechanism                                                                             |
|--------------------------|---------------------------------------------------------------------------------------|
| Group definition         | Capability graph ([Convergent Capabilities](./convergent_capabilities.md))            |
| Read-group key agreement | BeeKEM (Continuous Group Key Agreement)                                               |
| Read-access revocation   | BeeKEM's built-in post-compromise security                                            |
| Transitive read access   | BeeKEM + capability graph (weakest link on the best path; `Relay` never joins the tree) |
| Granular edit access     | Partition-tolerant object capabilities                                                |
| Edit revocation          | Causal locking, back-dating detection, default to "whiteout" (skip materialisation)   |

## Parameter Choices

Signatures use ML-DSA-65, NIST category 3 (at least as hard to break as AES-192 key search). The margin is chosen for how Keyhive uses signatures:

- _Signatures must hold as long as the data does._ Document, group and role keys sign once at creation and are destroyed, so they cannot be rotated. Certificates are kept for good, and with no wall clock a forged certificate can be placed concurrent with existing history.
- _A forged signature yields read access, not just a forgery._ Replicas add whoever the certificates admit to the CGKA, and each content block carries its ancestors' keys, so a forged membership opens past content as well as future content.
- _It matches the KEM's category._ ML-KEM-768 is category 3, so neither half is the thinner margin by design.
- _It is the designers' recommended set_ ([Dilithium3][dilithium], now ML-DSA-65), and the smallest set [Apple CryptoKit][apple-pq] offers.

Key encapsulation uses ML-KEM-768, also category 3. It is pure ML-KEM, not a hybrid with X25519, for the same reason the signatures have no classical half.

ML-DSA-44 (category 2) would be the thinnest margin. ML-DSA-87 (category 5, required by CNSA 2.0 for national security systems) is about twice ML-DSA-44's size; it adds margin, not independence, since a structural break of module lattices defeats every parameter set. Signatures are pure ML-DSA, not a composite with a classical scheme: one parameter set and one fixed-size `Identifier` keep the model simple, and a classical half is worth only as much as 256-bit elliptic curves are.

## Agility

Nothing in the design is specific to these primitives. ML-DSA-65 can be replaced by another signature scheme and ML-KEM-768 by another KEM. BeeKEM requires only a KEM.

<!-- External Links -->
[BLAKE3]: https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf
[ML-DSA-65]: https://csrc.nist.gov/pubs/fips/204/final
[ML-KEM-768]: https://csrc.nist.gov/pubs/fips/203/final
[XChaCha20-Poly1305]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha
[apple-pq]: https://support.apple.com/guide/security/quantum-secure-cryptography-apple-devices-secc7c82e533/web
[dilithium]: https://pq-crystals.org/dilithium/index.shtml
[encryptment]: https://eprint.iacr.org/2019/016.pdf
