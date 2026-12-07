# Cipher Suite

| Feature            | Algorithm                                                  | Where                                              |
|--------------------|------------------------------------------------------------|----------------------------------------------------|
| Hash / KDF         | [BLAKE3] (plain hash, XOF, and `derive_key` modes)         | `keyhive_crypto::digest`, `siv`, `separable`, `beekem::pcs_key`, `keyhive_content::application_secret` |
| Signatures         | [`MLDSA65-ECDSA-P384-SHA512`][RFC 10073] (composite of ML-DSA-65 and ECDSA P-384; via `ml-dsa`, `p384`) | `keyhive_crypto::verifying_key`, `signature`, `signer`, `verified` |
| Key encapsulation  | [`MLKEM768-ECDH-P384`][composite-kem] (composite of ML-KEM-768 and ECDH P-384; via `mlkem768_p384`) | `keyhive_crypto::share_key`, BeeKEM path secrets and invitations |
| Symmetric AEAD     | [XChaCha20-Poly1305] with a BLAKE3-derived synthetic nonce | `keyhive_crypto::symmetric_key`, `siv`; `keyhive_content::encrypted` (content) |
| Content addressing | BLAKE3, 32-byte output, typed as `Digest<T>`               | `keyhive_crypto::digest`                           |

Each protocol version fixes one suite: there are no algorithm identifiers and nothing is negotiated. Changing a primitive means a new protocol version.

All identifiers in Keyhive (individuals, groups, documents) are composite verifying keys: the 1952-byte ML-DSA-65 key, then the 97-byte uncompressed P-384 point (2049 bytes). A signature is the 3309-byte ML-DSA-65 signature, then the ECDSA signature in DER (at most 104 bytes); it verifies only if both halves do. An in-memory signing key is held as its 32-byte seed, which expands to both halves; seeds and expanded keys are wiped on drop. In the browser, signing keys are non-extractable WebCrypto keys, document and group root keys included. Read access comes from composite ML-KEM-768 / ECDH P-384 "share keys" (prekeys and BeeKEM leaf/inner-node keys), held in Wasm. Content, BeeKEM node secrets, invitations' root secrets, and the earlier root secrets an update wraps are encrypted with XChaCha20-Poly1305. The key is derived from a composite encapsulation (node secrets sealed to a sibling, and invitations), from a child node's secret (node secrets sealed for the child's own subtree), from a BeeKEM root secret (wrapped root secrets), or from a BeeKEM application secret (document content).

Keys read from the canonical codec are validated on decode. Every 1952-byte string is the encoding of exactly one ML-DSA-65 verifying key (`pkDecode` is total and `pkEncode` inverts it), and the P-384 half must be an uncompressed point on the curve, so each `VerifyingKey` has one encoding. A signature's layout (the ML-DSA length, then one DER sequence) is checked on decode; its halves are decoded when it is checked, so a malformed hint, an out-of-range response or bad DER is a signature that does not verify. A `ShareKey` is a 1184-byte ML-KEM-768 encapsulation key, to which decoding applies FIPS 203's input check (every coefficient below q), then a 97-byte P-384 point, which must be on the curve; one key has one encoding. A ciphertext (`KemCiphertext`) is the 1088-byte ML-KEM-768 ciphertext, then the sender's ephemeral P-384 point, which decoding checks is on the curve. ML-KEM rejects implicitly, so decapsulating a malformed ML-KEM half gives a key that opens nothing. Keys still read through serde are not checked this way.

## Domain Separation

Every key derivation is BLAKE3 `derive_key` under its own context, and every context is a constant of `keyhive_crypto::context::Context`. A context is `/keyhive/<area>/<purpose>/v<N>/<YYYY-MM-DD>`: general to specific, with the version belonging to the context and the date the day that version was introduced, so no redesign or other application reuses one by accident (BLAKE3 asks for contexts that are "hardcoded, globally unique, and application-specific"). The shape, and that no two contexts are the same, are checked at compile time, and a `clippy.toml` rule refuses a `derive_key` that does not go through `Context`.

| Context | Derives | From |
|---|---|---|
| `/keyhive/cgka/child-secret-key/v1/2026-12-02` | The key a node secret is sealed under for its child's subtree | The child's secret |
| `/keyhive/cgka/invitation-key/v3/2026-12-04` | The key an inviter seals root secrets to an invitee under | Composite shared secret, ciphertext, invitee's key digest |
| `/keyhive/cgka/node-secret-key/v3/2026-12-04` | The key a node secret is sealed to a sibling-resolution node under | Composite shared secret, ciphertext, recipient's key digest |
| `/keyhive/cgka/predecessor-secrets-key/v1/2026-10-31` | The key an update seals earlier root secrets under | Its root secret |
| `/keyhive/content/application-key/v1/2026-10-31` | A block's application key | Root secret, predecessors, content ref |
| `/keyhive/content/encryption-key/v1/2026-10-31` | A block's cipher key | Its application key |
| `/keyhive/content/header/v1/2026-10-31` | The header digest in each chunk's associated data | Tree ID, header |
| `/keyhive/content/nonce-key/v1/2026-10-31` | A block's synthetic-nonce key | Its application key |
| `/keyhive/prekey/selection/v1/2026-10-31` | The stream an individual's prekey for a document is drawn from | Individual, document |
| `/keyhive/seal/encryption-key/v1/2026-10-31` | A sealed blob's cipher key | The key it is sealed under |
| `/keyhive/seal/nonce-key/v1/2026-10-31` | A sealed blob's synthetic-nonce key | The key it is sealed under |
| `/keyhive/share-key/encapsulation-coins/v1/2026-12-04` | One encapsulation's 104 bytes of randomness (XOF output) | Fresh randomness, a secret the sender holds, the recipient's key digest |
| `/keyhive/share-key/mlkem768-p384-seed/v1/2026-12-04` | A share key's 64-byte ML-KEM seed and 72 bytes for its P-384 scalar (XOF output) | The 32-byte share secret |
| `/keyhive/signing-key/mldsa65-p384-seed/v1/2026-12-04` | A signing key's 32-byte ML-DSA seed and 72 bytes for its P-384 scalar (XOF output) | The 32-byte signing seed |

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

## Signatures

`MLDSA65-ECDSA-P384-SHA512` follows [RFC 10073] with an empty application context; Keyhive's frames carry their own domain separation:

```
M'  = "CompositeAlgorithmSignatures2025" ‖ "COMPSIG-MLDSA65-ECDSA-P384-SHA512" ‖ 0x00 ‖ SHA-512(M)
sig = ML-DSA-65.Sign(sk_mldsa, M', ctx = "COMPSIG-MLDSA65-ECDSA-P384-SHA512")
    ‖ DER(ECDSA-P384-SHA384.Sign(sk_ecdsa, M'))
```

Verification computes both halves and requires both, so a signature stands while either ML-DSA-65 or P-384 does. A statement's identity excludes its signature, so ECDSA's malleability, and hedged ML-DSA signing in WebCrypto, never give one statement two identities; no low-s rule is needed.

An in-memory signing key is a 32-byte seed:

```
xof    = BLAKE3_derive_key_xof("/keyhive/signing-key/mldsa65-p384-seed/v1/2026-12-04", seed)
ξ      = xof[0..32]                          ML-DSA-65.KeyGen_internal(ξ)
d      = xof[32..104] mod n                  the ECDSA P-384 scalar (RFC 9380's wide reduction)
```

In-memory signing is deterministic in both halves (ML-DSA's deterministic variant, RFC 6979). In the browser, both halves are non-extractable WebCrypto keys (`ML-DSA-65` with `context`, `ECDSA` with SHA-384), and Wasm assembles and checks the composite.

## Key Derivation in BeeKEM

A share secret is 32 bytes from the CSPRNG; inner-node secrets are sampled independently (no ratcheting; see [`beekem/README.md`](../beekem/README.md)). The secret stands for the composite `MLKEM768-ECDH-P384` key pair it expands to, so every stored or sealed secret stays 32 bytes:

```
xof      = BLAKE3_derive_key_xof("/keyhive/share-key/mlkem768-p384-seed/v1/2026-12-04", secret)
(ek₁, dk₁) = ML-KEM-768.KeyGen_internal(d = xof[0..32], z = xof[32..64])
dk₂      = xof[64..136] mod n                the ECDH P-384 scalar (RFC 9380's wide reduction)
ek       = ek₁ ‖ P-384 point of dk₂          1184 + 97 bytes
```

The composite follows [draft-ietf-lamps-pq-composite-kem-24][composite-kem] (`id-MLKEM768-ECDH-P384-SHA3-256`), implemented in the `mlkem768_p384` crate against the draft's test vectors:

```
Encaps(ek):
  (ct₁, ss₁) = ML-KEM-768.Encaps(ek₁; m = coins[0..32])
  e          = coins[32..104] mod n,   E = e·G
  ss₂        = x(e · ek₂)
  ct         = ct₁ ‖ E                                  1088 + 97 bytes
  ss         = SHA3-256(ss₁ ‖ ss₂ ‖ E ‖ ek₂ ‖ "MLKEM768-P384")
```

Encapsulation is hedged: its 104 bytes of randomness come from fresh randomness, a secret the sender holds (the node secret or root secret being sealed), and the recipient's key, so a weak RNG alone does not give the shared secret away:

```
coins = BLAKE3_derive_key_xof("/keyhive/share-key/encapsulation-coins/v1/2026-12-04",
                              random(32) ‖ hedge ‖ H(ek))[0..104]
```

A key is named in sealed secrets by its digest `H(ek)`, a kinded hash: BLAKE3 over `"KH" ‖ 'X' ‖ 0x00 ‖ ek` (`ShareKey::digest`).

An update seals each new node secret twice. It encapsulates to every node of the sibling's resolution, and it seals the secret for its own child's subtree under a key derived from the child's secret. A KEM is not symmetric the way a Diffie-Hellman exchange is: the encrypter cannot derive the key it encapsulated to the sibling from its own secret, so its own subtree needs the second seal. If the sibling's subtree is blank, there is no encapsulation and the child seal is the only one.

```
For each node of the sibling's resolution, with key ek:
  (ct, ss) = Encaps(ek)
  key      = derive_key("/keyhive/cgka/node-secret-key/v3/2026-12-04", ss ‖ ct ‖ H(ek))
  sealed   = try_seal(key, secret, aad = tree_id ‖ H(ek_child) ‖ H(ek))

For the child's subtree:
  key      = derive_key("/keyhive/cgka/child-secret-key/v1/2026-12-02", child_secret)
  sealed   = try_seal(key, secret, aad = tree_id ‖ H(ek_child) ‖ H(ek_parent))
```

The encapsulation's derivation binds the ciphertext and the recipient's key, so a sealing key belongs to one encapsulation to one key. The sealed type picks the context (`beekem::encrypted::Sealable`), so a node secret never opens as an invitation's root secret, or the reverse. The tree ID in the associated data binds a secret to its tree: share keys can appear in several trees, since prekeys are shared across documents, and without it a secret sealed in one would open in another. The key digests in the associated data bind it to who encrypted for whom. Opening checks the synthetic nonce, so a node secret is committed to one key.

An add's invitation encapsulates once to the invitee's prekey and seals each root secret it wraps under that one key:

```
(ct, ss) = Encaps(ek_invitee)
key      = derive_key("/keyhive/cgka/invitation-key/v3/2026-12-04", ss ‖ ct ‖ H(ek_invitee))
sealed_i = try_seal(key, root_secret_i, aad = tree_id ‖ H(ek_invitee) ‖ update_op_hash_i)
```

The update hash in the associated data binds each wrapped root secret to the update it names. Invitations need no key of the inviter's: the add that carries one is signed.

On the wire, an encapsulated secret (`EncryptedSecret`) is `ct ‖ sealed_len ‖ sealed ‖ H(ek)`, 1290 bytes for a node secret; a child seal (`SealedSecret`) is `sealed_len ‖ sealed`, 73 bytes; a path node is `ek ‖ count ‖ ( index ‖ EncryptedSecret )* ‖ child_seal`; and an invitation is `ct ‖ count ‖ ( update_op_hash ‖ sealed_len ‖ sealed )*`. A sealed blob shorter than its nonce and tag does not decode.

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

Both composites pair a category 3 lattice scheme with P-384 (about 192-bit classical security). The margin is chosen for how Keyhive uses keys:

- _Signatures must hold as long as the data does._ Document, group and role keys sign once at creation and are destroyed, so they cannot be rotated. Certificates are kept for good, and with no wall clock a forged certificate can be placed concurrent with existing history.
- _A forged signature yields read access, not just a forgery._ Replicas add whoever the certificates admit to the CGKA, and each content block carries its ancestors' keys, so a forged membership opens past content as well as future content.
- _Recorded ciphertexts fall when both KEM halves do._ Harvest-now-decrypt-later does not depend on key lifetime, and one broken epoch opens all content before it.

Why composites: a bug in a young ML-DSA or ML-KEM implementation, or a break of module lattices, does not by itself admit a forgery or open a ciphertext; and a composite is never weaker than its lattice half alone. Why P-384: it is the drafts' pairing for the category 3 sets, every browser's WebCrypto has it, and it is the curve least in doubt. X25519 (and so X-Wing) is not used. The browser constraint rules out a hash-based hedge: Chrome's WebCrypto has no SLH-DSA or LMS, and every signing key must be a non-extractable WebCrypto key.

Accepted risks: once a quantum computer exists, a break of module lattices defeats both composites, root keys included; and event digests (BLAKE3) have no second hash family.

ML-DSA-44 (category 2) would be the thinnest margin. ML-DSA-87 and ML-KEM-1024 (category 5, required by CNSA 2.0) add margin, not independence, since a structural break of module lattices defeats every parameter set.

## Versioning

Each protocol version fixes one suite. Keys and signatures carry no algorithm identifiers, and nothing is negotiated: a change of primitive is a new protocol version. BeeKEM itself requires only a KEM, and Keyline only a signature scheme.

<!-- External Links -->
[BLAKE3]: https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf
[RFC 10073]: https://www.rfc-editor.org/rfc/rfc10073
[composite-kem]: https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/24/
[XChaCha20-Poly1305]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha
[encryptment]: https://eprint.iacr.org/2019/016.pdf
