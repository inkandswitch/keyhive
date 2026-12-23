# Keyline: Roads Not Taken

Design choices that were considered and rejected, with the reason and the condition under which the decision should be reopened. Each entry is short; where a longer argument exists it is linked. The point of the file is that the next person to have one of these ideas finds the reason in one place before re-deriving it.

## Certificate Shape

### A `subject` field on `Revocation`

_Proposal._ `{issuer, subject, revoke}`: the revocation applies only on routes through `subject`, not through every node in the issuer's admin reach.

_Gains._ Narrow revocation with one key (ban in room A, keep in room B). Legibility: the certificate names where the act was exercised. Symmetry with `Delegation`. A one-node exclusion set per revocation.

_Rejected because._ Rotation would re-sign the deny list. A revocation pinned to `Members` does not cover `Members′` after rotation, so every standing revocation must be re-issued after every rotation, forever. Under admin-reach scoping a surviving admin's admin reach grows as they are re-rostered, and their old revocations follow automatically; the griefer's admin reach froze, so theirs do not. The explicit field taxes the honest admin on the routine path (rotation is the recommended hygiene) to buy flexibility on a rare one. It also introduces an inert-by-mistake state (naming a node the target never routes through) that admin-reach scoping cannot produce, and it picks the narrower of the two possible scopes for a revocation, where the design resolves ambiguity toward less authority. Narrow revocation is available today by signing with a capacity key per role administered.

_Reopen if._ Narrow revocation turns out to be common. The compatible extension is `subject: Option<Identifier>` with `None` meaning the whole admin reach; `None` has one encoding, so the one-encoding invariant ([README, Delegations](README.md#delegations)) carries over. Long form: [edge-cases, `via` on revocations](edge-cases.md#via-on-revocations-collapsed-into-the-issuer).

### A random nonce instead of `citation`

_Proposal._ Replace `citation: Option<Digest<RevocationId>>` with random bytes so an issuer need not know which revoked certificate it is re-issuing past.

_Gains._ No silent-collision UX; no dependency on having synced the revocation.

_Rejected because._ It flips the fail direction. Two accidental issuances of one delegation become two independently live certificates; revoking one leaves the other; a missed duplicate is a lingering delegation (fails open). With `citation`, identical re-issue collides to one certificate (identity is the digest of the issuer and payload; a second signature by the same issuer over the same payload is the same certificate), one revocation covers every copy, and an unaware re-issue silently does not take (fails closed). The collision is detectable: the certificate is already in the set (`contains` is true), and `revocations_of` reports what named it. A heal that does mean to re-issue past a revocation names it in `citation`, which makes the heal an accountable act. "Ambiguity resolves toward less authority" decides it.

Why `citation` is optional, carries no semantics, and names the revocation rather than the revoked delegation is in [README, The `citation` Field](README.md#the-citation-field).

_Reopen if._ Never on its own merits; only if a use case needs many live copies of one delegation, which would be a different feature.

### A `proof` field on `Delegation`

_Proposal._ Each delegation names the certificate(s) justifying it, as UCAN does.

_Gains._ Certificate-local verification: check a chain without holding the set.

_Rejected because._ It makes a certificate's meaning depend on its issuer's sync state (two replicas producing "the same" delegation with different proofs), and it turns revival into re-issuance: a severed subgraph cannot revive as the same certificates, because the proofs are dead. Chain discovery by the verifier (SDSI) gives late binding, redundant routes, order independence, and revival with provenance. Witness hints on the transport recover the verification shortcut without putting the route in the certificate.

_Reopen if._ Verification without the set becomes a hard requirement (e.g. a constrained verifier that cannot hold a subject's certificate set). Even then, prefer transport-level witnesses.

### A `from` field on `Delegation`

_Proposal._ Name the capacity a delegation is exercised in.

_Rejected because._ Every job it did is an arrangement of nodes: scoping is `subject`, acting in a capacity is a dedicated key per capacity, pinning is a sub-scoped intermediary, and revocation narrowed to one role is signing with that role's capacity key. An optional field whose absence aliased "the issuer" produced two encodings for one act, two hashes, and a revocation that killed one twin and missed the other. Long form: [edge-cases, `from` on delegations](edge-cases.md#from-on-delegations-eliminated).

_Reopen if._ A capacity cannot be expressed as a node. None found so far.

### Revocations that target revocations

_Proposal._ Let `revoke` name a `Digest<Revocation>` so a mistaken revocation can be undone.

_Rejected because._ It starts the regress (who may revoke the un-revocation?), requires an authority rule for whoever signs an un-revocation, and needs an ordering to settle revoke/un-revoke/re-revoke races (causal metadata or merge-order dependence). Repair is by re-issuing with `citation`: access returns because live authority signed something new, never because a revocation was un-applied. The cost is one workflow: re-issue instead of un-revoke. Long form: [README, Revocations Cannot Be Revoked](README.md#revocations-cannot-be-revoked).

_Reopen if._ Never; the invariant "no merge may un-apply a revocation" depends on it.

### An adoption certificate

_Proposal._ A third kind, `{issuer, adopt: Digest<Delegation>}`: the named delegation is live if the adopter has live authority at or above its `power` over its `subject`, regardless of the original issuer's standing. Keeps the original certificate alive under a new sponsor.

_Gains._ Persistence of a delegation past its issuer's removal while preserving the original's hash and provenance.

_Rejected because._ Re-granting from the surviving side already gives persistence, and everything below the re-granted node revives by late binding with provenance intact. Adoption would preserve one certificate's hash at the cost of a third certificate kind and a second liveness rule. Long form: [README, Persistence Past Removal](README.md#persistence-past-removal).

_Reopen if._ Downstream references to a specific delegation hash (rather than to a key) become common enough that re-issuing changes something observable.

## Semantics

### Issuer-side durability (`durable` flag, embedded witness, proof snapshot)

_Proposal._ Let a delegation stay live after its issuer loses standing, by recording that the issuer was authorized at issuance.

_Rejected because._ Without a clock the only timeless fact is whether the issuer was _ever_ authorized, and that lets a removed issuer mint new durable delegations afterwards; "before the removal" and "after the removal" are the same bits. The ex-admin sharp edge is tolerable because it is deny-only; this would be the same edge with the power to grant. Distinguishing the two needs the causal metadata the design avoids. Long form: [README, Persistence Past Removal](README.md#persistence-past-removal).

_Reopen if._ Causal metadata enters the system for other reasons (see whiteout). Then revisit alongside [per-issuer causal streams](#per-issuer-from-causal-streams-option-2).

### Delegator-independence (ocap's reference semantics)

_Proposal._ Dropping your standing leaves the delegations you issued intact, as dropping an ocap reference leaves the copies intact.

_Rejected because._ It depends on a moment of transfer that a weakly consistent system without finality does not have. The two timeless replacements are "issuer ever authorized" (independence recovered, fail-open) and "issuer currently authorized" (issuer-recursive, fail-closed). Keyline takes the second for delegations and the first for revocations. Long form: [README, Lineage & Prior Art](README.md#lineage--prior-art).

_Reopen if._ Never in this consistency model.

### Admin-only delegation

_Proposal._ Only holders of `Admin` over `subject` may issue delegations; edges issued by `Read`/`Edit`/`Relay` holders are never live.

_Gains._ Every roster change is an admin act; a cleaner governance story.

_Rejected because._ It pushes people toward key-sharing when they want to hand a document to a second device or an ephemeral worker, which is strictly worse than an attenuated delegation. Attenuation already clamps what a non-admin can hand on. Admin is required for third-party revocation reach, where the asymmetry is justified by fail-closed. Decided in [implementation, Delegation](implementation.md#delegation).

_Reopen if._ A deployment needs roster changes to be an audit-visible admin act; that is a policy the layer above can enforce without changing the semantics.

### Path-scoped revocation validity ("epochal permanence", option 1)

_Proposal._ A revocation is valid only while its issuer stands on the route it covers; revoking the issuer's standing retires their revocations.

_Rejected because._ It violates the invariant that no merge may un-apply a revocation: revival windows, revocation by the issuer as a revival lever, and a perpetual deny-list re-signing cycle. It is not a stable point; it decomposes into the two designs it tried to sit between. Long form: [edge-cases, Option 1](edge-cases.md#option-1-path-scoped-revocation-with-issuer-revocation-strata-epochal-permanence).

_Reopen if._ Never.

### Per-(issuer, `from`) causal streams (option 2)

_Proposal._ Each issuer keeps a causal stream per capacity; revocation validity is judged against the stream's order, so "before the removal" and "after the removal" become distinguishable.

_Gains._ Bounded backdating; issuer-side durability becomes sound; whiteout gets the metadata it needs.

_Rejected because._ Temporal evaluation over historical graphs; causal metadata on every certificate; the timeless core dies, and with it the "set digest is a perfect cache key" property. Kept as the fallback shape. Long form: [edge-cases, Option 2](edge-cases.md#option-2-per-issuer-from-causal-streams).

_Reopen if._ Whiteout forces causal metadata into the system anyway. Then this is the design to adopt rather than bolting ordering onto the timeless one.

### Subtract-first evaluation

_Proposal._ Delete revoked edges from the graph, then compute reachability. One pass.

_Rejected because._ Revocations would then affect each other's authority, and the result would depend on merge order: with `r1` (Dan revokes Bob's membership) and `r2` (Bob revokes a delegation), `r2` is inert if `r1` is applied first, and effective otherwise. Stratification computes admin reach where no revocation can see any other. Long form: [README, Why the Strata Are Mandatory](README.md#why-the-strata-are-mandatory).

_Reopen if._ Never; this is a correctness requirement, not a trade.

### Greatest fixed point on cycles

_Proposal._ On revisiting a node during route search, assume live.

_Rejected because._ Ungrounded cycles become self-certifying: a ring of keys delegating to each other with no root edge would grant themselves authority. Least fixed point (assume dead on revisit) is the only sound choice. The same holds for caps: they rise from `Relay`, because caps descending from `power` would let two covered edges on each other's avoiding derivation certify each other's level ([implementation, Evaluation](implementation.md#evaluation)). Noted in [README, Cost](README.md#cost).

_Reopen if._ Never.

### Gated-only levels on covered edges

_Proposal._ A covered delegation is live iff some derivation to its issuer avoids the covered nodes, and then conveys `min(power, issuer's global level)`. The avoiding derivation decides existence only.

_Gains._ One widest-path pass for levels; exclusion-set searches return a boolean.

_Rejected because._ It leaks the authority the revocation was about: a revoked edge that survives on an avoiding derivation at Read would still convey the issuer's Edit, which flows through the very node the revocation covers. Clamping the edge to the level reachable on the avoiding derivation yields the same live set and is `≤` gated everywhere. The worked counterexample (`Mods`, Eve, Frank) is in [implementation, Evaluation](implementation.md#evaluation).

_Reopen if._ Never on its own merits; it is strictly more permissive than clamping for the same cost class.

### Route-consistent levels

_Proposal._ Evaluate exactly: a derivation is valid iff, for every edge on it, that derivation's own prefix avoids the edge's covered set; effective power is the max over valid derivations of the min along each.

_Gains._ No relaxation at all; the model's prose ("dead on every route that transits…") taken literally.

_Rejected because._ Validity of a step depends on the whole prefix, so the search state is a node _and_ the set of nodes visited. This is a path-with-forbidden-pairs problem (the unordered form is NP-complete) and no polynomial algorithm is known for the ordered form either. A reference semantics whose cost an adversary controls by crafting certificates is a denial-of-service vector. Clamping ([implementation, Evaluation](implementation.md#evaluation)) keeps per-edge exclusion sets but treats the edges a derivation traverses as already-live facts, which makes it a pair of polynomial fixed points.

_Reopen if._ A polynomial algorithm for the ordered forbidden-pairs case turns up, or the graphs in practice are small enough that the exact search is bounded and the difference is observable.

### Direct (last-hop) admin reach

_Proposal._ `admin_reach(k, n)` only when the last hop of `k`'s Admin standing over `n` is an edge _about_ `n` (`subject: n`); Admin inherited through a role does not count.

_Gains._ An Admin-rooted document out of every root-role admin's reach: they hold `Owners`, never `Doc`. Reach is answerable from a node's own certificates.

_Rejected because._ Nested roles stop working as governance expects: an Admin of `Owners`, where `Owners` is Admin over `Members`, could not revoke delegations inside `Members` without a separate `subject: Members` delegation. And the protection it buys is one self-signed certificate from false: an root-role admin signs `{issuer: me, audience: me, subject: Doc, power: Admin}` (their standing over `Doc` is Admin, so the delegation is direct) and `Doc` is in their reach permanently. Composed reach makes the rule uniform, and the same protection is available as a pattern with no rule: root the document at Edit ([patterns, Rooting Level](patterns.md#rooting-level)).

_Reopen if._ Never on the protection argument; possibly if a use case needs reach to be locally computable per node.

### Seniority by appointment

_Proposal._ A third party's revocation of an Admin delegation counts only when the delegation's issuer holds no Admin over its subject once the revoker is taken out of the _appointments_: the Admin delegations that neither of their own parties revoked. The revoker must be above the appointer, by who appointed whom.

_Gains._ No duels, as [peer immunity](README.md#peer-immunity) gives, and seniority that follows who appointed whom even within one role.

_Rejected because._ Seniority by appointment is not seniority by tier: a senior moderator cannot remove a junior moderator that another senior appointed, because the appointer governs the junior role without the revoker. A revocation is also _dormant_ while another route governs the appointer, and wakes when that route goes away, so a merge that adds an appointment can stop an applied revocation from applying: coverage is no longer permanent. And it needs a stratum of its own, the appointments, and a search per third-party revoker. Peer immunity ends duels with one condition in coverage, keeps tiers, and keeps coverage permanent ([findings, K9](../../formal/FINDINGS.md#k9-exempting-an-admin-delegations-subject-gives-peer-immunity-and-keeps-tiers)).

_Reopen if._ A deployment needs seniority among the appointees of one role, with no roles to tier them, and accepts dormant revocations.

## Crate

### Synchronous `Keyline` trait

_Proposal._ Queries on `&self` and `insert(&mut self, cert) -> bool`, synchronous and infallible, with concurrency left to a wrapper: `keyhive_core` holds the implementation behind a `RwLock`, and readers call `&self` methods in parallel.

_Rejected because._ It fits only the in-memory backend. A database answers with I/O and can fail; an incremental engine wants atomic batches; a cache needs to know which version of the set an answer came from. A wrapper's lock cannot add any of those, and adding them later would change every caller. The trait is async in a `FutureForm`, fallible with an associated `Error`, takes atomic batches, and returns a `Version` with every answer ([implementation, The `Keyline` Trait](implementation.md#the-keyline-trait)). The in-memory evaluator stays synchronous, as `keyline_memory::reference::state::State`, for the oracles and tests.

_Reopen if._ Never: an embedded backend's futures are ready on their first poll, so the async shape costs it a box per call and nothing else.

### Views over the store

_Proposal._ A view type: a consistent state of the set that several queries share, as a read guard or a copy-on-write snapshot.

_Rejected because._ Where `keyhive_core` combines queries, it does not need one: positive queries are monotone, closures only grow, and the CGKA diff needs inserts serialized, which a view does not provide. Views as read guards block writers and invite deadlocks (holding a view while inserting, or nesting views behind a queued writer); as copy-on-write snapshots, a write during a live view copies the state. A database backend would have to hold a connection or transaction per view, and an incremental engine would have to keep old outputs alive.

_Reopen if._ A caller needs several answers from exactly one version. Batched queries (`members_many`) or an extension trait with views would add it without changing the base trait.

### Signature verification inside `insert`

_Proposal._ `Keyline::insert` verifies the Ed25519 signature and rejects bad certificates.

_Rejected because._ Verification is `Signed::verify`'s job. `insert` takes a `VerifiedCertificate`, built only from `Verified` witnesses whose only public constructor is `Signed::verify`, so every backend gets verification for free and none can skip it. Decided in [implementation, `Verified<T>`](implementation.md#signedt-and-verifiedt).

_Reopen if._ A backend needs a verification policy `Signed::verify` does not implement (another signature scheme, say). Then add a verifying constructor, not a trait change.

### One crate for the trait and the reference evaluator

_Proposal._ Keep `ReferenceKeyline` in `keyline`, next to the types, the `Keyline` trait, and the conformance suite, instead of in its own `keyline_memory` crate.

_Gains._ One crate to version.

_Rejected because._ A second backend is planned, and a separate crate checks that a backend can be written against `keyline`'s public API alone: `keyline_memory` has no access to anything a second backend would not also have.

_Reopen if._ The second backend is abandoned.

### Parallel evaluation with `rayon`

_Proposal._ Fan out stratum-1 admin-reach computation and per-covered-certificate route searches across threads.

_Rejected because._ Wasm is a first-class target and `wasm-bindgen-rayon` needs `SharedArrayBuffer`, COOP/COEP headers, and a worker pool. The evaluator keeps the independent units as plain iterators so a native-only `parallel` feature can be added without restructuring.

_Reopen if._ Native evaluation cost becomes a problem on real graphs.

### `minicbor` as the encoding

_Proposal._ Canonical CBOR for the certificate types, hashed with BLAKE3.

_Gains._ An off-the-shelf, self-describing format with existing tooling.

_Rejected because._ Keyhive's bespoke codec starts here: hand-written canonical layouts in `keyhive_codec`'s traits, with bijou varints for variable-length integers, which are canonical by construction. Canonical CBOR needs a rule for each kind of non-minimal encoding, and every decoder has to enforce all of them. See [implementation, Encoding](implementation.md#encoding).

_Reopen if._ Keyhive adopts CBOR as its wire format elsewhere.
