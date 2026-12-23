# Findings

What the formal models have shown about the design and the code, beyond the models themselves. Each finding says what was found, how it was established, and what changed.

| #  | Finding                                                                       | Kind           | Status                                              |
|----|-------------------------------------------------------------------------------|----------------|-----------------------------------------------------|
| K1 | Three premises of the threshold form's edge rule are redundant                | Simplification | Applied                                             |
| K2 | The value form and the threshold form are one program                         | Confirmation   | Proven                                              |
| K3 | The threshold form lacks `effective_power(x, x) = Admin` outside its universe | Gap            | Fixed                                               |
| K4 | Seventeen bolero harnesses across six crates checked nothing                  | Test harness   | Fixed                                               |
| K5 | `evaluation-notes.md` miscounted the threshold statement's anti-joins         | Documentation  | Fixed                                               |
| K6 | The design's central claims hold on every set                                 | Confirmation   | Proven                                              |
| K7 | The generator rarely built the shapes behind the design's claims              | Test harness   | Fixed                                               |
| K8 | Seniority needs no rule                                                       | Confirmation   | Proven                                              |
| K9 | Exempting an Admin delegation's subject gives peer immunity and keeps tiers   | Design change  | Proven; applied to the design and the crate        |

## Keyline

### K1. Three premises of the threshold edge rule are redundant

The edge rule of the threshold form in [`implementation.md`](../design/keyline/implementation.md) § The Same Program in Threshold Form carried `ctx(X)`, `not excl(X, Iss)` and `not excl(O, Iss)`. None of them changes the least model:

- every `live(X, …)` fact lives in a context, because the seed requires `ctx(X)` and the first feed carries it through;
- every `live(X, …, N)` fact ends at a node `X` does not exclude, because the seed and `not excl(X, Aud)` are the only ways to conclude one.

So the feed `live(X, L, Sub, Iss)` already rules out an excluded issuer in `X`, and the hop `live(O, L, Sub, Iss)` already rules it out in `O`. `not excl(X, Aud)` is not redundant: it is the check the invariant rests on, and without it the live pass derives facts at excluded nodes (a third-party-covered delegation becomes live in its own context).

_Evidence._

- Lean: `Live.isCtx` and `Live.stop` (`lean/Keyline/Proof/Threshold/Stratum2.lean`) prove the invariant. The equivalence with the value form (K2) goes through with the rule in its shorter form.
- An independent review proved, in a scratch file, that the relation defined without the three premises equals the one defined with them.
- An independent review of the Datalog found no counterexample, and a brute-force evaluator over 4000 random graphs found no `live` fact that changes. It also confirmed the rule stays range-restricted (safe) in an engine like Soufflé.
- An independent review of `oracle::threshold` found the two issuer checks only pruned early: its `live` lookups already imply them.
- With the checks removed from `oracle::threshold`, `oracles_agree` and the backend conformance laws pass.

_Changed._

- The rule in `implementation.md` drops the three premises, with a note that a backend may still test `excl(·, Iss)` early to prune a join.
- `oracle::threshold` checks exclusion only at the audience.
- `lean/Keyline/Threshold.lean` transcribes the shorter rule.

Dropping the early prune makes `oracle::threshold` about 1.5× slower on one law (1.9s against 1.3s at 100 iterations). It is an oracle, so it now reads as the document does rather than as fast as it could.

### K2. The value form and the threshold form are one program

`implementation.md` gives the evaluation twice: with levels as values and caps as a second fixed point, and as a stratified Datalog program of thresholds and contexts with no cap fixed point at all. The conformance law `oracles_agree` checked that they agree on sampled sets. They agree on every set:

- `effective_iff`: the threshold form's `Effective S s x l` holds exactly when the value form's `(evaluate S).power s x = some l`;
- `isLive_iff`: the threshold form's `IsLive S c` holds exactly when the value form's live set contains `c`.

The hard part is stratum 2. The threshold form takes an edge's cap from a hop in the edge's own context, a mutual recursion across every context. The value form computes caps as a least fixed point rising from `Relay`. The proof inducts over the value form's own iterates, first the live pass and then the cap ascent, to give every edge its hop. No disagreement turned up.

_Evidence._ `lean/Keyline/Proof/Threshold/`, kernel-checked, standard axioms only.

### K3. The threshold form lacks `effective_power(x, x) = Admin` outside its universe

`effective_power(x, x)` is `Some(Admin)` for every `x` (`keyline/src/contract.rs`). The threshold program's seed, `live(X, L, S, S) :- …, node(S), …`, covers only the nodes the set's universe holds, so `effective(x, x, Admin)` is not derived for any other `x`. The value form special-cases a node's power over itself and has no gap.

_Found by_ an audit of the Lean transcription against its sources.

_Changed._ `Effective` in `lean/Keyline/Threshold.lean` gives every node `Admin` over itself.

The Rust oracles need no change. Neither answers `effective_power`: both return finite maps over their universe (the identifier pool, every endpoint and every revoker), on which no law reads a node's power over itself, and `queries_are_consistent` checks that power on the backends directly.

### K4. Seventeen bolero harnesses across six crates checked nothing

bolero 0.13.7's `with_arbitrary::<T>()` draws no input at all when `T::size_hint` has no upper bound, and the harness passes without running a case. That is every `Vec`, everything holding one, and every type that keeps `arbitrary`'s default hint, such as `Identifier` and `Delegation`. A probe confirmed the rule on seven types: every unbounded one drew 0 of 50 cases, every bounded one 50 of 50, and calling `T::arbitrary` directly succeeded on all of them.

_Found by_ the differential test against the Lean model, whose case counter read zero. A one-off instrumentation of all 41 `bolero` harnesses in the workspace then counted the cases each one drew. Sixteen drew none:

- `keyhive_codec`: the generic laws `canonical_near` and `stream`, so for every type they are run on, in five crates; `round_trip` for every type without a bounded hint; and the stream laws in `traits.rs`;
- `keyhive_content`: four envelope tests and one encrypted-content test;
- `keyhive_crypto`: signatures over `Bytes`, and `Identifier`'s round trip through a verifying key;
- `keyhive_core`: the active archive's key-pair encoding;
- `keyline`: the codec laws of `Delegation`, `Revocation` and `Certificate`, and the signing round trip in `tests/signing.rs`;
- and, before `CertSet` was given a bounded hint, every conformance law.

A seventeenth, `keyhive_core`'s document-archive length test, was starved rather than empty: bolero's `HashSet` generator rejects a draw whenever two elements collide, which for `Option<u32>` is most draws, so it ran about one case in twenty-five.

_Changed._ Every harness over an `Arbitrary` type draws through `keyhive_codec::laws::arbitrary`, whose `Bounded` wrapper caps the hint at the driver's default input length, and `clippy.toml` bans `with_arbitrary`. The archive test draws lists and collects them into sets. All 41 harnesses now draw every case they are given, and the whole workspace passes with them live, at CI's 1000 iterations. `lean_oracle.rs` and `generator_coverage` also fail outright if bolero generates no sets.

### K5. `evaluation-notes.md` miscounted the threshold statement's anti-joins

[`evaluation-notes.md`](../design/keyline/evaluation-notes.md) § An SQL Sketch described the stratum-2 statement as "three anti-joins". The rule had four negations, and has two since K1: against `covered_total`, and against `excl` at the audience. Fixed.

### K6. The design's central claims hold on every set

Kernel-checked about the value form, and through K2 about the threshold form:

| Claim                                                | Theorems                                                     |
|------------------------------------------------------|--------------------------------------------------------------|
| Every fixed point is reached, and is least           | `level_fixed`, `level_least`, `live_fixed`, `caps_fixed`     |
| No escalation                                        | `no_escalation`, `reaches_rooted`                            |
| A merge never shrinks the positive graph             | `reaches_mono`                                               |
| Revocations are permanent                            | `covered_permanent`                                          |
| Revocation is deny-only                              | `deny_only`, `deny_only_live`                                |
| No answer depends on the universe                    | `evaluate_widen`, `evaluate_widen_live`                      |
| Revocation by either party is total                  | `issuer_revocation_is_total`, `audience_revocation_is_total` |
| An Edit-rooted root edge answers only to its parties | `edit_rooted_root_edge_is_live`                              |
| Order independence (the CRDT property)               | `order_independent`                                          |
| Peer immunity: admins of one node cannot remove each other | `self_issued_admin_answers_only_to_its_parties`        |
| Rotating a role escapes its removed admins, if the role held at most Edit over its subjects | `rotation_escapes_frozen_reach`, `Cut.within` |

_Consequence: a delegation can wake a dormant revocation._ `covered` reads the revoker's reach over the whole set, and reach only grows (`reaches_mono`). So a revocation that covers nothing when it is signed can take effect once its issuer gains Admin:

```certflow
(Doc)-[edit(Doc)]->(Members)        : Members holds Edit over Doc
(Members)-[admin(Members)]->(Alice) : Alice administers Members
bob: (Alice)-[edit(Members)]->(Bob) : Alice adds Bob to Members
(Carol)-<revoke>-x[bob]             : Carol is an outsider, so this does nothing yet
(Alice)-[admin(Members)]->(Carol)   : Members enters Carol's reach, and Bob is out
```

Removing Carol does not bring Bob back (`covered_permanent`); re-issuing his membership does. This is order independence at work: the same certificates with the promotion first give the same answer. The README accepts it (§ Admin Reach), since growing coverage only removes access. An Admin membership for Bob would be spared by peer immunity (K9).

### K7. The generator rarely built the shapes behind the design's claims

The sets every law and the Lean differential test check come from one generator (`keyline/src/test_utils/conformance/gen.rs`). Measured over 2000 sets by `generator_coverage`, a duel between two admins occurred in 1.2% of them and a delegation revoked by two third parties in 5%, and no shape was planted for seniority (a role admin against the supply into its role) or for rotation away from an ex-admin. These are the kinds of claim past design bugs broke.

_Changed._ Four shapes, each a randomized neighbourhood of a scenario with every revocation included at random: a duel, seniority, rotation, and joint cover. A set carries one shape and half the time a second. Duels now occur in 11% of sets, joint cover in 15%, a revocation that matters only through a frozen reach in 30%, and three nested roles in 46%. `generator_coverage` (`keyline/src/test_utils/conformance/coverage.rs`) fails if any measured structure falls below 2%. The laws, the oracles and the Lean model agree on the new sets.

### K8. Seniority needs no rule

The README (§ The Effect is Scoped; the Validity is Not) claims "You cannot revoke the branch you stand on: an edge _above_ your admin reach never routes through it, so your revocation of it is inert." `revocation_off_route_is_inert` (`lean/Keyline/Proof/Seniority.lean`) proves it as written, for any revoker other than the edge's audience: if no node in `k`'s admin reach lies on a route from `h`'s subject to its issuer through the live edges, `h` aside, then (with K9's exemption, an Admin delegation's own subject does not count) adding `k`'s revocation of `h` changes no live set and no power, on any set. A route is a derivation, and `Through x a b` is one from `a` to `b` that passes through `x`. Revocation by the issuer needs no exception: an issuer off every route is one whose `h` was never grounded.

The proof turns on one fact: a route for `h` never needs `h` (`AtLeast.avoid`). A derivation that uses `h` contains a smaller derivation of the same goal. So the role `h` supplies, which stands over the subject only through `h`, never sits on a route for `h`.

Both hypotheses are decidable. `offRouteCheck` (`lean/Keyline/Proof/RouteCheck.lean`) decides the route form exactly (`offRoute_iff_check`), with one `level` pass over a graph whose every node has a marked copy: a derivation reaches the marked copy of its end exactly when some route passes the node. `revocation_from_below_is_inert` is a coarser corollary, asking that no node of the reach stand over the subject at all, and `aboveCheck` decides it.

`lean/Keyline/Proof/SeniorityExamples.lean` checks both on the README's examples. Both hold of a role admin revoking the supply into its own role, and of an ex-admin revoking a rotated successor role. Both fail of a senior revoking a junior member, where the revocation takes effect. The route form holds of peers revoking each other, in the hierarchy of K9 and among an identity's devices, where the only node of the revoker's reach on the route is the exempt subject. In the middle of a rotation, before the old supply is revoked, only the route form holds: the old role still stands over the document, but lies on no route to the new supply's issuer, and the ex-admin's revocation is inert.

_Evidence._ Both theorems are kernel-checked; no inert revocation was found that the README's wording would not also call inert.

### K9. Exempting an Admin delegation's subject gives peer immunity and keeps tiers

In the evaluation as designed, a third party's revocation of `h` excludes every node of the revoker's admin reach from `h`'s routes. Every admin of a role has the role in its reach, and every route for a membership starts at the role, so any two admins of a role can remove each other: a duel. The same holds of an identity's devices, each an Admin member of the identity: any one of them can remove the others, the recovery key, and the identity's own grants. A rule that ranks admins by who appointed whom ends duels but loses tiers: a senior moderator cannot remove a junior moderator that another senior appointed.

The change: a third party's revocation of an Admin delegation does not exclude the delegation's own subject.

```
covered(h, n) :- rev(k, h), admin_reach(k, n), not exempt(h, k, n).
exempt(h, k, n) :- del(h, I, A, n, Admin), k ≠ I, k ≠ A.
```

Nothing else changes. The result is _peer immunity_: an admin can be removed only by its grant's own parties, or from above. A membership in a role is about the role, so the role is exempt, and a peer's reach has nothing else on the route. A membership in a lower role routes through the role above it, which is in every senior's reach and is not exempt.

_Evidence._

- `self_issued_admin_answers_only_to_its_parties` (`lean/Keyline/Proof/PeerImmunity.lean`): a third party's revocation of a node's Admin delegation about itself changes no live set and no power.
- Every theorem of K2, K6 and K8 holds under the rule. `covered_permanent` needs no new hypothesis: the exemption depends on the delegation and the revoker alone, so no merge changes it.
- The scenarios `senior_role_removes_any_junior_role_member`, `devices_answer_to_the_recovery_key`, `devices_of_one_identity_are_peers`, `peer_admins_cannot_revoke_each_other`, `root_edge_answers_only_to_its_endpoints` and `root_role_admins_cannot_duel` (`lean/Keyline/Scenarios.lean`) check the behaviour on the cases that motivated it. The duels and the root edge are self-issued Admin delegations, so the theorem above covers them. For peers appointed by a third party, in the hierarchy and among the devices, `SeniorityExamples.lean` shows `offRouteCheck` holding.

_Consequences._

- _Tiers need a founding discipline._ A senior can remove any member of the role below whose standing came through the senior role, whoever appointed them. A member that the lower role's founding key appointed stands beside the senior role, not below it, and neither they nor their appointees answer to a senior. So the lower role's founding key grants Admin to the role above and to nothing else.
- _A rogue peer can be removed only from above._ In a root role, with nothing above it, that is never. A steward or threshold key above the roles that matter avoids this.
- _A compromised role key's grants about its own role answer only to that key and their audiences._ Discarding role keys after creation avoids this.
- _A revoked Admin delegation revives if a route around the revoker appears later_ (`a_route_around_the_revoker_revives_the_appointment`). Coverage never retracts; the new route avoids it.
- _Ex-admins keep revocation power over Admin delegations in the tiers below_ until the role is rotated (`ex_admin_reach_is_frozen`).

_Changed._ `oracle::naive`, `oracle::threshold` and `ReferenceKeyline` exempt the subject. The conformance scenarios match the Lean ones above, and run with the model answering every evaluation query (`keyline_memory/tests/lean_conformance.rs`). The generator's seniority shape plants both a senior's effective revocation of a junior Admin member and an inert one against a founder's appointee; `generator_coverage` measures the first as `AdminFromAbove`. The differential test passes on 1000 sets.

The design states the rule in both of `implementation.md`'s programs and in the README's § Peer Immunity, and gives the tier and identity arrangements as patterns (`patterns.md` § Tiers of Admins, § Identities and Devices).

### K10. Rotation escapes an ex-admin, provided the role held at most Edit

The README (§ The Ex-Admin Sharp Edge) claims that rotating a role escapes an ex-admin for good, "provided the rotated role held at most Edit over every subject it was supplied into". `lean/Keyline/Proof/Rotation.lean` proves it in three parts:

- _The cut._ If every Admin route to `k` runs through the role `m`, then `k`'s admin reach is `k` itself and `m`'s (`Cut.within`). An ex-admin's reach is frozen, not lost, so this is what bounds it. The hypothesis is one `level` pass: with `m` excluded, `k` stands at Admin over nothing but itself (`cutCheck`, decided by `cut_of_check`).
- _The escape._ Then `k`'s revocation of a delegation whose routes avoid `k` and `m`'s reach, an exempt subject aside, changes no live set and no power (`rotation_escapes_frozen_reach`). A successor role, supplied by a route that avoids the old one, qualifies.
- _The proviso._ A subject the role held at most Edit over is outside the ex-admin's reach (`below_admin_stays_out_of_reach`). One the role held Admin over is in the reach of everyone who held Admin over the role (`admin_subject_is_in_reach`), and reach only grows (`reaches_mono`), so no rotation takes it out.

`SeniorityExamples.lean` decides the cut on the rotation scenario, and checks a variant where the old role held Admin over the document. There the ex-admin can revoke the successor's Edit supply. Peer immunity narrows what the proviso costs: a successor supplied at Admin escapes, since the document is the supply's exempt subject, and so do its memberships. What stays revocable is every delegation about the document below Admin, such as a member sharing it.

_Changed._ The README now says that a supply at Admin is spared as its own subject. It had said that every supply into an in-reach document stays revocable.

### K11. A Rust `level` pass computes the model's

The crate was tied to the model only by differential testing on sampled sets. `formal/aeneas` proves one piece of Rust equal to the model on every input: a kernel of the `level` pass, the fixed point every part of evaluation is built from. Charon and Aeneas translate `formal/aeneas/rust` into Lean, and `keyline_kernel.level.spec` (`formal/aeneas/Refinement/Level.lean`) shows that the translation returns, without panicking or overflowing, a table equal cell for cell to `Keyline.level`, whenever `4 n² + 1` fits in a `usize`. It uses only the standard axioms.

The kernel is written for the proof: `Vec`, indexing and `while` loops, iterating the model's rounds over a table. The crate's backends compute levels with a bucketed widest-path search, so they stay tied to the model by testing.

_Evidence._ About 700 lines of Lean over the 380 that Aeneas generates, one loop invariant per Rust loop. The proof found no disagreement between the kernel and the model.

### K12. `ReferenceKeyline`'s coverage pass computes the model's

`ReferenceKeyline`'s evaluator (`keyline_memory/src/reference/eval.rs`) does not check every revocation the way the model does. Its coverage pass drops a delegation's revocations when no node they cover has standing over its subject. The model has no such step, so it needed a proof of its own: `untouched_revocations_are_inert` (`lean/Keyline/Proof/Coverage.lean`) shows that a set evaluates the same (live set, caps and levels) without the revocations of every such delegation.

One case is not obvious. Revocation by the audience kills a delegation outright, whether or not a covered node is on a route, yet the evaluator drops it by the same test. That is safe: if the delegation had a route, its audience would have standing over its subject through it, and the audience is in its own admin reach, so the revocation would not have been dropped.

`eval.coverage.spec` (`aeneas/Refinement/Coverage.lean`) then proves the Rust: on a well-formed input it returns without panicking, flags exactly the delegations whose revocations can matter, and groups exactly those that could still be live, each under the nodes covered for it. Unlike K11's kernel, this is the file the crate compiles. The input's form is assumed; it is `State`'s job, which is not proven. The positive rows are the search's (K13).

Two things the statement had to allow for. An `Edge` carries no citation, so two edges can be equal and still be different delegations: the proof relates them to the model by index. And `State` leaves out a revoker that no delegation names, which is safe because such a revoker covers only itself.

_Evidence._ About 1,300 lines of Lean over `eval.rs`'s translation and 260 on the model, on the standard axioms only. An example input meets the assumptions. The proof found no disagreement between the pass and the model.

### K13. `ReferenceKeyline`'s search computes the model's `level`

The model computes `level` by rounds over a table. The evaluator searches: for each subject it finds the widest path to every node, taking the strongest queue first, and it repeats over all the subjects until no row changes. `eval.search.spec` (`aeneas/Refinement/Search.lean`) proves that the search stops, does not panic, returns only derivable levels, and returns all of them for its roots and what they reach. It holds for any caps and any exclusion set, so it applies to both strata.

`stratum1.spec` (`aeneas/Refinement/Positive.lean`) joins it to K12: from the edges and revocations alone, the Rust decides coverage as the model does.

Two things the proof depends on. A row can improve another subject's row, so one pass per subject is not enough: the result is complete only because the last round changed nothing. And a pass settles a node at the first level it is taken from a queue, which is right only because the queues are emptied from Admin down.

The statement has a size limit, `1 + edges + standings ≤ usize::MAX`, for the queues.

_Evidence._ About 2,200 lines of Lean, on the standard axioms only. An example input meets the assumptions. The proof found no disagreement between the search and the model.

### K14. `ReferenceKeyline`'s evaluator computes the model's evaluation

`query.spec` (`aeneas/Refinement/Evaluate.lean`) covers `eval.rs` from end to end. Given a certificate set's edges and revocations, the evaluator stops, does not panic, and gives every node the level over a subject that the model does. `Evaluated.is_live` and `Evaluated.conveyed` say the same of `is_live` and `conveyed_power`. With K12 and K13 this proves all five shortcuts that `eval.rs` documents.

Two of the shortcuts are about the live set and the caps. The model grows the live set from nothing, one round per link of the longest chain. The evaluator makes every uncovered delegation usable from the first round, even one that turns out to be dead, and gives it its full power as a cap. `levels_of_sound_closed` (`lean/Keyline/Proof/Shortcuts.lean`) shows why no answer changes. A derivation steps along an edge only from an issuer it has already reached, and for an uncovered delegation that alone makes it live. So a dead one in the list is never used, and a cap that is too high is clamped by the level its issuer arrives with.

The argument fails for a covered delegation, because its issuer must be reached on a route that avoids the covered nodes. Those still need the fixed point from below, and the evaluator computes it only for them.

The assumptions are `State`'s part: the graph is well-formed and stands for the certificate set, the passes run in the order the theorem writes out, and the queues fit in memory.

_Evidence._ About 2,200 lines of Lean over `eval.rs`'s translation and 260 on the model, on the standard axioms only. An example input meets the assumptions, and the theorem gives its answer. The proof found no disagreement between the evaluator and the model.

## Not Yet Formalized

> [!NOTE]
> The models cover Keyline's evaluation and nothing else yet.

- _The rest of the crate._ `ReferenceKeyline`'s evaluator is proven against the model (K12 to K14). The interning in its `State`, and all of `MemoryKeyline`, are tied to the model by differential testing on sampled sets.
- _Everything outside evaluation._ Keyline's store, encoding and signatures, and the rest of Keyhive.
