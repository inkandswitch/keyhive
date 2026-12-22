# Lean Models

One Lake package for Keyhive's Lean models, so that a model of a larger part
of the system can import the parts and their theorems. Keyline is the first
library.
What the models have shown about the design and the code is in
[`FINDINGS.md`](../FINDINGS.md).

## Keyline

> Dare we call this "keylean"

A Lean 4 model of Keyline's evaluation: the program in [`design/keyline/implementation.md`](../../design/keyline/implementation.md) § Evaluation, in both of the forms that document gives. The Rust crate is tied to it by differential testing. The model is compiled to a process. The conformance generator's sets are checked against it, and the conformance scenarios run with it answering every evaluation query.

```mermaid
flowchart TD
  doc["implementation.md § Evaluation"]
  value["Keyline/Value.lean<br/>executable value form"]
  threshold["Keyline/Threshold.lean<br/>threshold form, as least models"]
  exe["keyline-oracle"]
  test["keyline/tests/lean_oracle.rs"]
  naive["oracle::naive"]
  backend["keyline_memory/tests/lean_conformance.rs"]
  scenarios["conformance scenarios"]

  doc -- transcribed --> value
  doc -- transcribed --> threshold
  value <-. proven equal .-> threshold
  value -- compiled to --> exe
  test -- generated sets --> exe
  test -- same sets --> naive
  exe -. answers compared .- naive
  scenarios -- run against --> backend
  backend -- evaluation queries --> exe
```

### Layout

| File                       | Contents                                                                                                                    |
|----------------------------|-----------------------------------------------------------------------------------------------------------------------------|
| `Keyline/Power.lean`       | The power lattice, and levels as `Option Power` with `meet` and `join`                                                      |
| `Keyline/Certificate.lean` | Delegations, revocations, certificate sets                                                                                  |
| `Keyline/Value.lean`       | The value form: `level`, `reaches`, and `evaluate` (live set, caps, levels)                                                 |
| `Keyline/Threshold.lean`   | The threshold form, rule for rule. Each recursive relation is an `inductive`, which is exactly the least model of its rules |
| `Keyline/Scenarios.lean`   | The evaluation scenarios from `keyline/src/test_utils/conformance/scenarios.rs`, checked at build time. A copy kept in step by hand: change both together |
| `Keyline/Proof/Order.lean`      | Levels as heights: `meet` and `join` are `min` and `max`, so level facts reduce to arithmetic                     |
| `Keyline/Proof/Iterate.lean`    | Kleene iteration: invariants survive `iterate`, and a bounded rising measure makes the fuel suffice                 |
| `Keyline/Proof/Level.lean`      | `level` is the least fixed point of rules 1–3, and monotone in its edges, caps and exclusions                       |
| `Keyline/Proof/Evaluate.lean`   | The live and cap passes reach their fixed points within their fuel                                                  |
| `Keyline/Proof/Escalation.lean` | No escalation                                                                                                       |
| `Keyline/Proof/Permanence.lean` | Over one universe: stratum 1 only grows, and coverage never retracts                                                |
| `Keyline/Proof/DenyOnly.lean`   | Over one universe: adding only revocations never revives a delegation or raises a power                             |
| `Keyline/Proof/Universe.lean`   | Widening `level`'s universe changes nothing inside it and adds nothing outside it but the diagonal                  |
| `Keyline/Proof/Widen.lean`      | No answer of `evaluate` depends on the universe, so the merge theorems hold for any two sets                        |
| `Keyline/Proof/Threshold/Level.lean`    | `level`'s threshold reading: a level reaches `L` exactly when a derivation does, using only edges of cap `≥ L` |
| `Keyline/Proof/Threshold/Stratum1.lean` | The two forms' stratum 1 and coverage agree                                                                 |
| `Keyline/Proof/Threshold/Stratum2.lean` | The two forms' stratum 2 agree: same effective power, same live set                                         |
| `Keyline/Proof/Seniority.lean` | Seniority needs no rule: a revocation that takes no route away is inert, and one off every route takes none away |
| `Keyline/Proof/Coverage.lean` | A delegation none of whose covered nodes stands over its subject may be treated as unrevoked |
| `Keyline/Proof/Shortcuts.lean` | Any caps that are sound and closed give the model's levels, however they were found |
| `Keyline/Proof/PeerImmunity.lean` | Peer immunity: the admins of one node cannot remove each other, because a third party's revocation of a self-issued Admin delegation is inert |
| `Keyline/Proof/Rotation.lean` | Rotation escapes an ex-admin: if every Admin route to them runs through the role, their reach is the role's, and a successor routed around it is out of reach |
| `Keyline/Proof/RouteCheck.lean` | `offRouteCheck` decides the route form of seniority, with one `level` pass over a graph whose every node has a marked copy |
| `Keyline/Proof/SeniorityExamples.lean` | Both seniority hypotheses on the README's examples, decided by `aboveCheck` and `offRouteCheck` |
| `Keyline/Proof/Total.lean` | Revocation by either party is total |
| `Keyline/Proof/Rooting.lean` | An Edit-rooted root edge answers only to its parties |
| `Keyline/Proof/OrderIndependence.lean` | Answers depend only on which certificates a set holds |
| `Main.lean`                | `keyline-oracle`: the value form over stdin and stdout                                                                      |
| `AxiomAudit.lean`          | Fails if any theorem in the package uses an axiom beyond `propext`, `Classical.choice` and `Quot.sound`                     |

### What Is Checked

| Check                     | How                                                                                                                                                       | Scope                                                                                                                                             |
|---------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------|
| Scenarios, in Lean        | Each is a `#guard`, so a failing scenario breaks the build                                                                                                | Every evaluation scenario of the conformance suite. Of the storage scenarios (insertion reports, digests, signatures, `retain`, listings), only the evaluation parts are kept: a duplicate certificate changes no answer. The rest need a store, which the model does not have |
| Agreement with the crate  | `lean_model_agrees_with_the_value_oracle` compares the model with `oracle::naive` on generated sets                                                        | The live set, the caps of live delegations, and every level. Through the conformance laws, `oracle::naive` agrees with `oracle::threshold` and with every backend |
| Scenarios, from the crate | `keyline_memory/tests/lean_conformance.rs` runs the conformance scenarios with the model answering every evaluation query                                   | Every scenario, as written in Rust. Storage queries go to `ReferenceKeyline`; evaluation queries, and the nodes of a closure, go to the model |
| Axioms                    | `AxiomAudit.lean` runs on every check                                                                                                                     | Every theorem in the package                                                                                                                      |
| Theorems                  | Kernel-checked proofs, below                                                                                                                              | Both forms: each theorem about `Value.lean` holds of `Threshold.lean` through `effective_iff` and `isLive_iff`                                    |

### Theorems

| Theorem              | Statement                                                                                                                                       |
|----------------------|-------------------------------------------------------------------------------------------------------------------------------------------------|
| `level_fixed`        | `level` reaches a fixed point of `round` within its fuel                                                                                        |
| `level_least`        | That fixed point is below every prefixed point above the seed: the least model of rules 1–3                                                     |
| `level_mono`         | More edges, higher caps and fewer exclusions never lower a level                                                                                |
| `live_fixed`         | The live pass reaches a fixed point within its fuel                                                                                             |
| `caps_fixed`         | The cap pass reaches a fixed point within its fuel                                                                                              |
| `no_escalation`      | Anyone's effective power over `s` is backed by a live delegation `s` issued about itself, of at least that power                                 |
| `reaches_rooted`     | The same for stratum 1, over every delegation of the set                                                                                        |
| `evaluate_widen`     | Widening a set's universe changes no power, and (`evaluate_widen_live`) no live set                                                             |
| `reaches_mono`       | A merge never removes standing from the positive graph                                                                                          |
| `covered_permanent`  | Whatever a revocation covers, it still covers after any merge. An Admin delegation's subject is exempt from a third party's revocation, and no merge changes that |
| `deny_only_live`     | A merge that brings only revocations revives no delegation                                                                                      |
| `deny_only`          | A merge that brings only revocations raises no one's power over anything: restoring access always takes a new delegation                        |
| `effective_iff`      | _The two forms are one program._ The threshold form's `Effective` holds exactly when the value form's `power` says so, on every set            |
| `isLive_iff`         | The threshold form's `IsLive` holds exactly when the value form's live set contains the delegation                                              |
| `Live.stop`, `Live.isCtx` | Every threshold-form derivation has a context and ends at a node it does not exclude, so the edge rule checks exclusion only at the audience |
| `revocation_off_route_is_inert` | _Seniority needs no rule._ If no node in `k`'s admin reach lies on a route from `h`'s subject to its issuer through the live edges, `h` aside, except an Admin delegation's exempt subject, `k`'s revocation of `h` changes no live set and no power. `revocation_from_below_is_inert` is the coarser form, asking that no such node stand over the subject at all. Both go through `revocation_is_inert_of_clear`: a revocation that takes no route away is inert |
| `self_issued_admin_answers_only_to_its_parties` | _Peer immunity._ A node's Admin delegation about itself, such as a role's membership or an identity's enrolment of a device, answers only to its parties: a third party's revocation of it changes no live set and no power |
| `Cut.within` | If every Admin route to `k` runs through `m` (`Cut`, decided by `cutCheck`), `k`'s admin reach is `k` itself and `m`'s |
| `rotation_escapes_frozen_reach` | _Rotation escapes an ex-admin._ Then `k`'s revocation of a delegation whose routes avoid `k` and `m`'s reach, an exempt subject aside, changes no live set and no power. `below_admin_stays_out_of_reach` and `admin_subject_is_in_reach` are the proviso: a subject `m` held at most Edit over is outside `k`'s reach, and one it held Admin over is inside it |
| `offRoute_iff_check` | `offRouteCheck` decides `revocation_off_route_is_inert`'s hypothesis exactly, for any delegation of the set |
| `audience_revocation_is_total` | A delegation its audience revoked is dead, on any set |
| `issuer_revocation_is_total` | A delegation its issuer revoked is dead, on any set, with no special case: the issuer is in its own reach |
| `edit_rooted_root_edge_is_live` | If the subject roots nobody at Admin, a root edge neither of its parties revoked is live |
| `order_independent` | Two sets holding the same certificates, in any order and with any repetition, give the same powers and live set |

### What Is Trusted

1. _The transcription._ That `Value.lean` and `Threshold.lean` say what `implementation.md` says is checked by review. The scenarios and the agreement test check `Value.lean` against the crate, and `effective_iff` and `isLive_iff` check `Threshold.lean` against `Value.lean`: a mistake in one transcription would have to be matched by the same mistake in the other.
2. _Digests are identities._ A delegation is identified by its fields, standing in for its digest. Two delegations have one digest exactly when issuer, audience, subject, power and citation agree, assuming BLAKE3 is collision resistant. `citation` is an optional number in place of the cited revocation's digest, because evaluation only needs it to tell a re-issue apart from the original.
3. _Sampled agreement._ The agreement test samples the generator's distribution: eight identities, a few planted shapes, and 1000 sets per CI run. It is evidence that the crate computes the model, not a proof.
4. _Compiled checks._ The scenarios are evaluated by compiled code, not by the kernel, so they are checks rather than theorems.
5. _Lean._ The kernel, the compiler, and the core library, pinned to the version in `lean-toolchain`.

## Running

In the dev shell:

```sh
lean:check    # build with --wfail, audit axioms, run the agreement test and the scenarios
```

Or without entering a shell: `nix run .#ci-lean`. To work on the model alone, `lake build` in this directory builds it and runs the scenarios.

The model has no dependencies beyond Lean's core library, so a build needs no network.
