# Keyline Patterns

Companion to the [Keyline design][keyline]. None of the following require mechanism beyond delegations and revocations; they are arrangements of nodes. Diagrams draw arrows the way authority flows, toward the audience ([README, The Flow of Authority](README.md#the-flow-of-authority)).

> All problems in computer science can be solved by another level of indirection.
>
> — attributed to [David Wheeler](https://en.wikipedia.org/wiki/David_Wheeler_(computer_scientist))

## Roles

A "role" is just a node: mint a key, grant authority _to_ it (supplies), and grant authority _over_ it to its members (memberships). Because nodes are undifferentiated keys, a role participates in the graph exactly like an individual.

```
┌─────┐ root edge ┌────────┐ root role ┌─────┐    supply    ┌─────────┐
│ Doc ├──────────►│ Owners ├──────────►│ Dan ├─────────────►│ Members │
└─────┘           └────────┘           │     │◄─────────────┤         │
                                       └──┬──┘   creation   └─────────┘
                                          │
                                          ├──► Alice   memberships
                                          └──► Bob

root edge    {issuer: Doc,     audience: Owners,  subject: Doc,     power: Edit}
root role    {issuer: Owners,  audience: Dan,     subject: Owners,  power: Admin}
creation     {issuer: Members, audience: Dan,     subject: Members, power: Admin}
supply       {issuer: Dan,     audience: Members, subject: Doc,     power: Edit}
memberships  {issuer: Dan,     audience: Alice,   subject: Members, power: Admin}
             {issuer: Dan,     audience: Bob,     subject: Members, power: Admin}
```

The root edge and the supply are at Edit, which is as much as humans need over a document. If `Members` held Admin over Doc (an Admin supply in an Admin-rooted document), Doc itself would be in the admin reach of every Admin member of `Members`, ever, and no rotation of `Members` would take it out again ([Rotating a Role](#rotating-a-role)). Owners' membership for Dan is the root role's creation edge.

The role's signing key is ephemeral: create the key, sign the creation edges, discard it. The role never signs again. Authority flows _into_ it via supplies (signed by whoever holds the supplied authority) and _through_ it via memberships. Members at Admin manage the roster: they add members, and remove the Edit and Read members and the ones they appointed themselves. They cannot remove each other ([README, Peer Immunity][peer immunity]). Members at Edit or Read merely transit ([`subject` is a scope][subject is a scope, not an endpoint]). "Invite at a level" is just a membership with a `power` ceiling, and attenuation does the rest.

## Pinning: Sub-Scoped Intermediaries

To issue a delegation that answers to a role's admins (it dies with your standing in that role, and the role's admins can kill it), route it through a node pinned by `subject`:

```
Alice grants Eve, submitted to Members:

  mint M2
  {issuer: M2,    audience: Alice, subject: M2,      power: Admin}   creation edge; M2's key is then discarded
  {issuer: Alice, audience: M2,    subject: Members, power: Edit}    pinned: routes ground at Members
  {issuer: Alice, audience: Eve,   subject: M2,      power: Edit}    Eve's membership in M2
```

The creation edge is what gives Alice standing over `M2`. Without it, Alice's delegation about `M2` never grounds, because nothing else connects her to `M2`. Any Members admin can revoke `Alice → M2` totally (all its routes transit Members), and the whole construction dies with Alice's standing in Members, even if she keeps another route to Doc. Pinning trades redundant routes for revocability by the role's admins, and it is a topology choice made per delegation. The `pinned_delegation_answers_to_the_role` scenario pins this.

## Caretakers

The ocap caretaker (a revocable proxy between issuer and audience) is a single-purpose role. Mint `C`, route the delegation through it, and hand the kill switch to whoever should hold it:

```
┌─────────┐  supply, Edit  ┌───┐  roster, Edit  ┌───────┐
│ Members ├───────────────►│ C ├───────────────►│ Carol │
└─────────┘                └─┬─┘                └───────┘
                             │ creation, Admin
                             ▼
                          ┌─────┐
                          │ Dan │
                          └─────┘
```

- _Assignable revocation rights._ Dan holds no Admin over Members or Doc, but he has `C` in his admin reach and can revoke every edge grounded there. The kill switch became a grantable capability. As an Admin member of `C`, Dan also reaches whatever `C` reaches (here, Edit over Doc), so hand the switch to someone who may hold that access.
- _Pre-installed revocation points._ `C` has one roster edge (`subject: C`, to Carol); revoking it severs everything downstream, with no enumeration. The supply edge _into_ `C` stays its issuer's to revoke: the audience of an edge is not on its route, so `C`'s admin cannot cover it. The `caretaker_admin_severs_downstream_but_not_the_supply` scenario pins both.
- _Revoking the unseen._ `revoke` names a hash, which requires having seen it. A caretaker at a trust boundary lets you sever a whole unseen subtree by revoking the one edge you _do_ hold.

Unlike ocap caretakers, a certificate node is inert: it cannot filter, log, or rate-limit. Only the power to revoke transfers. In the ocap reading, every Keyline node is a proxy that may decline to forward, and all revocation is proxies declining: at their own hop (self), across their admin reach, or at a purpose-built proxy (caretaker).

## Rotating a Role

Durable removal from a role is achieved by abandoning the role node (see [The Ex-Admin Sharp Edge]):

1. Mint `Members′`. Its key signs Admin memberships (creation edges) for the surviving admins, then is discarded.
2. Re-issue the role's supplies to `Members′`; revoke the old ones.
3. Re-add the surviving members. The roster is the entire sweep.
4. For hygiene, explicitly revoke the removed member's certificates. Revocations are permanent, so the removal survives any future re-add of the old key.

This escapes the removed admin only if the role holds at most Edit over every subject it is supplied into. A role holding Admin over a subject puts the subject itself in every role admin's reach, because admin reach composes, and every route about the subject starts at the subject, so no rotation of the role takes it out. The role's level is capped by its supply and by everything above it, so supplying below Admin, or rooting the document below Admin ([Rooting Level][rooting level]), keeps the subject out of reach.

Delegations name no intermediate node, so nothing except the roster is attached to the rotated node. Members' delegations ride their memberships: the moment a survivor is re-rostered, everything they issued about _other_ subjects re-grounds through `Members′` automatically, with no re-signing. Memberships they issued in the old role are part of its roster, and are re-issued with it. Deep certificates keep their hashes, so revocations by survivors and by the targets' parties keep biting, and surviving admins' revocations extend to `Members′` on their own (their admin reach grows with re-rostering). The removed admin's reach froze at a node that no longer routes anything, which moots every revocation they signed, wanted or not. Survivors re-sign the deep revocations worth keeping: revocations by that key whose targets are live after the rotation ([README, The Ex-Admin Sharp Edge][the ex-admin sharp edge]).

$$\text{rotation cost} = O(\text{roster})$$

Proof-chain systems pay $O(\text{certificates that cite the node})$ and need a "spine" pattern to avoid re-issuing them at every rotation. Delegations name no intermediate node, so every delegation already behaves like a spine.[^x509]

[^x509]: Contrast proof-chain systems: an X.509-style certificate hardwires its intermediates, so rotating one intermediate CA re-issues the entire subtree below it.

### Reconnection and Sealing

A revocation names one certificate: a revoked supply can never return, but a _fresh_ delegation to the abandoned node is a new hash. And the abandoned node is not empty: the role's own membership edges are grounded at the role itself and never died. If anyone with live authority re-supplies the old node, every dormant membership revives at once, and anyone who ever held Admin in the role can grief it again. Abandonment holds only as long as nobody reconnects the node. The defenses, cheapest first:

| Tier                            | Mechanism                                                                                                                                                                                                                                         | Protects against                                     |
|---------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------|
| Remove + move (standard)        | Revoke supplies, mint successor, re-roster                                                                                                                                                                                                        | All current authority; the ex-admin can never follow |
| Burned-node detection (tooling) | The supply revocation is a permanent signed record that the node was abandoned; warn loudly on delegations _to_ such nodes                                                                                                                        | Accidental reconnection, the realistic vector        |
| Sealing (hardening)             | Explicitly revoke every membership edge of the role: the remaining Admin members revoke the Edit and Read memberships, and each Admin member revokes their own as audience ([revocation by the audience]), since peers cannot revoke each other's | Even deliberate reconnection revives nothing         |

## Constitutional Flatness

A role is _flat_ when its own membership edges (the `subject: Role` delegations at Admin that say who runs it) name individuals, and _nested_ when one of them names an upstream role. The choice decides whether the power of anyone who ever held Admin upstream _cascades_ into the role, and it is made when roles are wired together:

|                       | Nested (adjudicable)                                                                                                                                                                                                                 | Flat (contained)                                                                                                    |
|-----------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------|
| Wiring                | `{audience: Mod1, subject: TeamX, power: Admin}`: an upstream role among TeamX's admins                                                                                                                                              | `{audience: TeamX, subject: Doc, power: Edit}` supply, or a ≤Edit membership                                        |
| TeamX's Admin members | Include Mod1                                                                                                                                                                                                                         | Individuals only (Eve, Frank), never an upstream role                                                               |
| Consequence           | Everyone who was ever a Mod1 admin holds Admin over TeamX. They can adjudicate inside it (revoke any roster entry whose route passes Mod1, without a separate delegation), and that power is permanent: it survives rotation of Mod1 | Upstream admins never hold Admin over TeamX. Their control is the supply line: total, coarse, and cleanly severable |

Admin reach is composed: it contains every node its holder ever held Admin over, directly or through a role. Granting an upstream role Admin over a child role therefore puts the child in every upstream admin's reach permanently, since reach never shrinks, and rotating the parent does not escape it. That is the point of nesting when seniors are meant to adjudicate inside junior roles, and the cost when they are not. Choose per role:

A nested parent adjudicates only below itself. An Admin membership TeamX's own key signed has no node but TeamX on its routes, so it answers to its parties alone ([README, Peer Immunity][peer immunity]). For the parent to govern the whole roster, TeamX's founding key grants Admin to Mod1 and to nothing else, and the parent's admins appoint the members ([Tiers of Admins](#tiers-of-admins)).

> [!TIP]
> Nest when the parent's admins should be able to revoke memberships inside the child. Keep the child flat when it should be governable only wholesale: parents then control the supply (revoke and re-grant to a successor) and never enter the child's roster. Nesting is permanent; supply control is not.

Transit-level nesting (a child role holding an Edit-level membership in a parent) is safe either way: only holding Admin over a node enters reach, so an Edit membership adds nothing. When roles are flat and hold at most Edit over every subject they are supplied into, an ex-admin's reach is exactly the rosters they sat on. A role holding Admin over a subject adds that subject to the reach of each of its admins, and rotating the role does not remove it ([Rotating a Role](#rotating-a-role)). The same choice applied at the top is the [rooting level][rooting level]: a document rooted at Admin puts itself in every root-role admin's reach; rooted at Edit, it is in nobody's.

## Tiers of Admins

Roles can stack, so that one tier of admins governs another: senior moderators govern junior moderators, who govern the document. A senior removes any junior; no admin removes a peer or anyone above ([README, Peer Immunity][peer immunity]).

```
root edge  {issuer: Doc,    audience: Junior, subject: Doc,    power: Admin}
tier       {issuer: Junior, audience: Senior, subject: Junior, power: Admin}   Junior's key is then discarded
founding   {issuer: Senior, audience: Alice,  subject: Senior, power: Admin}   Senior's key is then discarded
seniors    {issuer: Alice,  audience: Bob,    subject: Senior, power: Admin}
           {issuer: Alice,  audience: Dan,    subject: Senior, power: Admin}
juniors    {issuer: Alice,  audience: Carol,  subject: Junior, power: Admin}
           {issuer: Alice,  audience: Eve,    subject: Junior, power: Admin}
           {issuer: Eve,    audience: Gus,    subject: Junior, power: Admin}
```

- _The lower role's founding key grants Admin to the role above, and to nothing else._ Then every route into `Junior` passes through `Senior`, which is in every senior's reach and is not exempt. A member the founding key appointed directly would stand beside `Senior`, not below it, and neither they nor their appointees would answer to a senior.
- _Any senior removes any junior, whoever appointed them._ Bob removes Carol, whom Alice appointed, and Gus, whom Eve appointed.
- _Peers are immune._ Bob and Dan cannot remove each other, nor can Carol and Eve, and no junior can remove a senior.
- _Seniors can undo each other's appointments._ Where that is unwanted, give each senior a junior role of their own.
- _The top tier answers only to what is above it._ Here nothing is above `Senior`, so its founding members are as permanent as a root role's. Where seniors must be removable, put a key above them that can replace the senior role wholesale ([Steward](#steward)).

The `senior_role_removes_any_junior_role_member` scenario pins this, the founding member included.

Here grants go to the bottom tier, `Junior`, and seniors reach them through it. To share with the whole group at one stable node, and add tiers later without sharing again, put a forwarder over the tiers: [Ranked Group](../patterns/ranked-group.md).

## Rooting Level

Admin over a document gates exactly one thing: reach over the document's routes. Delegation needs no level, and membership is governed by Admin over the _role_, so the level of the root edge signed at creation is a choice about who holds the document itself in reach, and nothing else.

| Root edge                                                     | Doc is in the admin reach of                                               | Delegations about Doc below Admin are revocable by                  | Retained subject key                                                                     |
|---------------------------------------------------------------|----------------------------------------------------------------------------|---------------------------------------------------------------------|------------------------------------------------------------------------------------------|
| `{issuer: Doc, audience: Owners, subject: Doc, power: Admin}` | every Admin member of Owners, ever, and of any role granted Admin over Doc | each of them, whatever the delegation's route                       | cannot escape: old admins' reach holds Doc, where every supply under `Owners′` starts    |
| `{issuer: Doc, audience: Owners, subject: Doc, power: Edit}`  | nobody                                                                     | whoever has a node of the delegation's route in reach, as elsewhere | re-roots cleanly: old admins' reach holds Owners, which the new hierarchy never transits |

At either level, the root edge itself answers only to its parties: the subject key as issuer, and the root role's key as audience ([README, Who Can Revoke the Root Edge](README.md#who-can-revoke-the-root-edge)). At Admin it is an Admin delegation about Doc, which a third party's revocation spares; at Edit, Doc is in nobody's reach. Discarding the role key after creation, as [Roles](#roles) prescribes, leaves only a retained subject key.

Edit-rooting costs nothing in capability: humans reach the document at Edit, which is as much as any route can carry, and govern it through Admin over its roles. It keeps the document out of every reach, so a retained subject key can re-root it away from old owners. Admin-rooting is the shape when the owners _are_ the document (a personal document, a two-party agreement).

A document's rooting level is fixed at creation (the root edge cannot be replaced without the subject key) and is visible to anyone holding the set, so it is a published fact about the document rather than a policy.

## Steward

One permanent key owns many documents, and the people who run them change over time. The steward is that key; the officers are a role the steward appoints and can replace.

```
Doc₁ ─┐  root edges, at Edit
Doc₂ ─┼────────────────────────► Steward          (key retained: cold storage, threshold-split)
Doc₃ ─┘                             │
                                    │  {issuer: Steward, audience: Officers, subject: Steward, power: Edit}
                                    ▼
                                 Officers ──► Alice, Bob   {issuer: Officers, audience: Alice, subject: Officers, power: Admin}
```

- _Each document_ is rooted at Edit in the steward: `{issuer: Doc, audience: Steward, subject: Doc, power: Edit}`. Nobody holds Admin over a document, so no third party can revoke its root edge ([Rooting Level][rooting level]). The steward key, as the root edge's audience, always can.
- _The officers_ are an Edit member of the steward. Membership composes, so the officers reach every document the steward reaches, at Edit, including documents rooted in the steward later. Being an Edit member puts nothing in anyone's admin reach: neither the steward nor any document is in an officer's reach.
- _The roster_ is Admin over `Officers`, signed by the role key at creation and then by the officers themselves. Officers add each other, and can revoke anything below Admin on routes through `Officers`, such as a delegation a removed officer issued. They cannot remove each other ([README, Peer Immunity][peer immunity]): the steward removes an officer by rotation.

Officers can delegate onward, at most Edit, and every such delegation routes through `Officers`. What they can never do is put a document into anyone's admin reach, because none of them holds Admin over one.

_Rotation_ is one revocation by the steward. It revokes `Steward → Officers`, which is total because it is the issuer, mints `Officers′`, whose key signs the new roster at creation, and makes `Officers′` an Edit member. Everything routed through the old role dies at once. A former officer has no standing, so their new delegations convey nothing, and their admin reach is the old `Officers` node, which no longer routes anything, so their revocations cover nothing still routed. The `steward_rotation_leaves_former_officers_nothing` scenario pins this. That cuts both ways: a deep revocation a former officer signed lapses with the old role, wanted or not, and surviving officers re-sign the ones worth keeping ([Rotating a Role](#rotating-a-role)).

The old `Officers` roster is dormant, not dead: it is grounded at the old role itself. A current officer who signs a delegation to the old `Officers` node revives every former officer with it ([Reconnection and Sealing](#reconnection-and-sealing)).

The cost is the steward key. It is the one thing that cannot rotate. Whoever holds it can replace the officers or supply anyone into every document, and, as the audience of every root edge, can revoke each of them and brick every document, whatever the rooting level. Guard it as a recovery key: offline, threshold-split, exercised rarely. Rooting the documents at Admin instead changes little: the steward key can brick them either way, and the added reach over each document goes only to keys the steward grants Admin to, as members or directly, which this pattern never does.

The pattern is [Constitutional Flatness](#constitutional-flatness) applied at the top: the officers hold a transit-level (Edit) membership in the steward, never Admin, so the steward controls them only wholesale, through the supply line. The tempting alternative, making the officers an Admin member of the steward, puts every document in the reach of everyone who was ever an officer, permanently, and lets any officer delegate Admin over a document to someone outside the role.

## Identities and Devices

A person with several devices needs one stable identity that others can delegate to. Make the identity a node, and each device an Admin member of it, enrolled by a recovery key:

```
recovery   {issuer: Alice,    audience: Recovery, subject: Alice, power: Admin}   Alice's key is then discarded
devices    {issuer: Recovery, audience: Phone,    subject: Alice, power: Admin}
           {issuer: Recovery, audience: Laptop,   subject: Alice, power: Admin}
```

Others delegate to Alice, and each device holds whatever Alice holds, including documents granted later.

- _A device cannot remove its sibling or the recovery key._ Each is an Admin delegation about the identity, which a device's revocation spares, and nothing else on its routes is in the device's reach ([README, Peer Immunity][peer immunity]).
- _Nor can it remove an Admin grant to the identity._ The grant's own subject is spared, and the rest of its routes run through the grantor's standing, not the identity's.
- _A device can do anything else the identity can_, including revoking what the identity governs, and enrolling another device. A device it enrolls answers to it and to the recovery key, not to its siblings.
- _The recovery key removes a lost device_, as the issuer of its enrolment. Keep it offline, as the [steward](#steward) key is kept.
- _Enroll through a recovery key, not the identity's own key._ An enrolment the identity's key signs is an Admin delegation the identity issued about itself, which answers only to that key and to the device. With the identity's key discarded, a lost device could then be removed only by rotating the identity.

The `devices_answer_to_the_recovery_key` and `devices_of_one_identity_are_peers` scenarios pin both shapes.

The identity is a [forwarder](../patterns/forwarder.md), and with more than one tier of keys a [ranked group](../patterns/ranked-group.md); [Identity](../patterns/identity.md) covers both forms for app developers.

## Memberships as the Only Shape

Because delegations name no intermediate node, a deployment can hold every person to one shape: humans hold _memberships in roles, at a level_, and the only `subject: Doc` edges are supplies. Every delegation to a person is a membership; a delegation to one individual is a membership in a [caretaker][caretakers] role of one. This is a convention the patterns recommend, not a rule of the format: direct `subject: Doc` delegations to people are legal, and the guarantees below hold only where the convention does.

```
        ┌─────┐
        │ Doc │
        └──┬──┘
           │ root edge (subject: Doc)
           ▼
      ┌────────┐        supply         ┌──────────────┐
      │ Owners ├──────────────────────►│  Moderators  │
      └───┬────┘    (subject: Doc)     └──┬───┬───┬───┘
          │                                │   │   │
          │ membership         membership  │   │   │  membership
          │ (power: Admin) (power: Admin)  │   │   │  (power: Edit)
          ▼                                ▼   ▼   ▼
         Dan                           Alice Bob Carol
```

What the shape buys:

- _Griefing containment._ Admin reach is built from holding Admin over a node, so Read- and Edit-level members add nothing to anyone's admin reach. Inviting a thousand editors adds zero grief surface.
- _Rotation is exactly the roster._ See [Rotating a Role].
- _One membership, N documents._ A role's portfolio covers many subjects; future supplies propagate by late binding without touching a single membership certificate.
- _Offboarding is one revocation._ Revoking a membership severs the whole portfolio; where the convention holds there are no per-resource delegations to humans to orphan.

The shape has costs. An invitation rides its inviter. Anyone may invite, at or below their own level: Carol, an Edit member, can issue `{issuer: Carol, audience: Eve, subject: Moderators, power: Edit}`, and Eve gets Edit. But Eve's membership is live only while Carol's standing is live, so removing Carol removes Eve in the same cascade. A membership that has to outlive its inviter must come from someone with independent standing. In practice that is an admin of the role, or a singleton [caretaker][caretakers] to re-share from. Only Admin-level memberships add to anyone's admin reach, so an Edit member's invitations add no grief surface.

A role's portfolio is also a blast radius. Membership is all-or-nothing across the portfolio, so draw portfolio boundaries as access-control decisions.

<!-- Links -->

[caretakers]: #caretakers
[keyline]: README.md
[peer immunity]: README.md#peer-immunity
[revocation by the audience]: README.md#revocation-by-the-audience
[rooting level]: #rooting-level
[rotating a role]: #rotating-a-role
[subject is a scope, not an endpoint]: README.md#subject-is-a-scope-not-an-endpoint
[the ex-admin sharp edge]: README.md#the-ex-admin-sharp-edge
