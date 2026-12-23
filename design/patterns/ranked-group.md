# Ranked Group

A ranked group is a [forwarder](forwarder.md) whose Admin members are tiers of admins, ranked so that seniors can remove juniors and nobody can remove a peer or anyone above them. People share with the group's one stable node, and new tiers can be added later without anyone sharing again. Moderators, an organization's departments, and a person's keys and devices ([identity](identity.md)) are all ranked groups.

## The Shape

Three nodes, each with a fixed set of founding admins:

- _Team_ is the forwarder. Its founding key makes Seniors and Juniors Admin members, and everything shared with Team reaches both.
- _Seniors_ is the top tier. Alice founds it and adds the other seniors.
- _Juniors_ is the tier below. Its founding key appoints only Seniors, so every junior's appointment routes through Seniors.

![A ranked group: Team's founding key makes Seniors and Juniors Admin members; Juniors' founding key appoints only Seniors; Alice founds Seniors and adds Bob, who adds Carol; Alice adds Dan to Juniors and Carol adds Eve; Doc is owned by Team](ranked-group/ranked-group.svg)

_Source: [`ranked-group.certflow`](ranked-group/ranked-group.certflow)._

| Who               | Holds over Doc and Team | Holds over Seniors | Holds over Juniors |
|-------------------|-------------------------|--------------------|--------------------|
| Alice, Bob, Carol | `Admin`                 | `Admin`            | `Admin`            |
| Dan, Eve          | `Admin`                 | Nothing            | `Admin`            |

| Who               | Can remove                                       |
|-------------------|--------------------------------------------------|
| Alice             | Bob, Carol, Dan, Eve, and herself                |
| Bob               | Carol, Dan, Eve, and himself                     |
| Carol             | Dan, Eve, and herself                            |
| Dan               | Himself                                          |
| Eve               | Herself                                          |

Seniors cannot remove each other except down their own line of appointment: Alice appointed Bob, so she can remove him, but Bob cannot remove Alice. A senior removes any junior, whoever appointed them. A junior removes nobody but themselves: not a senior, and not another junior.

## Making One

Make the tiers from the top down, then the forwarder over them:

```rust
let me = keyhive.id();
let seniors = keyhive.generate_group(vec![]).await?;

let juniors = keyhive.generate_group(vec![seniors.into()]).await?;
keyhive.revoke_member(me, false, juniors).await?;

let team = keyhive.generate_group(vec![seniors.into(), juniors.into()]).await?;
keyhive.revoke_member(me, false, team).await?;
```

`generate_group` always makes its caller a founding member. Leaving Juniors and Team right away matters: a founding member of Juniors would stand beside Seniors rather than under it, so neither they nor anyone they appoint would answer to a senior. After leaving, you reach Juniors and Team through Seniors, like every other senior.

Add people to their tier, and share with Team:

```rust
keyhive.add_member(bob, seniors, Power::Admin).await?;
keyhive.add_member(dan, juniors, Power::Admin).await?;
keyhive.add_member(team, doc, Power::Admin).await?;
```

## Adding a Tier

A new tier takes two delegations, each signed once, by whoever creates it:

- _Its founding edge ranks it._ Make Trainees with Juniors as its only founding admin, and leave it, as above.
- _A hookup passes it everything Team holds:_ `add_member(trainees, team, Power::Admin)`.

![Adding a tier, in order: Trainees' founding key appoints only Juniors; Dan adds Frank and Eve adds Gus; Frank's edit of Doc is refused until Alice makes Trainees an Admin member of Team, then succeeds; Doc 3, made later and owned by Team, is editable by Gus with nothing new signed](ranked-group/new-tier.svg)

_Source: [`new-tier.rain`](ranked-group/new-tier.rain). Frank's first edit is refused on purpose._

Frank and Gus then reach everything Team holds, at Admin, and so does anything shared with Team later. Nobody needs to be online for that, and nobody needs to know the tier exists: replicas that receive the two delegations agree, in whatever order they arrive. Frank and Gus hold nothing over Juniors or Seniors, cannot remove each other, and answer to every junior and senior.

The hookup lives and dies with its signer's standing over Team, and it can be undone by anyone whose reach holds a node on the signer's route:

| Hookup signed by                          | Who can undo it              | When it dies                    |
|-------------------------------------------|------------------------------|---------------------------------|
| A founding senior (Alice)                 | Seniors                      | Only if Alice leaves            |
| An appointed senior (Bob)                 | Seniors                      | When Bob is removed             |
| A junior (Dan)                            | Seniors, and any junior      | When Dan is removed             |

Have the most senior key at hand sign it. A junior can sign one when no senior is around; a second hookup from a senior later keeps the tier in Team as long as either survives.

## Ranks Form a DAG

A tier can have more than one tier above it. Here Juniors' founding key appoints both Seniors and Leads:

![Ranks form a DAG: Juniors' founding key appoints Seniors and Leads; Alice of Seniors adds Dan, and Bob of Leads adds Eve](ranked-group/dag.svg)

_Source: [`dag.certflow`](ranked-group/dag.certflow)._

Seniors and Leads are then peers inside Juniors. Each can add juniors, and each removes only the juniors appointed through it: Alice removes Dan, whom she appointed, but not Eve, whom Bob appointed through Leads. The common case is a tree, with one tier above each.

## Why Not Nest the Tiers

The obvious shape makes Juniors an Admin member of Seniors, so that whatever Seniors holds reaches the juniors:

![Nesting at Admin: Juniors is an Admin member of Seniors, and Doc is owned by Seniors](ranked-group/nested.svg)

_Source: [`nested.certflow`](ranked-group/nested.certflow)._

Admin over a role does two things at once: it passes on what the role holds, and it governs the role's roster. So every junior becomes an admin of Seniors, and Seniors enters every junior's [admin reach][admin reach]. Juniors still cannot remove seniors, whose memberships are about Seniors and route around them. But every junior's appointment routes through Seniors, so Dan and Eve can each remove the other. The forwarder exists to pass the grants on without the governing.

Below Admin, nesting is fine. A tier that is an Edit member of the tier above reaches everything it holds at Edit, and an Edit membership puts nothing in anyone's reach, so its members cannot remove each other. Only Admin tiers need to be hooked into the forwarder.

## Limits

- _Every tier is an admin of Team._ Any member can add anyone to Team, and whoever they add receives everything Team holds. They cannot remove Seniors or Juniors from Team.
- _Admin over a document includes reach over it._ Any member can revoke a delegation about Doc below Admin, such as a senior's Edit share with someone outside. Share with Team at Edit where that matters.
- _The top tier answers only to what is above it._ Nothing is above Seniors, so its founding members can only leave. Where they must be removable, put a [steward][steward] above them.
- _Team's founding key fixes the tiers' memberships in Team._ Only that key, now discarded, or the tier itself can end them. To let seniors cut a whole tier off, have Team's founding key appoint only Seniors, and hook the other tiers in from Seniors.

## In Ocap Terms

Admin over a role is two authorities in one: carrying what the role holds, and governing its roster. A ranked group gives them separate facets. The forwarder is the carry facet every tier shares, and each tier's own node is its governance facet, which only the tiers above it reach.

The conformance scenarios `ranked_group_seniors_remove_juniors`, `ranked_group_parents_are_peers_in_a_shared_tier`, `a_new_tier_hookup_answers_to_its_signer`, `a_tier_nests_below_admin_without_a_forwarder` and `admin_membership_in_a_senior_tier_lets_juniors_duel` pin this page. [Keyline Patterns, Tiers of Admins][tiers] gives the same ranking at the level of the authority graph.

[admin reach]: ../keyline/README.md#admin-reach
[steward]: ../keyline/patterns.md#steward
[tiers]: ../keyline/patterns.md#tiers-of-admins
