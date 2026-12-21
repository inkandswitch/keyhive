# Forwarder

A forwarder is one stable node that others share with. Everything shared with it reaches every member, including what is shared after a member joins, and no member can remove another. A team, a household or a person's devices can each be a forwarder: people share with the team, not with each of its members.

## The Shape

You make a group, Team, with its first members as coparents. Team's own key signs their Admin memberships and is then discarded. Anyone with access to a document shares it with Team, and each member reaches the document through Team.

![A forwarder: Team's founding key makes Alice and Bob Admin members; Carol shares Doc with Team at Admin, Bob adds Dan to Team, and later Carol shares Other Doc with Team at Edit; every member reaches both documents](forwarder/forwarder.svg)

_Source: [`forwarder.certflow`](forwarder/forwarder.certflow)._

| Who          | Holds over Team | Holds over Doc | Holds over Other Doc |
|--------------|-----------------|----------------|----------------------|
| Alice, Bob   | `Admin`         | `Admin`        | `Edit`               |
| Dan          | `Admin`         | `Admin`        | `Edit`               |
| Carol        | Nothing         | `Admin`        | `Admin`              |

Other Doc was shared after Dan joined, and nobody signed anything new for him: Team holds it, so its members do.

## Making One

```rust
let team = keyhive.generate_group(vec![bob.into()]).await?;
```

`generate_group` makes you and the coparents Admin members, signed with a fresh key that is then discarded. Share with Team as with anyone else:

```rust
keyhive.add_member(team, doc, Power::Admin).await?;
```

Any member can add another:

```rust
keyhive.add_member(dan, team, Power::Admin).await?;
```

## What Members Can and Cannot Do

Members can:

- Use everything shared with Team, at the level it was shared, including what is shared later
- Add members to Team, and share Team's documents onward, at no more than they hold
- Leave: `revoke_member(keyhive.id(), false, team)` ends your own membership

Members cannot:

- Remove another member. A founding membership is an Admin delegation Team issued about itself, which answers only to Team's key and to the member ([peer immunity][peer immunity]).
- Remove a member someone else added. Bob added Dan, so only Bob or Dan can end Dan's membership.

The person who shared a document with Team can withdraw it from the whole team at once by revoking that one grant.

## When to Use Something Else

- _Members must be removable._ A founding member answers only to themselves, because Team's key is gone. To let some members remove others, rank them in tiers under the forwarder: a [ranked group](ranked-group.md).
- _Members should not reach the documents at Admin._ Admin over a document puts it in every holder's [admin reach][admin reach], so any member can revoke a delegation about it below Admin, such as another member's Edit share. Share with Team at Edit if that is too much.
- _Someone must be able to cut every member off at once._ That is a [caretaker][caretakers], the revocable version of the same shape.

## In Ocap Terms

Every Keyline node is a proxy that may decline to forward. A forwarder is the proxy no holder governs: its memberships are fixed by a key nobody holds, and holders can pass it on but not take it from each other. A caretaker is the revocable forwarder.

The `forwarder_passes_later_grants_to_every_member` conformance scenario pins this page.

[admin reach]: ../keyline/README.md#admin-reach
[caretakers]: ../keyline/patterns.md#caretakers
[peer immunity]: ../keyline/README.md#peer-immunity
