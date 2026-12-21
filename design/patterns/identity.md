# Identity

A person with several devices needs one stable identity that others share with. Each device should act for the person, no device should be able to remove another, and a lost device should be removable. An identity is a [forwarder](forwarder.md) that people share with, and, once it has more than one tier of keys, a [ranked group](ranked-group.md).

## One Tier

The smallest identity is Dave, a forwarder whose one founding member is a recovery key. The recovery key enrols each device as an Admin member of Dave:

![One tier: Dave's founding key appoints the recovery key; the recovery key enrols the phone and the laptop as Admin members of Dave; Alice shares Doc with Dave](identity/one-tier.svg)

_Source: [`one-tier.certflow`](identity/one-tier.certflow)._

```rust
// On the recovery key's replica:
let dave = keyhive.generate_group(vec![]).await?;
keyhive.add_member(phone, dave, Power::Admin).await?;
keyhive.add_member(laptop, dave, Power::Admin).await?;
```

Others share with Dave, and both devices hold whatever Dave holds, including what is shared later. Neither device can remove the other or the recovery key. The recovery key removes a lost device as the issuer of its enrolment:

```rust
keyhive.revoke_member(phone, false, dave).await?;
```

Enrol through the recovery key, not with Dave's own key at creation. An enrolment Dave's key signs answers only to that key and to the device, so with the key discarded, a lost device could not be removed at all.

## Ranked

When the identity's keys have ranks, make it a ranked group. Dave is the forwarder. Keys is the senior tier and holds the recovery key, plus any other key that manages the identity. Devices is the junior tier, founded by Keys alone.

![Ranked: Dave's founding key makes Keys and Devices Admin members; the recovery key founds Keys; Devices' founding key appoints only Keys; the recovery key enrols the phone and the laptop into Devices; Alice shares Doc with Dave](identity/ranked.svg)

_Source: [`ranked.certflow`](identity/ranked.certflow)._

```rust
// On the recovery key's replica:
let me = keyhive.id();
let keys = keyhive.generate_group(vec![]).await?;
let devices = keyhive.generate_group(vec![keys.into()]).await?;
keyhive.revoke_member(me, false, devices).await?;
let dave = keyhive.generate_group(vec![keys.into(), devices.into()]).await?;
keyhive.revoke_member(me, false, dave).await?;

keyhive.add_member(phone, devices, Power::Admin).await?;
keyhive.add_member(laptop, devices, Power::Admin).await?;
```

| Who            | Holds over Doc and Dave | Holds over Keys | Holds over Devices |
|----------------|-------------------------|-----------------|--------------------|
| Recovery key   | `Admin`                 | `Admin`         | `Admin`            |
| Phone, laptop  | `Admin`                 | Nothing         | `Admin`            |

Over the one-tier form, this keeps the identity's managing keys apart from its devices. A device cannot add a key to Keys, so which keys manage the identity is out of every device's hands. Every key in Keys can remove every device.

## What Devices Can and Cannot Do

Devices can:

- Act on everything shared with Dave, at the level it was shared
- Enrol another device. It answers to the device that enrolled it and to the recovery key.
- Share Dave's documents onward, and add members to Dave

Devices cannot:

- Remove another device, the recovery key, or a grant someone made to Dave
- In the ranked form, touch Keys

Whoever shared a document with Dave can withdraw it from every device at once.

## Losing a Device

The recovery key revokes the lost device's enrolment, and the device loses everything it held through Dave. Its [admin reach][admin reach] does not shrink, though: it still holds Dave, and every document Dave holds Admin over, in its reach. With those, it can still revoke delegations about them below Admin, such as another device's Edit share of a document. This is the [ex-admin sharp edge][sharp edge] of every admin. Rotating Dave, or Devices, takes those nodes out of play, but a document Dave held Admin over stays in the lost device's reach for good: a document cannot be rotated. Share with Dave at Edit where that matters.

The conformance scenarios `devices_answer_to_the_recovery_key`, `devices_of_one_identity_are_peers` and `identity_devices_answer_to_the_recovery_key` pin this page.

[admin reach]: ../keyline/README.md#admin-reach
[sharp edge]: ../keyline/README.md#the-ex-admin-sharp-edge
