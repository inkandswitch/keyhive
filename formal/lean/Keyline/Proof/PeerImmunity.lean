import Keyline.Proof.Seniority

/-!
# Peer immunity

An admin can be removed only by its grant's own parties, or from above:
never by a peer, so peers cannot duel. A third party's revocation of an Admin delegation never excludes the
delegation's own subject (`exempt`). A role's memberships are Admin
delegations the role issued about itself, so a route for one starts and ends
at the role, the one node the exemption spares: no member's revocation of
another member's membership takes anything away
(`self_issued_admin_answers_only_to_its_parties`). The same holds of any node
that issues Admin over itself, such as an identity enrolling its devices.

Peers appointed by a third party, such as two senior moderators both added
by Alice, are the route form's business: the only node of a peer's reach on
the route is the exempt subject, so `offRouteCheck` holds.
-/

namespace Keyline

/-- A third party's revocation of a self-issued Admin delegation takes no route
away: every route for it starts at its subject, which is exempt, and
ends there. -/
theorem selfIssued_clear {S : CertSet} {h : Delegation} {k : Node}
    (root : h.issuer = h.subject) (admin : h.power = .admin)
    (ki : k ≠ h.issuer) (ka : k ≠ h.audience) : Clear S h k := by
  intro E _ l d
  obtain ⟨hs, ex⟩ := d.root
  have ki' : k ≠ h.subject := root ▸ ki
  rw [root]
  exact .refl hs (by simp [ex, exempt, admin, ki', ka, root])

/-- _Peer immunity: admins of one node cannot remove each other._ A node's Admin delegation
about itself, such as a role's membership, answers only to its parties: any
third party's revocation of it changes no live set and no power. -/
theorem self_issued_admin_answers_only_to_its_parties {S : CertSet} {h : Delegation} {k : Node}
    (mh : h ∈ S.delegations) (root : h.issuer = h.subject) (admin : h.power = .admin)
    (ki : k ≠ h.issuer) (ka : k ≠ h.audience) :
    (evaluate (revoked S h k)).live = (evaluate S).live ∧
      ∀ s a, (evaluate (revoked S h k)).power s a = (evaluate S).power s a :=
  revocation_is_inert_of_clear mh ka fun _ _ => selfIssued_clear root admin ki ka

end Keyline
