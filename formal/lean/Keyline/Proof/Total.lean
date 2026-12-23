import Keyline.Proof.Threshold.Stratum2

/-!
# Revocation by a party is total

A delegation's two parties can always revoke it, whatever their reach and
whatever else the set holds:

- _the audience_, by the explicit clause `¬rev(audience, h)` (README,
  § Revocation by the Audience: "totally and unconditionally");
- _the issuer_, with no clause of its own: the issuer is in its own admin
  reach and at the end of every route for the delegation, so its revocation
  excludes the node every route must reach.

The conformance law `party_revocation_is_total` samples both on the backends.
-/

namespace Keyline

/-- _Revocation by the audience is total._ A delegation its audience revoked
is dead, on any set. -/
theorem audience_revocation_is_total (S : CertSet) {h : Delegation} {r : Revocation}
    (mr : r ∈ S.revocations) (hr : r.revoke = h) (ha : r.issuer = h.audience) :
    (evaluate S).isLive h = false := by
  have revoked := (Threshold.revokedByAudience_iff S h).mpr ⟨r, mr, hr, ha⟩
  have never : ∀ c ∈ S.ground.live S.delegations.eraseDups,
      S.ground.revokedByAudience c = false := by
    refine iterate_invariant (S.ground.liveStep S.delegations.eraseDups)
      (fun L => ∀ c ∈ L, S.ground.revokedByAudience c = false) (fun L hL c mc => ?_) _ _
      (fun _ m => absurd m List.not_mem_nil)
    obtain ⟨_, hp⟩ := List.mem_filter.mp mc
    simp only [Bool.or_eq_true, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true] at hp
    rcases hp with hc | ⟨na, _⟩
    · exact hL c (List.contains_iff_mem.mp hc)
    · exact na
  simp only [Evaluation.isLive, evaluate_live]
  cases e : (S.ground.live S.delegations.eraseDups).contains h
  · rfl
  · rw [never h (List.contains_iff_mem.mp e)] at revoked
    cases revoked

/-- _Revocation by the issuer is total._ A delegation its issuer revoked is
dead, on any set. -/
theorem issuer_revocation_is_total (S : CertSet) {h : Delegation} {r : Revocation}
    (mr : r ∈ S.revocations) (hr : r.revoke = h) (hi : r.issuer = h.issuer) :
    (evaluate S).isLive h = false := by
  have covers : covered S.revocations (reaches S) h h.issuer = true :=
    (Threshold.covered_eq S h h.issuer).mpr
      ⟨r, mr, hr, by simp [adminReach, hi], by simp [exempt, hi]⟩
  -- every live delegation reaches its issuer in its own context, so its issuer
  -- is not covered there
  have never : ∀ c ∈ S.ground.live S.delegations.eraseDups,
      covered S.revocations (reaches S) c c.issuer = false := by
    refine iterate_invariant (S.ground.liveStep S.delegations.eraseDups)
      (fun L => ∀ c ∈ L, covered S.revocations (reaches S) c c.issuer = false)
      (fun L hL c mc => ?_) _ _ (fun _ m => absurd m List.not_mem_nil)
    obtain ⟨_, hp⟩ := List.mem_filter.mp mc
    simp only [Bool.or_eq_true, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true] at hp
    rcases hp with hc | ⟨_, gs⟩
    · exact hL c (List.contains_iff_mem.mp hc)
    · exact (atLeast_of_level (l := .relay) ((reaching_relay).mpr gs)).stop
  simp only [Evaluation.isLive, evaluate_live]
  cases e : (S.ground.live S.delegations.eraseDups).contains h
  · rfl
  · rw [never h (List.contains_iff_mem.mp e)] at covers
    cases covers

end Keyline
