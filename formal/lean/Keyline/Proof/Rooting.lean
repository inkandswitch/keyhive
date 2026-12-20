import Keyline.Proof.Threshold.Stratum2

/-!
# An Edit-rooted root edge answers only to its parties

patterns.md (§ Rooting Level): "Nobody holds Admin over a document, so no
third party can revoke its root edge." If the subject roots nobody at Admin,
then by `reaches_rooted` nobody but the subject stands at Admin over it, so
no third party's admin reach contains the subject, and the root edge's only
route (the subject itself) is never excluded. The root edge's parties, the
subject key and the root role's key, can still revoke it
(`issuer_revocation_is_total`, `audience_revocation_is_total`).
-/

namespace Keyline

/-- _An Edit-rooted root edge is irrevocable by third parties._ If `s` issues
no root edge at Admin, then a root edge of `s` that neither of its parties
revoked is live, whatever else the set holds. -/
theorem edit_rooted_root_edge_is_live (S : CertSet) {h : Delegation} (mh : h ∈ S.delegations)
    (root : h.issuer = h.subject)
    (edit : ∀ d ∈ S.delegations, d.issuer = h.subject → d.subject = h.subject →
      d.power ≠ .admin)
    (parties : ∀ r ∈ S.revocations, r.revoke = h → r.issuer ≠ h.issuer ∧ r.issuer ≠ h.audience) :
    (evaluate S).isLive h = true := by
  have hs := (S.delegation_within mh).2.2
  -- no third party covers the subject
  have free : covered S.revocations (reaches S) h h.subject = false := by
    cases e : covered S.revocations (reaches S) h h.subject
    · rfl
    · obtain ⟨r, mr, hr, ar⟩ := (Threshold.covered_eq S h h.subject).mp e
      obtain ⟨ni, _⟩ := parties r mr hr
      simp only [adminReach, Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq] at ar
      rcases ar with same | admin
      · exact absurd (same ▸ root.symm) ni
      · have ne : r.issuer ≠ h.subject := fun e => ni (e ▸ root.symm)
        obtain ⟨d, md, di, ds, le⟩ := reaches_rooted S ne admin
        have := edit d md di ds
        cases dp : d.power <;> simp_all [Power.le_iff, Power.rank]
  -- nor did the audience revoke it
  have na : S.ground.revokedByAudience h = false := by
    cases e : S.ground.revokedByAudience h
    · rfl
    · obtain ⟨r, mr, hr, ha⟩ := (Threshold.revokedByAudience_iff S h).mp e
      exact absurd ha (parties r mr hr).2
  -- so the live pass finds it: its route is the subject itself
  simp only [Evaluation.isLive, evaluate_live]
  apply List.contains_iff_mem.mpr
  rw [← S.ground.live_fixed]
  apply List.mem_filter.mpr ⟨List.mem_eraseDups.mpr mh, ?_⟩
  simp only [Bool.or_eq_true, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true]
  refine .inr ⟨na, (reaching_relay).mp ?_⟩
  show Reaching .relay ((level S.bound _ (covered S.revocations (reaches S) h)).get
    h.subject h.issuer)
  rw [root]
  exact level_of_atLeast (within_of_subset S fun e me => by
      obtain ⟨d, md, rfl⟩ := List.mem_map.mp me
      exact mem_of_eraseDups S (S.ground.live_subset _ md))
    (.refl hs free)

end Keyline
