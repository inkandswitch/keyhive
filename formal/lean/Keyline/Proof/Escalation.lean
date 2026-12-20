import Keyline.Proof.Level

/-!
# No escalation

Whatever standing anyone holds over `s`, `s` granted at least that much
itself: some live delegation `s` signed about `s` carries at least that
power. Authority is only ever attenuated on its way out from the subject;
no route, role or cycle manufactures more than the root edge conveyed.
-/

namespace Keyline

/-- The order on powers is transitive, for chaining bounds along a route. -/
theorem Power.le_trans {a b c : Power} (h₁ : a ≤ b) (h₂ : b ≤ c) : a ≤ c := by
  rw [Power.le_iff] at *; omega

/-- Attenuation is at most what was held. -/
theorem Power.min_le_left (a b : Power) : min a b ≤ a := by
  rw [Power.le_iff, Power.rank_min]; omega

/-- Attenuation is at most the cap. -/
theorem Power.min_le_right (a b : Power) : min a b ≤ b := by
  rw [Power.le_iff, Power.rank_min]; omega

/-- Attenuation keeps standing only where both sides had at least as much. -/
theorem meet_eq_some {a b : Option Power} {l : Power} (h : meet a b = some l) :
    ∃ p q, a = some p ∧ b = some q ∧ l ≤ p ∧ l ≤ q := by
  cases a <;> cases b <;> simp only [meet, reduceCtorEq, Option.some.injEq] at h
  next p q => exact ⟨p, q, rfl, rfl, h ▸ Power.min_le_left p q, h ▸ Power.min_le_right p q⟩

section
variable (n : Nat) (edges : List Edge) (excluded : Node → Bool)

/-- Every standing off the diagonal is backed by an edge the subject issued
about itself, with a cap at least as high. -/
def Rooted (m : Table) : Prop :=
  ∀ (s a : Nat) (l : Power), a ≠ s → m.get s a = some l →
    ∃ e ∈ edges, e.1.subject = s ∧ e.1.issuer = s ∧ l ≤ e.2

/-- The seed holds nothing off the diagonal, so it is trivially rooted. -/
theorem seed_rooted : Rooted edges (seed n excluded) := by
  intro s a l ha h
  rw [get_seed] at h
  split at h
  · split at h
    · next c => exact absurd c.1.symm ha
    · cases h
  · cases h

/-- A round keeps every standing rooted: rule 2 either reads the issuer's
rooted standing or is itself a root edge, and rule 3 reads a member's rooted
standing. -/
theorem round_rooted {m : Table} (hm : Rooted edges m) :
    Rooted edges (round n edges excluded m) := by
  intro s a l ha h
  rw [get_round] at h
  split at h
  · rcases join_cases (m.get s a) _ with e | e <;> rw [e] at h
    · exact hm s a l ha h
    rcases join_cases (joinOver edges _) _ with e | e <;> rw [e] at h
    · obtain ⟨⟨d, cap⟩, me, he⟩ := joinOver_attained _ h
      simp only [edgeTerm] at he
      split at he
      · next c =>
        obtain ⟨p, q, hp, hq, lp, lq⟩ := meet_eq_some he
        cases hq
        by_cases hi : d.issuer = s
        · exact ⟨(d, cap), me, c.1, hi, lq⟩
        · obtain ⟨e', me', h₁, h₂, h₃⟩ := hm s d.issuer p hi hp
          exact ⟨e', me', h₁, h₂, Power.le_trans lp h₃⟩
      · cases he
    · obtain ⟨k, _, hk⟩ := joinOver_attained _ h
      simp only [memberTerm] at hk
      split at hk
      · next c =>
        obtain ⟨p, _, hp, _, lp, _⟩ := meet_eq_some hk
        obtain ⟨e', me', h₁, h₂, h₃⟩ := hm s k p c hp
        exact ⟨e', me', h₁, h₂, Power.le_trans lp h₃⟩
      · cases hk
  · cases h

/-- Every standing `level` derives is rooted, whatever the edges, caps and
exclusions. The core of `no_escalation`. -/
theorem level_rooted : Rooted edges (level n edges excluded) :=
  iterate_invariant _ (Rooted edges) (fun _ h => round_rooted n edges excluded h) _ _
    (seed_rooted n edges excluded)

end

/-- Stratum 1 escalates nothing: standing in the positive graph is backed by
a root delegation of the set. -/
theorem reaches_rooted (S : CertSet) {s a : Nat} {l : Power} (ha : a ≠ s)
    (h : (reaches S).get s a = some l) :
    ∃ d ∈ S.delegations, d.issuer = s ∧ d.subject = s ∧ l ≤ d.power := by
  obtain ⟨e, me, h₁, h₂, h₃⟩ := level_rooted _ _ _ s a l ha h
  obtain ⟨d, md, rfl⟩ := List.mem_map.mp me
  exact ⟨d, md, h₂, h₁, h₃⟩

/-- The live levels are one more pass, over the live edges clamped by their caps. -/
theorem evaluate_levels (S : CertSet) :
    (evaluate S).levels =
      level S.bound ((evaluate S).caps.map fun p => (p.1, min p.2 p.1.power)) fun _ => false :=
  rfl

/-- Only live delegations have caps. -/
theorem evaluate_caps_live (S : CertSet) {p : Delegation × Power} (hp : p ∈ (evaluate S).caps) :
    (evaluate S).isLive p.1 := by
  obtain ⟨d, c⟩ := p
  exact (List.mem_filter.mp hp).2

/-- _No escalation._ Anyone's effective power over `s` is backed by a live
delegation `s` issued about itself, of at least that power. -/
theorem no_escalation (S : CertSet) {s a : Nat} {l : Power} (ha : a ≠ s)
    (h : (evaluate S).power s a = some l) :
    ∃ d, (evaluate S).isLive d ∧ d.issuer = s ∧ d.subject = s ∧ l ≤ d.power := by
  simp only [Evaluation.power, Ne.symm ha, ↓reduceIte] at h
  rw [evaluate_levels] at h
  obtain ⟨e, me, h₁, h₂, h₃⟩ := level_rooted _ _ _ s a l ha h
  obtain ⟨p, mp, rfl⟩ := List.mem_map.mp me
  exact ⟨p.1, evaluate_caps_live S mp, h₂, h₁, Power.le_trans h₃ (Power.min_le_right _ _)⟩

end Keyline
