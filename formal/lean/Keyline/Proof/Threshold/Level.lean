import Keyline.Proof.Escalation
import Keyline.Proof.Universe

/-!
# One threshold at a time

`level` carries levels as values. Its threshold reading: `x` stands at least
`l` over `s` exactly when some derivation reaches `x` from `s` using only
edges whose cap is at least `l`. `AtLeast` is that derivation, and
`level_iff_atLeast` is the equivalence. `Power` is a finite total order, so
four boolean passes recover the exact level: the claim behind the threshold
form of `implementation.md`.
-/

namespace Keyline

/-- `x` stands at least `l` over `s`: `level`'s rules at one threshold, with
rules 2 and 3 folded into one, as in the threshold form. -/
inductive AtLeast (n : Nat) (E : List Edge) (ex : Node → Bool) (l : Power) : Node → Node → Prop
  | refl {s : Node} : s < n → ex s = false → AtLeast n E ex l s s
  | edge {e : Edge} {s : Node} :
      e ∈ E → l ≤ e.2 → ex e.1.audience = false →
      AtLeast n E ex l s e.1.subject → AtLeast n E ex l e.1.subject e.1.issuer →
      AtLeast n E ex l s e.1.audience

namespace AtLeast

variable {n : Nat} {E : List Edge} {ex : Node → Bool} {l : Power}

/-- Every derivation starts at a node of the universe that is not excluded. -/
theorem root {s x : Node} (h : AtLeast n E ex l s x) : s < n ∧ ex s = false := by
  induction h with
  | refl hs hx => exact ⟨hs, hx⟩
  | edge _ _ _ _ _ ih _ => exact ih

/-- Every derivation ends at a node that is not excluded. -/
theorem stop {s x : Node} (h : AtLeast n E ex l s x) : ex x = false := by
  cases h with
  | refl _ hx => exact hx
  | edge _ _ ha _ _ => exact ha

/-- Derivations compose: membership is transitive. -/
theorem trans {s k x : Node} (h₁ : AtLeast n E ex l s k) (h₂ : AtLeast n E ex l k x) :
    AtLeast n E ex l s x := by
  induction h₂ with
  | refl => exact h₁
  | edge me le ha _ hi ih _ => exact .edge me le ha (ih h₁) hi

/-- A derivation at a threshold is one at every lower threshold. -/
theorem lower {l' : Power} (hl : l' ≤ l) {s x : Node} (h : AtLeast n E ex l s x) :
    AtLeast n E ex l' s x := by
  induction h with
  | refl hs hx => exact .refl hs hx
  | edge me le ha _ _ ih₁ ih₂ => exact .edge me (Power.le_trans hl le) ha ih₁ ih₂

end AtLeast

/-- Standing of at least `l`, as a height. -/
abbrev Reaching (l : Power) (o : Option Power) : Prop := l.rank + 1 ≤ height o

/-- A join of terms reaches a threshold only through one of them. -/
theorem joinOver_reaching {β : Type} {L : List β} {v : β → Option Power} {l : Power}
    (h : Reaching l (joinOver L v)) : ∃ b ∈ L, Reaching l (v b) := by
  cases e : joinOver L v with
  | none => rw [e] at h; simp [height] at h
  | some p =>
    obtain ⟨b, mb, hb⟩ := joinOver_attained v e
    exact ⟨b, mb, by rw [hb, ← e]; exact h⟩

section
variable {n : Nat} {E : List Edge} {ex : Node → Bool} {l : Power}

/-- Every derivation is in `level`: it is a model of the rules at each
threshold. -/
theorem level_of_atLeast (hE : EdgesWithin n E) {s x : Nat} (h : AtLeast n E ex l s x) :
    Reaching l ((level n E ex).get s x) := by
  induction h with
  | @refl s hs hx =>
    have := seed_below_level n E ex s s
    rw [get_seed] at this
    simp only [hs, and_self, hx, Bool.not_false, ↓reduceIte, height_some, Power.rank] at this
    have := Power.rank_le l
    show l.rank + 1 ≤ _
    omega
  | @edge e s me le ha hsub _ ih₁ ih₂ =>
    have hw := hE e me
    have hs := hsub.root.1
    -- rule 2, at the row of `e`'s subject
    have at_sub : Reaching l ((level n E ex).get e.1.subject e.1.audience) := by
      have := le_joinOver (edgeTerm ex (level n E ex) e.1.subject e.1.audience) me
      simp only [edgeTerm, ha, Bool.not_false, and_self, ↓reduceIte] at this
      rw [height_meet, height_some] at this
      simp only [Reaching]
      rw [← level_fixed n E ex, get_round]
      simp only [hw.2.2, hw.2.1, and_self, ↓reduceIte]
      rw [height_join, height_join]
      rw [Power.le_iff] at le
      simp only [Reaching] at ih₂
      omega
    by_cases e₁ : e.1.subject = s
    · rw [e₁] at at_sub; exact at_sub
    · -- rule 3, through the subject as a member
      have := le_joinOver (memberTerm (level n E ex) s e.1.audience)
        (List.mem_range.mpr hw.2.2)
      simp only [memberTerm, e₁, ne_eq, not_false_eq_true, ↓reduceIte] at this
      rw [height_meet] at this
      simp only [Reaching]
      rw [← level_fixed n E ex, get_round]
      simp only [hs, hw.2.1, and_self, ↓reduceIte]
      rw [height_join, height_join]
      simp only [Reaching] at ih₁ at_sub
      omega

/-- Every standing `level` derives has a derivation: it is the least model. -/
theorem atLeast_of_level {s x : Nat} (h : Reaching l ((level n E ex).get s x)) :
    AtLeast n E ex l s x := by
  refine iterate_invariant (round n E ex)
    (fun m => ∀ (s x : Nat) (l : Power), Reaching l (m.get s x) → AtLeast n E ex l s x)
    (fun m hm s x l h => ?_) _ _ (fun s x l h => ?_) s x l h
  · rw [get_round] at h
    split at h
    · next hin =>
      simp only [Reaching, height_join] at h
      by_cases h₀ : Reaching l (m.get s x)
      · exact hm s x l h₀
      by_cases h₁ : Reaching l (joinOver E (edgeTerm ex m s x))
      · obtain ⟨e, me, he⟩ := joinOver_reaching h₁
        simp only [edgeTerm] at he
        split at he
        · next c =>
          obtain ⟨cs, ca, cx⟩ := c
          simp only [Reaching, height_meet, height_some] at he
          have hi := hm s e.1.issuer l (by simp only [Reaching]; omega)
          have root := hi.root
          rw [← ca]
          have hsub : AtLeast n E ex l s e.1.subject := by rw [cs]; exact .refl root.1 root.2
          refine .edge me ?_ (by simpa using cx) hsub (cs ▸ hi)
          rw [Power.le_iff]; omega
        · simp [Reaching, height] at he
      · have h₂ : Reaching l (joinOver (List.range n) (memberTerm m s x)) := by
          simp only [Reaching] at h₀ h₁ ⊢; omega
        obtain ⟨k, _, hk⟩ := joinOver_reaching h₂
        simp only [memberTerm] at hk
        split at hk
        · simp only [Reaching, height_meet] at hk
          exact (hm s k l (by simp only [Reaching]; omega)).trans
            (hm k x l (by simp only [Reaching]; omega))
        · simp [Reaching, height] at hk
    · simp [Reaching, height] at h
  · rw [get_seed] at h
    split at h
    · next hin =>
      split at h
      · next c =>
        obtain ⟨rfl, hx⟩ := c
        exact .refl hin.1 (by simpa using hx)
      · simp [Reaching, height] at h
    · simp [Reaching, height] at h

/-- _The threshold reading of `level`._ -/
theorem level_iff_atLeast (hE : EdgesWithin n E) {s x : Nat} :
    Reaching l ((level n E ex).get s x) ↔ AtLeast n E ex l s x :=
  ⟨atLeast_of_level, level_of_atLeast hE⟩

end

end Keyline
