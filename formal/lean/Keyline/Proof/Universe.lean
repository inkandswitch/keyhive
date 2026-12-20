import Keyline.Proof.Level

/-!
# Universe independence

`level n` computes over nodes `0 … n - 1`. Widening the universe past every
node the edges mention changes nothing about the nodes already there, and
adds only nodes standing over themselves. So answers never depend on how
large the universe was chosen, and two sets of different sizes can be
compared in the larger one.
-/

namespace Keyline

/-- Every node an edge mentions is below `m`. -/
def EdgesWithin (m : Nat) (E : List Edge) : Prop :=
  ∀ e ∈ E, e.1.issuer < m ∧ e.1.audience < m ∧ e.1.subject < m

/-- A tabulation reads as its function inside the universe. -/
theorem Table.get_tabulate_in {n : Nat} {g : Node → Node → Option Power} {s x : Nat}
    (hs : s < n) (hx : x < n) : (tabulate n g).get s x = g s x := by
  rw [get_tabulate]; simp [hs, hx]

/-- A tabulation has no standing outside its universe. -/
theorem Table.get_tabulate_out {n : Nat} {g : Node → Node → Option Power} {s x : Nat}
    (h : n ≤ s ∨ n ≤ x) : (tabulate n g).get s x = none := by
  rw [get_tabulate]
  have : ¬(s < n ∧ x < n) := by omega
  simp [this]

/-- The seed holds nothing off the diagonal. -/
theorem seed_off_diagonal {n : Nat} {ex : Node → Bool} {s x : Nat} (h : s ≠ x) :
    (seed n ex).get s x = none := by
  rw [get_seed]; simp [h]

/-- `level n` is a tabulation over `n` nodes. -/
theorem level_tabulated (n : Nat) (E : List Edge) (ex : Node → Bool) :
    ∃ g, level n E ex = Table.tabulate n g :=
  iterate_invariant (round n E ex) (fun t => ∃ g, t = Table.tabulate n g)
    (fun _ _ => ⟨_, rfl⟩) _ _ ⟨_, rfl⟩

/-- `level n` has no standing outside its universe. -/
theorem level_out {n : Nat} {E : List Edge} {ex : Node → Bool} {s x : Nat}
    (h : n ≤ s ∨ n ≤ x) : (level n E ex).get s x = none := by
  obtain ⟨g, e⟩ := level_tabulated n E ex
  rw [e]; exact Table.get_tabulate_out h

/-- The small universe's levels inside it, the seed elsewhere: what the large
universe's levels are claimed to be. -/
def widened (m n : Nat) (E : List Edge) (ex : Node → Bool) : Table :=
  Table.tabulate n fun s x => if s < m ∧ x < m then (level m E ex).get s x else (seed n ex).get s x

/-- `widened` is the small universe's levels inside it. -/
theorem widened_in {m n : Nat} {E : List Edge} {ex : Node → Bool} (hmn : m ≤ n) {s x : Nat}
    (hs : s < m) (hx : x < m) : (widened m n E ex).get s x = (level m E ex).get s x := by
  simp only [widened]
  rw [Table.get_tabulate_in (by omega) (by omega)]
  simp [hs, hx]

/-- `widened` is the seed outside the small universe. -/
theorem widened_seed {m n : Nat} {E : List Edge} {ex : Node → Bool} {s x : Nat}
    (hm : ¬(s < m ∧ x < m)) : (widened m n E ex).get s x = (seed n ex).get s x := by
  by_cases h : s < n ∧ x < n
  · simp only [widened]
    rw [Table.get_tabulate_in h.1 h.2]
    simp only [hm, ↓reduceIte]
  · simp only [widened]
    rw [Table.get_tabulate_out (by omega), get_seed]
    simp [h]

/-- `widened` holds nothing off the diagonal outside the small universe. -/
theorem widened_off {m n : Nat} {E : List Edge} {ex : Node → Bool} {s x : Nat} (ne : s ≠ x)
    (out : m ≤ s ∨ m ≤ x) : (widened m n E ex).get s x = none := by
  rw [widened_seed (by omega)]
  exact seed_off_diagonal ne

section
variable {m n : Nat} {E : List Edge} {ex : Node → Bool} (hmn : m ≤ n) (hE : EdgesWithin m E)
include hmn hE

/-- The small universe's levels are at most the large one's. -/
theorem level_widen_ge {s x : Nat} (hs : s < m) (hx : x < m) :
    height ((level m E ex).get s x) ≤ height ((level n E ex).get s x) := by
  let p := Table.tabulate m fun s x => (level n E ex).get s x
  have hp : ∀ {s x : Nat}, s < m → x < m → p.get s x = (level n E ex).get s x :=
    fun hs hx => Table.get_tabulate_in hs hx
  have below := level_least m E ex (p := p)
    (by
      intro i j
      by_cases h : i < m ∧ j < m
      · obtain ⟨hi, hj⟩ := h
        rw [hp hi hj]
        have := seed_below_level n E ex i j
        rw [get_seed] at this ⊢
        simp only [hi, hj, show i < n by omega, show j < n by omega, and_self, ↓reduceIte]
          at this ⊢
        exact this
      · rw [get_seed]; simp only [h, ↓reduceIte, height]; exact Nat.zero_le _)
    (by
      intro s x
      by_cases h : s < m ∧ x < m
      · obtain ⟨hs, hx⟩ := h
        have fixed := congrArg (fun t => height (t.get s x)) (level_fixed n E ex)
        rw [get_round] at fixed
        simp only [show s < n by omega, show x < n by omega, and_self, ↓reduceIte] at fixed
        rw [get_round]
        simp only [hs, hx, and_self, ↓reduceIte]
        rw [hp hs hx]
        refine Nat.le_trans ?_ (Nat.le_of_eq fixed)
        simp only [height_join]
        have edge : height (joinOver E (edgeTerm ex p s x)) ≤
            height (joinOver E (edgeTerm ex (level n E ex) s x)) :=
          joinOver_le _ fun e me => by
            refine Nat.le_trans ?_ (le_joinOver _ me)
            simp only [edgeTerm]
            split
            · rw [hp hs (hE e me).1]; exact Nat.le_refl _
            · exact Nat.zero_le _
        have member : height (joinOver (List.range m) (memberTerm p s x)) ≤
            height (joinOver (List.range n) (memberTerm (level n E ex) s x)) :=
          joinOver_le _ fun k mk => by
            have hk := List.mem_range.mp mk
            refine Nat.le_trans ?_ (le_joinOver _ (List.mem_range.mpr (by omega : k < n)))
            simp only [memberTerm]
            split
            · rw [hp hs hk, hp hk hx]; exact Nat.le_refl _
            · exact Nat.le_refl _
        omega
      · rw [get_round]; simp only [h, ↓reduceIte, height]; exact Nat.zero_le _)
  have := below s x
  rwa [hp hs hx] at this

/-- The large universe's levels are at most `widened`: the small one's inside
it, and the seed elsewhere. -/
theorem level_widen_le : Below (level n E ex) (widened m n E ex) := by
  apply level_least n E ex
  · intro i j
    by_cases hm : i < m ∧ j < m
    · obtain ⟨hi, hj⟩ := hm
      rw [widened_in hmn hi hj]
      have := seed_below_level m E ex i j
      rw [get_seed] at this ⊢
      simp only [hi, hj, show i < n by omega, show j < n by omega, and_self, ↓reduceIte]
        at this ⊢
      exact this
    · rw [widened_seed hm]; exact Nat.le_refl _
  · intro i j
    by_cases hn : i < n ∧ j < n
    · obtain ⟨hi, hj⟩ := hn
      rw [get_round]
      simp only [hi, hj, and_self, ↓reduceIte, height_join]
      by_cases hm : i < m ∧ j < m
      · obtain ⟨hi', hj'⟩ := hm
        have fixed := congrArg (fun t => height (t.get i j)) (level_fixed m E ex)
        rw [get_round] at fixed
        simp only [hi', hj', and_self, ↓reduceIte, height_join] at fixed
        rw [widened_in hmn hi' hj']
        have edge : height (joinOver E (edgeTerm ex (widened m n E ex) i j)) ≤
            height (joinOver E (edgeTerm ex (level m E ex) i j)) :=
          joinOver_le _ fun e me => by
            refine Nat.le_trans ?_ (le_joinOver _ me)
            simp only [edgeTerm]
            split
            · rw [widened_in hmn hi' (hE e me).1]; exact Nat.le_refl _
            · exact Nat.zero_le _
        have member : height (joinOver (List.range n) (memberTerm (widened m n E ex) i j)) ≤
            height (joinOver (List.range m) (memberTerm (level m E ex) i j)) :=
          joinOver_le _ fun k _ => by
            simp only [memberTerm]
            split
            · next ne =>
              by_cases hk : k < m
              · refine Nat.le_trans ?_ (le_joinOver _ (List.mem_range.mpr hk))
                simp only [memberTerm, ne, ↓reduceIte, ne_eq, not_false_eq_true]
                rw [widened_in hmn hi' hk, widened_in hmn hk hj']
                exact Nat.le_refl _
              · rw [widened_off (Ne.symm ne) (.inr (by omega))]
                exact Nat.zero_le _
            · exact Nat.zero_le _
        omega
      · have edge : height (joinOver E (edgeTerm ex (widened m n E ex) i j)) = 0 :=
          Nat.le_zero.mp <| joinOver_le _ fun e me => by
            simp only [edgeTerm]
            split
            · next c =>
              obtain ⟨rfl, rfl, _⟩ := c
              exact absurd ⟨(hE e me).2.2, (hE e me).2.1⟩ hm
            · exact Nat.le_refl _
        have member : height (joinOver (List.range n) (memberTerm (widened m n E ex) i j)) = 0 :=
          Nat.le_zero.mp <| joinOver_le _ fun k _ => by
            simp only [memberTerm]
            split
            · next ne =>
              by_cases hi' : i < m
              · by_cases hk : k < m
                · rw [widened_off (show k ≠ j by omega) (.inr (by omega)), height_meet]
                  simp [height]
                · rw [widened_off (Ne.symm ne) (.inr (by omega))]; exact Nat.zero_le _
              · rw [widened_off (Ne.symm ne) (.inl (by omega))]; exact Nat.zero_le _
            · exact Nat.le_refl _
        omega
    · rw [get_round]; simp only [hn, ↓reduceIte, height]; exact Nat.zero_le _

/-- _Widening changes nothing inside._ Past every node the edges mention,
a larger universe computes the same levels among the nodes already there. -/
theorem level_widen {s x : Nat} (hs : s < m) (hx : x < m) :
    (level n E ex).get s x = (level m E ex).get s x := by
  apply height_injective
  have le := level_widen_le (ex := ex) hmn hE s x
  rw [widened_in hmn hs hx] at le
  exact Nat.le_antisymm le (level_widen_ge (ex := ex) hmn hE hs hx)

/-- _Widening adds nothing outside._ A node past the edges stands only over
itself. -/
theorem level_widen_off {s x : Nat} (ne : s ≠ x) (out : m ≤ s ∨ m ≤ x) :
    (level n E ex).get s x = none := by
  have le := level_widen_le (ex := ex) hmn hE s x
  rw [widened_off ne out] at le
  exact height_injective (Nat.le_zero.mp le)

end

end Keyline
