import Keyline.Proof.Level

/-!
# `evaluate` is well-defined

The live pass and the cap pass each reach a fixed point within their fuel:

- the live set only grows, and is always a filter of the delegations, so it
  stops within `|dels|` rounds;
- each cap only rises, and is at most `Admin`, so the caps stop within
  `3 |dels|` rounds.
-/

namespace Keyline

/-! ## Filters -/

/-- A filter by a weaker predicate is no longer. -/
theorem length_filter_le_of_imp {β : Type} {p q : β → Bool} :
    ∀ {L : List β}, (∀ b ∈ L, q b = true → p b = true) →
      (L.filter q).length ≤ (L.filter p).length
  | [], _ => Nat.le_refl _
  | b :: L, h => by
    have ih := length_filter_le_of_imp (L := L) fun b m => h b (List.mem_cons_of_mem _ m)
    have hb := h b List.mem_cons_self
    simp only [List.filter_cons]
    cases hq : q b <;> cases hp : p b <;> simp_all <;> omega

/-- A filter by a weaker predicate that keeps more is strictly longer: the
measure for the live pass. -/
theorem length_filter_lt_of_imp {β : Type} {p q : β → Bool} :
    ∀ {L : List β}, (∀ b ∈ L, q b = true → p b = true) → L.filter q ≠ L.filter p →
      (L.filter q).length < (L.filter p).length
  | [], _, ne => absurd rfl ne
  | b :: L, h, ne => by
    have tail : ∀ b ∈ L, q b = true → p b = true := fun b m => h b (List.mem_cons_of_mem _ m)
    have hb := h b List.mem_cons_self
    simp only [List.filter_cons] at ne ⊢
    cases hq : q b <;> cases hp : p b
    · simp only [hq, hp, Bool.false_eq_true, ↓reduceIte] at ne ⊢
      exact length_filter_lt_of_imp tail ne
    · simp only [Bool.false_eq_true, ↓reduceIte, List.length_cons]
      have := length_filter_le_of_imp tail
      omega
    · exact absurd (hb hq) (by simp [hp])
    · simp only [hq, hp, ↓reduceIte, List.length_cons] at ne ⊢
      exact Nat.succ_lt_succ (length_filter_lt_of_imp tail fun e => ne (by rw [e]))

namespace Ground

variable (g : Ground) (dels : List Delegation)

/-- The live pass reaches a fixed point within its fuel. -/
theorem live_fixed : g.liveStep dels (g.live dels) = g.live dels := by
  apply iterate_fixed (g.liveStep dels) (fun L => ∃ q, L = dels.filter q)
    List.length dels.length
  · rintro _ ⟨_, rfl⟩; exact ⟨_, rfl⟩
  · rintro _ ⟨_, rfl⟩; exact List.length_filter_le _ _
  · rintro _ ⟨q, rfl⟩ moved
    apply length_filter_lt_of_imp _ (Ne.symm moved)
    intro h mh hq
    simp only [Bool.or_eq_true]
    exact .inl (List.contains_iff_mem.mpr (List.mem_filter.mpr ⟨mh, hq⟩))
  · exact ⟨fun _ => false, by simp⟩
  · simp

/-- The live set is drawn from the delegations. -/
theorem live_subset {h : Delegation} (m : h ∈ g.live dels) : h ∈ dels := by
  have := g.live_fixed dels
  rw [← this] at m
  exact (List.mem_filter.mp m).1

/-! ## Caps -/

variable (live : List Delegation)

/-- One cap after a round: what `capStep` does to a single entry. -/
def capRaise (caps : List (Delegation × Power)) (e : Delegation × Power) : Delegation × Power :=
  (e.1, if live.contains e.1 then
          match g.grounded (clamped live caps) e.1 with
          | some l => max e.2 (min e.1.power l)
          | none => e.2
        else e.2)

/-- A round of caps is `capRaise` on every entry, so lemmas about one entry
apply to the whole list. -/
theorem capStep_eq (caps : List (Delegation × Power)) :
    g.capStep live caps = caps.map (g.capRaise live caps) := rfl

/-- A round never lowers a cap, nor moves it to another delegation. -/
theorem capRaise_rises (caps : List (Delegation × Power)) (e : Delegation × Power) :
    (g.capRaise live caps e).1 = e.1 ∧ e.2 ≤ (g.capRaise live caps e).2 := by
  refine ⟨rfl, ?_⟩
  simp only [capRaise]
  split
  · split
    · rw [Power.le_iff, Power.rank_max]; omega
    · exact Nat.le_refl _
  · exact Nat.le_refl _

/-- The caps pass reaches a fixed point within its fuel. -/
theorem caps_fixed : g.capStep live (g.caps dels live) = g.caps dels live := by
  apply iterate_fixed (g.capStep live) (fun cs => cs.length = dels.length)
    (fun cs => (cs.map fun e => e.2.rank).sum) (3 * dels.length)
  · intro cs h; rw [capStep_eq, List.length_map, h]
  · intro cs h
    rw [← h, Nat.mul_comm, ← List.length_map (f := fun e : Delegation × Power => e.2.rank)]
    rw [Nat.mul_comm]
    have := sum_map_le_mul (L := cs) (f := fun e => e.2.rank) (c := 3) fun e _ => Power.rank_le e.2
    simpa using this
  · intro cs _ moved
    rw [capStep_eq, List.map_map]
    apply sum_map_lt
    · intro e _
      exact (g.capRaise_rises live cs e).2
    · apply Classical.byContradiction
      intro none_rise
      apply moved
      rw [capStep_eq]
      conv => rhs; rw [← List.map_id cs]
      apply List.map_congr_left
      intro e me
      obtain ⟨k, le⟩ := g.capRaise_rises live cs e
      have : ¬ e.2.rank < (g.capRaise live cs e).2.rank := fun lt => none_rise ⟨e, me, lt⟩
      rw [Power.le_iff] at le
      have := Power.rank_injective (show (g.capRaise live cs e).2.rank = e.2.rank by omega)
      exact Prod.ext k this
  · simp
  · omega

end Ground

end Keyline
