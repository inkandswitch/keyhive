import Refinement.Rules
import Keyline.Proof.Universe

/-!
# One round

The kernel's `round` builds the next table cell by cell, as the model's
`round` tabulates it.
-/

open Aeneas Aeneas.Std Result

namespace Keyline.Refinement

/-- A cell of the model's `round`, in the kernel's terms. -/
theorem round_get {n : Nat} {E : List Edge} {ex : Node → Bool} {t : Table} {s x : Nat}
    (hs : s < n) (hx : x < n) :
    (round n E ex t).get s x =
      join (t.get s x) (join (joinOver E (edgeAt t ex s x))
        (joinOver (List.range n) (memberAt t s x))) := by
  unfold round
  rw [Table.get_tabulate_in hs hx]
  rfl

/-- A round keeps the size of the table. -/
theorem round_n {n : Nat} {E : List Edge} {ex : Node → Bool} {t : Table} :
    (round n E ex t).n = n := rfl

/-- The row of cell `s * n + x` is `s`. -/
theorem cell_div {n s x : Nat} (hx : x < n) : (s * n + x) / n = s := by
  have hn : 0 < n := by omega
  rw [Nat.add_comm, Nat.add_mul_div_right _ _ hn, Nat.div_eq_of_lt hx, Nat.zero_add]

/-- The column of cell `s * n + x` is `x`. -/
theorem cell_mod {n s x : Nat} (hx : x < n) : (s * n + x) % n = x := by
  rw [Nat.add_comm, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hx]

end Keyline.Refinement

namespace keyline_kernel

open Keyline Keyline.Refinement

/-- `round`'s loop: if the cells written so far are the model's, the finished table is. -/
theorem round_loop.spec (m : alloc.vec.Vec U8) (n : Usize) (edges : alloc.vec.Vec Edge)
    (ex : alloc.vec.Vec Bool) (mt : Table)
    (hv : Agrees n.val m mt) (hn : n.val * n.val ≤ Usize.max)
    (he : ∀ e ∈ edges.val, e.audience.val < ex.length ∧ 1 ≤ e.cap.val ∧ e.cap.val ≤ 4)
    (t : alloc.vec.Vec U8) (i : Usize) (hi : i.val ≤ n.val * n.val) (ht : t.length = i.val)
    (hcells : ∀ j, j < i.val → (t.val[j]!).val =
      enc ((Keyline.round n.val (edges.val.map toModel) (exclusion ex) mt).get (j / n.val) (j % n.val))) :
    round_loop m n edges ex t i ⦃ r =>
      Agrees n.val r (Keyline.round n.val (edges.val.map toModel) (exclusion ex) mt) ⦄ := by
  unfold round_loop
  apply loop.spec_decr_nat (fun p => n.val * n.val - p.2.val)
    (fun p => p.2.val ≤ n.val * n.val ∧ p.1.length = p.2.val ∧ ∀ j, j < p.2.val →
      (p.1.val[j]!).val =
        enc ((Keyline.round n.val (edges.val.map toModel) (exclusion ex) mt).get (j / n.val) (j % n.val)))
  · rintro ⟨t, i⟩ ⟨hi, ht, hcells⟩
    unfold round_loop.body
    simp only at hi ht hcells ⊢
    step as ⟨nn, hnn⟩
    split
    · rename_i hlt
      have hn0 : 0 < n.val := by
        rcases Nat.eq_zero_or_pos n.val with h | h
        · simp [h] at hnn; scalar_tac
        · exact h
      step as ⟨s, hs⟩
      step as ⟨x, hx⟩
      have hsn : s.val < n.val := by rw [hs]; exact Nat.div_lt_of_lt_mul (by scalar_tac)
      have hxn : x.val < n.val := by rw [hx]; exact Nat.mod_lt _ hn0
      step with via_edge.spec m n edges ex s x mt hv hn he as ⟨a, ha⟩
      step with via_member.spec m n s x mt hv hn as ⟨b, hb⟩
      step as ⟨rules, hr⟩
      step with get.spec m n s x mt hv hn as ⟨g, hg⟩
      step as ⟨c, hc⟩
      step as ⟨t1, ht1⟩
      step as ⟨i6, hi6⟩
      have hlen : t1.val.length = t.val.length + 1 := by rw [ht1]; simp
      refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
      · show t1.val.length = i6.val
        rw [hlen, hi6]; exact congrArg (· + 1) ht
      · intro (j : Nat) hj
        have htl : t.val.length = i.val := ht
        rcases Nat.lt_or_ge j i.val with hj' | hj'
        · rw [ht1, getElem!_pos (t.val ++ [c]) j (by simp; omega),
            List.getElem_append_left (by omega), ← getElem!_pos t.val j (by omega)]
          exact hcells j hj'
        · have h1 : j < i.val + 1 := by rw [← hi6]; exact hj
          have hji : j = i.val := Nat.le_antisymm (Nat.lt_succ_iff.mp h1) hj'
          subst hji
          rw [ht1, getElem!_pos (t.val ++ [c]) i.val (by simp; omega),
            List.getElem_append_right (by omega)]
          simp only [htl, Nat.sub_self, List.getElem_cons_zero]
          rw [← hs, ← hx, round_get hsn hxn, enc_join, enc_join, ← hg, ← ha, ← hb, hc, hr]
    · rename_i hdone
      have hin : i.val = n.val * n.val := by scalar_tac
      rw [WP.spec_ok]
      refine ⟨round_n, by rw [ht, hin], fun s x hs hx => ?_⟩
      rw [hcells (s * n.val + x) (by rw [hin]; exact cell_lt hs hx), cell_div hx, cell_mod hx]
  · exact ⟨hi, ht, hcells⟩

end keyline_kernel
