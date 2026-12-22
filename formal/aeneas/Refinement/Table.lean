import Refinement.Basic

/-!
# Tables

A kernel table is a row-major `Vec u8` over `0 … n - 1`. It agrees with a
model table when every cell is the encoding of the model's.
-/

open Aeneas Aeneas.Std Result

namespace Keyline.Refinement

/-- The kernel's `v` holds the model's `t` over `0 … n - 1`. -/
def Agrees (n : Nat) (v : alloc.vec.Vec U8) (t : Table) : Prop :=
  t.n = n ∧ v.length = n * n ∧
    ∀ s x, s < n → x < n → (v.val[s * n + x]!).val = enc (t.get s x)

/-- A cell of an `n × n` table is inside it. -/
theorem cell_lt {n s x : Nat} (hs : s < n) (hx : x < n) : s * n + x < n * n := by
  have : (s + 1) * n ≤ n * n := Nat.mul_le_mul_right n hs
  rw [Nat.succ_mul] at this
  omega

/-- The model's table has no standing outside its bounds. -/
theorem get_out {t : Table} {s x : Nat} (h : ¬(s < t.n ∧ x < t.n)) : t.get s x = none := by
  simp [Table.get, h]

end Keyline.Refinement

namespace keyline_kernel

open Keyline Keyline.Refinement

/-- The kernel's `get` reads the model's cell, and does not panic outside the bounds. -/
@[step]
theorem get.spec (v : alloc.vec.Vec U8) (n s x : Usize) (t : Table) (hv : Agrees n.val v t)
    (hn : n.val * n.val ≤ Usize.max) :
    get v n s x ⦃ r => r.val = enc (t.get s.val x.val) ⦄ := by
  obtain ⟨tn, len, cells⟩ := hv
  unfold get
  split
  · rename_i hs
    split
    · rename_i hx
      have hc := cell_lt (n := n.val) (s := s.val) (x := x.val) (by scalar_tac) (by scalar_tac)
      step*
      rw [r_post, ← cells s.val x.val (by scalar_tac) (by scalar_tac)]
      simp [getElem!_pos, i1_post, i_post, len, hc]
    · rename_i hx
      simp [NONE, get_out (show ¬(s.val < t.n ∧ x.val < t.n) by scalar_tac), enc]
  · rename_i hs
    simp [NONE, get_out (show ¬(s.val < t.n ∧ x.val < t.n) by scalar_tac), enc]

end keyline_kernel
