import Kernel.KeylineKernel
import Keyline.Value

/-!
# Levels as the kernel stores them

The kernel keeps a level as a `u8`: 0 for no standing, and a power's rank
plus one. On that encoding the model's `meet` and `join` are `min` and `max`.
-/

open Aeneas Aeneas.Std Result

namespace Keyline.Refinement

/-- A level as the kernel stores it. -/
def enc : Option Power → Nat
  | none => 0
  | some p => p.rank + 1

theorem rank_min (a b : Power) : (min a b).rank = min a.rank b.rank := by
  show (if a ≤ b then a else b).rank = _
  by_cases h : a.rank ≤ b.rank
  · simp only [show a ≤ b from h, ↓reduceIte]; omega
  · simp only [show ¬a ≤ b from h, ↓reduceIte]; omega

theorem enc_meet (a b : Option Power) : enc (meet a b) = min (enc a) (enc b) := by
  cases a <;> cases b <;> simp [meet, enc, rank_min]

theorem rank_max (a b : Power) : (max a b).rank = max a.rank b.rank := by
  show (if a ≤ b then b else a).rank = _
  by_cases h : a.rank ≤ b.rank
  · simp only [show a ≤ b from h, ↓reduceIte]; omega
  · simp only [show ¬a ≤ b from h, ↓reduceIte]; omega

theorem enc_join (a b : Option Power) : enc (join a b) = max (enc a) (enc b) := by
  cases a <;> cases b <;> simp [join, enc, rank_max]

theorem enc_le (a : Option Power) : enc a ≤ 4 := by
  cases a with
  | none => simp [enc]
  | some p => cases p <;> simp [enc, Power.rank]

theorem enc_injective {a b : Option Power} (h : enc a = enc b) : a = b := by
  cases a <;> cases b <;> simp_all [enc]
  rename_i p q
  cases p <;> cases q <;> simp_all [Power.rank]

end Keyline.Refinement

namespace keyline_kernel

open Aeneas Aeneas.Std Result

@[step]
theorem meet.spec (a b : U8) : meet a b ⦃ r => r.val = min a.val b.val ⦄ := by
  unfold meet
  split <;> simp <;> scalar_tac

@[step]
theorem join.spec (a b : U8) : join a b ⦃ r => r.val = max a.val b.val ⦄ := by
  unfold join
  split <;> simp <;> scalar_tac

end keyline_kernel
