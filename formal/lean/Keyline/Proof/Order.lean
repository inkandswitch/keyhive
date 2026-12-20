import Keyline.Power

/-!
# The order on levels

A level's `height` is its place in `none < Relay < Read < Edit < Admin`, as a
number. `meet` and `join` are `min` and `max` of heights, so facts about
levels reduce to arithmetic that `omega` decides.
-/

namespace Keyline

/-- `none` is 0, `Relay` 1, through `Admin` at 4. -/
def height : Option Power → Nat
  | none => 0
  | some p => p.rank + 1

namespace Power

/-- Ranks stop at `Admin`'s 3; bounds `height` and so every measure. -/
theorem rank_le (p : Power) : p.rank ≤ 3 := by
  cases p <;> decide

/-- Rank determines the power, so equal heights mean equal levels. -/
theorem rank_injective {a b : Power} (h : a.rank = b.rank) : a = b := by
  cases a <;> cases b <;> first | rfl | (simp [rank] at h)

/-- The order is the order of ranks, so `omega` can decide it. -/
theorem le_iff (a b : Power) : a ≤ b ↔ a.rank ≤ b.rank := Iff.rfl

/-- Attenuation of powers is `min` of ranks. -/
theorem rank_min (a b : Power) : (min a b).rank = min a.rank b.rank := by
  show (if a ≤ b then a else b).rank = _
  split <;> rename_i h <;> rw [le_iff] at h <;> omega

/-- Combination of powers is `max` of ranks. -/
theorem rank_max (a b : Power) : (max a b).rank = max a.rank b.rank := by
  show (if a ≤ b then b else a).rank = _
  split <;> rename_i h <;> rw [le_iff] at h <;> omega

end Power

/-- A standing's height, for rewriting without unfolding `height` elsewhere. -/
theorem height_some (p : Power) : height (some p) = p.rank + 1 := rfl

/-- Every level is at most 4 high: the per-cell bound of the termination measure. -/
theorem height_le (l : Option Power) : height l ≤ 4 := by
  cases l with
  | none => decide
  | some p => have := p.rank_le; simp only [height]; omega

/-- Equal heights are equal levels: turns arithmetic back into equality of tables. -/
theorem height_injective {a b : Option Power} (h : height a = height b) : a = b := by
  cases a <;> cases b <;> simp only [height] at h
  · rfl
  · omega
  · omega
  · rw [Power.rank_injective (Nat.succ.inj h)]

/-- `meet` is `min` of heights: attenuation as arithmetic. -/
theorem height_meet (a b : Option Power) : height (meet a b) = min (height a) (height b) := by
  cases a <;> cases b <;> simp only [meet, height, Power.rank_min] <;> omega

/-- `join` is `max` of heights: combination as arithmetic. -/
theorem height_join (a b : Option Power) : height (join a b) = max (height a) (height b) := by
  cases a <;> cases b <;> simp only [join, height, Power.rank_max] <;> omega

end Keyline
