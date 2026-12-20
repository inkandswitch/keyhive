import Keyline.Value

/-!
# Iteration to a fixed point

Every fixed point in the value form is `iterate f fuel x`: apply `f` until a
round changes nothing. Two facts carry every later proof:

- _Invariants hold throughout._ A property of `x` that `f` preserves holds of
  the result. With `P y := y ≤ p` for a prefixed point `p` of a monotone `f`,
  this makes the result the least fixed point above `x`.
- _The fuel suffices._ If every round that changes something raises a measure
  bounded by `B`, then `B - μ x + 1` rounds reach a fixed point.
-/

namespace Keyline

variable {α : Type} [BEq α] (f : α → α)

/-- A property `f` preserves holds of the result. Used for every invariant
of a pass (no escalation, staying below a prefixed point, staying a table
of the right shape). -/
theorem iterate_invariant (P : α → Prop) (step : ∀ y, P y → P (f y)) :
    ∀ fuel x, P x → P (iterate f fuel x)
  | 0, _, hx => hx
  | fuel + 1, x, hx => by
    simp only [iterate]
    split
    · exact hx
    · exact iterate_invariant P step fuel (f x) (step x hx)

/-- Enough fuel reaches a fixed point: when every round that changes something
raises `μ`, bounded by `B`, then `B - μ x + 1` rounds end where `f` changes
nothing. This is what makes each `iterate` in the value form well-defined. -/
theorem iterate_fixed [LawfulBEq α] (P : α → Prop) (μ : α → Nat) (B : Nat)
    (step : ∀ y, P y → P (f y)) (bounded : ∀ y, P y → μ y ≤ B)
    (rises : ∀ y, P y → f y ≠ y → μ y < μ (f y)) :
    ∀ fuel x, P x → B - μ x < fuel → f (iterate f fuel x) = iterate f fuel x
  | 0, _, _, h => absurd h (Nat.not_lt_zero _)
  | fuel + 1, x, hx, h => by
    simp only [iterate]
    split
    · next same => exact beq_iff_eq.mp same
    · next moved =>
      have hne : f x ≠ x := fun e => moved (beq_iff_eq.mpr e)
      have := rises x hx hne
      have := bounded (f x) (step x hx)
      exact iterate_fixed P μ B step bounded rises fuel (f x) (step x hx) (by omega)

end Keyline
