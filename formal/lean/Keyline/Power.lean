/-!
# Power

`Relay < Read < Edit < Admin`, totally ordered. Attenuation along a route is
`min`; combination across routes is `max`.

A _level_ is `Option Power`: `none` is no standing at all, below `Relay`.
`meet` attenuates and `join` combines, with `none` absorbing under `meet`.
-/

namespace Keyline

inductive Power where
  | relay
  | read
  | edit
  | admin
deriving DecidableEq, Repr, Inhabited

namespace Power

/-- The lattice order. Separate from the wire tag, as in the Rust. -/
def rank : Power → Nat
  | relay => 0
  | read => 1
  | edit => 2
  | admin => 3

instance : LE Power := ⟨fun a b => a.rank ≤ b.rank⟩
instance : LT Power := ⟨fun a b => a.rank < b.rank⟩

instance (a b : Power) : Decidable (a ≤ b) := inferInstanceAs (Decidable (a.rank ≤ b.rank))
instance (a b : Power) : Decidable (a < b) := inferInstanceAs (Decidable (a.rank < b.rank))

instance : Min Power := ⟨fun a b => if a ≤ b then a else b⟩
instance : Max Power := ⟨fun a b => if a ≤ b then b else a⟩

/-- Every level, bottom to top. -/
def all : List Power := [relay, read, edit, admin]

/-- The wire tag: an ASCII letter, `L` for reLay. -/
def tag : Power → Char
  | relay => 'L'
  | read => 'R'
  | edit => 'E'
  | admin => 'A'

def ofTag? : Char → Option Power
  | 'L' => some relay
  | 'R' => some read
  | 'E' => some edit
  | 'A' => some admin
  | _ => none

end Power

/-- Attenuation of levels: `min`, with no standing absorbing. -/
def meet : Option Power → Option Power → Option Power
  | some a, some b => some (min a b)
  | _, _ => none

/-- Combination of levels: `max`, with no standing as the unit. -/
def join : Option Power → Option Power → Option Power
  | some a, some b => some (max a b)
  | some a, none => some a
  | none, b => b

end Keyline
