import Keyline.Certificate

/-!
# The value form

The program in `design/keyline/implementation.md` § Evaluation, executable.
Levels are carried as values; caps are a second least fixed point, rising
from `Relay`.

One generic pass, `level`, is rules 1–3 of `level(s, x, h, l)` for one
exclusion set, over a list of usable edges each weighted by its cap. A table
entry for `(s, x)` exists exactly when `route(s, x, h)` holds, and its value
is the maximum `l` with `level(s, x, h, l)`. Stratum 1 is the same pass with
nothing excluded, every delegation usable and every cap its `power`.

Each pass is Jacobi iteration over a table materialized every round, so that
a round reads the last one instead of recomputing it. Iteration stops at the
first round that changes nothing; the fuel is an upper bound it never needs.
-/

namespace Keyline

/-- Levels over `0 … n - 1`, row-major: `cells[s * n + x]` is `x`'s level
over the subject `s`, keyed `(subject, node)` as in the Rust. -/
structure Table where
  n : Nat
  cells : Array (Option Power)
deriving DecidableEq, Repr

namespace Table

def get (t : Table) (s x : Node) : Option Power :=
  if s < t.n ∧ x < t.n then (t.cells[s * t.n + x]?).join else none

def tabulate (n : Nat) (f : Node → Node → Option Power) : Table :=
  ⟨n, Array.ofFn (n := n * n) fun i => f (i.val / n) (i.val % n)⟩

/-- Every present entry, in `(s, x)` order. -/
def entries (t : Table) : List (Node × Node × Power) :=
  (List.range t.n).flatMap fun s =>
    (List.range t.n).filterMap fun x => (t.get s x).map fun l => (s, x, l)

end Table

/-- Iterate `f` from `x` until a round changes nothing, at most `fuel` times. -/
def iterate {α : Type} [BEq α] (f : α → α) : Nat → α → α
  | 0, x => x
  | fuel + 1, x =>
    let y := f x
    if y == x then x else iterate f fuel y

/-- The join of `v b` over every `b ∈ L`: no standing when `L` is empty. -/
def joinOver {β : Type} (L : List β) (v : β → Option Power) : Option Power :=
  L.foldl (fun acc b => join acc (v b)) none

/-- An edge usable in a pass, with the cap it conveys at most. -/
abbrev Edge := Delegation × Power

/-- Rule 1: every node grounds itself at Admin, unless excluded. -/
def seed (n : Nat) (excluded : Node → Bool) : Table :=
  Table.tabulate n fun s x => if s = x ∧ !excluded s then some .admin else none

/-- One round of rules 2 and 3 over the last table. -/
def round (n : Nat) (edges : List Edge) (excluded : Node → Bool) (m : Table) : Table :=
  Table.tabulate n fun s x =>
    -- rule 2: an edge about `s` conveys the issuer's level, clamped by its cap
    let viaEdge := joinOver edges fun (d, cap) =>
      if d.subject = s ∧ d.audience = x ∧ !excluded d.audience then
        meet (m.get s d.issuer) (some cap)
      else none
    -- rule 3: whatever a node with standing over `s` reaches, composed
    let viaMember := joinOver (List.range n) fun k =>
      if k ≠ s then meet (m.get s k) (m.get k x) else none
    join (m.get s x) (join viaEdge viaMember)

/-- `level(·, ·, h, ·)` for the exclusion set `excluded`. Each of the `n * n`
cells rises at most four times, so `4 * n * n + 1` rounds always suffice. -/
def level (n : Nat) (edges : List Edge) (excluded : Node → Bool) : Table :=
  iterate (round n edges excluded) (4 * n * n + 1) (seed n excluded)

/-- What the value form derives from a set. -/
structure Evaluation where
  live : List Delegation
  /-- Each live delegation with its cap. -/
  caps : List (Delegation × Power)
  levels : Table
deriving Repr

namespace Evaluation

def isLive (e : Evaluation) (h : Delegation) : Bool := e.live.contains h

/-- `effective_power(s, a)`; `Admin` when `a = s`, whether or not the set
mentions `s`. -/
def power (e : Evaluation) (s a : Node) : Option Power :=
  if s = a then some .admin else e.levels.get s a

/-- `conveyed_power(h)`: `cap(h)` when `h` is live. -/
def conveyed (e : Evaluation) (h : Delegation) : Option Power := e.caps.lookup h

/-- `members(s)`: every `x ≠ s` that `s` reaches through live edges. -/
def members (e : Evaluation) (s : Node) : List (Node × Power) :=
  (List.range e.levels.n).filterMap fun x =>
    if x = s then none else (e.levels.get s x).map (x, ·)

end Evaluation

/-- Stratum 1: `reaches`, blind to revocations. -/
def reaches (S : CertSet) : Table :=
  level S.bound (S.delegations.map fun d => (d, d.power)) fun _ => false

/-- `admin_reach(k, x)` over the positive graph `pos`: `k` ever held Admin over
`x`, and `k` itself. -/
def adminReach (pos : Table) (k x : Node) : Bool := x = k || pos.get x k == some .admin

/-- `exempt(h, k, x)`: `x` is the subject of `h`, an Admin delegation, and `k`
is neither of its parties. A third party's revocation of an Admin delegation
never excludes the delegation's own subject, so the admins of one node cannot
revoke each other's Admin over it. -/
def exempt (h : Delegation) (k x : Node) : Bool :=
  h.power == .admin && k != h.issuer && k != h.audience && x == h.subject

/-- `covered(h, x)`: some revocation of `h` was signed by a key with `x` in its
admin reach, and `x` is not exempt from it. -/
def covered (revocations : List Revocation) (pos : Table) (h : Delegation) (x : Node) : Bool :=
  revocations.any fun r => r.revoke == h && adminReach pos r.issuer x && !exempt h r.issuer x

/-- What stratum 2 reads besides the live set: the universe, the revocations,
and the positive graph. -/
structure Ground where
  n : Nat
  revocations : List Revocation
  pos : Table

/-- Stratum 1, computed once for a set. -/
def CertSet.ground (S : CertSet) : Ground := ⟨S.bound, S.revocations, reaches S⟩

namespace Ground

variable (g : Ground)

/-- `h`'s audience revoked it: total, whatever the audience's reach. -/
def revokedByAudience (h : Delegation) : Bool :=
  g.revocations.any fun r => r.revoke == h && r.issuer == h.audience

/-- The issuer's level over the subject in `h`'s own context: over `edges`,
avoiding everything `h`'s revocations cover. -/
def grounded (edges : List Edge) (h : Delegation) : Option Power :=
  (level g.n edges (covered g.revocations g.pos h)).get h.subject h.issuer

/-- One round of existence: `live(h)` iff `route(subject, issuer, h)` over the
live edges at full power, and the audience did not revoke `h`. -/
def liveStep (dels live : List Delegation) : List Delegation :=
  dels.filter fun h =>
    live.contains h ||
      (!g.revokedByAudience h && (g.grounded (live.map fun d => (d, d.power)) h).isSome)

/-- The live set: least fixed point from nothing. Each round adds a delegation
or stops, so `|dels| + 1` rounds suffice. -/
def live (dels : List Delegation) : List Delegation :=
  iterate (g.liveStep dels) (dels.length + 1) []

end Ground

/-- The live edges, each clamped by its cap. -/
def clamped (live : List Delegation) (caps : List (Delegation × Power)) : List Edge :=
  (caps.filter fun (d, _) => live.contains d).map fun (d, c) => (d, min c d.power)

namespace Ground

variable (g : Ground)

/-- One round of caps: a live delegation's cap rises to its power clamped by
the issuer's level in its own context, over the clamped live edges. -/
def capStep (live : List Delegation) (caps : List (Delegation × Power)) :
    List (Delegation × Power) :=
  caps.map fun (h, c) =>
    (h, if live.contains h then
          match g.grounded (clamped live caps) h with
          | some l => max c (min h.power l)
          | none => c
        else c)

/-- Caps: least fixed point from `Relay`. Each rises at most three steps, so
`3 |dels| + 1` rounds suffice. -/
def caps (dels live : List Delegation) : List (Delegation × Power) :=
  iterate (g.capStep live) (3 * dels.length + 1) (dels.map fun d => (d, .relay))

end Ground

/-- Both strata. -/
def evaluate (S : CertSet) : Evaluation :=
  let g := S.ground
  let dels := S.delegations.eraseDups
  let live := g.live dels
  let caps := g.caps dels live
  { live
    caps := caps.filter fun (d, _) => live.contains d
    levels := level g.n (clamped live caps) fun _ => false }

end Keyline
