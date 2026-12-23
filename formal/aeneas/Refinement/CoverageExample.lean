import Refinement.Coverage

/-!
# The coverage theorem's assumptions can be met

`eval.coverage.spec` assumes a well-formed input (`Represents`) and right rows
(`Holds`). If no input met them the theorem would say nothing. Here is one that
does: a document (node 0) delegates Admin over itself to Alice (node 1), then
revokes it. Alice's own row is empty, as no edge is about her: the exception in
`Holds`.
-/

open Aeneas Aeneas.Std Result Keyline Keyline.Refinement

namespace keyline_kernel.CoverageExample

/-- A vector holding the list `l`. -/
def vec {α : Type} (l : List α) (h : l.length ≤ Usize.max) : alloc.vec.Vec α :=
  { slice := .from l h }

/-- `vec l` holds `l`. -/
theorem vec_val {α : Type} (l : List α) (h : l.length ≤ Usize.max) : (vec l h).val = l := by
  show (Slice.from l h).val = l
  simp

/-- The document delegates Admin over itself to Alice. -/
def edge : eval.Edge :=
  { issuer := 0#usize, audience := 1#usize, subject := 0#usize, power := 4#u8 }

/-- Two nodes and the one edge, which is about the document. -/
def graph : eval.Graph :=
  { edges := vec [edge] (by simp; scalar_tac)
    about := vec [vec [0#usize] (by simp; scalar_tac), vec [] (by simp)] (by simp; scalar_tac) }

/-- The document revokes it. -/
def revoked : List eval.Revoked :=
  [{ edge := 0#usize, revokers := vec [0#usize] (by simp; scalar_tac) }]

/-- The document's row holds itself and Alice at Admin; Alice's is empty. -/
def rows : List (alloc.vec.Vec eval.Entry) :=
  [vec [{ node := 0#usize, level := 4#u8 }, { node := 1#usize, level := 4#u8 }]
    (by simp; scalar_tac), vec [] (by simp)]

/-- The same delegation in the model. -/
def delegation : Delegation := { issuer := 0, audience := 1, subject := 0, power := .admin }

/-- The model's certificate set. -/
def set : CertSet :=
  { delegations := [delegation], revocations := [{ issuer := 0, revoke := delegation }] }

/-- The example's graph and revocation stand for its certificate set. -/
theorem represents : Represents graph revoked set := by
  constructor
  all_goals simp [graph, revoked, set, vec_val, edge, delegation]
  · intro i e h he hh
    obtain ⟨hi, rfl⟩ := List.getElem?_eq_some_iff.mp he
    obtain rfl : i = 0 := by simpa using hi
    simp only [List.getElem?_cons_zero, Option.some.injEq] at hh
    subst hh
    constructor <;> simp [enc, Power.rank]
  · intro i h k hh _ _
    obtain ⟨hi, rfl⟩ := List.getElem?_eq_some_iff.mp hh
    obtain rfl : i = 0 := by simpa using hi
    simp

/-- The model's positive graph, off the universe. -/
theorem reaches_out {s x : Nat} (h : 2 ≤ s ∨ 2 ≤ x) : (reaches set).get s x = none :=
  level_out (n := 2) h

/-- The example's rows hold its positive graph. -/
theorem holds : Holds graph rows (reaches set) := by
  have row0 : row rows 0 = [{ node := 0#usize, level := 4#u8 }, { node := 1#usize, level := 4#u8 }] := by
    simp [rows, row, vec_val]
  have rowS : ∀ s, 1 ≤ s → row rows s = [] := by
    intro s hs
    match s with
    | 1 => simp [rows, row, vec_val]
    | s + 2 => simp [rows, row]
  refine ⟨by simp [graph, rows, vec_val], ⟨fun s e me => ?_, fun s => ?_⟩, fun s e me => ?_,
    fun s x stands h => ?_⟩
  · match s with
    | 0 => rw [row0] at me; simp at me; rcases me with rfl | rfl <;> simp [rows]
    | s + 1 => rw [rowS _ (by omega)] at me; cases me
  · match s with
    | 0 => rw [row0]; simp
    | s + 1 => rw [rowS _ (by omega)]; simp
  · match s with
    | 0 =>
      have a : (reaches set).get 0 0 = some .admin := by decide
      have b : (reaches set).get 0 1 = some .admin := by decide
      rw [row0] at me; simp at me
      rcases me with rfl | rfl <;> simp [a, b, enc, Power.rank]
    | s + 1 => rw [rowS _ (by omega)] at me; cases me
  · match s, x with
    | 0, 0 => rw [row0]; simp
    | 0, 1 => rw [row0]; simp
    | 1, 0 => rw [show (reaches set).get 1 0 = none by decide] at stands; cases stands
    | 1, 1 => simp [graph, vec_val, edge] at h
    | s + 2, x => rw [reaches_out (.inl (by omega))] at stands; cases stands
    | s, x + 2 => rw [reaches_out (.inr (by omega))] at stands; cases stands

/-- So `coverage` runs on it, and agrees with the model. -/
theorem covers (rs : Slice eval.Revoked) (hrs : rs.val = revoked)
    (rw' : Slice (alloc.vec.Vec eval.Entry)) (hrw : rw'.val = rows) :
    eval.coverage graph rs rw' ⦃ c => Covers graph set c ⦄ :=
  eval.coverage.spec graph rs rw' set (by rw [hrs]; exact represents) (by rw [hrw]; exact holds)

end keyline_kernel.CoverageExample
