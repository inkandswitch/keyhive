import Refinement.CoverageExample
import Refinement.Evaluate

/-!
# The end-to-end theorems' assumptions can be met

`stratum1.spec` and `query.spec` assume a well-formed graph (`GraphWf`), a size and
room for the queues (`Stands`). The graph of `CoverageExample`, a document that
delegates Admin to Alice and then revokes it, meets them, and `query_applies`
reads the answer off: Alice holds nothing.
-/

open Aeneas Aeneas.Std Result Keyline Keyline.Refinement

namespace keyline_kernel.CoverageExample

/-- The document's list of edges holds its one edge. -/
theorem about_zero : row graph.about.val 0 = [0#usize] := by simp [graph, row, vec_val]

/-- No edge is about any other node. -/
theorem about_succ (s : Nat) : row graph.about.val (s + 1) = [] := by
  match s with
  | 0 => simp [graph, row, vec_val]
  | s + 1 => simp [graph, row, vec_val]

/-- The example's graph is one that `State` could keep. -/
theorem graph_wf : GraphWf graph := by
  refine ⟨?_, fun s h => ?_, fun s => ?_, fun s => ?_⟩
  · simp [graph, vec_val, edge]
  · match s with
    | 0 =>
      rw [about_zero, List.mem_singleton]
      constructor
      · rintro rfl; exact ⟨edge, by simp [graph, vec_val], rfl⟩
      · rintro ⟨e, he, _⟩
        obtain ⟨hh, _⟩ := List.getElem?_eq_some_iff.mp he
        have : h.val = 0 := by simpa [graph, vec_val] using hh
        exact usize_ext.mpr (by simpa using this)
    | s + 1 =>
      rw [about_succ]
      constructor
      · intro m; cases m
      · rintro ⟨e, he, hs⟩
        have me := List.mem_of_getElem? he
        simp only [graph, vec_val, List.mem_singleton] at me
        subst me
        simp [edge] at hs
  · match s with
    | 0 => rw [about_zero]; simp
    | s + 1 => rw [about_succ]; simp
  · match s with
    | 0 => rw [about_zero]; simp
    | s + 1 => rw [about_succ]; simp

/-- The example's graph has the size and room that a search asks for. -/
theorem stands : Stands graph set := by
  refine represents.stands graph_wf ?_ ?_
  · have : graph.about.val.length = 2 := by simp [graph, vec_val]
    rw [this]; decide
  · have h := standings_le graph (List.replicate graph.about.val.length false)
      (graph.edges.val.map (·.power))
    have a : graph.about.val.length = 2 := by simp [graph, vec_val]
    have b : graph.edges.val.length = 1 := by simp [graph, vec_val]
    rw [a] at h ⊢; rw [b]
    scalar_tac

/-- The example's revocations, as the evaluator takes them. -/
def revokedSlice : Slice eval.Revoked :=
  (vec revoked (by simp [revoked]; scalar_tac)).deref

/-- They are the ones that stand for the example's certificate set. -/
theorem represents_slice : Represents graph revokedSlice.val set := by
  unfold revokedSlice
  rw [deref_val, vec_val]; exact represents

/-- _The coverage theorem applies:_ the Rust, run from the edges alone, decides the
example's one revocation as the model does. -/
theorem stratum1_applies :
    (do let roots ← eval.subjects graph
        let rows ← eval.positive graph roots.deref
        eval.coverage graph revokedSlice rows.deref) ⦃ c => Covers graph set c ⦄ :=
  stratum1.spec _ _ _ graph_wf represents_slice stands.size stands.room

/-- _The query theorem applies, and has an answer:_ the document revoked its
delegation, so the Rust gives Alice no level over it, and the document itself
Admin. -/
theorem query_applies :
    (do let roots ← eval.subjects graph
        let rows ← eval.positive graph roots.deref
        let r ← eval.evaluate graph revokedSlice rows
        eval.live_rows graph r 0#usize)
      ⦃ rows => lev (row rows.val 0) 1 = 0 ∧ lev (row rows.val 0) 0 = 4 ⦄ := by
  refine WP.spec_mono (query.spec stands revokedSlice represents_slice 0#usize
    (by simp [graph, vec_val])) fun rows h => ?_
  have h1 := h 1
  have h0 := h 0
  rw [show (Keyline.evaluate set).levels.get (0#usize : Usize).val 1 = none by decide] at h1
  rw [show (Keyline.evaluate set).levels.get (0#usize : Usize).val 0 = some .admin by decide] at h0
  exact ⟨h1, h0⟩

end keyline_kernel.CoverageExample
