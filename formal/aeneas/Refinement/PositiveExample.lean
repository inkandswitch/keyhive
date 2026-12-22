import Refinement.CoverageExample
import Refinement.Positive

/-!
# The stratum 1 theorem's assumptions can be met

`stratum1.spec` assumes a well-formed graph (`GraphWf`) and room for the queues.
The graph of `CoverageExample`, a document that delegates Admin to Alice, meets
both.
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

/-- _The theorem applies:_ the Rust, run from the edges alone, decides the
example's one revocation as the model does. -/
theorem stratum1_applies :
    (do let roots ← eval.subjects graph
        let rows ← eval.positive graph roots.deref
        eval.coverage graph (vec revoked (by simp [revoked]; scalar_tac)).deref rows.deref)
      ⦃ c => Covers graph set c ⦄ := by
  apply stratum1.spec _ _ _ graph_wf
  · rw [deref_val, vec_val]; exact represents
  · have : graph.about.val.length = 2 := by simp [graph, vec_val]
    rw [this]; decide
  · have h := standings_le graph (List.replicate graph.about.val.length false)
      (graph.edges.val.map (·.power))
    have a : graph.about.val.length = 2 := by simp [graph, vec_val]
    have b : graph.edges.val.length = 1 := by simp [graph, vec_val]
    rw [a] at h ⊢; rw [b]
    scalar_tac

end keyline_kernel.CoverageExample
