import Refinement.Conveyed

/-!
# The live set

`eval.live_set` starts from every uncovered edge at its power, and adds covered
edges round by round, each found live by a search in its own context.
`eval.live_set.spec` is the result: an edge keeps its power if the model holds its
delegation live, and gets `NONE` if not.
-/

open Aeneas Aeneas.Std Result Keyline Keyline.Refinement Keyline.Threshold

namespace keyline_kernel

/-- Edge `y`'s issuer has a level over its subject in `rows`. -/
def Stood (g : eval.Graph) (rows : List (alloc.vec.Vec eval.Entry)) (y : Nat) : Prop :=
  ∃ e, g.edges.val[y]? = some e ∧ lev (row rows e.subject.val) e.issuer.val ≠ 0

/-- Edge `y`'s issuer has level `l` over its subject, avoiding `ex`. -/
def Routed (g : eval.Graph) (ex : List Bool) (caps : List U8) (l y : Nat) : Prop :=
  ∃ e, g.edges.val[y]? = some e ∧ Derives g ex caps l e.subject.val e.issuer.val

/-- What a round of `live_set` finds in one context: the edges not yet usable,
whose issuers have standing in the shared rows and a route avoiding the context's
exclusion set. -/
def FoundLive (g : eval.Graph) (ctx : eval.Context) (usable : List U8)
    (base : List (alloc.vec.Vec eval.Entry)) (y : Nat) : Prop :=
  (∃ z ∈ ctx.edges.val, z.val = y) ∧ cap usable y = 0 ∧ Stood g base y ∧
    Routed g ctx.excluded.val usable 1 y

/-- A context of `coverage`: a flag per node, unless it holds no edges, and edges
of the graph. -/
structure CtxWf (g : eval.Graph) (ctx : eval.Context) : Prop where
  flags : ctx.edges.val ≠ [] → ctx.excluded.val.length = g.about.val.length
  within : ∀ y ∈ ctx.edges.val, y.val < g.edges.val.length

section
variable {g : eval.Graph} {S : CertSet}

/-- `find_live`'s first loop: the edges worth a search, and their subjects. -/
theorem eval.find_live_loop0.spec {n : Nat} (st : Stands g S) (ctx : eval.Context)
    (cw : CtxWf g ctx) (usable : Slice U8) (hu : usable.val.length = g.edges.val.length)
    (base : Slice (alloc.vec.Vec eval.Entry)) (hb : base.val.length = g.about.val.length)
    (ok : ∀ s, RowOk n (row base.val s)) :
    eval.find_live_loop0 g ctx usable base (alloc.vec.Vec.new eval.EdgeId)
      (alloc.vec.Vec.new eval.Node) 0#usize ⦃ r => r.1 = g ∧ r.2.1 = ctx.excluded ∧
        r.2.2.1.val.length ≤ ctx.edges.val.length ∧
        (∀ y : eval.EdgeId, y ∈ r.2.2.1.val ↔
          y ∈ ctx.edges.val ∧ cap usable.val y.val = 0 ∧ Stood g base.val y.val) ∧
        (∀ y ∈ r.2.2.1.val, ∀ e, g.edges.val[y.val]? = some e → e.subject ∈ r.2.2.2.val) ∧
        ∀ s ∈ r.2.2.2.val, s.val < g.about.val.length ⦄ := by
  unfold eval.find_live_loop0
  apply loop.spec_decr_nat (fun p => ctx.edges.length - p.2.2.2.val)
    (fun p => p.1 = g ∧ p.2.2.2.val ≤ ctx.edges.length ∧
      p.2.1.val.length ≤ p.2.2.2.val ∧ p.2.2.1.val.length ≤ p.2.2.2.val ∧
      (∀ y : eval.EdgeId, y ∈ p.2.1.val ↔
        y ∈ ctx.edges.val.take p.2.2.2.val ∧ cap usable.val y.val = 0 ∧ Stood g base.val y.val) ∧
      (∀ y ∈ p.2.1.val, ∀ e, g.edges.val[y.val]? = some e → e.subject ∈ p.2.2.1.val) ∧
      ∀ s ∈ p.2.2.1.val, s.val < g.about.val.length)
  · rintro ⟨g', cand, roots, i⟩ ⟨hg, hi, len, len', mem, rooted, inside⟩
    simp only at hg
    subst hg
    simp only at hi len len' mem rooted inside ⊢
    unfold eval.find_live_loop0.body
    dsimp only
    split
    · rename_i hlt
      have hil : i.val < ctx.edges.val.length := by scalar_tac
      step as ⟨h, hh⟩
      have mh : h ∈ ctx.edges.val := by rw [hh]; exact List.getElem_mem _
      have hhe := cw.within h mh
      have hhu : h.val < usable.val.length := by omega
      have he := List.getElem?_eq_getElem hhe
      have hse := (st.wf.within _ (List.getElem_mem hhe)).2.2
      step as ⟨u, hu'⟩
      have hcap : cap usable.val h.val = u.val := by rw [cap_eq hhu, hu']
      -- a round that adds nothing: `h` does not qualify
      have skip : ¬(cap usable.val h.val = 0 ∧ Stood g' base.val h.val) →
          ∀ y : eval.EdgeId, y ∈ cand.val ↔ y ∈ ctx.edges.val.take (i.val + 1) ∧
            cap usable.val y.val = 0 ∧ Stood g' base.val y.val := by
        intro no y
        rw [mem, mem_take_succ hil, ← hh]
        constructor
        · rintro ⟨m, q⟩; exact ⟨.inl m, q⟩
        · rintro ⟨m | rfl, q⟩
          · exact ⟨m, q⟩
          · exact absurd q no
      apply WP.spec_bind (Pₘ := fun r => r.1 = g' ∧
        r.2.1.val.length ≤ i.val + 1 ∧ r.2.2.val.length ≤ i.val + 1 ∧
        (∀ y : eval.EdgeId, y ∈ r.2.1.val ↔ y ∈ ctx.edges.val.take (i.val + 1) ∧
          cap usable.val y.val = 0 ∧ Stood g' base.val y.val) ∧
        (∀ y ∈ r.2.1.val, ∀ e, g'.edges.val[y.val]? = some e → e.subject ∈ r.2.2.val) ∧
        ∀ s ∈ r.2.2.val, s.val < g'.about.val.length)
      · split
        · rename_i h0
          have h0 := eq_none.mp h0
          step with eval.issuer_level.spec g' base h he (by omega) ok as ⟨l, hl⟩
          split
          · rename_i t
            have t := ne_none.mp t
            have q : Stood g' base.val h.val := ⟨_, he, by rw [← hl]; exact t⟩
            have room : cand.length < Usize.max := by scalar_tac
            have room' : roots.length < Usize.max := by scalar_tac
            step as ⟨cand1, hc1⟩
            step as ⟨e, he'⟩
            step as ⟨roots1, hr1⟩
            refine ⟨by rw [hc1]; simp; omega, by rw [hr1]; simp; omega, fun y => ?_,
              fun y my d hd => ?_, fun s ms => ?_⟩
            · rw [hc1, List.mem_append, List.mem_singleton, mem, mem_take_succ hil, ← hh]
              constructor
              · rintro (⟨m, r⟩ | rfl)
                · exact ⟨.inl m, r⟩
                · exact ⟨.inr rfl, by rw [hcap]; exact h0, q⟩
              · rintro ⟨m | rfl, r⟩
                · exact .inl ⟨m, r⟩
                · exact .inr rfl
            · rw [hr1, List.mem_append, List.mem_singleton]
              rw [hc1, List.mem_append, List.mem_singleton] at my
              rcases my with my | rfl
              · exact .inl (rooted y my d hd)
              · rw [he] at hd
                exact .inr (by rw [he', Option.some.inj hd])
            · rw [hr1, List.mem_append, List.mem_singleton] at ms
              rcases ms with ms | rfl
              · exact inside s ms
              · rw [he']; exact hse
          · rename_i t
            rw [WP.spec_ok]
            refine ⟨rfl, by simp only; omega, by simp only; omega, skip ?_, rooted, inside⟩
            rintro ⟨_, e, hd, c⟩
            rw [he] at hd
            rw [← Option.some.inj hd, ← hl] at c
            exact t (ne_none.mpr c)
        · rename_i h0
          rw [WP.spec_ok]
          refine ⟨rfl, by simp only; omega, by simp only; omega, skip ?_, rooted, inside⟩
          rintro ⟨c, _⟩
          exact h0 (eq_none.mpr (by rw [← hcap]; exact c))
      · rintro ⟨g1, cand1, roots1⟩ ⟨rfl, h1, h2, h3, h4, h5⟩
        simp only at h1 h2 h3 h4 h5 ⊢
        step as ⟨j, hj⟩
        rw [hj]
        exact ⟨by scalar_tac, h1, h2, h3, h4, h5, by scalar_tac⟩
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by scalar_tac)] at mem
      exact ⟨rfl, rfl, by simp only; scalar_tac, mem, rooted, inside⟩
  · simp

/-- `find_live`'s second loop: it adds the candidates whose issuers the search
gave a level. -/
theorem eval.find_live_loop1.spec {n : Nat} (st : Stands g S) (found cand : alloc.vec.Vec eval.EdgeId)
    (rows : alloc.vec.Vec (alloc.vec.Vec eval.Entry)) (hb : rows.val.length = g.about.val.length)
    (ok : ∀ s, RowOk n (row rows.val s)) (hc : ∀ y ∈ cand.val, y.val < g.edges.val.length)
    (room : found.val.length + cand.val.length ≤ Usize.max) :
    eval.find_live_loop1 g found cand rows 0#usize ⦃ r =>
      r.val.length ≤ found.val.length + cand.val.length ∧
      ∀ y : eval.EdgeId, y ∈ r.val ↔ y ∈ found.val ∨ (y ∈ cand.val ∧ Stood g rows.val y.val) ⦄ := by
  unfold eval.find_live_loop1
  apply loop.spec_decr_nat (fun p => cand.length - p.2.val)
    (fun p => p.2.val ≤ cand.length ∧ p.1.val.length ≤ found.val.length + p.2.val ∧
      ∀ y : eval.EdgeId, y ∈ p.1.val ↔
        y ∈ found.val ∨ (y ∈ cand.val.take p.2.val ∧ Stood g rows.val y.val))
  · rintro ⟨out, i⟩ ⟨hi, len, mem⟩
    simp only at hi len mem ⊢
    unfold eval.find_live_loop1.body
    dsimp only
    split
    · rename_i hlt
      have hil : i.val < cand.val.length := by scalar_tac
      step as ⟨h, hh⟩
      have hhe := hc h (by rw [hh]; exact List.getElem_mem _)
      have he := List.getElem?_eq_getElem hhe
      have hse := (st.wf.within _ (List.getElem_mem hhe)).2.2
      step with eval.issuer_level.spec g rows.deref h he
        (by rw [deref_val]; omega) (by rw [deref_val]; exact ok) as ⟨l, hl⟩
      rw [deref_val] at hl
      have q : Stood g rows.val h.val ↔ l.val ≠ 0 := by
        constructor
        · rintro ⟨e, hd, c⟩
          rw [he] at hd
          rw [← Option.some.inj hd, ← hl] at c; exact c
        · exact fun c => ⟨_, he, by rw [← hl]; exact c⟩
      apply WP.spec_bind (Pₘ := fun r => r.val.length ≤ found.val.length + (i.val + 1) ∧
        ∀ y : eval.EdgeId, y ∈ r.val ↔
          y ∈ found.val ∨ (y ∈ cand.val.take (i.val + 1) ∧ Stood g rows.val y.val))
      · split
        · rename_i t
          have t := q.mpr (ne_none.mp t)
          have : out.length < Usize.max := by scalar_tac
          step as ⟨out1, ho⟩
          refine ⟨by rw [ho]; simp; omega, fun y => ?_⟩
          rw [ho, List.mem_append, List.mem_singleton, mem, mem_take_succ hil, ← hh]
          constructor
          · rintro ((m | ⟨m, r⟩) | rfl)
            · exact .inl m
            · exact .inr ⟨.inl m, r⟩
            · exact .inr ⟨.inr rfl, t⟩
          · rintro (m | ⟨m | rfl, r⟩)
            · exact .inl (.inl m)
            · exact .inl (.inr ⟨m, r⟩)
            · exact .inr rfl
        · rename_i t
          have t : ¬Stood g rows.val h.val := fun c => t (ne_none.mpr (q.mp c))
          rw [WP.spec_ok]
          refine ⟨by omega, fun y => ?_⟩
          rw [mem, mem_take_succ hil, ← hh]
          constructor
          · rintro (m | ⟨m, r⟩)
            · exact .inl m
            · exact .inr ⟨.inl m, r⟩
          · rintro (m | ⟨m | rfl, r⟩)
            · exact .inl m
            · exact .inr ⟨m, r⟩
            · exact absurd r t
      · rintro out1 ⟨h1, h2⟩
        step as ⟨j, hj⟩
        rw [hj]
        exact ⟨by scalar_tac, h1, h2, by scalar_tac⟩
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by scalar_tac)] at mem
      exact ⟨by scalar_tac, mem⟩
  · simp

/-- After a search whose roots include an edge's subject, the edge's issuer has a
level in the rows exactly when it has a route. -/
theorem stood_iff {ex : List Bool} {caps : List U8} {roots : List eval.Node}
    {rows : List (alloc.vec.Vec eval.Entry)} (f : Found g ex caps roots rows) {y : Nat}
    (hr : ∀ e, g.edges.val[y]? = some e → e.subject ∈ roots) :
    Stood g rows y ↔ Routed g ex caps 1 y := by
  constructor
  · rintro ⟨e, he, c⟩
    exact ⟨e, he, (f.root_iff (hr e he) (Nat.le_refl 1) (by omega)).mp (by omega)⟩
  · rintro ⟨e, he, d⟩
    have := (f.root_iff (hr e he) (Nat.le_refl 1) (by omega)).mpr d
    exact ⟨e, he, by omega⟩

/-- _`find_live` adds one context's newly live edges,_ and nothing else. -/
theorem eval.find_live.spec {n : Nat} (st : Stands g S) (ctx : eval.Context) (cw : CtxWf g ctx)
    (usable : Slice U8) (cu : CapsIn g usable.val)
    (base : Slice (alloc.vec.Vec eval.Entry)) (hb : base.val.length = g.about.val.length)
    (ok : ∀ s, RowOk n (row base.val s)) (found : alloc.vec.Vec eval.EdgeId)
    (room : found.val.length + ctx.edges.val.length ≤ Usize.max) :
    eval.find_live g ctx usable base found ⦃ r =>
      r.val.length ≤ found.val.length + ctx.edges.val.length ∧
      ∀ y : eval.EdgeId, y ∈ r.val ↔
        y ∈ found.val ∨ FoundLive g ctx usable.val base.val y.val ⦄ := by
  unfold eval.find_live
  apply WP.spec_bind (eval.find_live_loop0.spec st ctx cw usable cu.len base hb ok)
  rintro ⟨g1, ex, cand, roots⟩ ⟨rfl, rfl, len, mem, rooted, inside⟩
  simp only at len mem rooted inside ⊢
  have live_iff : ∀ y : eval.EdgeId, FoundLive g1 ctx usable.val base.val y.val ↔
      y ∈ cand.val ∧ Routed g1 ctx.excluded.val usable.val 1 y.val := by
    intro y
    rw [mem]
    constructor
    · rintro ⟨⟨z, mz, hz⟩, h0, hs, hd⟩
      rw [← usize_ext.mpr hz]
      rw [← usize_ext.mpr hz] at h0 hs hd
      exact ⟨⟨mz, h0, hs⟩, hd⟩
    · rintro ⟨⟨m, h0, hs⟩, hd⟩
      exact ⟨⟨y, m, rfl⟩, h0, hs, hd⟩
  step as ⟨b, hbe⟩
  split
  · rename_i t
    rw [WP.spec_ok]
    rw [t] at hbe
    have none : cand.val = [] := List.eq_nil_of_length_eq_zero (by simpa using hbe)
    refine ⟨by omega, fun y => ⟨.inl, ?_⟩⟩
    rintro (m | l)
    · exact m
    · have := ((live_iff y).mp l).1
      rw [none] at this; cases this
  · rename_i t
    have some : ctx.edges.val ≠ [] := by
      intro e
      apply t
      rw [hbe]
      have : cand.val.length = 0 := by rw [e] at len; simpa using len
      simpa using this
    have inp := cu.search st (ex := ctx.excluded.deref.val) (roots := roots.deref.val)
      (by rw [deref_val]; exact cw.flags some) (by rw [deref_val]; exact inside)
    apply WP.spec_bind (eval.search.spec g1 roots.deref ctx.excluded.deref usable inp)
    intro rows f
    rw [deref_val, deref_val] at f
    refine WP.spec_mono (eval.find_live_loop1.spec st found cand rows f.len f.ok
      (fun y my => cw.within y ((mem y).mp my).1) (by omega)) fun r => ?_
    rintro ⟨h1, h2⟩
    refine ⟨by omega, fun y => ?_⟩
    rw [h2, live_iff]
    constructor
    · rintro (m | ⟨m, s⟩)
      · exact .inl m
      · exact .inr ⟨m, (stood_iff f (rooted y m)).mp s⟩
    · rintro (m | ⟨m, s⟩)
      · exact .inl m
      · exact .inr ⟨m, (stood_iff f (rooted y m)).mpr s⟩

/-- The first `k + 1` contexts hold the edges of the first `k` and of context
`k`. -/
theorem held_take_succ {cs : List eval.Context} {k : Nat} (h : k < cs.length) :
    held (cs.take (k + 1)) = held (cs.take k) + cs[k].edges.val.length := by
  rw [List.take_add_one, List.getElem?_eq_getElem h]
  exact held_append

/-- Some of the contexts hold no more edges than all of them. -/
theorem held_take_le (cs : List eval.Context) (k : Nat) : held (cs.take k) ≤ held cs := by
  conv_rhs => rw [← List.take_append_drop k cs]
  unfold held
  rw [List.map_append, List.sum_append]
  omega

/-- One round's searches: `found` lists each edge that some context finds live. -/
theorem eval.live_set_loop0_loop0.spec {n : Nat} (st : Stands g S) (contexts : Slice eval.Context)
    (cw : ∀ c ∈ contexts.val, CtxWf g c) (room : held contexts.val ≤ Usize.max)
    (usable : alloc.vec.Vec U8) (cu : CapsIn g usable.val)
    (base : alloc.vec.Vec (alloc.vec.Vec eval.Entry)) (hb : base.val.length = g.about.val.length)
    (ok : ∀ s, RowOk n (row base.val s)) :
    eval.live_set_loop0_loop0 g.edges g.about contexts usable base
      (alloc.vec.Vec.new eval.EdgeId) 0#usize ⦃ r => ∀ y : eval.EdgeId, y ∈ r.val ↔
        ∃ c ∈ contexts.val, FoundLive g c usable.val base.val y.val ⦄ := by
  unfold eval.live_set_loop0_loop0
  apply loop.spec_decr_nat (fun p => contexts.length - p.2.val)
    (fun p => p.2.val ≤ contexts.length ∧ p.1.val.length ≤ held (contexts.val.take p.2.val) ∧
      ∀ y : eval.EdgeId, y ∈ p.1.val ↔
        ∃ c ∈ contexts.val.take p.2.val, FoundLive g c usable.val base.val y.val)
  · rintro ⟨found, i⟩ ⟨hi, len, mem⟩
    simp only at hi len mem ⊢
    unfold eval.live_set_loop0_loop0.body
    dsimp only
    split
    · rename_i hlt
      have hil : i.val < contexts.val.length := by scalar_tac
      step as ⟨c, hc⟩
      have grow := held_take_succ hil
      have all := held_take_le contexts.val (i.val + 1)
      rw [← hc] at grow
      apply WP.spec_bind (eval.find_live.spec st c (cw c (by rw [hc]; exact List.getElem_mem _))
        usable.deref (by rw [deref_val]; exact cu) base.deref (by rw [deref_val]; exact hb)
        (by rw [deref_val]; exact ok) found (by omega))
      rintro found1 ⟨h1, h2⟩
      rw [deref_val, deref_val] at h2
      step as ⟨j, hj⟩
      refine ⟨by scalar_tac, by rw [hj, grow]; omega, fun y => ?_, by scalar_tac⟩
      rw [h2, mem, hj]
      constructor
      · rintro (⟨d, md, q⟩ | q)
        · exact ⟨d, (mem_take_succ hil).mpr (.inl md), q⟩
        · exact ⟨c, (mem_take_succ hil).mpr (.inr hc), q⟩
      · rintro ⟨d, md, q⟩
        rcases (mem_take_succ hil).mp md with md | e
        · exact .inl ⟨d, md, q⟩
        · rw [e, ← hc] at q; exact .inr q
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by scalar_tac)] at mem
      exact mem
  · simp [held]

/-- A round's update: each found edge gets its power, and no other changes. -/
theorem eval.live_set_loop0_loop1.spec (usable : alloc.vec.Vec U8)
    (hu : usable.val.length = g.edges.val.length) (found : alloc.vec.Vec eval.EdgeId)
    (hf : ∀ y ∈ found.val, y.val < g.edges.val.length) :
    eval.live_set_loop0_loop1 g.edges usable found 0#usize ⦃ r =>
      r.val.length = g.edges.val.length ∧
      ∀ (i : Nat) e, g.edges.val[i]? = some e →
        ((∃ y ∈ found.val, y.val = i) → cap r.val i = e.power.val) ∧
          ((¬∃ y ∈ found.val, y.val = i) → cap r.val i = cap usable.val i) ⦄ := by
  unfold eval.live_set_loop0_loop1
  apply loop.spec_decr_nat (fun p => found.length - p.2.val)
    (fun p => p.2.val ≤ found.length ∧ p.1.val.length = g.edges.val.length ∧
      ∀ (i : Nat) e, g.edges.val[i]? = some e →
        ((∃ y ∈ found.val.take p.2.val, y.val = i) → cap p.1.val i = e.power.val) ∧
          ((¬∃ y ∈ found.val.take p.2.val, y.val = i) → cap p.1.val i = cap usable.val i))
  · rintro ⟨us, k⟩ ⟨hk, len, inv⟩
    simp only at hk len inv ⊢
    unfold eval.live_set_loop0_loop1.body
    dsimp only
    split
    · rename_i hlt
      have hkl : k.val < found.val.length := by scalar_tac
      step as ⟨y, hy⟩
      have hye := hf y (by rw [hy]; exact List.getElem_mem _)
      have hyu : y.val < us.val.length := by omega
      step as ⟨e, he⟩
      step as ⟨old, back, _, hback⟩
      step as ⟨k1, hk1⟩
      have step : ∀ i : Nat, i ≠ y.val → ((∃ z ∈ found.val.take (k.val + 1), z.val = i) ↔
          ∃ z ∈ found.val.take k.val, z.val = i) := by
        intro i ne
        constructor
        · rintro ⟨z, mz, rfl⟩
          rcases (mem_take_succ hkl).mp mz with mz | h
          · exact ⟨z, mz, rfl⟩
          · exact absurd (by rw [h, ← hy]) ne
        · rintro ⟨z, mz, h⟩
          exact ⟨z, (mem_take_succ hkl).mpr (.inl mz), h⟩
      refine ⟨by scalar_tac, by simp [hback, len], fun i d hd => ?_, by scalar_tac⟩
      rw [hk1, hback, alloc.vec.Vec.set_val_eq, cap_set hyu]
      by_cases c : i = y.val
      · subst c
        obtain rfl : e = d := by
          rw [List.getElem?_eq_getElem hye] at hd
          rw [he]; exact Option.some.inj hd
        exact ⟨fun _ => by simp, fun t => absurd ⟨y, (mem_take_succ hkl).mpr (.inr hy), rfl⟩ t⟩
      · rw [ite_eq_right c]
        exact ⟨fun z mz h => (inv i d hd).1 ((step i c).mp ⟨z, mz, h⟩),
          fun t => (inv i d hd).2 (by rwa [← step i c])⟩
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by scalar_tac)] at inv
      exact ⟨len, inv⟩
  · exact ⟨by simp, hu, fun i e _ => ⟨by simp, fun _ => rfl⟩⟩

/-- _The invariant of `live_set`._ An uncovered edge is usable at its power. A
covered one is not usable, or it is usable at its power and live in the model. -/
structure Usable (g : eval.Graph) (S : CertSet) (usable : List U8) : Prop where
  len : usable.length = g.edges.val.length
  uncovered : ∀ (i : Nat) h, S.delegations[i]? = some h → touched S h = false →
    cap usable i = h.power.rank + 1
  covered : ∀ (i : Nat) h, S.delegations[i]? = some h → touched S h = true →
    cap usable i = 0 ∨ (cap usable i = h.power.rank + 1 ∧ Conveys S h .relay)

/-- A usable edge is at its power. -/
theorem Usable.full {usable : List U8} (u : Usable g S usable) {i : Nat} {h : Delegation}
    (hh : S.delegations[i]? = some h) (c : cap usable i ≠ 0) :
    cap usable i = h.power.rank + 1 := by
  cases t : touched S h with
  | false => exact u.uncovered i h hh t
  | true =>
    rcases u.covered i h hh t with h0 | ⟨hp, _⟩
    · exact absurd h0 c
    · exact hp

/-- Usable edges are within their power. -/
theorem Usable.caps {usable : List U8} (u : Usable g S usable) (st : Stands g S) :
    CapsIn g usable := by
  refine ⟨u.len, fun i e he => ?_⟩
  obtain ⟨h, hh, hn⟩ := st.delegation he
  have := hn.power_eq
  by_cases c : cap usable i = 0
  · omega
  · rw [u.full hh c]; omega

/-- Usable edges are sound at `Relay`: only live covered edges are among them. -/
theorem Usable.sound {usable : List U8} (u : Usable g S usable) : SoundAt S usable .relay := by
  intro i h hh le t
  rcases u.covered i h hh t with h0 | ⟨_, k⟩
  · rw [h0] at le; simp at le
  · exact k

/-- How many edges are not usable yet. -/
def unused (n : Nat) (usable : List U8) : Nat :=
  ((Finset.range n).filter fun i => cap usable i = 0).card

/-- The contexts `coverage` makes are well-formed. -/
theorem Covers.ctx {c : eval.Coverage} (cov : Covers g S c) (st : Stands g S) :
    ∀ x ∈ c.contexts.val, CtxWf g x := by
  intro x mx
  have within : ∀ y ∈ x.edges.val, y.val < g.edges.val.length := fun y my =>
    cov.within _ x.excluded.val ⟨x, mx, rfl, y, my, rfl⟩
  refine ⟨fun ne => ?_, within⟩
  obtain ⟨y, my⟩ := List.exists_mem_of_ne_nil _ ne
  obtain ⟨h, hh, _⟩ := st.delegation (List.getElem?_eq_getElem (within y my))
  have := ((cov.contexts _ h _ hh).mp ⟨x, mx, rfl, y, my, rfl⟩).2.2.2.2
  rw [this]; simp [mask]

/-- An edge in a context: covered, its audience did not revoke it, and the
context excludes what is covered for it. -/
theorem Covers.of_mem {c : eval.Coverage} (cov : Covers g S c) (st : Stands g S)
    {x : eval.Context} (mx : x ∈ c.contexts.val) {y : eval.EdgeId} (my : y ∈ x.edges.val) :
    ∃ h, S.delegations[y.val]? = some h ∧ touched S h = true ∧
      S.ground.revokedByAudience h = false ∧
      ∀ z < g.about.val.length, flag x.excluded.val z = vctx S h z := by
  have hy := cov.within _ x.excluded.val ⟨x, mx, rfl, y, my, rfl⟩
  obtain ⟨h, hh, _⟩ := st.delegation (List.getElem?_eq_getElem hy)
  obtain ⟨t, na, _, _, e⟩ := (cov.contexts _ h _ hh).mp ⟨x, mx, rfl, y, my, rfl⟩
  exact ⟨h, hh, t, na, fun z hz => by rw [e, flag_mask hz]⟩

/-- _What `live_set` returns:_ the power of each edge whose delegation the model
holds live, and `NONE` for every other. -/
structure Live (g : eval.Graph) (S : CertSet) (live : List U8) : Prop where
  len : live.length = g.edges.val.length
  alive : ∀ (i : Nat) h, S.delegations[i]? = some h → Conveys S h .relay →
    cap live i = h.power.rank + 1
  dead : ∀ (i : Nat) h, S.delegations[i]? = some h → ¬Conveys S h .relay → cap live i = 0

/-- A round of `live_set` that finds nothing leaves every live edge usable: the
usable edges are closed at `Relay`. -/
theorem Usable.closed {usable : List U8} (u : Usable g S usable) (st : Stands g S)
    {c : eval.Coverage} (cov : Covers g S c) {base : List (alloc.vec.Vec eval.Entry)}
    (stood : ∀ y : Nat, Stood g base y ↔
      Routed g (List.replicate g.about.val.length false) usable 1 y)
    (none : ∀ (y : eval.EdgeId), ∀ x ∈ c.contexts.val, ¬FoundLive g x usable base y.val) :
    ClosedAt S usable .relay := by
  intro i h hh na _ d
  obtain ⟨e, he, hn⟩ := st.edge hh
  have wi := st.wf.within e (List.mem_of_getElem? he)
  show 1 ≤ cap usable i
  cases t : touched S h with
  | false => rw [u.uncovered i h hh t]; omega
  | true =>
    by_contra c0
    have c0 : cap usable i = 0 := by omega
    obtain ⟨x, mx, hex, y, my, rfl⟩ := cov.grouped hh t na d
    refine none y x mx ⟨⟨y, my, rfl⟩, c0, (stood _).mpr ⟨e, he, ?_⟩, e, he, ?_⟩
    · rw [hn.subject, hn.issuer]
      refine ((u.caps st).derives_iff st (exM := fun _ => false) (l := .relay)
        (fun z _ => flag_replicate _ z) (by rw [← hn.subject]; exact wi.2.2)).mpr ?_
      exact d.fewer fun _ _ => rfl
    · rw [hn.subject, hn.issuer, hex]
      exact ((u.caps st).derives_iff st (l := .relay) (fun z hz => flag_mask hz)
        (by rw [← hn.subject]; exact wi.2.2)).mpr d

/-- _`live_set` finds the model's live set._ -/
theorem eval.live_set.spec (st : Stands g S) {c : eval.Coverage} (cov : Covers g S c) :
    eval.live_set g c.contexts.deref c.covered.deref ⦃ r => Live g S r.val ⦄ := by
  unfold eval.live_set
  dsimp only
  step as ⟨excluded, hex⟩
  have hex' : excluded.val = List.replicate g.about.val.length false := by rw [hex]; simp
  step as ⟨roots, hroots⟩
  step with eval.uncovered.spec g c.covered.deref (by rw [deref_val]; exact cov.len) as
    ⟨usable, hl, hu⟩
  rw [deref_val] at hu
  have start : Usable g S usable.val := by
    refine ⟨hl, fun i h hh t => ?_, fun i h hh t => .inl ?_⟩
    all_goals
      obtain ⟨e, he, hn⟩ := st.edge hh
      rw [hu i e he, cov.flags i h hh, t]
    · simp [hn.power_eq]
    · simp
  -- the subject of every edge is a root
  have rooted : ∀ (y : Nat) e, g.edges.val[y]? = some e → e.subject ∈ roots.val := by
    intro y e he
    have small : y < 2 ^ UScalarTy.Usize.numBits := by
      have := (List.getElem?_eq_some_iff.mp he).1
      have := g.edges.property; scalar_tac
    have m : (UScalar.ofNatCore y small : Usize) ∈ row g.about.val e.subject.val :=
      (st.wf.about _ _).mpr ⟨e, by simpa using he, rfl⟩
    exact (hroots _).mpr
      ⟨(st.wf.within e (List.mem_of_getElem? he)).2.2, List.ne_nil_of_mem m⟩
  apply WP.spec_bind (Pₘ := fun r : alloc.vec.Vec U8 × alloc.vec.Vec (alloc.vec.Vec eval.Entry) =>
    Usable g S r.1.val ∧ Found g excluded.val r.1.val roots.val r.2.val ∧
      ∀ (y : eval.EdgeId), ∀ x ∈ c.contexts.val, ¬FoundLive g x r.1.val r.2.val y.val)
  · unfold eval.live_set_loop0
    apply loop.spec_decr_nat (fun p => unused g.edges.val.length p.val)
      (fun p => Usable g S p.val)
    · intro us u
      change Usable g S us.val at u
      unfold eval.live_set_loop0.body
      dsimp only
      have cu := u.caps st
      have inp := cu.search st (ex := excluded.deref.val) (roots := roots.deref.val)
        (by rw [deref_val, hex']; simp)
        (by rw [deref_val]; exact fun r mr => ((hroots r).mp mr).1)
      apply WP.spec_bind (eval.search.spec g roots.deref excluded.deref us.deref (by
        rw [deref_val us]; exact inp))
      intro base f
      rw [deref_val, deref_val, deref_val] at f
      apply WP.spec_bind (eval.live_set_loop0_loop0.spec st c.contexts.deref
        (by rw [deref_val]; exact cov.ctx st) (by rw [deref_val]; exact cov.room) us cu base
        f.len f.ok)
      intro found mem
      rw [deref_val] at mem
      step as ⟨b, hb⟩
      split
      · rename_i t
        rw [WP.spec_ok]
        rw [t] at hb
        have none : found.val = [] := List.eq_nil_of_length_eq_zero (by simpa using hb)
        refine ⟨u, f, fun y x mx q => ?_⟩
        have := (mem y).mpr ⟨x, mx, q⟩
        rw [none] at this; cases this
      · rename_i t
        have hf : ∀ y ∈ found.val, y.val < g.edges.val.length := by
          intro y my
          obtain ⟨x, mx, ⟨z, mz, hz⟩, _⟩ := (mem y).mp my
          rw [← hz]; exact (cov.ctx st x mx).within z mz
        apply WP.spec_bind (eval.live_set_loop0_loop1.spec us u.len found hf)
        rintro us1 ⟨len1, h1⟩
        rw [WP.spec_ok]
        simp only
        -- a found edge conveys `Relay`
        have lives : ∀ y ∈ found.val, ∀ h, S.delegations[y.val]? = some h →
            Conveys S h .relay := by
          intro y my h hh
          obtain ⟨x, mx, ⟨z, mz, hz⟩, _, _, e, he, d⟩ := (mem y).mp my
          obtain rfl := usize_ext.mpr hz
          obtain ⟨h', hh', _, na, fl⟩ := cov.of_mem st mx mz
          obtain rfl : h' = h := Option.some.inj (hh'.symm.trans hh)
          have hn := st.names _ e h' he hh
          have ws := (st.wf.within e (List.mem_of_getElem? he)).2.2
          refine u.sound.conveys cu st (List.mem_of_getElem? hh) na (Power.relay_le _) ?_
          rw [← hn.subject, ← hn.issuer]
          exact (cu.derives_iff st (l := .relay) fl ws).mp d
        have uncov : ∀ (i : Nat) h, S.delegations[i]? = some h → touched S h = false →
            ¬∃ y ∈ found.val, y.val = i := by
          rintro i h hh t ⟨y, my, rfl⟩
          obtain ⟨x, mx, ⟨z, mz, hz⟩, _⟩ := (mem y).mp my
          obtain rfl := usize_ext.mpr hz
          obtain ⟨h', hh', t', _⟩ := cov.of_mem st mx mz
          obtain rfl : h' = h := Option.some.inj (hh'.symm.trans hh)
          rw [t] at t'; cases t'
        refine ⟨⟨len1, fun i h hh t => ?_, fun i h hh t => ?_⟩, ?_⟩
        · obtain ⟨e, he, hn⟩ := st.edge hh
          rw [(h1 i e he).2 (uncov i h hh t)]; exact u.uncovered i h hh t
        · obtain ⟨e, he, hn⟩ := st.edge hh
          by_cases q : ∃ y ∈ found.val, y.val = i
          · rw [(h1 i e he).1 q, hn.power_eq]
            obtain ⟨y, my, rfl⟩ := q
            exact .inr ⟨rfl, lives y my h hh⟩
          · rw [(h1 i e he).2 q]; exact u.covered i h hh t
        · -- the round made some edge usable
          have ne : found.val ≠ [] := by
            intro e; apply t; rw [hb]; simp [e]
          obtain ⟨y, my⟩ := List.exists_mem_of_ne_nil _ ne
          obtain ⟨x, mx, _, h0, _⟩ := (mem y).mp my
          have hy := hf y my
          unfold unused
          apply Finset.card_lt_card
          rw [Finset.ssubset_iff_of_subset]
          · refine ⟨y.val, ?_, ?_⟩
            · rw [Finset.mem_filter]; exact ⟨Finset.mem_range.mpr hy, h0⟩
            · rw [Finset.mem_filter]
              rintro ⟨_, c0⟩
              have he := List.getElem?_eq_getElem hy
              obtain ⟨h, _, hn⟩ := st.delegation he
              rw [(h1 _ _ he).1 ⟨y, my, rfl⟩, hn.power_eq] at c0
              omega
          · intro i hi
            rw [Finset.mem_filter] at hi ⊢
            refine ⟨hi.1, ?_⟩
            have he := List.getElem?_eq_getElem (Finset.mem_range.mp hi.1)
            by_cases q : ∃ y ∈ found.val, y.val = i
            · obtain ⟨h, _, hn⟩ := st.delegation he
              have := hi.2
              rw [(h1 _ _ he).1 q, hn.power_eq] at this
              omega
            · rw [← (h1 _ _ he).2 q]; exact hi.2
    · exact start
  rintro ⟨us, base⟩ ⟨u, f, none⟩
  simp only at u f none ⊢
  rw [hex'] at f
  have cu := u.caps st
  have stood : ∀ y : Nat, Stood g base.val y ↔
      Routed g (List.replicate g.about.val.length false) us.val 1 y := fun y =>
    stood_iff f fun e he => rooted y e he
  have cl := u.closed st cov stood none
  refine WP.spec_mono (eval.grounded.spec g us.deref base.deref (by rw [deref_val]; exact u.len)
    (by
      intro e me
      rw [deref_val, f.len]; exact (st.wf.within e me).2.2)
    (by rw [deref_val]; exact f.ok)) fun r => ?_
  rintro ⟨hl, hr⟩
  rw [deref_val, deref_val] at hr
  -- an edge that conveys `Relay` is usable, and its issuer stands over its subject
  have live : ∀ (i : Nat) h e, S.delegations[i]? = some h → g.edges.val[i]? = some e →
      Conveys S h .relay →
      cap us.val i ≠ 0 ∧ lev (row base.val e.subject.val) e.issuer.val ≠ 0 := by
    intro i h e hh he k
    have hn := st.names i e h he hh
    have ws := (st.wf.within e (List.mem_of_getElem? he)).2.2
    have h1 := cl.cap cu st hh k
    refine ⟨by omega, ?_⟩
    have d : AtLeast S.bound (edgesAt S us.val) (fun _ => false) .relay h.subject h.issuer :=
      (route_of_closed (cl.closed cu st) k).fewer fun _ _ => rfl
    rw [← hn.subject, ← hn.issuer] at d
    obtain ⟨e', he', c⟩ := (stood i).mpr
      ⟨e, he, (cu.derives_iff st (l := .relay) (fun z _ => flag_replicate _ z) ws).mpr d⟩
    rw [he] at he'
    rw [Option.some.inj he']; exact c
  refine ⟨hl, fun i h hh k => ?_, fun i h hh k => ?_⟩
  · obtain ⟨e, he, hn⟩ := st.edge hh
    obtain ⟨h1, h2⟩ := live i h e hh he k
    rw [hr i e he, ite_eq_right h2]
    exact u.full hh h1
  · obtain ⟨e, he, hn⟩ := st.edge hh
    rw [hr i e he]
    split
    · rfl
    · rename_i c
      cases t : touched S h with
      | true =>
        rcases u.covered i h hh t with h0 | ⟨_, k'⟩
        · exact h0
        · exact absurd k' k
      | false =>
        exfalso; apply k
        have ws := (st.wf.within e (List.mem_of_getElem? he)).2.2
        obtain ⟨e', he', d⟩ := (stood i).mp ⟨e, he, c⟩
        obtain rfl : e = e' := Option.some.inj (he.symm.trans he')
        have d := (cu.derives_iff st (exM := fun _ => false) (l := .relay)
          (fun z _ => flag_replicate _ z) ws).mp d
        rw [hn.subject, hn.issuer] at d
        exact conveys_of_untouched (List.mem_of_getElem? hh) t (Power.relay_le _)
          (atLeast_final (u.sound.sound cu st) d)

end

end keyline_kernel
