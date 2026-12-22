import Refinement.LiveSet

/-!
# The caps

`eval.live_caps` lowers every covered live edge to `Relay`, and then raises each to
the lesser of its power and its issuer's level in its own context, round by round,
until a round raises none. `eval.live_caps.spec` is the result (`Capped`): a
covered edge's cap is what its delegation conveys in the model, and an uncovered
live edge's is its power.
-/

open Aeneas Aeneas.Std Result Keyline Keyline.Refinement Keyline.Threshold

namespace keyline_kernel

/-- A context raises edge `y` to `l`: it holds the edge, which is live and has at
least that power, and the edge's issuer has a route at `l` that avoids the
context's exclusion set. -/
def Raises (g : eval.Graph) (ctx : eval.Context) (caps : List U8) (l y : Nat) : Prop :=
  (∃ z ∈ ctx.edges.val, z.val = y) ∧ cap caps y ≠ 0 ∧
    (∃ e, g.edges.val[y]? = some e ∧ l ≤ e.power.val) ∧ Routed g ctx.excluded.val caps l y

/-- Every cap, added up. -/
def total (n : Nat) (caps : List U8) : Nat := ∑ i ∈ Finset.range n, cap caps i

/-- Raising one cap, and lowering none, raises the total. -/
theorem total_lt {n : Nat} {a b : List U8} (le : ∀ i, cap a i ≤ cap b i) {i : Nat} (hi : i < n)
    (lt : cap a i < cap b i) : total n a < total n b :=
  Finset.sum_lt_sum (fun i _ => le i) ⟨i, Finset.mem_range.mpr hi, lt⟩

/-- Lowering no cap does not lower the total. -/
theorem total_le {n : Nat} {a b : List U8} (le : ∀ i, cap a i ≤ cap b i) :
    total n a ≤ total n b :=
  Finset.sum_le_sum fun i _ => le i

section
variable {g : eval.Graph} {S : CertSet}

/-- `raise_caps`'s first loop: the context's live edges, and their subjects. -/
theorem eval.raise_caps_loop0.spec (st : Stands g S) (ctx : eval.Context)
    (cw : CtxWf g ctx) (caps : Slice U8) (hu : caps.val.length = g.edges.val.length) :
    eval.raise_caps_loop0 g ctx caps (alloc.vec.Vec.new eval.EdgeId)
      (alloc.vec.Vec.new eval.Node) 0#usize ⦃ r => r.1 = g ∧ r.2.1 = ctx.excluded ∧
        r.2.2.1.val.length ≤ ctx.edges.val.length ∧
        (∀ y : eval.EdgeId, y ∈ r.2.2.1.val ↔ y ∈ ctx.edges.val ∧ cap caps.val y.val ≠ 0) ∧
        (∀ y ∈ r.2.2.1.val, ∀ e, g.edges.val[y.val]? = some e → e.subject ∈ r.2.2.2.val) ∧
        ∀ s ∈ r.2.2.2.val, s.val < g.about.val.length ⦄ := by
  unfold eval.raise_caps_loop0
  apply loop.spec_decr_nat (fun p => ctx.edges.length - p.2.2.2.val)
    (fun p => p.1 = g ∧ p.2.2.2.val ≤ ctx.edges.length ∧
      p.2.1.val.length ≤ p.2.2.2.val ∧ p.2.2.1.val.length ≤ p.2.2.2.val ∧
      (∀ y : eval.EdgeId, y ∈ p.2.1.val ↔
        y ∈ ctx.edges.val.take p.2.2.2.val ∧ cap caps.val y.val ≠ 0) ∧
      (∀ y ∈ p.2.1.val, ∀ e, g.edges.val[y.val]? = some e → e.subject ∈ p.2.2.1.val) ∧
      ∀ s ∈ p.2.2.1.val, s.val < g.about.val.length)
  · rintro ⟨g', live, roots, i⟩ ⟨hg, hi, len, len', mem, rooted, inside⟩
    simp only at hg
    subst hg
    simp only at hi len len' mem rooted inside ⊢
    unfold eval.raise_caps_loop0.body
    dsimp only
    split
    · rename_i hlt
      have hil : i.val < ctx.edges.val.length := by scalar_tac
      step as ⟨h, hh⟩
      have mh : h ∈ ctx.edges.val := by rw [hh]; exact List.getElem_mem _
      have hhe := cw.within h mh
      have hhu : h.val < caps.val.length := by omega
      have he := List.getElem?_eq_getElem hhe
      have hse := (st.wf.within _ (List.getElem_mem hhe)).2.2
      step as ⟨u, hu'⟩
      have hcap : cap caps.val h.val = u.val := by rw [cap_eq hhu, hu']
      apply WP.spec_bind (Pₘ := fun r => r.1 = g' ∧
        r.2.1.val.length ≤ i.val + 1 ∧ r.2.2.val.length ≤ i.val + 1 ∧
        (∀ y : eval.EdgeId, y ∈ r.2.1.val ↔
          y ∈ ctx.edges.val.take (i.val + 1) ∧ cap caps.val y.val ≠ 0) ∧
        (∀ y ∈ r.2.1.val, ∀ e, g'.edges.val[y.val]? = some e → e.subject ∈ r.2.2.val) ∧
        ∀ s ∈ r.2.2.val, s.val < g'.about.val.length)
      · split
        · rename_i t
          have t := ne_none.mp t
          have room : live.length < Usize.max := by scalar_tac
          have room' : roots.length < Usize.max := by scalar_tac
          step as ⟨live1, hc1⟩
          step as ⟨e, he'⟩
          step as ⟨roots1, hr1⟩
          refine ⟨by rw [hc1]; simp; omega, by rw [hr1]; simp; omega, fun y => ?_,
            fun y my d hd => ?_, fun s ms => ?_⟩
          · rw [hc1, List.mem_append, List.mem_singleton, mem, mem_take_succ hil, ← hh]
            constructor
            · rintro (⟨m, r⟩ | rfl)
              · exact ⟨.inl m, r⟩
              · exact ⟨.inr rfl, by rw [hcap]; exact t⟩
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
          have t : u.val = 0 := by by_contra c; exact t (ne_none.mpr c)
          rw [WP.spec_ok]
          refine ⟨rfl, by simp only; omega, by simp only; omega, fun y => ?_, rooted, inside⟩
          simp only
          rw [mem, mem_take_succ hil, ← hh]
          constructor
          · rintro ⟨m, q⟩; exact ⟨.inl m, q⟩
          · rintro ⟨m | rfl, q⟩
            · exact ⟨m, q⟩
            · exact absurd (by rw [hcap]; exact t) q
      · rintro ⟨g1, live1, roots1⟩ ⟨rfl, h1, h2, h3, h4, h5⟩
        simp only at h1 h2 h3 h4 h5 ⊢
        step as ⟨j, hj⟩
        rw [hj]
        exact ⟨by scalar_tac, h1, h2, h3, h4, h5, by scalar_tac⟩
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by scalar_tac)] at mem
      exact ⟨rfl, rfl, by simp only; scalar_tac, mem, rooted, inside⟩
  · simp

/-- `raise_caps`'s second loop: each live edge rises to the lesser of its power and
its issuer's level in the rows. The flag says whether any did. -/
theorem eval.raise_caps_loop1.spec {n : Nat} (st : Stands g S) (next : Slice U8)
    (hn : next.val.length = g.edges.val.length) (live : alloc.vec.Vec eval.EdgeId)
    (hc : ∀ y ∈ live.val, y.val < g.edges.val.length)
    (rows : alloc.vec.Vec (alloc.vec.Vec eval.Entry)) (hb : rows.val.length = g.about.val.length)
    (ok : ∀ s, RowOk n (row rows.val s)) :
    eval.raise_caps_loop1 g next live rows false 0#usize ⦃ r =>
      r.2.val.length = g.edges.val.length ∧ (∀ y, cap next.val y ≤ cap r.2.val y) ∧
      (∀ y l : Nat, l ≤ cap r.2.val y → l ≤ cap next.val y ∨
        ∃ z ∈ live.val, z.val = y ∧ ∃ e, g.edges.val[y]? = some e ∧
          l ≤ min e.power.val (lev (row rows.val e.subject.val) e.issuer.val)) ∧
      (∀ z ∈ live.val, ∀ e, g.edges.val[z.val]? = some e →
        min e.power.val (lev (row rows.val e.subject.val) e.issuer.val) ≤ cap r.2.val z.val) ∧
      (r.1 = true → total g.edges.val.length next.val < total g.edges.val.length r.2.val) ∧
      (r.1 = false → r.2.val = next.val) ⦄ := by
  unfold eval.raise_caps_loop1
  apply loop.spec_decr_nat (fun p => live.length - p.2.2.val)
    (fun p => p.2.2.val ≤ live.length ∧
      p.1.val.length = g.edges.val.length ∧ (∀ y, cap next.val y ≤ cap p.1.val y) ∧
      (∀ y l : Nat, l ≤ cap p.1.val y → l ≤ cap next.val y ∨
        ∃ z ∈ live.val.take p.2.2.val, z.val = y ∧ ∃ e, g.edges.val[y]? = some e ∧
          l ≤ min e.power.val (lev (row rows.val e.subject.val) e.issuer.val)) ∧
      (∀ z ∈ live.val.take p.2.2.val, ∀ e, g.edges.val[z.val]? = some e →
        min e.power.val (lev (row rows.val e.subject.val) e.issuer.val) ≤ cap p.1.val z.val) ∧
      (p.2.1 = true → total g.edges.val.length next.val < total g.edges.val.length p.1.val) ∧
      (p.2.1 = false → p.1.val = next.val))
  · rintro ⟨cs, raised, i⟩ ⟨hi, len, mono, sound, whole, rose, same⟩
    simp only at hi len mono sound whole rose same ⊢
    unfold eval.raise_caps_loop1.body
    dsimp only
    split
    · rename_i hlt
      have hil : i.val < live.val.length := by scalar_tac
      step as ⟨h, hh⟩
      have hhe := hc h (by rw [hh]; exact List.getElem_mem _)
      have hhc : h.val < cs.val.length := by omega
      step as ⟨e, he'⟩
      have he : g.edges.val[h.val]? = some e := by rw [he']; exact List.getElem?_eq_getElem hhe
      have hse := (st.wf.within e (List.mem_of_getElem? he)).2.2
      step with eval.issuer_level.spec g rows.deref h he
        (by rw [deref_val]; omega) (by rw [deref_val]; exact ok) as ⟨l, hl⟩
      rw [deref_val] at hl
      step as ⟨w, hw⟩
      step as ⟨old, back, hold, hback⟩
      have hcap : cap cs.val h.val = old.val := by rw [cap_eq hhc, hold]
      step as ⟨b, v, hbv, hv⟩
      have up : ∀ y, cap cs.val y ≤ cap (cs.val.set h.val v) y := by
        intro y; rw [cap_set hhc]; split
        · rename_i c; rw [c, hcap, hv]; omega
        · exact Nat.le_refl _
      apply WP.spec_bind (Pₘ := fun r => r = (b || raised))
      · split
        · rename_i t; simp [t]
        · rename_i t; simp [t]
      rintro _ rfl
      step as ⟨j, hj⟩
      simp only [hback, Slice.set_val_eq, hj]
      refine ⟨by scalar_tac, by simp [len], fun y => Nat.le_trans (mono y) (up y),
        fun y m hm => ?_, fun z mz d hd => ?_, fun t => ?_, fun t => ?_, by scalar_tac⟩
      · have old_case : m ≤ cap cs.val y → m ≤ cap next.val y ∨
            ∃ z ∈ live.val.take (i.val + 1), z.val = y ∧ ∃ e, g.edges.val[y]? = some e ∧
              m ≤ min e.power.val (lev (row rows.val e.subject.val) e.issuer.val) := by
          intro hm
          rcases sound y m hm with q | ⟨z, mz, q⟩
          · exact .inl q
          · exact .inr ⟨z, (mem_take_succ hil).mpr (.inl mz), q⟩
        rw [cap_set hhc] at hm
        split at hm
        · rename_i c
          rcases Nat.le_total m old.val with q | q
          · exact old_case (by rw [c, hcap]; exact q)
          · by_cases q' : m ≤ old.val
            · exact old_case (by rw [c, hcap]; exact q')
            · have le : m ≤ w.val := by
                clear sound whole
                rw [hv] at hm; omega
              rw [hw, hl] at le
              exact .inr ⟨h, (mem_take_succ hil).mpr (.inr hh), c.symm, e, by rw [c]; exact he, le⟩
        · exact old_case hm
      · rcases (mem_take_succ hil).mp mz with mz | c
        · exact Nat.le_trans (whole z mz d hd) (up z.val)
        · obtain rfl : z = h := by rw [c, hh]
          obtain rfl : e = d := Option.some.inj (he.symm.trans hd)
          rw [cap_set hhc, ite_eq_left rfl, hv]; omega
      · rcases Bool.or_eq_true_iff.mp t with t | t
        · refine Nat.lt_of_le_of_lt (total_le mono) (total_lt up hhe ?_)
          rw [cap_set hhc, ite_eq_left rfl, hcap, hv]
          have := hbv.mp t; omega
        · exact Nat.lt_of_lt_of_le (rose t) (total_le up)
      · obtain ⟨t1, t2⟩ := Bool.or_eq_false_iff.mp t
        have : v = cs.val[h.val] := by
          rw [← hold]
          apply UScalar.eq_of_val_eq
          have : ¬old.val < w.val := fun c => by rw [hbv.mpr c] at t1; cases t1
          rw [hv]; omega
        rw [this, List.set_getElem_self]; exact same t2
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by scalar_tac)] at sound whole
      exact ⟨len, mono, sound, whole, rose, same⟩
  · exact ⟨by simp, hn, fun _ => Nat.le_refl _, fun _ _ h => .inl h, by simp, by simp, by simp⟩

/-- _`raise_caps` raises one context's edges as far as the current caps justify,_
and no other. -/
theorem eval.raise_caps.spec (st : Stands g S) (ctx : eval.Context) (cw : CtxWf g ctx)
    (caps : Slice U8) (cu : CapsIn g caps.val) (next : Slice U8)
    (hn : next.val.length = g.edges.val.length) :
    eval.raise_caps g ctx caps next ⦃ r =>
      r.2.val.length = g.edges.val.length ∧ (∀ y, cap next.val y ≤ cap r.2.val y) ∧
      (∀ y l : Nat, 1 ≤ l → l ≤ cap r.2.val y → l ≤ cap next.val y ∨ Raises g ctx caps.val l y) ∧
      (∀ y l : Nat, 1 ≤ l → l ≤ 4 → Raises g ctx caps.val l y → l ≤ cap r.2.val y) ∧
      (r.1 = true → total g.edges.val.length next.val < total g.edges.val.length r.2.val) ∧
      (r.1 = false → r.2.val = next.val) ⦄ := by
  unfold eval.raise_caps
  apply WP.spec_bind (eval.raise_caps_loop0.spec st ctx cw caps cu.len)
  rintro ⟨g1, ex, live, roots⟩ ⟨rfl, rfl, len, mem, rooted, inside⟩
  simp only at len mem rooted inside ⊢
  step as ⟨b, hbe⟩
  split
  · rename_i t
    rw [WP.spec_ok]
    rw [t] at hbe
    have none : live.val = [] := List.eq_nil_of_length_eq_zero (by simpa using hbe)
    refine ⟨hn, fun _ => Nat.le_refl _, fun _ _ _ h => .inl h, ?_, by simp, fun _ => rfl⟩
    rintro y l _ _ ⟨⟨z, mz, rfl⟩, c, _⟩
    have := (mem z).mpr ⟨mz, c⟩
    rw [none] at this; cases this
  · rename_i t
    have some : ctx.edges.val ≠ [] := by
      intro e
      apply t
      rw [hbe]
      have : live.val.length = 0 := by rw [e] at len; simpa using len
      simpa using this
    have inp := cu.search st (ex := ctx.excluded.deref.val) (roots := roots.deref.val)
      (by rw [deref_val]; exact cw.flags some) (by rw [deref_val]; exact inside)
    apply WP.spec_bind (eval.search.spec g1 roots.deref ctx.excluded.deref caps inp)
    intro rows f
    rw [deref_val, deref_val] at f
    refine WP.spec_mono (eval.raise_caps_loop1.spec st next hn live
      (fun y my => cw.within y ((mem y).mp my).1) rows f.len f.ok) fun r => ?_
    rintro ⟨h1, h2, h3, h4, h5, h6⟩
    refine ⟨h1, h2, fun y l l1 hl => ?_, ?_, h5, h6⟩
    · rcases h3 y l hl with q | ⟨z, mz, rfl, e, he, le⟩
      · exact .inl q
      · obtain ⟨m, c⟩ := (mem z).mp mz
        refine .inr ⟨⟨z, m, rfl⟩, c, ⟨e, he, by omega⟩, e, he, ?_⟩
        have := lev_le (f.ok e.subject.val) e.issuer.val
        exact (f.root_iff (rooted z mz e he) l1 (by omega)).mp (by omega)
    · rintro y l l1 l4 ⟨⟨z, m, rfl⟩, c, ⟨e, he, lp⟩, e', he', d⟩
      obtain rfl : e = e' := Option.some.inj (he.symm.trans he')
      have mz := (mem z).mpr ⟨m, c⟩
      have := (f.root_iff (rooted z mz e he) l1 l4).mpr d
      exact Nat.le_trans (by omega) (h4 z mz e he)

/-- One round of caps: every context raises its edges, from the caps the round
began with. -/
theorem eval.live_caps_loop1_loop0.spec (st : Stands g S) (contexts : Slice eval.Context)
    (cw : ∀ c ∈ contexts.val, CtxWf g c) (caps : alloc.vec.Vec U8) (cu : CapsIn g caps.val)
    (next : alloc.vec.Vec U8) (hn : next.val = caps.val) :
    eval.live_caps_loop1_loop0 g contexts caps next false 0#usize ⦃ r =>
      r.1.val.length = g.edges.val.length ∧ (∀ y, cap caps.val y ≤ cap r.1.val y) ∧
      (∀ y l : Nat, 1 ≤ l → l ≤ cap r.1.val y → l ≤ cap caps.val y ∨
        ∃ x ∈ contexts.val, Raises g x caps.val l y) ∧
      (∀ x ∈ contexts.val, ∀ y l : Nat, 1 ≤ l → l ≤ 4 → Raises g x caps.val l y →
        l ≤ cap r.1.val y) ∧
      (r.2.1 = true → total g.edges.val.length caps.val < total g.edges.val.length r.1.val) ∧
      (r.2.1 = false → r.1.val = caps.val) ⦄ := by
  unfold eval.live_caps_loop1_loop0
  apply loop.spec_decr_nat (fun p => contexts.length - p.2.2.val)
    (fun p => p.2.2.val ≤ contexts.length ∧
      p.1.val.length = g.edges.val.length ∧ (∀ y, cap caps.val y ≤ cap p.1.val y) ∧
      (∀ y l : Nat, 1 ≤ l → l ≤ cap p.1.val y → l ≤ cap caps.val y ∨
        ∃ x ∈ contexts.val.take p.2.2.val, Raises g x caps.val l y) ∧
      (∀ x ∈ contexts.val.take p.2.2.val, ∀ y l : Nat, 1 ≤ l → l ≤ 4 →
        Raises g x caps.val l y → l ≤ cap p.1.val y) ∧
      (p.2.1 = true → total g.edges.val.length caps.val < total g.edges.val.length p.1.val) ∧
      (p.2.1 = false → p.1.val = caps.val))
  · rintro ⟨nx, changed, i⟩ ⟨hi, len, mono, sound, whole, rose, same⟩
    simp only at hi len mono sound whole rose same ⊢
    unfold eval.live_caps_loop1_loop0.body
    dsimp only
    split
    · rename_i hlt
      have hil : i.val < contexts.val.length := by scalar_tac
      step as ⟨c, hc⟩
      apply WP.spec_bind (Pₘ := fun r => r = nx.deref_mut)
      · simp [lift]
      rintro _ rfl
      apply WP.spec_bind (eval.raise_caps.spec st c (cw c (by rw [hc]; exact List.getElem_mem _))
        caps.deref (by rw [deref_val]; exact cu) nx.deref_mut.1
        (by rw [(deref_mut_val nx nx.deref_mut.1).1]; exact len))
      rintro ⟨b, s2⟩ ⟨h1, h2, h3, h4, h5, h6⟩
      rw [(deref_mut_val nx s2).1] at h2 h3 h5 h6
      rw [deref_val] at h3 h4
      simp only at h1 h2 h3 h4 h5 h6 ⊢
      apply WP.spec_bind (Pₘ := fun r => r.1.val = s2.val ∧ r.2 = (b || changed))
      · split
        · rename_i t; rw [WP.spec_ok]; exact ⟨(deref_mut_val nx s2).2, by simp [t]⟩
        · rename_i t; rw [WP.spec_ok]; exact ⟨(deref_mut_val nx s2).2, by simp [t]⟩
      rintro ⟨nx1, ch1⟩ ⟨e1, e2⟩
      simp only at e1 e2 ⊢
      subst e2
      step as ⟨j, hj⟩
      rw [hj, e1]
      refine ⟨by scalar_tac, h1, fun y => Nat.le_trans (mono y) (h2 y), fun y l l1 hl => ?_,
        fun x mx y l l1 l4 q => ?_, fun t => ?_, fun t => ?_, by scalar_tac⟩
      · rcases h3 y l l1 hl with q | q
        · rcases sound y l l1 q with q | ⟨x, mx, q⟩
          · exact .inl q
          · exact .inr ⟨x, (mem_take_succ hil).mpr (.inl mx), q⟩
        · exact .inr ⟨c, (mem_take_succ hil).mpr (.inr hc), q⟩
      · rcases (mem_take_succ hil).mp mx with mx | e
        · exact Nat.le_trans (whole x mx y l l1 l4 q) (h2 y)
        · rw [e, ← hc] at q; exact h4 y l l1 l4 q
      · rcases Bool.or_eq_true_iff.mp t with t | t
        · exact Nat.lt_of_le_of_lt (total_le mono) (h5 t)
        · exact Nat.lt_of_lt_of_le (rose t) (total_le h2)
      · obtain ⟨t1, t2⟩ := Bool.or_eq_false_iff.mp t
        rw [h6 t1, same t2]
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by scalar_tac)] at sound whole
      exact ⟨len, mono, sound, whole, rose, same⟩
  · refine ⟨by simp, by rw [hn]; exact cu.len, ?_, ?_, by simp, by simp, fun _ => hn⟩
    · intro y; rw [hn]
    · intro y l _ h; rw [hn] at h; exact .inl h

/-- `live_caps`'s first loop: every edge in a context starts from `Relay`, at
most. -/
theorem eval.live_caps_loop0.spec (contexts : Slice eval.Context)
    (cw : ∀ c ∈ contexts.val, CtxWf g c) (caps : alloc.vec.Vec U8)
    (hc : caps.val.length = g.edges.val.length) :
    eval.live_caps_loop0 contexts caps 0#usize ⦃ r => r.val.length = g.edges.val.length ∧
      ∀ i : Nat, ((∃ x ∈ contexts.val, ∃ y ∈ x.edges.val, y.val = i) →
          cap r.val i = min (cap caps.val i) 1) ∧
        ((¬∃ x ∈ contexts.val, ∃ y ∈ x.edges.val, y.val = i) → cap r.val i = cap caps.val i) ⦄ := by
  unfold eval.live_caps_loop0
  apply loop.spec_decr_nat (fun p => contexts.length - p.2.val)
    (fun p => p.2.val ≤ contexts.length ∧ p.1.val.length = g.edges.val.length ∧
      ∀ i : Nat, ((∃ x ∈ contexts.val.take p.2.val, ∃ y ∈ x.edges.val, y.val = i) →
          cap p.1.val i = min (cap caps.val i) 1) ∧
        ((¬∃ x ∈ contexts.val.take p.2.val, ∃ y ∈ x.edges.val, y.val = i) →
          cap p.1.val i = cap caps.val i))
  · rintro ⟨cs, k⟩ ⟨hk, len, inv⟩
    simp only at hk len inv ⊢
    unfold eval.live_caps_loop0.body
    dsimp only
    split
    · rename_i hlt
      have hkl : k.val < contexts.val.length := by scalar_tac
      step as ⟨c, hc'⟩
      have mc : c ∈ contexts.val := by rw [hc']; exact List.getElem_mem _
      apply WP.spec_bind (Pₘ := fun r => r = cs.deref_mut)
      · simp [lift]
      rintro _ rfl
      apply WP.spec_bind (eval.lower_caps.spec c.edges.deref cs.deref_mut.1 (by
        rw [deref_val, (deref_mut_val cs cs.deref_mut.1).1, len]; exact (cw c mc).within))
      rintro s2 ⟨h1, h2⟩
      rw [(deref_mut_val cs s2).1] at h1 h2
      rw [deref_val] at h2
      step as ⟨j, hj⟩
      refine ⟨by scalar_tac, h1.trans len, fun i => ?_, by scalar_tac⟩
      rw [show ({ slice := s2 } : alloc.vec.Vec U8).val = s2.val from rfl]
      have split_ : (∃ x ∈ contexts.val.take (k.val + 1), ∃ y ∈ x.edges.val, y.val = i) ↔
          (∃ x ∈ contexts.val.take k.val, ∃ y ∈ x.edges.val, y.val = i) ∨
            ∃ y ∈ c.edges.val, y.val = i := by
        constructor
        · rintro ⟨x, mx, q⟩
          rcases (mem_take_succ hkl).mp mx with mx | e
          · exact .inl ⟨x, mx, q⟩
          · rw [e, ← hc'] at q; exact .inr q
        · rintro (⟨x, mx, q⟩ | q)
          · exact ⟨x, (mem_take_succ hkl).mpr (.inl mx), q⟩
          · exact ⟨c, (mem_take_succ hkl).mpr (.inr hc'), q⟩
      have goal : ((∃ x ∈ contexts.val.take (k.val + 1), ∃ y ∈ x.edges.val, y.val = i) →
            cap s2.val i = min (cap caps.val i) 1) ∧
          ((¬∃ x ∈ contexts.val.take (k.val + 1), ∃ y ∈ x.edges.val, y.val = i) →
            cap s2.val i = cap caps.val i) := by
        rw [split_]
        by_cases a : ∃ x ∈ contexts.val.take k.val, ∃ y ∈ x.edges.val, y.val = i
        · have v := (inv i).1 a
          refine ⟨fun _ => ?_, fun t => absurd (.inl a) t⟩
          by_cases b : ∃ y ∈ c.edges.val, y.val = i
          · rw [(h2 i).1 b, v]; omega
          · rw [(h2 i).2 b, v]
        · have v := (inv i).2 a
          by_cases b : ∃ y ∈ c.edges.val, y.val = i
          · exact ⟨fun _ => by rw [(h2 i).1 b, v], fun t => absurd (.inr b) t⟩
          · exact ⟨fun t => absurd t (not_or.mpr ⟨a, b⟩), fun _ => by rw [(h2 i).2 b, v]⟩
      simp only [hj]
      simpa using goal
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by scalar_tac)] at inv
      exact ⟨len, inv⟩
  · exact ⟨by simp, hc, fun i => ⟨by simp, fun _ => rfl⟩⟩

/-- Cloning a vector of levels gives the same vector. -/
@[step]
theorem clone_levels.spec (v : alloc.vec.Vec U8) :
    alloc.vec.CloneVec.clone core.clone.CloneU8 v ⦃ r => r = v ⦄ := by
  unfold alloc.vec.CloneVec.clone
  apply WP.spec_bind (Slice.clone_spec (fun x _ => by simp))
  rintro _ rfl
  rw [WP.spec_ok]

/-- _The invariant of `live_caps`._ A dead edge has no cap, and an uncovered live
one has its power. A covered live edge has a cap, and conveys it in the model. -/
structure Rising (g : eval.Graph) (S : CertSet) (caps : List U8) : Prop where
  within : CapsIn g caps
  dead : ∀ (i : Nat) h, S.delegations[i]? = some h → ¬Conveys S h .relay → cap caps i = 0
  uncovered : ∀ (i : Nat) h, S.delegations[i]? = some h → touched S h = false →
    Conveys S h .relay → cap caps i = h.power.rank + 1
  covered : ∀ (i : Nat) h, S.delegations[i]? = some h → touched S h = true →
    Conveys S h .relay → 1 ≤ cap caps i
  sound : ∀ l, SoundAt S caps l

/-- _What `live_caps` returns._ A dead edge has no cap, an uncovered live one has its
power, and a covered one has exactly the level its delegation conveys. -/
structure Capped (g : eval.Graph) (S : CertSet) (caps : List U8) : Prop where
  within : CapsIn g caps
  dead : ∀ (i : Nat) h, S.delegations[i]? = some h → ¬Conveys S h .relay → cap caps i = 0
  uncovered : ∀ (i : Nat) h, S.delegations[i]? = some h → touched S h = false →
    Conveys S h .relay → cap caps i = h.power.rank + 1
  covered : ∀ (i : Nat) h, S.delegations[i]? = some h → touched S h = true →
    ∀ l : Power, l.rank + 1 ≤ cap caps i ↔ Conveys S h l

/-- An edge that a context raises to `l` conveys `l` in the model. -/
theorem Rising.conveys {caps : List U8} (r : Rising g S caps) (st : Stands g S)
    {c : eval.Coverage} (cov : Covers g S c) {x : eval.Context} (mx : x ∈ c.contexts.val)
    {i : Nat} {h : Delegation} (hh : S.delegations[i]? = some h) {l : Power}
    (q : Raises g x caps (l.rank + 1) i) : Conveys S h l := by
  obtain ⟨⟨y, my, rfl⟩, _, ⟨e, he, lp⟩, e', he', d⟩ := q
  obtain rfl : e = e' := Option.some.inj (he.symm.trans he')
  obtain ⟨h', hh', _, na, fl⟩ := cov.of_mem st mx my
  obtain rfl : h' = h := Option.some.inj (hh'.symm.trans hh)
  have hn := st.names _ e h' he hh
  have ws := (st.wf.within e (List.mem_of_getElem? he)).2.2
  have hp := hn.power_eq
  refine (r.sound l).conveys r.within st (List.mem_of_getElem? hh) na
    ((Power.le_iff _ _).mpr (by omega)) ?_
  rw [← hn.subject, ← hn.issuer]
  exact (r.within.derives_iff st fl ws).mp d

/-- A round of caps keeps the invariant. -/
theorem Rising.next {caps next : List U8} (r : Rising g S caps) (st : Stands g S)
    {c : eval.Coverage} (cov : Covers g S c) (len : next.length = g.edges.val.length)
    (mono : ∀ y, cap caps y ≤ cap next y)
    (sound : ∀ y l : Nat, 1 ≤ l → l ≤ cap next y → l ≤ cap caps y ∨
      ∃ x ∈ c.contexts.val, Raises g x caps l y) : Rising g S next := by
  -- an edge in no context, or dead, keeps its cap
  have keep : ∀ (i : Nat), (∀ x ∈ c.contexts.val, ∀ l, ¬Raises g x caps l i) →
      cap next i = cap caps i := by
    intro i no
    apply Nat.le_antisymm _ (mono i)
    rcases Nat.eq_zero_or_pos (cap next i) with h0 | h0
    · omega
    · rcases sound i _ h0 (Nat.le_refl _) with q | ⟨x, mx, q⟩
      · exact q
      · exact absurd q (no x mx _)
  refine ⟨⟨len, fun i e he => ?_⟩, fun i h hh k => ?_, fun i h hh t k => ?_,
    fun i h hh t k => Nat.le_trans (r.covered i h hh t k) (mono i), fun l i h hh hl t => ?_⟩
  · rcases Nat.eq_zero_or_pos (cap next i) with h0 | h0
    · omega
    · rcases sound i _ h0 (Nat.le_refl _) with q | ⟨x, _, _, _, ⟨e', he', lp⟩, _⟩
      · exact Nat.le_trans q (r.within.le i e he)
      · rw [Option.some.inj (he.symm.trans he')]; exact lp
  · rw [keep i fun x _ l q => q.2.1 (r.dead i h hh k)]; exact r.dead i h hh k
  · rw [keep i fun x mx l q => ?_]
    · exact r.uncovered i h hh t k
    · obtain ⟨⟨y, my, rfl⟩, _⟩ := q
      obtain ⟨h', hh', t', _⟩ := cov.of_mem st mx my
      obtain rfl : h' = h := Option.some.inj (hh'.symm.trans hh)
      rw [t] at t'; cases t'
  · rcases sound i _ (by omega) hl with q | ⟨x, mx, q⟩
    · exact r.sound l i h hh q t
    · exact r.conveys st cov mx hh q

/-- _When a round raises nothing, the caps are exact._ -/
theorem Rising.capped {caps : List U8} (r : Rising g S caps) (st : Stands g S)
    {c : eval.Coverage} (cov : Covers g S c)
    (fixed : ∀ x ∈ c.contexts.val, ∀ y l : Nat, 1 ≤ l → l ≤ 4 → Raises g x caps l y →
      l ≤ cap caps y) :
    Capped g S caps ∧ ∀ l, ClosedAt S caps l := by
  have closed : ∀ l, ClosedAt S caps l := by
    intro l i h hh na lp d
    have k := (r.sound l).conveys r.within st (List.mem_of_getElem? hh) na lp d
    have live := k.lower (Power.relay_le l)
    cases t : touched S h with
    | false =>
      rw [r.uncovered i h hh t live]
      rw [Power.le_iff] at lp; omega
    | true =>
      obtain ⟨x, mx, hex, y, my, rfl⟩ := cov.grouped hh t na d
      obtain ⟨e, he, hn⟩ := st.edge hh
      have ws := (st.wf.within e (List.mem_of_getElem? he)).2.2
      have hp := hn.power_eq
      have h1 := r.covered _ h hh t live
      have h4 := l.rank_le
      rw [Power.le_iff] at lp
      refine fixed x mx _ _ (by omega) (by omega)
        ⟨⟨y, my, rfl⟩, by omega, ⟨e, he, by omega⟩, e, he, ?_⟩
      rw [hn.subject, hn.issuer, hex]
      exact (r.within.derives_iff st (fun z hz => flag_mask hz)
        (by rw [← hn.subject]; exact ws)).mpr d
  exact ⟨⟨r.within, r.dead, r.uncovered, fun i h hh t l =>
    ⟨fun hl => r.sound l i h hh hl t, fun k => (closed l).cap r.within st hh k⟩⟩, closed⟩

/-- _`live_caps` computes the model's caps,_ given its live set. -/
theorem eval.live_caps.spec (st : Stands g S) {c : eval.Coverage} (cov : Covers g S c)
    (live : alloc.vec.Vec U8) (lv : Live g S live.val) :
    eval.live_caps g c.contexts.deref live
      ⦃ r => Capped g S r.val ∧ ∀ l, ClosedAt S r.val l ⦄ := by
  unfold eval.live_caps
  apply WP.spec_bind (eval.live_caps_loop0.spec c.contexts.deref
    (by rw [deref_val]; exact cov.ctx st) live lv.len)
  rintro caps0 ⟨len0, h0⟩
  rw [deref_val] at h0
  -- exactly the covered live edges start from `Relay`
  have grouped : ∀ (i : Nat) h, S.delegations[i]? = some h → Conveys S h .relay →
      ((∃ x ∈ c.contexts.val, ∃ y ∈ x.edges.val, y.val = i) ↔ touched S h = true) := by
    intro i h hh k
    constructor
    · rintro ⟨x, mx, y, my, rfl⟩
      obtain ⟨h', hh', t, _⟩ := cov.of_mem st mx my
      obtain rfl : h' = h := Option.some.inj (hh'.symm.trans hh)
      exact t
    · intro t
      obtain ⟨x, mx, _, y, my, hy⟩ := cov.grouped hh t k.audience k.route
      exact ⟨x, mx, y, my, hy⟩
  have value : ∀ (i : Nat) h, S.delegations[i]? = some h → Conveys S h .relay →
      cap caps0.val i = if touched S h = true then 1 else h.power.rank + 1 := by
    intro i h hh k
    have a := lv.alive i h hh k
    split
    · rename_i t
      rw [(h0 i).1 ((grouped i h hh k).mpr t), a]; omega
    · rename_i t
      rw [(h0 i).2 fun q => t ((grouped i h hh k).mp q), a]
  have zero : ∀ (i : Nat) h, S.delegations[i]? = some h → ¬Conveys S h .relay →
      cap caps0.val i = 0 := by
    intro i h hh k
    have a := lv.dead i h hh k
    by_cases q : ∃ x ∈ c.contexts.val, ∃ y ∈ x.edges.val, y.val = i
    · rw [(h0 i).1 q, a]; rfl
    · rw [(h0 i).2 q, a]
  have start : Rising g S caps0.val := by
    refine ⟨⟨len0, fun i e he => ?_⟩, zero, fun i h hh t k => ?_, fun i h hh t k => ?_,
      fun l i h hh hl t => ?_⟩
    · obtain ⟨h, hh, hn⟩ := st.delegation he
      have := hn.power_eq
      by_cases k : Conveys S h .relay
      · rw [value i h hh k]; split <;> omega
      · rw [zero i h hh k]; omega
    · rw [value i h hh k]; simp [t]
    · rw [value i h hh k]; simp [t]
    · by_cases k : Conveys S h .relay
      · rw [value i h hh k, ite_eq_left t] at hl
        have : l = .relay := by cases l <;> simp [Power.rank] at hl ⊢
        rw [this]; exact k
      · rw [zero i h hh k] at hl; omega
  unfold eval.live_caps_loop1
  apply loop.spec_decr_nat
    (fun p => g.edges.val.length * 4 - total g.edges.val.length p.val)
    (fun p => Rising g S p.val)
  · intro caps r
    change Rising g S caps.val at r
    unfold eval.live_caps_loop1.body
    step as ⟨nx, hnx⟩
    apply WP.spec_bind (eval.live_caps_loop1_loop0.spec st c.contexts.deref
      (by rw [deref_val]; exact cov.ctx st) caps r.within nx (by rw [hnx]))
    rintro ⟨nx1, changed, i⟩ ⟨h1, h2, h3, h4, h5, h6⟩
    rw [deref_val] at h3 h4
    simp only at h1 h2 h3 h4 h5 h6
    cases changed with
    | true =>
      change WP.spec (Result.ok (ControlFlow.cont nx1)) _
      rw [WP.spec_ok]
      have r1 := r.next st cov h1 h2 h3
      refine ⟨r1, ?_⟩
      have := h5 rfl
      have top : total g.edges.val.length nx1.val ≤ g.edges.val.length * 4 := by
        unfold total
        refine Nat.le_trans (Finset.sum_le_card_nsmul _ _ 4 fun i _ => r1.within.le_admin st i) ?_
        simp
      omega
    | false =>
      change WP.spec (Result.ok (ControlFlow.done caps)) _
      rw [WP.spec_ok]
      refine r.capped st cov fun x mx y l l1 l4 q => ?_
      have := h4 x mx y l l1 l4 q
      rwa [h6 rfl] at this
  · exact start

end

end keyline_kernel
