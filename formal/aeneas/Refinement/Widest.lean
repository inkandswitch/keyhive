import Refinement.Queues

/-!
# One pass of the search

`eval.widest` finds the widest paths from one root with four queues, one per
level, emptied from Admin down. A step never raises a level, so when a node is
first taken from a queue, no wider path to it can turn up later, and its level
is final. `Pass` is that argument as an invariant, and `Pass.settle` is its one
real step. `eval.widest.spec` is the result: the row a pass returns is exactly
what `Path` allows.
-/

open Aeneas Aeneas.Std Result Keyline Keyline.Refinement

namespace keyline_kernel

/-- Writing one level changes that level and no other. -/
theorem cap_set {levels : List U8} {i x : Nat} {v : U8} (h : i < levels.length) :
    cap (levels.set i v) x = if x = i then v.val else cap levels x := by
  unfold cap
  rw [List.getElem?_set]
  by_cases e : i = x
  · subst e; simp [h]
  · simp [e, Ne.symm e]

/-- The most a pass queues when it settles `a`: one node per edge `a` issued
about the root, and one per member of `a`. -/
def cost (g : eval.Graph) (rows : List (alloc.vec.Vec eval.Entry)) (root a : Nat) : Nat :=
  (row g.about.val root).countP (issuedBy g a) + if a = root then 0 else (row rows a).length

/-- The most a pass has yet to queue: the cost of every node not settled. -/
def pending (g : eval.Graph) (rows : List (alloc.vec.Vec eval.Entry)) (root : Nat)
    (best : List U8) : Nat :=
  ∑ a ∈ Finset.range g.about.val.length, if cap best a = 0 then cost g rows root a else 0

/-- The most one queue of a pass can hold: the root, an entry per edge about it,
and one per entry of any row. -/
def roomFor (g : eval.Graph) (rows : List (alloc.vec.Vec eval.Entry)) (root : Nat) : Nat :=
  1 + (row g.about.val root).length +
    ∑ a ∈ Finset.range g.about.val.length, (row rows a).length

/-- Each edge has one issuer, so counting edges by issuer counts each at most
once. -/
theorem sum_issued_le (g : eval.Graph) (n : Nat) (l : List eval.EdgeId) :
    ∑ a ∈ Finset.range n, l.countP (issuedBy g a) ≤ l.length := by
  induction l with
  | nil => simp
  | cons h t ih =>
    simp only [List.countP_cons, Finset.sum_add_distrib, List.length_cons]
    have : ∑ a ∈ Finset.range n, (if issuedBy g a h = true then 1 else 0) ≤ 1 := by
      rw [← Finset.card_filter, Finset.card_le_one]
      intro a ma b mb
      simp only [Finset.mem_filter, issuedBy, beq_iff_eq] at ma mb
      rw [ma.2] at mb
      exact Option.some.inj mb.2
    omega

/-- A pass that has settled nothing has room for all it may queue. -/
theorem pending_start {g : eval.Graph} {rows : List (alloc.vec.Vec eval.Entry)} {root : Nat}
    {best : List U8} : 1 + pending g rows root best ≤ roomFor g rows root := by
  have h1 := sum_issued_le g g.about.val.length (row g.about.val root)
  have h2 : pending g rows root best ≤ ∑ a ∈ Finset.range g.about.val.length,
      ((row g.about.val root).countP (issuedBy g a) + (row rows a).length) := by
    apply Finset.sum_le_sum
    intro a _
    unfold cost
    split
    · split <;> omega
    · omega
  rw [Finset.sum_add_distrib] at h2
  unfold roomFor
  omega

/-- Settling a node spends its cost. -/
theorem pending_settle {g : eval.Graph} {rows : List (alloc.vec.Vec eval.Entry)} {root : Nat}
    {best : List U8} {a : Nat} {v : U8} (ha : a < g.about.val.length)
    (hl : best.length = g.about.val.length) (h0 : cap best a = 0) (hv : v.val ≠ 0) :
    pending g rows root (best.set a v) + cost g rows root a = pending g rows root best := by
  unfold pending
  have ma := Finset.mem_range.mpr ha
  rw [← Finset.add_sum_erase _ _ ma, ← Finset.add_sum_erase _ _ ma]
  simp only [cap_set (hl ▸ ha), ↓reduceIte, hv, h0]
  have : ∀ x ∈ (Finset.range g.about.val.length).erase a,
      (if (if x = a then v.val else cap best x) = 0 then cost g rows root x else 0) =
        if cap best x = 0 then cost g rows root x else 0 := by
    intro x mx
    rw [ite_eq_right (Finset.ne_of_mem_erase mx)]
  rw [Finset.sum_congr rfl this]
  omega

section
variable (g : eval.Graph) (ex : List Bool) (caps : List U8)
  (rows : List (alloc.vec.Vec eval.Entry)) (root : Nat)

/-- _The invariant of a pass,_ once every queue above level `L` is done.

- What is settled or queued has a path at that level (`settled`, `queued`).
- The root is queued, and so is everything one step from a settled node
  (`start`, `steps`).
- Everything in a finished queue is settled at least that high (`done`), and
  nothing is settled below `L` (`high`). -/
structure Pass (L : Nat) (best : List U8) (q : List (alloc.vec.Vec eval.Node)) : Prop where
  blen : best.length = g.about.val.length
  qlen : q.length = 5
  le_admin : ∀ x, cap best x ≤ 4
  high : ∀ x, cap best x ≠ 0 → L ≤ cap best x
  settled : ∀ x, cap best x ≠ 0 → Path g ex caps rows root (cap best x) x
  queued : ∀ l, 1 ≤ l → ∀ y ∈ row q l, Path g ex caps rows root l y.val
  start : flag ex root = false → ∃ y ∈ row q 4, y.val = root
  steps : ∀ a y w, cap best a ≠ 0 → Arc g caps rows root a y w → flag ex y = false →
    ∃ z ∈ row q (min (cap best a) w), z.val = y
  done : ∀ l, L < l → ∀ y ∈ row q l, l ≤ cap best y.val
  room : ∀ l, (row q l).length + pending g rows root best ≤ roomFor g rows root

end

section
variable {g : eval.Graph} {ex : List Bool} {caps : List U8}
  {rows : List (alloc.vec.Vec eval.Entry)} {root : Nat}

/-- The two kinds of arc, with the endpoints as equations. -/
theorem arc_iff {a y w : Nat} : Arc g caps rows root a y w ↔
    (∃ h ∈ row g.about.val root, ∃ e, g.edges.val[h.val]? = some e ∧ e.issuer.val = a ∧
      e.audience.val = y ∧ w = cap caps h.val) ∨
    (a ≠ root ∧ ∃ m ∈ row rows a, m.node.val = y ∧ w = m.level.val) := by
  constructor
  · intro st
    cases st with
    | edge mh he => exact .inl ⟨_, mh, _, he, rfl, rfl, rfl⟩
    | member ne mm => exact .inr ⟨ne, _, mm, rfl, rfl⟩
  · rintro (⟨h, mh, e, he, rfl, rfl, rfl⟩ | ⟨ne, m, mm, rfl, rfl⟩)
    · exact .edge mh he
    · exact .member ne mm

/-- An arc leads to a machine index. -/
theorem Arc.node {a y w : Nat} (st : Arc g caps rows root a y w) : ∃ z : eval.Node, z.val = y := by
  rcases arc_iff.mp st with ⟨_, _, e, _, _, h, _⟩ | ⟨_, m, _, h, _⟩
  · exact ⟨_, h⟩
  · exact ⟨_, h⟩

/-- A path stays inside the graph. -/
theorem Path.within {n : Nat} (hn : n = g.about.val.length) (wf : GraphWf g)
    (ok : ∀ s, RowOk n (row rows s)) (hr : root < n) {l x : Nat}
    (h : Path g ex caps rows root l x) : x < n := by
  cases h with
  | root _ => exact hr
  | step _ a _ _ =>
    cases a with
    | edge _ he => rw [hn]; exact (wf.within _ (List.mem_of_getElem? he)).2.1
    | member _ mm => exact (ok _).within _ mm

/-- What settling `a` at level `L` queues: every node one step from it, at the
lesser of the step's width and `L`. -/
def StepsFrom (g : eval.Graph) (ex : List Bool) (caps : List U8)
    (rows : List (alloc.vec.Vec eval.Entry)) (root L a l y : Nat) : Prop :=
  flag ex y = false ∧ ∃ w, Arc g caps rows root a y w ∧ l = min L w

/-- _Settling a node keeps the invariant._ `a` came from the queue of level `L`
and was not settled; it is settled at `L`, and what is one step from it is
queued. -/
theorem Pass.settle {L : Nat} {best : List U8} {q q' : List (alloc.vec.Vec eval.Node)}
    (p : Pass g ex caps rows root L best q) {a : eval.Node} {v : U8} (hv : v.val = L)
    (h1 : 1 ≤ L) (h4 : L ≤ 4) (ma : a ∈ row q L) (ha : a.val < g.about.val.length)
    (h0 : cap best a.val = 0)
    (push : Pushed q q' (StepsFrom g ex caps rows root L a.val) (cost g rows root a.val)) :
    Pass g ex caps rows root L (best.set a.val v) q' := by
  have hset : ∀ x, cap (best.set a.val v) x = if x = a.val then L else cap best x := by
    intro x; rw [cap_set (by rw [p.blen]; exact ha), hv]
  have keep : ∀ l y, y ∈ row q l → y ∈ row q' l := by
    intro l y my
    obtain ⟨t, e, _, _⟩ := push.2 l
    rw [e]; exact List.mem_append_left _ my
  have split : ∀ l y, y ∈ row q' l → y ∈ row q l ∨ StepsFrom g ex caps rows root L a.val l y.val := by
    intro l y my
    obtain ⟨t, e, _, ht⟩ := push.2 l
    rw [e, List.mem_append, ht] at my
    exact my
  have ph := p.queued L h1 a ma
  refine ⟨by simp [p.blen], by rw [push.1, p.qlen], fun x => ?_, fun x hx => ?_, fun x hx => ?_,
    fun l hl y my => ?_, fun hr => ?_, fun b y w hb st hy => ?_, fun l hl y my => ?_, fun l => ?_⟩
  · rw [hset]; split
    · exact h4
    · exact p.le_admin x
  · rw [hset] at hx ⊢; split
    · omega
    · rename_i e; rw [ite_eq_right e] at hx; exact p.high x hx
  · rw [hset] at hx ⊢; split
    · rename_i e; rw [e]; exact ph
    · rename_i e; rw [ite_eq_right e] at hx; exact p.settled x hx
  · rcases split l y my with my | ⟨hy, w, st, e⟩
    · exact p.queued l hl y my
    · exact .step (ph.lower (by omega)) st (by omega) hy
  · obtain ⟨y, my, e⟩ := p.start hr
    exact ⟨y, keep _ y my, e⟩
  · rw [hset] at hb ⊢
    by_cases e : b = a.val
    · subst e
      rw [ite_eq_left rfl]
      obtain ⟨t, et, _, ht⟩ := push.2 (min L w)
      obtain ⟨z, rfl⟩ := st.node
      refine ⟨z, ?_, rfl⟩
      rw [et]
      exact List.mem_append_right _ ((ht _).mpr ⟨hy, w, st, rfl⟩)
    · rw [ite_eq_right e] at hb ⊢
      obtain ⟨z, mz, hz⟩ := p.steps b y w hb st hy
      exact ⟨z, keep _ z mz, hz⟩
  · rcases split l y my with my | ⟨_, w, _, e⟩
    · have := p.done l hl y my
      rw [hset]; split
      · rename_i e; rw [e, h0] at this; omega
      · exact this
    · omega
  · obtain ⟨t, e, len, _⟩ := push.2 l
    have := p.room l
    have := pending_settle (rows := rows) (root := root) ha p.blen h0 (v := v) (by omega)
    rw [e, List.length_append]
    omega

/-- When every queue is done, what is settled is exactly what has a path. -/
theorem Pass.complete {best : List U8} {q : List (alloc.vec.Vec eval.Node)}
    (p : Pass g ex caps rows root 0 best q) {l x : Nat} (h1 : 1 ≤ l) (h4 : l ≤ 4) :
    l ≤ cap best x ↔ Path g ex caps rows root l x := by
  constructor
  · intro h
    exact (p.settled x (by omega)).lower h
  · intro h
    induction h with
    | root hr =>
      obtain ⟨y, my, e⟩ := p.start hr
      have := p.done 4 (by omega) y my
      rw [e] at this; omega
    | @step a y w _ st le hy ih =>
      obtain ⟨z, mz, e⟩ := p.steps a y w (by omega) st hy
      have := p.done (min (cap best a) w) (by omega) z mz
      rw [e] at this; omega

end

/-- What `widest` assumes: a graph as `State` keeps it, one flag per node, one
cap per edge, rows in order, a root in the graph, and room for the queues. -/
structure PassInput (g : eval.Graph) (root : eval.Node) (excluded : List Bool) (caps : List U8)
    (rows : List (alloc.vec.Vec eval.Entry)) : Prop where
  wf : GraphWf g
  inside : root.val < g.about.val.length
  flags : excluded.length = g.about.val.length
  capped : caps.length = g.edges.val.length
  len : rows.length = g.about.val.length
  ok : ∀ s, RowOk g.about.val.length (row rows s)
  room : roomFor g rows root.val ≤ Usize.max

/-- One queue, emptied: afterwards everything in it is settled at `level` or
higher. -/
@[step]
theorem eval.widest_loop0_loop0.spec (g : eval.Graph) (root : eval.Node) (excluded : Slice Bool)
    (caps : Slice U8) (rows : Slice (alloc.vec.Vec eval.Entry)) (best : alloc.vec.Vec U8)
    (queues : alloc.vec.Vec (alloc.vec.Vec eval.Node)) (level : U8)
    (inp : PassInput g root excluded.val caps.val rows.val)
    (h1 : 1 ≤ level.val) (h4 : level.val ≤ 4)
    (p : Pass g excluded.val caps.val rows.val root.val level.val best.val queues.val) :
    eval.widest_loop0_loop0 g.edges g.about root excluded caps rows best queues level 0#usize
      ⦃ r => Pass g excluded.val caps.val rows.val root.val (level.val - 1) r.1.val r.2.val ⦄ := by
  unfold eval.widest_loop0_loop0
  apply loop.spec_decr_nat (fun p => roomFor g rows.val root.val - p.2.2.val)
    (fun p => p.2.2.val ≤ (row p.2.1.val level.val).length ∧
      Pass g excluded.val caps.val rows.val root.val level.val p.1.val p.2.1.val ∧
      ∀ y ∈ (row p.2.1.val level.val).take p.2.2.val, level.val ≤ cap p.1.val y.val)
  · rintro ⟨b, q, i⟩ ⟨hi, p, pre⟩
    simp only at hi p pre ⊢
    unfold eval.widest_loop0_loop0.body
    step as ⟨lv, hlv⟩
    have hlv' : lv.val = level.val := by scalar_tac
    have hq := p.qlen
    step as ⟨v, hv⟩
    have hvr : v.val = row q.val level.val := by
      rw [row_eq (by omega), hv]; simp only [hlv']
    split
    · rename_i hlt
      have hil : i.val < v.val.length := by scalar_tac
      have hil' : i.val < (row q.val level.val).length := by rw [← hvr]; exact hil
      step as ⟨lv2, hlv2⟩
      obtain rfl : lv2 = lv := by rw [hlv2, hlv]
      step as ⟨v2, hv2⟩
      obtain rfl : v2 = v := by rw [hv2, hv]
      step as ⟨node, hnode⟩
      have hnode' : node = (row q.val level.val)[i.val] := by simp only [hnode, hvr]
      have mn : node ∈ row q.val level.val := by rw [hnode']; exact List.getElem_mem _
      have hn := (p.queued _ h1 node mn).within rfl inp.wf inp.ok inp.inside
      have hnb : node.val < b.val.length := by rw [p.blen]; exact hn
      step as ⟨c, hc⟩
      have hcap : cap b.val node.val = c.val := by simp [cap, hnb, hc]
      apply WP.spec_bind (Pₘ := fun r =>
        Pass g excluded.val caps.val rows.val root.val level.val r.1.val r.2.val ∧
          level.val ≤ cap r.1.val node.val ∧ (∀ x, cap b.val x ≤ cap r.1.val x) ∧
          row q.val level.val <+: row r.2.val level.val)
      · split
        · rename_i h0
          have hc0 : cap b.val node.val = 0 := by rw [hcap, h0]; simp [eval.NONE]
          have spent := pending_settle (rows := rows.val) (root := root.val) hn p.blen hc0
            (v := level) (by omega)
          have room : ∀ l, (row q.val l).length + cost g rows.val root.val node.val ≤ Usize.max :=
            fun l => by have := p.room l; have := inp.room; omega
          -- however the step is taken, queueing what it should is enough
          have enough : ∀ q' : List (alloc.vec.Vec eval.Node),
              Pushed q.val q' (StepsFrom g excluded.val caps.val rows.val root.val level.val node.val)
                (cost g rows.val root.val node.val) →
              Pass g excluded.val caps.val rows.val root.val level.val (b.val.set node.val level) q' ∧
                level.val ≤ cap (b.val.set node.val level) node.val ∧
                (∀ x, cap b.val x ≤ cap (b.val.set node.val level) x) ∧
                row q.val level.val <+: row q' level.val := by
            intro q' push
            refine ⟨p.settle rfl h1 h4 mn hn hc0 push, by rw [cap_set hnb]; simp, fun x => ?_, ?_⟩
            · rw [cap_set hnb]; split
              · rename_i e; rw [e, hc0]; omega
              · exact Nat.le_refl _
            · obtain ⟨t, e, _, _⟩ := push.2 level.val
              exact ⟨t, e.symm⟩
          step as ⟨old, back, _, hback⟩
          apply WP.spec_bind (Pₘ := fun r => r = q.deref_mut)
          · simp [lift]
          rintro _ rfl
          apply WP.spec_bind
          · exact eval.step_along_edges.spec g inp.wf root node level excluded caps q.deref_mut.1
              inp.inside inp.flags inp.capped (by rw [(deref_mut_val q q.deref_mut.1).1]; omega)
              (fun l => by
                rw [(deref_mut_val q q.deref_mut.1).1]
                have := room l; unfold cost at this; omega)
          intro s1 push1
          rw [(deref_mut_val q s1).1] at push1
          step as ⟨ne, hne⟩
          split
          · rename_i h
            have ne' := hne.mp h
            have hnr : node.val < rows.val.length := by rw [inp.len]; exact hn
            step as ⟨members, hmem⟩
            have hmr : members.val = row rows.val node.val := by rw [row_eq hnr, hmem]
            have hcost : cost g rows.val root.val node.val =
                (row g.about.val root.val).countP (issuedBy g node.val) + members.val.length := by
              unfold cost; rw [ite_eq_right ne', hmr]
            apply WP.spec_bind (Pₘ := fun r => r = (q.deref_mut.2 s1).deref_mut)
            · simp [lift]; rfl
            rintro _ rfl
            have e1 : (q.deref_mut.2 s1).deref_mut.1.val = s1.val := by
              rw [(deref_mut_val _ s1).1, (deref_mut_val q s1).2]
            apply WP.spec_bind
            · exact eval.step_into_members.spec members.deref level excluded
                (q.deref_mut.2 s1).deref_mut.1
                (by
                  intro m mm
                  rw [deref_val, hmr] at mm
                  rw [inp.flags]; exact (inp.ok _).within m mm)
                (by rw [e1, push1.1]; omega)
                (fun l => by
                  rw [e1, deref_val]
                  obtain ⟨t, e, len, _⟩ := push1.2 l
                  have := room l
                  rw [e, List.length_append]; omega)
            intro s4 push2
            rw [WP.spec_ok]
            rw [e1, deref_val] at push2
            simp only [hback, alloc.vec.Vec.set_val_eq]
            apply enough
            refine (push1.trans push2).congr (fun l y => ?_) (by omega)
            unfold StepsFrom
            constructor
            · rintro (⟨hy, a, ma, e, he, hi, hau, r⟩ | ⟨hy, m, mm, hm, r⟩)
              · exact ⟨hy, _, arc_iff.mpr (.inl ⟨a, ma, e, he, hi, hau, rfl⟩), r⟩
              · exact ⟨hy, _, arc_iff.mpr (.inr ⟨ne', m, by rw [← hmr]; exact mm, hm, rfl⟩), r⟩
            · rintro ⟨hy, w, st, r⟩
              rcases arc_iff.mp st with ⟨a, ma, e, he, hi, hau, rfl⟩ | ⟨_, m, mm, hm, rfl⟩
              · exact .inl ⟨hy, a, ma, e, he, hi, hau, r⟩
              · exact .inr ⟨hy, m, by rw [hmr]; exact mm, hm, r⟩
          · rename_i h
            have e : node.val = root.val := by by_contra c; exact h (hne.mpr c)
            rw [WP.spec_ok]
            simp only [hback, alloc.vec.Vec.set_val_eq]
            apply enough
            refine push1.congr (fun l y => ?_) (by unfold cost; omega)
            unfold StepsFrom
            constructor
            · rintro ⟨hy, a, ma, e, he, hi, hau, r⟩
              exact ⟨hy, _, arc_iff.mpr (.inl ⟨a, ma, e, he, hi, hau, rfl⟩), r⟩
            · rintro ⟨hy, w, st, r⟩
              rcases arc_iff.mp st with ⟨a, ma, e, he, hi, hau, rfl⟩ | ⟨c, _⟩
              · exact ⟨hy, a, ma, e, he, hi, hau, r⟩
              · exact absurd e c
        · rename_i h0
          rw [WP.spec_ok]
          have : cap b.val node.val ≠ 0 := by
            intro h; apply h0; apply UScalar.eq_of_val_eq; simp [eval.NONE, ← hcap, h]
          exact ⟨p, p.high _ this, fun _ => Nat.le_refl _, List.prefix_refl _⟩
      · rintro ⟨b1, q1⟩ ⟨p1, hn1, up, pfx⟩
        simp only at p1 hn1 up pfx ⊢
        step as ⟨j, hj⟩
        obtain ⟨t, et⟩ := pfx
        have hr := p1.room level.val
        rw [← et, List.length_append] at hr
        refine ⟨by rw [← et, List.length_append]; omega, p1, fun y my => ?_, by omega⟩
        rw [← et, hj, List.take_append_of_le_length (by omega)] at my
        rcases (mem_take_succ hil').mp my with my | e
        · exact Nat.le_trans (pre y my) (up _)
        · rw [e, ← hnode']; exact hn1
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by rw [← hvr]; scalar_tac)] at pre
      refine ⟨p.blen, p.qlen, p.le_admin, fun x hx => ?_, p.settled, p.queued, p.start, p.steps,
        fun l hl y my => ?_, p.room⟩
      · have := p.high x hx; simp only at this ⊢; omega
      · by_cases e : l = level.val
        · subst e; exact pre y my
        · exact p.done l (by omega) y my
  · exact ⟨by simp, p, by simp⟩

/-- _`widest` finds the widest paths._ The row it returns is in order, and gives
a node level `l` or more exactly when a path of that width reaches it. -/
@[step]
theorem eval.widest.spec (g : eval.Graph) (root : eval.Node) (excluded : Slice Bool)
    (caps : Slice U8) (rows : Slice (alloc.vec.Vec eval.Entry))
    (inp : PassInput g root excluded.val caps.val rows.val) :
    eval.widest g root excluded caps rows ⦃ r => RowOk g.about.val.length r.val ∧
      ∀ l x, 1 ≤ l → l ≤ 4 →
        (l ≤ lev r.val x ↔ Path g excluded.val caps.val rows.val root.val l x) ⦄ := by
  unfold eval.widest
  dsimp only
  step as ⟨best, hbest⟩
  step as ⟨four, hfour⟩
  have h4 : four.val = 4 := by rw [hfour]; simp [eval.ADMIN]
  step as ⟨five, hfive⟩
  step as ⟨queues, hql, hqe⟩
  apply WP.spec_bind (Pₘ := fun r => r = queues.deref_mut)
  · simp [lift]
  rintro _ rfl
  have eq0 := (deref_mut_val queues queues.deref_mut.1).1
  have hq5 : queues.val.length = 5 := by
    have : queues.val.length = five.val := hql
    omega
  apply WP.spec_bind
  · exact eval.relax.spec excluded root eval.ADMIN queues.deref_mut.1
      (by rw [inp.flags]; exact inp.inside) (by rw [eq0, hq5]; simp [eval.ADMIN])
      (fun l => by rw [eq0, hqe]; simp; scalar_tac)
  intro s1 push
  rw [eq0] at push
  dsimp only
  have none : ∀ x, cap best.val x = 0 := by
    intro x
    simp only [cap, hbest, List.getElem?_replicate]
    split <;> simp [eval.NONE]
  have hA : eval.ADMIN.val = 4 := by simp [eval.ADMIN]
  have start : Pass g excluded.val caps.val rows.val root.val 4 best.val
      (queues.deref_mut.2 s1).val := by
    rw [(deref_mut_val queues s1).2]
    refine ⟨by simp [hbest], by rw [push.1, hq5], fun x => by rw [none]; omega,
      fun x hx => absurd (none x) hx, fun x hx => absurd (none x) hx, fun l hl y my => ?_,
      fun hr => ?_, fun a y w ha => absurd (none a) ha, fun l hl y my => ?_, fun l => ?_⟩
    all_goals obtain ⟨t, e, len, ht⟩ := push.2 (by first | exact l | exact 4)
    · rw [e, hqe, List.nil_append, ht] at my
      obtain ⟨_, hy, hf⟩ := my
      rw [hy] at hf ⊢; exact .root hf
    · exact ⟨root, by rw [e]; exact List.mem_append_right _ ((ht _).mpr ⟨hA.symm, rfl, hr⟩), rfl⟩
    · rw [e, hqe, List.nil_append, ht] at my
      omega
    · rw [e, hqe, List.nil_append]
      have := pending_start (g := g) (rows := rows.val) (root := root.val) (best := best.val)
      omega
  apply WP.spec_bind (Pₘ := fun b : alloc.vec.Vec U8 =>
    ∃ q, Pass g excluded.val caps.val rows.val root.val 0 b.val q)
  · unfold eval.widest_loop0
    apply loop.spec_decr_nat (fun p => p.2.2.val)
      (fun p => p.2.2.val ≤ 4 ∧
        Pass g excluded.val caps.val rows.val root.val p.2.2.val p.1.val p.2.1.val)
    · rintro ⟨b, q, level⟩ ⟨hl, p⟩
      simp only at hl p ⊢
      unfold eval.widest_loop0.body
      split
      · rename_i hgt
        have h1 : 1 ≤ level.val := by simp [eval.NONE] at hgt; scalar_tac
        step with eval.widest_loop0_loop0.spec as ⟨b1, q1, p1⟩
        step as ⟨l1, hl1⟩
        have : l1.val = level.val - 1 := by scalar_tac
        exact ⟨by omega, by rw [this]; exact p1, by omega⟩
      · rename_i hle
        rw [WP.spec_ok]
        have h0 : level.val = 0 := by simp [eval.NONE] at hle; scalar_tac
        rw [h0] at p
        exact ⟨_, p⟩
    · exact ⟨by simp [eval.ADMIN], by rw [hA]; exact start⟩
  rintro b ⟨q, p⟩
  step as ⟨r, ok, hr⟩
  · rw [deref_val]; exact p.le_admin
  rw [deref_val] at ok hr
  exact ⟨by rw [← p.blen]; exact ok, fun l x h1 h4 => by rw [hr]; exact p.complete h1 h4⟩

end keyline_kernel
