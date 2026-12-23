import Refinement.Widest

/-!
# The search computes every derivable level

`eval.search` keeps a list of subjects to search, starting from its roots, and
passes over all of them until no row changes. A row that changes may name new
subjects, which join the list. `eval.search.spec` is the result: every level in
the rows it returns is derivable, and the rows of the roots, and of every subject
they reach, hold every level that is (`Found`).

The rows only rise, which is why the search stops: `mass` adds up every level,
and grows whenever a row changes.
-/

open Aeneas Aeneas.Std Result Keyline Keyline.Refinement

namespace keyline_kernel

/-- Distinct machine indexes drawn from a finite set are no more than it holds. -/
theorem length_le_card {l : List Usize} {F : Finset Nat} (distinct : l.Nodup)
    (h : ∀ y ∈ l, y.val ∈ F) : l.length ≤ F.card := by
  have distinct' : (l.map (·.val)).Nodup := distinct.map fun a b => UScalar.eq_of_val_eq
  rw [← List.length_map (f := fun y : Usize => y.val), ← List.toFinset_card_of_nodup distinct']
  apply Finset.card_le_card
  intro x hx
  rw [List.mem_toFinset, List.mem_map] at hx
  obtain ⟨y, my, rfl⟩ := hx
  exact h y my

/-- `order` lists each node flagged in `queued` once, and nothing else. -/
structure Queued (n : Nat) (queued : List Bool) (order : List eval.Node) : Prop where
  len : queued.length = n
  mem : ∀ y : eval.Node, y ∈ order ↔ flag queued y.val = true
  nodup : order.Nodup

/-- A queued node is a node of the graph. -/
theorem Queued.within {n : Nat} {queued : List Bool} {order : List eval.Node}
    (q : Queued n queued order) {y : eval.Node} (h : y ∈ order) : y.val < n := by
  rw [← q.len]
  by_contra c
  have := (q.mem y).mp h
  unfold flag at this
  rw [List.getD_eq_getElem?_getD, List.getElem?_eq_none (by omega)] at this
  cases this

/-- The queue never outgrows the graph. -/
theorem Queued.length_le {n : Nat} {queued : List Bool} {order : List eval.Node}
    (q : Queued n queued order) : order.length ≤ n := by
  have := length_le_card (F := Finset.range n) q.nodup fun y my =>
    Finset.mem_range.mpr (q.within my)
  simpa using this

/-- `enqueue` adds a node to the end of the list unless it is there already. -/
@[step]
theorem eval.enqueue.spec (n : Nat) (node : eval.Node) (queued : Slice Bool)
    (order : alloc.vec.Vec eval.Node) (hn : node.val < n)
    (q : Queued n queued.val order.val) :
    eval.enqueue node queued order ⦃ r => Queued n r.1.val r.2.val ∧ order.val <+: r.2.val ∧
      ∀ y, y ∈ r.2.val ↔ y ∈ order.val ∨ y = node ⦄ := by
  unfold eval.enqueue
  have hl : node.val < queued.val.length := by rw [q.len]; exact hn
  step as ⟨b, hb⟩
  have hf : flag queued.val node.val = b := by rw [flag_eq hl, hb]
  split
  · rename_i h
    rw [WP.spec_ok]
    refine ⟨q, List.prefix_refl _, fun y => ⟨.inl, ?_⟩⟩
    rintro (m | rfl)
    · exact m
    · exact (q.mem y).mpr (by rw [hf, h])
  · rename_i h
    have fresh : node ∉ order.val := fun m => h (by rw [← hf]; exact (q.mem node).mp m)
    have room : order.length < Usize.max := by
      have distinct : (order.val ++ [node]).Nodup := by
        rw [List.nodup_append]
        refine ⟨q.nodup, by simp, fun a ma b mb => ?_⟩
        rw [List.mem_singleton] at mb; subst mb
        exact fun e => fresh (e ▸ ma)
      have := length_le_card (F := Finset.range n) distinct fun y my => by
        rcases List.mem_append.mp my with my | my
        · exact Finset.mem_range.mpr (q.within my)
        · rw [List.mem_singleton] at my; subst my; exact Finset.mem_range.mpr hn
      have hq := queued.property
      have hlen := q.len
      simp only [List.length_append, List.length_singleton, Finset.card_range] at this
      scalar_tac
    step as ⟨queued1, hq1⟩
    step as ⟨order1, ho1⟩
    have mem : ∀ y, y ∈ order1.val ↔ y ∈ order.val ∨ y = node := by
      intro y; rw [ho1, List.mem_append, List.mem_singleton]
    refine ⟨⟨by rw [hq1]; simp [q.len], fun y => ?_, ?_⟩, ⟨_, ho1.symm⟩, mem⟩
    · rw [mem, hq1, Slice.set_val_eq, flag_set hl, q.mem, usize_ext]; tauto
    · rw [ho1, List.nodup_append]
      refine ⟨q.nodup, by simp, fun a ma b mb => ?_⟩
      rw [List.mem_singleton] at mb; subst mb
      exact fun e => fresh (e ▸ ma)

/-- `discover` adds every node of the row that some edge is about. -/
@[step]
theorem eval.discover.spec (g : eval.Graph) (es : Slice eval.Entry) (queued : Slice Bool)
    (order : alloc.vec.Vec eval.Node) (hn : ∀ e ∈ es.val, e.node.val < g.about.val.length)
    (q : Queued g.about.val.length queued.val order.val) :
    eval.discover g es queued order ⦃ r => Queued g.about.val.length r.1.val r.2.val ∧
      order.val <+: r.2.val ∧
      ∀ e ∈ es.val, row g.about.val e.node.val ≠ [] → e.node ∈ r.2.val ⦄ := by
  unfold eval.discover eval.discover_loop
  apply loop.spec_decr_nat (fun p => es.length - p.2.2.val)
    (fun p => p.2.2.val ≤ es.length ∧ Queued g.about.val.length p.1.val p.2.1.val ∧
      order.val <+: p.2.1.val ∧
      ∀ e ∈ es.val.take p.2.2.val, row g.about.val e.node.val ≠ [] → e.node ∈ p.2.1.val)
  · rintro ⟨queued', order', i⟩ ⟨hi, q', pfx, inv⟩
    simp only at hi q' pfx inv ⊢
    unfold eval.discover_loop.body
    dsimp only
    split
    · rename_i hlt
      have hil : i.val < es.val.length := by scalar_tac
      step as ⟨e, he⟩
      have hen := hn e (by rw [he]; exact List.getElem_mem _)
      step as ⟨v, hv⟩
      have hvr : v.val = row g.about.val e.node.val := by rw [row_eq hen, hv]
      step as ⟨b, hb⟩
      apply WP.spec_bind (Pₘ := fun r => Queued g.about.val.length r.1.val r.2.val ∧
        order'.val <+: r.2.val ∧ (row g.about.val e.node.val ≠ [] → e.node ∈ r.2.val))
      · split
        · rename_i h
          rw [WP.spec_ok]
          refine ⟨q', List.prefix_refl _, fun ne => absurd ?_ ne⟩
          rw [← hvr]
          rw [h] at hb
          exact List.eq_nil_of_length_eq_zero (by simpa using hb)
        · step as ⟨r, h1, h2, h3⟩
          exact ⟨h1, h2, fun _ => (h3 _).mpr (.inr rfl)⟩
      · rintro ⟨q1, o1⟩ ⟨h1, h2, h3⟩
        step as ⟨j, hj⟩
        refine ⟨by scalar_tac, h1, pfx.trans h2, fun e' me' ne => ?_, by scalar_tac⟩
        rw [hj] at me'
        rcases (mem_take_succ hil).mp me' with me' | ee
        · exact h2.subset (inv e' me' ne)
        · rw [ee, ← he] at ne ⊢; exact h3 ne
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by scalar_tac)] at inv
      exact ⟨q', pfx, inv⟩
  · exact ⟨by simp, q, List.prefix_refl _, by simp⟩

/-- Every level in the rows, added up: what each changed row raises. -/
def mass (n : Nat) (rows : List (alloc.vec.Vec eval.Entry)) : Nat :=
  ∑ s ∈ Finset.range n, ∑ x ∈ Finset.range n, lev (row rows s) x

/-- No level is above Admin, so the levels add up to at most `4 n²`. -/
theorem mass_le {n : Nat} {rows : List (alloc.vec.Vec eval.Entry)}
    (ok : ∀ s, RowOk n (row rows s)) : mass n rows ≤ n * (n * 4) := by
  unfold mass
  refine Nat.le_trans (Finset.sum_le_card_nsmul _ _ (n * 4) fun s _ => ?_) (by simp)
  refine Nat.le_trans (Finset.sum_le_card_nsmul _ _ 4 fun x _ => lev_le (ok s) x) (by simp)

section
variable (g : eval.Graph) (ex : List Bool) (caps : List U8)

open Classical in
/-- How many pairs of a subject and a node with standing over it a search can
derive: the most entries its rows can hold. -/
noncomputable def standings : Nat :=
  ∑ s ∈ Finset.range g.about.val.length,
    ((Finset.range g.about.val.length).filter fun x => Derives g ex caps 1 s x).card

/-- _The invariant of the search,_ between passes. The rows are in order and
hold only what is derivable (`sound`). Each holds only what a pass over the rows
as they stand would find again (`held`), so a pass never lowers one. Every
subject a row names is on the list (`closed`), and so is every subject with a row
(`listed`). -/
structure Searched (rows : List (alloc.vec.Vec eval.Entry)) (queued : List Bool)
    (order : List eval.Node) : Prop where
  len : rows.length = g.about.val.length
  ok : ∀ s, RowOk g.about.val.length (row rows s)
  queue : Queued g.about.val.length queued order
  sound : ∀ s, ∀ m ∈ row rows s, Derives g ex caps m.level.val s m.node.val
  held : ∀ s l x, 1 ≤ l → l ≤ lev (row rows s) x → Path g ex caps rows s l x
  closed : ∀ s, ∀ m ∈ row rows s, row g.about.val m.node.val ≠ [] → m.node ∈ order
  listed : ∀ s, row rows s ≠ [] → ∃ y ∈ order, y.val = s

/-- What a search over well-formed input returns. Every level in its rows is
derivable (`sound`). A row it filled holds every level that is (`full`), and so do
the rows of the roots and of every subject with edges that a root reaches
(`complete`). -/
structure Found (roots : List eval.Node) (rows : List (alloc.vec.Vec eval.Entry)) : Prop where
  len : rows.length = g.about.val.length
  ok : ∀ s, RowOk g.about.val.length (row rows s)
  sound : ∀ s l x, 1 ≤ l → l ≤ lev (row rows s) x → Derives g ex caps l s x
  full : ∀ s, row rows s ≠ [] → ∀ l x, 1 ≤ l → l ≤ 4 → Derives g ex caps l s x →
    l ≤ lev (row rows s) x
  complete : ∀ r ∈ roots, ∀ s, (s = r.val ∨
      (Derives g ex caps 1 r.val s ∧ row g.about.val s ≠ [])) →
    ∀ l x, 1 ≤ l → l ≤ 4 → Derives g ex caps l s x → l ≤ lev (row rows s) x

end

section
variable {g : eval.Graph} {ex : List Bool} {caps : List U8}
  {rows : List (alloc.vec.Vec eval.Entry)} {queued : List Bool} {order : List eval.Node}

/-- No subject has more edges about it than there are edges. -/
theorem about_length_le (wf : GraphWf g) (s : Nat) :
    (row g.about.val s).length ≤ g.edges.val.length := by
  have := length_le_card (F := Finset.range g.edges.val.length) (wf.nodup s) fun h mh => by
    obtain ⟨e, he, _⟩ := (wf.about s h).mp mh
    exact Finset.mem_range.mpr (List.getElem?_eq_some_iff.mp he).1
  simpa using this

/-- Sound rows fit in the room a pass needs, whatever its root. -/
theorem Searched.room (wf : GraphWf g) (p : Searched g ex caps rows queued order) (root : Nat) :
    roomFor g rows root ≤ 1 + g.edges.val.length + standings g ex caps := by
  classical
  have h1 := about_length_le wf root
  have h2 : ∑ a ∈ Finset.range g.about.val.length, (row rows a).length ≤ standings g ex caps := by
    unfold standings
    apply Finset.sum_le_sum
    intro a _
    have distinct : ((row rows a).map (·.node)).Nodup := by
      rw [List.Nodup, List.pairwise_map]
      exact (p.ok a).sorted.imp fun h e => by rw [e] at h; omega
    rw [← List.length_map (f := fun e : eval.Entry => e.node)]
    refine length_le_card distinct fun y my => ?_
    obtain ⟨m, mm, rfl⟩ := List.mem_map.mp my
    rw [Finset.mem_filter]
    exact ⟨Finset.mem_range.mpr ((p.ok a).within m mm),
      (p.sound a m mm).lower ((p.ok a).level m mm).1⟩
  unfold roomFor
  omega

/-- _Replacing a row by what a pass found keeps the invariant,_ and raises
`mass` if the row changed. -/
theorem Searched.replace (wf : GraphWf g) (p : Searched g ex caps rows queued order)
    {root : eval.Node} (hr : root.val < g.about.val.length) (mr : root ∈ order) {found : alloc.vec.Vec eval.Entry}
    (ok : RowOk g.about.val.length found.val)
    (hf : ∀ l x, 1 ≤ l → l ≤ 4 → (l ≤ lev found.val x ↔ Path g ex caps rows root.val l x))
    (ne : found.val ≠ row rows root.val) {queued' : List Bool} {order' : List eval.Node}
    (q' : Queued g.about.val.length queued' order') (pfx : order <+: order')
    (disc : ∀ e ∈ found.val, row g.about.val e.node.val ≠ [] → e.node ∈ order') :
    Searched g ex caps (rows.set root.val found) queued' order' ∧
      mass g.about.val.length rows < mass g.about.val.length (rows.set root.val found) := by
  have hrow : ∀ s, row (rows.set root.val found) s =
      if s = root.val then found.val else row rows s := fun s => row_set (by rw [p.len]; exact hr)
  have rise : ∀ x, lev (row rows root.val) x ≤ lev found.val x := by
    intro x
    by_cases h : lev (row rows root.val) x = 0
    · omega
    · exact (hf _ x (by omega) (lev_le (p.ok _) x)).mpr (p.held _ _ x (by omega) (Nat.le_refl _))
  have up : ∀ s x, lev (row rows s) x ≤ lev (row (rows.set root.val found) s) x := by
    intro s x
    rw [hrow]; split
    · rename_i e; rw [e]; exact rise x
    · exact Nat.le_refl _
  refine ⟨⟨by simp [p.len], fun s => ?_, q', fun s m mm => ?_, fun s l x h1 hl => ?_,
    fun s m mm hm => ?_, fun s hs => ?_⟩, ?_⟩
  · rw [hrow]; split
    · exact ok
    · exact p.ok s
  · rw [hrow] at mm
    split at mm
    · rename_i e; rw [e]
      have hl := ok.level m mm
      exact Path.derives wf p.sound hr ((hf _ _ hl.1 hl.2).mp (by rw [lev_eq ok mm]))
    · exact p.sound s m mm
  · refine Path.mono p.ok up ?_
    rw [hrow] at hl
    split at hl
    · rename_i e; rw [e]
      exact (hf l x h1 (by have := lev_le ok x; omega)).mp hl
    · exact p.held s l x h1 hl
  · rw [hrow] at mm
    split at mm
    · exact disc m mm hm
    · exact pfx.subset (p.closed s m mm hm)
  · rw [hrow] at hs
    split at hs
    · rename_i e; exact ⟨root, pfx.subset mr, e.symm⟩
    · obtain ⟨y, my, e⟩ := p.listed s hs
      exact ⟨y, pfx.subset my, e⟩
  · obtain ⟨x, hx⟩ : ∃ x, lev (row rows root.val) x < lev found.val x := by
      by_contra c
      push Not at c
      exact ne (row_ext ok (p.ok _) fun x => Nat.le_antisymm (c x) (rise x))
    unfold mass
    apply Finset.sum_lt_sum (fun s _ => Finset.sum_le_sum fun x _ => up s x)
    refine ⟨root.val, Finset.mem_range.mpr hr, ?_⟩
    apply Finset.sum_lt_sum (fun x _ => up root.val x)
    refine ⟨x, Finset.mem_range.mpr (lev_within ok (by omega)), ?_⟩
    rw [hrow, ite_eq_left rfl]; exact hx

/-- _When no pass changes a row, the search is done._ -/
theorem Searched.found (wf : GraphWf g) (p : Searched g ex caps rows queued order)
    (fixed : ∀ y ∈ order, ∀ l x, 1 ≤ l → l ≤ 4 → Path g ex caps rows y.val l x →
      l ≤ lev (row rows y.val) x)
    {roots : List eval.Node} (listed : ∀ r ∈ roots, r ∈ order) :
    Found g ex caps roots rows := by
  have all : ∀ {s l x : Nat}, (∃ y ∈ order, y.val = s) → 1 ≤ l → l ≤ 4 →
      Derives g ex caps l s x → l ≤ lev (row rows s) x := by
    intro s l x hs h1 h4 d
    refine derives_le_of_fixed wf (fun s => ∃ y ∈ order, y.val = s) ?_ ?_ ?_ h1 h4 hs d
    · intro s x _ hx ha
      obtain ⟨m, mm, rfl, _⟩ := entry_of_lev hx
      exact ⟨_, p.closed s m mm ha, rfl⟩
    · rintro _ l x ⟨y, my, rfl⟩ h1 h4 hp
      exact fixed y my l x h1 h4 hp
    · exact fun s l x _ => p.held s l x
  refine ⟨p.len, p.ok, fun s l x h1 hl => ?_, fun s hs l x h1 h4 d => all (p.listed s hs) h1 h4 d,
    fun r mr s hs l x h1 h4 d => ?_⟩
  · obtain ⟨m, mm, rfl, hm⟩ := entry_of_lev (es := row rows s) (x := x) (by omega)
    exact (p.sound s m mm).lower (by omega)
  · refine all ?_ h1 h4 d
    rcases hs with rfl | ⟨d', ha⟩
    · exact ⟨r, listed r mr, rfl⟩
    · have := all ⟨r, listed r mr, rfl⟩ (Nat.le_refl 1) (by omega) d'
      obtain ⟨m, mm, rfl, _⟩ := entry_of_lev (es := row rows r.val) (x := s) (by omega)
      exact ⟨_, p.closed _ m mm ha, rfl⟩

end

/-- What `search` assumes: a graph as `State` keeps it, roots in it, one flag per
node, one cap per edge, and room for the queues: an entry for each edge and for
each standing the search can derive. -/
structure SearchInput (g : eval.Graph) (roots : List eval.Node) (excluded : List Bool)
    (caps : List U8) : Prop where
  wf : GraphWf g
  inside : ∀ r ∈ roots, r.val < g.about.val.length
  flags : excluded.length = g.about.val.length
  capped : caps.length = g.edges.val.length
  room : 1 + g.edges.val.length + standings g excluded caps ≤ Usize.max

/-- A search never derives more than every pair of nodes. -/
theorem standings_le (g : eval.Graph) (ex : List Bool) (caps : List U8) :
    standings g ex caps ≤ g.about.val.length * g.about.val.length := by
  classical
  unfold standings
  refine Nat.le_trans (Finset.sum_le_card_nsmul _ _ g.about.val.length fun s _ => ?_) (by simp)
  exact Nat.le_trans (Finset.card_filter_le _ _) (by simp)

/-- One round: a pass from every subject on the list, including those the round
adds. Either some row rose, or no pass found anything new. -/
@[step]
theorem eval.search_loop1_loop0.spec (g : eval.Graph) (excluded : Slice Bool) (caps : Slice U8)
    (rows : alloc.vec.Vec (alloc.vec.Vec eval.Entry)) (queued : alloc.vec.Vec Bool)
    (order : alloc.vec.Vec eval.Node) {roots : List eval.Node}
    (inp : SearchInput g roots excluded.val caps.val)
    (p : Searched g excluded.val caps.val rows.val queued.val order.val) :
    eval.search_loop1_loop0 g.edges g.about excluded caps rows queued order false 0#usize
      ⦃ r => Searched g excluded.val caps.val r.1.val r.2.1.val r.2.2.1.val ∧
        order.val <+: r.2.2.1.val ∧
        (r.2.2.2.1 = true → mass g.about.val.length rows.val < mass g.about.val.length r.1.val) ∧
        (r.2.2.2.1 = false → ∀ y ∈ r.2.2.1.val, ∀ l x, 1 ≤ l → l ≤ 4 →
          Path g excluded.val caps.val r.1.val y.val l x → l ≤ lev (row r.1.val y.val) x) ⦄ := by
  unfold eval.search_loop1_loop0
  apply loop.spec_decr_nat (fun s => g.about.val.length - s.2.2.2.2.val)
    (fun s => s.2.2.2.2.val ≤ s.2.2.1.val.length ∧
      Searched g excluded.val caps.val s.1.val s.2.1.val s.2.2.1.val ∧
      order.val <+: s.2.2.1.val ∧
      mass g.about.val.length rows.val ≤ mass g.about.val.length s.1.val ∧
      (s.2.2.2.1 = true → mass g.about.val.length rows.val < mass g.about.val.length s.1.val) ∧
      (s.2.2.2.1 = false → ∀ y ∈ s.2.2.1.val.take s.2.2.2.2.val, ∀ l x, 1 ≤ l → l ≤ 4 →
        Path g excluded.val caps.val s.1.val y.val l x → l ≤ lev (row s.1.val y.val) x))
  · rintro ⟨rw', qd, od, changed, i⟩ ⟨hi, p, pfx, grow, rose, still⟩
    simp only at hi p pfx grow rose still ⊢
    unfold eval.search_loop1_loop0.body
    dsimp only
    split
    · rename_i hlt
      have hil : i.val < od.val.length := by scalar_tac
      have hin := p.queue.length_le
      step as ⟨root, hroot⟩
      have mr : root ∈ od.val := by rw [hroot]; exact List.getElem_mem _
      have hrn := p.queue.within mr
      have hrr : root.val < rw'.val.length := by rw [p.len]; exact hrn
      have pin : PassInput g root excluded.val caps.val rw'.deref.val := by
        rw [deref_val]
        exact ⟨inp.wf, hrn, inp.flags, inp.capped, p.len, p.ok,
          Nat.le_trans (p.room inp.wf root.val) inp.room⟩
      apply WP.spec_bind
      · exact eval.widest.spec g root excluded caps rw'.deref pin
      rintro found ⟨ok, hf⟩
      rw [deref_val] at hf
      step as ⟨old, hold⟩
      have holdr : old.val = row rw'.val root.val := by rw [row_eq hrr, hold]
      step as ⟨b, hb⟩
      rw [deref_val, deref_val, holdr] at hb
      apply WP.spec_bind (Pₘ := fun s =>
        Searched g excluded.val caps.val s.1.val s.2.1.val s.2.2.1.val ∧
        od.val <+: s.2.2.1.val ∧
        ((s = (rw', qd, od, changed) ∧ found.val = row rw'.val root.val) ∨
          (s.2.2.2 = true ∧ mass g.about.val.length rw'.val < mass g.about.val.length s.1.val)))
      · split
        · rename_i h
          rw [WP.spec_ok]
          exact ⟨p, List.prefix_refl _, .inl ⟨rfl, hb.mp h⟩⟩
        · rename_i h
          have ne : found.val ≠ row rw'.val root.val := fun e => h (hb.mpr e)
          apply WP.spec_bind (Pₘ := fun r => r = qd.deref_mut)
          · simp [lift]
          rintro _ rfl
          apply WP.spec_bind
          · exact eval.discover.spec g found.deref qd.deref_mut.1 od
              (by rw [deref_val]; exact ok.within)
              (by rw [(deref_mut_val qd qd.deref_mut.1).1]; exact p.queue)
          rintro ⟨qd1, od1⟩ ⟨q1, pfx1, disc⟩
          rw [deref_val] at disc
          step as ⟨old1, back, _, hback⟩
          obtain ⟨p1, up⟩ := p.replace inp.wf hrn mr ok hf ne q1 pfx1 disc
          simp only [hback, alloc.vec.Vec.set_val_eq]
          exact ⟨p1, pfx1, .inr up⟩
      · rintro ⟨rw1, qd1, od1, ch1⟩ ⟨p1, pfx1, h⟩
        simp only at p1 pfx1 h ⊢
        step as ⟨j, hj⟩
        have hle := pfx1.length_le
        rcases h with ⟨he, same⟩ | ⟨rfl, up⟩
        · simp only [Prod.mk.injEq] at he
          obtain ⟨rfl, rfl, rfl, rfl⟩ := he
          refine ⟨by omega, p, pfx, grow, rose, fun hc y my l x h1 h4 hp => ?_, by omega⟩
          rw [hj] at my
          rcases (mem_take_succ hil).mp my with my | e
          · exact still hc y my l x h1 h4 hp
          · obtain rfl : y = root := by rw [e, hroot]
            rw [← same]; exact (hf l x h1 h4).mpr hp
        · exact ⟨by omega, p1, pfx.trans pfx1, by omega, fun _ => by omega,
            fun c => (by cases c), by omega⟩
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by scalar_tac)] at still
      exact ⟨p, pfx, rose, still⟩
  · exact ⟨by simp, p, List.prefix_refl _, Nat.le_refl _, by simp, by simp⟩

/-- _`search` computes every derivable level._ It stops, without panicking, and
what it returns is sound, and complete for its roots and what they reach. -/
@[step]
theorem eval.search.spec (g : eval.Graph) (roots : Slice eval.Node) (excluded : Slice Bool)
    (caps : Slice U8) (inp : SearchInput g roots.val excluded.val caps.val) :
    eval.search g roots excluded caps
      ⦃ r => Found g excluded.val caps.val roots.val r.val ⦄ := by
  unfold eval.search
  dsimp only
  step as ⟨rows, hrl, hre⟩
  step as ⟨queued, hqv⟩
  have empty : Queued g.about.val.length queued.val (alloc.vec.Vec.new eval.Node).val := by
    refine ⟨by simp [hqv], fun y => ?_, by simp⟩
    rw [hqv, flag_replicate]; simp
  apply WP.spec_bind (Pₘ := fun r : alloc.vec.Vec Bool × alloc.vec.Vec eval.Node =>
    Queued g.about.val.length r.1.val r.2.val ∧ ∀ y ∈ roots.val, y ∈ r.2.val)
  · unfold eval.search_loop0
    apply loop.spec_decr_nat (fun p => roots.length - p.2.2.val)
      (fun p => p.2.2.val ≤ roots.length ∧ Queued g.about.val.length p.1.val p.2.1.val ∧
        ∀ y ∈ roots.val.take p.2.2.val, y ∈ p.2.1.val)
    · rintro ⟨qd, od, i⟩ ⟨hi, q, inv⟩
      simp only at hi q inv ⊢
      unfold eval.search_loop0.body
      dsimp only
      split
      · rename_i hlt
        have hil : i.val < roots.val.length := by scalar_tac
        step as ⟨n, hn⟩
        apply WP.spec_bind (Pₘ := fun r => r = qd.deref_mut)
        · simp [lift]
        rintro _ rfl
        apply WP.spec_bind
        · exact eval.enqueue.spec g.about.val.length n qd.deref_mut.1 od
            (inp.inside n (by rw [hn]; exact List.getElem_mem _))
            (by rw [(deref_mut_val qd qd.deref_mut.1).1]; exact q)
        rintro ⟨qd1, od1⟩ ⟨q1, pfx, mem⟩
        simp only at q1 pfx mem ⊢
        step as ⟨j, hj⟩
        refine ⟨by scalar_tac, q1, fun y my => ?_,
          by scalar_tac⟩
        rw [hj] at my
        rcases (mem_take_succ hil).mp my with my | e
        · exact pfx.subset (inv y my)
        · exact (mem y).mpr (.inr (by rw [e, hn]))
      · rename_i hend
        rw [WP.spec_ok]
        rw [List.take_of_length_le (by scalar_tac)] at inv
        exact ⟨q, inv⟩
    · exact ⟨by simp, empty, by simp⟩
  rintro ⟨qd, od⟩ ⟨q, listed⟩
  simp only at q listed ⊢
  have p : Searched g excluded.val caps.val rows.val qd.val od.val := by
    refine ⟨by rw [hrl]; simp, fun s => by rw [hre]; exact .nil, q, ?_, ?_, ?_, ?_⟩
    · intro s m mm; rw [hre] at mm; cases mm
    · intro s l x h1 hl
      rw [hre, show lev [] x = 0 from rfl] at hl; omega
    · intro s m mm; rw [hre] at mm; cases mm
    · intro s hs; exact absurd (hre s) hs
  unfold eval.search_loop1
  apply loop.spec_decr_nat
    (fun s => g.about.val.length * (g.about.val.length * 4) - mass g.about.val.length s.1.val)
    (fun s => Searched g excluded.val caps.val s.1.val s.2.1.val s.2.2.val ∧
      ∀ y ∈ roots.val, y ∈ s.2.2.val)
  · rintro ⟨rw', qd, od⟩ ⟨p, listed⟩
    simp only at p listed ⊢
    unfold eval.search_loop1.body
    apply WP.spec_bind
    · exact eval.search_loop1_loop0.spec g excluded caps rw' qd od inp p
    rintro ⟨rw1, qd1, od1, changed, i⟩ ⟨p1, pfx, rose, still⟩
    simp only at p1 pfx rose still ⊢
    have listed1 : ∀ y ∈ roots.val, y ∈ od1.val := fun y my => pfx.subset (listed y my)
    cases changed with
    | true =>
      change WP.spec (ok (ControlFlow.cont (rw1, qd1, od1))) _
      rw [WP.spec_ok]
      have := mass_le p1.ok
      have := rose rfl
      exact ⟨⟨p1, listed1⟩, by simp only; omega⟩
    | false =>
      change WP.spec (ok (ControlFlow.done rw1)) _
      rw [WP.spec_ok]
      exact p1.found inp.wf (still rfl) listed1
  · exact ⟨p, listed⟩

end keyline_kernel
