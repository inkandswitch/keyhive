import Refinement.Derivation

/-!
# The small functions of the search

What each function that `eval.widest` and `eval.search` call does. The queues
only ever grow at the end, so each function that pushes is described by what it
appends (`Pushed`).
-/

open Aeneas Aeneas.Std Result Keyline Keyline.Refinement

namespace keyline_kernel

/-- A slice from a vector and back: the vector holds the slice's elements. -/
theorem deref_mut_val {α : Type} (v : alloc.vec.Vec α) (s : Slice α) :
    v.deref_mut.1.val = v.val ∧ (v.deref_mut.2 s).val = s.val := by
  exact ⟨rfl, rfl⟩

/-- `weaker` is `min`. -/
@[step]
theorem eval.weaker.spec (a b : U8) : eval.weaker a b ⦃ r => r.val = min a.val b.val ⦄ := by
  unfold eval.weaker
  split <;> simp <;> scalar_tac

/-- `no_rows n` is `n` empty rows. -/
@[step]
theorem eval.no_rows.spec (n : Usize) :
    eval.no_rows n ⦃ r => r.val.length = n.val ∧ ∀ k, row r.val k = [] ⦄ := by
  unfold eval.no_rows eval.no_rows_loop
  apply loop.spec_decr_nat (fun p => n.val - p.2.val)
    (fun p => p.2.val ≤ n.val ∧ p.1.val = List.replicate p.2.val (alloc.vec.Vec.new eval.Entry))
  · rintro ⟨out, i⟩ ⟨hi, inv⟩
    unfold eval.no_rows_loop.body
    simp only at hi inv ⊢
    split
    · step as ⟨out1, ho⟩
      step as ⟨j, hj⟩
      exact ⟨by scalar_tac, by rw [ho, hj, inv, List.replicate_succ'], by scalar_tac⟩
    · rw [WP.spec_ok]
      refine ⟨by rw [inv]; simp; scalar_tac, fun k => ?_⟩
      unfold row
      rw [inv, List.getElem?_replicate]
      split <;> simp
  · simp

/-- `same_row` is equality. -/
@[step]
theorem eval.same_row.spec (a b : Slice eval.Entry) :
    eval.same_row a b ⦃ r => (r = true ↔ a.val = b.val) ⦄ := by
  unfold eval.same_row
  dsimp only
  split
  · rename_i hne
    rw [WP.spec_ok]
    simp only [Bool.false_eq_true, false_iff]
    intro hab
    apply bne_iff_ne.mp hne
    apply UScalar.eq_of_val_eq
    simp [hab]
  · rename_i heq
    have hl : a.val.length = b.val.length := by simpa using heq
    unfold eval.same_row_loop
    apply loop.spec_decr_nat (fun i : Usize => a.length - i.val)
      (fun i : Usize => i.val ≤ a.length ∧ a.val.take i.val = b.val.take i.val)
    · rintro i ⟨hi, pre⟩
      unfold eval.same_row_loop.body
      dsimp only
      split
      · rename_i hlt
        have hia : i.val < a.val.length := by scalar_tac
        have hib : i.val < b.val.length := by omega
        step as ⟨x, hx⟩
        step as ⟨y, hy⟩
        step as ⟨b1, hb1⟩
        split
        · rename_i h
          rw [WP.spec_ok]
          simp only [Bool.false_eq_true, false_iff]
          intro hab
          exact hb1.mp h (by rw [hx, hy]; simp [hab])
        · rename_i h
          have hn : x.node.val = y.node.val := by
            by_contra c; exact h (hb1.mpr c)
          split
          · rename_i hne
            rw [WP.spec_ok]
            simp only [Bool.false_eq_true, false_iff]
            intro hab
            exact bne_iff_ne.mp hne (by rw [hx, hy]; simp [hab])
          · rename_i heq
            have hv : x.level = y.level := UScalar.eq_of_val_eq (by simpa using heq)
            have hxy : x = y := by
              cases x; cases y; simp only [eval.Entry.mk.injEq]
              exact ⟨UScalar.eq_of_val_eq hn, hv⟩
            step as ⟨j, hj⟩
            refine ⟨by scalar_tac, ?_, by scalar_tac⟩
            rw [hj, List.take_add_one, List.take_add_one, pre, List.getElem?_eq_getElem hia,
              List.getElem?_eq_getElem hib, ← hx, ← hy, hxy]
      · rename_i hend
        rw [WP.spec_ok]
        simp only [true_iff]
        have h1 : a.val.take i.val = a.val := List.take_of_length_le (by scalar_tac)
        have h2 : b.val.take i.val = b.val := List.take_of_length_le (by scalar_tac)
        rw [← h1, ← h2]; exact pre
    · simp

/-- `to_row` keeps the nodes with standing, in order: the row gives each node
the level the table did. -/
@[step]
theorem eval.to_row.spec (best : Slice U8) (h4 : ∀ x, cap best.val x ≤ 4) :
    eval.to_row best ⦃ r => RowOk best.val.length r.val ∧ ∀ x, lev r.val x = cap best.val x ⦄ := by
  unfold eval.to_row eval.to_row_loop
  apply loop.spec_decr_nat (fun p => best.length - p.2.val)
    (fun p => p.2.val ≤ best.length ∧ p.1.val.length ≤ p.2.val ∧ RowOk p.2.val p.1.val ∧
      ∀ x < p.2.val, lev p.1.val x = cap best.val x)
  · rintro ⟨r, i⟩ ⟨hi, len, ok, inv⟩
    unfold eval.to_row_loop.body
    simp only at hi len ok inv ⊢
    split
    · rename_i hlt
      have hil : i.val < best.val.length := by scalar_tac
      step as ⟨l, hl⟩
      have hcap : cap best.val i.val = l.val := by simp [cap, hil, hl]
      apply WP.spec_bind (Pₘ := fun r' => r'.val.length ≤ i.val + 1 ∧ RowOk (i.val + 1) r'.val ∧
        ∀ x < i.val + 1, lev r'.val x = cap best.val x)
      · have wid : RowOk (i.val + 1) r.val :=
          ⟨ok.sorted, fun e me => by have := ok.within e me; omega, ok.level⟩
        split
        · rename_i hne
          have h0 : l.val ≠ 0 := by
            intro h; apply bne_iff_ne.mp hne; apply UScalar.eq_of_val_eq; simp [eval.NONE, h]
          step as ⟨r1, hr1⟩
          have ok1 : RowOk (i.val + 1) r1.val := by
            rw [hr1]
            refine ⟨List.pairwise_append.mpr ⟨ok.sorted, by simp, ?_⟩, ?_, ?_⟩
            · intro a ma b mb
              rw [List.mem_singleton] at mb; subst mb
              exact ok.within a ma
            · intro e me
              rcases List.mem_append.mp me with me | me
              · exact wid.within e me
              · rw [List.mem_singleton] at me; subst me; simp
            · intro e me
              rcases List.mem_append.mp me with me | me
              · exact ok.level e me
              · rw [List.mem_singleton] at me; subst me
                have := h4 i.val; simp only; omega
          refine ⟨by rw [hr1]; simp; omega, ok1, fun x hx => ?_⟩
          by_cases e : x = i.val
          · subst e
            rw [hcap]
            exact lev_eq ok1 (e := { node := i, level := l }) (by rw [hr1]; simp)
          · rw [← inv x (by omega)]
            have ne : i.val ≠ x := Ne.symm e
            unfold lev
            rw [hr1, List.find?_append]
            simp [ne]
        · rename_i heq
          have h0 : l.val = 0 := by
            have : l.val = eval.NONE.val := by simpa using heq
            rw [this]; simp [eval.NONE]
          rw [WP.spec_ok]
          refine ⟨by omega, wid, fun x hx => ?_⟩
          by_cases e : x = i.val
          · subst e
            rw [hcap, h0]
            by_contra c
            have := lev_within ok c; omega
          · exact inv x (by omega)
      · rintro r1 ⟨len1, ok1, inv1⟩
        step as ⟨j, hj⟩
        exact ⟨by scalar_tac, by omega, by rw [hj]; exact ok1, by rw [hj]; exact inv1, by scalar_tac⟩
    · rename_i hend
      rw [WP.spec_ok]
      have : i.val = best.val.length := by scalar_tac
      refine ⟨by rw [← this]; exact ok, fun x => ?_⟩
      by_cases hx : x < i.val
      · exact inv x hx
      · have h1 : cap best.val x = 0 := by
          unfold cap; rw [List.getElem?_eq_none (by omega)]; rfl
        rw [h1]
        by_contra c
        have := lev_within ok c; omega
  · exact ⟨by simp, by simp, by simpa using RowOk.nil, by simp⟩

/-- Every queue of `q'` is `q`'s with nodes appended: at level `l`, exactly the
nodes `P l` holds of, and at most `k` of them. -/
def Pushed (q q' : List (alloc.vec.Vec eval.Node)) (P : Nat → Nat → Prop) (k : Nat) : Prop :=
  q'.length = q.length ∧ ∀ l, ∃ t : List eval.Node, row q' l = row q l ++ t ∧ t.length ≤ k ∧
    ∀ y : eval.Node, y ∈ t ↔ P l y.val

/-- Pushing nothing. -/
theorem Pushed.refl {q : List (alloc.vec.Vec eval.Node)} {P : Nat → Nat → Prop}
    (h : ∀ l y, ¬P l y) : Pushed q q P 0 :=
  ⟨rfl, fun l => ⟨[], by simp, by simp, fun y => by simp [h l y.val]⟩⟩

/-- One push after another. -/
theorem Pushed.trans {q q' q'' : List (alloc.vec.Vec eval.Node)} {P P' : Nat → Nat → Prop}
    {k k' : Nat} (h : Pushed q q' P k) (h' : Pushed q' q'' P' k') :
    Pushed q q'' (fun l y => P l y ∨ P' l y) (k + k') := by
  refine ⟨h'.1.trans h.1, fun l => ?_⟩
  obtain ⟨t, e, len, ht⟩ := h.2 l
  obtain ⟨t', e', len', ht'⟩ := h'.2 l
  exact ⟨t ++ t', by rw [e', e, List.append_assoc], by simp; omega,
    fun y => by rw [List.mem_append, ht, ht']⟩

/-- Pushes described another way. -/
theorem Pushed.congr {q q' : List (alloc.vec.Vec eval.Node)} {P P' : Nat → Nat → Prop}
    {k k' : Nat} (h : Pushed q q' P k) (hP : ∀ l y, P l y ↔ P' l y) (hk : k ≤ k') :
    Pushed q q' P' k' := by
  refine ⟨h.1, fun l => ?_⟩
  obtain ⟨t, e, len, ht⟩ := h.2 l
  exact ⟨t, e, by omega, fun y => by rw [ht, hP]⟩

/-- `relax` queues the node at the level, unless it is excluded. -/
@[step]
theorem eval.relax.spec (excluded : Slice Bool) (node : eval.Node) (level : U8)
    (q : Slice (alloc.vec.Vec eval.Node)) (hn : node.val < excluded.val.length)
    (hl : level.val < q.val.length) (room : ∀ l, (row q.val l).length < Usize.max) :
    eval.relax excluded node level q ⦃ r => Pushed q.val r.val
      (fun l y => l = level.val ∧ y = node.val ∧ flag excluded.val y = false) 1 ⦄ := by
  unfold eval.relax
  step as ⟨b, hb⟩
  have hf : flag excluded.val node.val = b := by rw [flag_eq hn, hb]
  split
  · rename_i h
    rw [WP.spec_ok]
    exact (Pushed.refl (P := fun l y => l = level.val ∧ y = node.val ∧
      flag excluded.val y = false) (by rintro l y ⟨_, rfl, c⟩; rw [hf, h] at c; cases c)).congr
        (fun _ _ => Iff.rfl) (by omega)
  · rename_i h
    step as ⟨i, hi⟩
    have hi' : i.val = level.val := by scalar_tac
    step as ⟨v, back, hv, hback⟩
    have hvr : v.val = row q.val level.val := by rw [row_eq hl, hv]; simp only [hi']
    have := room level.val
    have hlen : v.length < Usize.max := by
      have : v.length = (row q.val level.val).length := by rw [← hvr]
      omega
    step as ⟨v1, hv1⟩
    have hq : ∀ l, row (back v1).val l =
        if l = level.val then row q.val l ++ [node] else row q.val l := by
      intro l
      rw [hback, Slice.set_val_eq, hi', row_set hl]
      split
      · rename_i e; rw [hv1, hvr, e]
      · rfl
    refine ⟨by rw [hback]; simp, fun l => ?_⟩
    rw [hq]
    split
    · rename_i e
      refine ⟨[node], rfl, by simp, fun y => ?_⟩
      rw [List.mem_singleton, usize_ext]
      constructor
      · intro hy; exact ⟨e, hy, by rw [hy, hf]; simpa using h⟩
      · exact fun c => c.2.1
    · rename_i e
      exact ⟨[], by simp, by simp, fun y => by simp [e]⟩

/-- `step_into_members` queues each member at the lesser of its level and the
node's, unless it is excluded. -/
@[step]
theorem eval.step_into_members.spec (members : Slice eval.Entry) (level : U8)
    (excluded : Slice Bool) (q : Slice (alloc.vec.Vec eval.Node))
    (hm : ∀ m ∈ members.val, m.node.val < excluded.val.length) (hl : level.val < q.val.length)
    (room : ∀ l, (row q.val l).length + members.val.length ≤ Usize.max) :
    eval.step_into_members members level excluded q ⦃ r => Pushed q.val r.val
      (fun l y => flag excluded.val y = false ∧
        ∃ m ∈ members.val, m.node.val = y ∧ l = min level.val m.level.val)
      members.val.length ⦄ := by
  unfold eval.step_into_members eval.step_into_members_loop
  apply loop.spec_decr_nat (fun p => members.length - p.2.val)
    (fun p => p.2.val ≤ members.length ∧ Pushed q.val p.1.val
      (fun l y => flag excluded.val y = false ∧
        ∃ m ∈ members.val.take p.2.val, m.node.val = y ∧ l = min level.val m.level.val) p.2.val)
  · rintro ⟨q', i⟩ ⟨hi, inv⟩
    unfold eval.step_into_members_loop.body
    simp only at hi inv ⊢
    split
    · rename_i hlt
      have hil : i.val < members.val.length := by scalar_tac
      step as ⟨m, hmi⟩
      have mm : m ∈ members.val := by rw [hmi]; exact List.getElem_mem _
      step as ⟨w, hw⟩
      have hmn := hm m mm
      have hwl : w.val < q'.val.length := by rw [inv.1]; omega
      have room' : ∀ l, (row q'.val l).length < Usize.max := by
        intro l
        obtain ⟨t, e, len, _⟩ := inv.2 l
        have := room l
        rw [e, List.length_append]; omega
      step as ⟨q1, h1⟩
      step as ⟨j, hj⟩
      refine ⟨by scalar_tac, ?_, by scalar_tac⟩
      rw [hj]
      refine (inv.trans h1).congr (fun l y => ?_) (Nat.le_refl _)
      constructor
      · rintro (⟨hy, m', mm', h⟩ | ⟨rfl, rfl, hy⟩)
        · exact ⟨hy, m', (mem_take_succ hil).mpr (.inl mm'), h⟩
        · exact ⟨hy, m, (mem_take_succ hil).mpr (.inr hmi), rfl, hw⟩
      · rintro ⟨hy, m', mm', hn, h⟩
        rcases (mem_take_succ hil).mp mm' with mm' | e
        · exact .inl ⟨hy, m', mm', hn, h⟩
        · obtain rfl : m' = m := by rw [e, hmi]
          exact .inr ⟨by rw [h, hw], hn.symm, hy⟩
    · rename_i hend
      rw [WP.spec_ok]
      have h1 : i.val = members.val.length := by scalar_tac
      rwa [h1, List.take_length] at inv
  · exact ⟨by simp, (Pushed.refl (by simp)).congr (fun _ _ => Iff.rfl) (Nat.le_refl _)⟩

/-- Edge `h` was issued by node `a`. -/
def issuedBy (g : eval.Graph) (a : Nat) (h : eval.EdgeId) : Bool :=
  (g.edges.val[h.val]?.map (·.issuer.val)) == some a

/-- `first_from` finds where `issuer`'s edges start: everything before is from a
lesser issuer, and nothing from there on is. -/
@[step]
theorem eval.first_from.spec (g : eval.Graph) (about : Slice eval.EdgeId) (issuer : eval.Node)
    (hb : ∀ h ∈ about.val, h.val < g.edges.val.length)
    (sorted : about.val.Pairwise fun a b => ∀ d e, g.edges.val[a.val]? = some d →
      g.edges.val[b.val]? = some e → d.issuer.val ≤ e.issuer.val) :
    eval.first_from g about issuer ⦃ r => r.val ≤ about.val.length ∧
      ∀ (j : Nat) h e, about.val[j]? = some h → g.edges.val[h.val]? = some e →
        (j < r.val ↔ e.issuer.val < issuer.val) ⦄ := by
  unfold eval.first_from
  dsimp only
  unfold eval.first_from_loop
  apply loop.spec_decr_nat (fun p => p.2.2.val - p.2.1.val)
    (fun p => p.1 = issuer ∧ p.2.1.val ≤ p.2.2.val ∧ p.2.2.val ≤ about.val.length ∧
      ∀ (j : Nat) h e, about.val[j]? = some h → g.edges.val[h.val]? = some e →
        (j < p.2.1.val → e.issuer.val < issuer.val) ∧
          (p.2.2.val ≤ j → issuer.val ≤ e.issuer.val))
  · rintro ⟨k, lo, hi⟩ ⟨hk, h1, h2, inv⟩
    simp only at hk h1 h2 inv ⊢
    subst hk
    unfold eval.first_from_loop.body
    split
    · rename_i hlt
      have hlt' : lo.val < hi.val := by scalar_tac
      step as ⟨d, hd⟩
      step as ⟨d2, hd2⟩
      step as ⟨mid, hmid⟩
      have hml : mid.val < about.val.length := by scalar_tac
      step as ⟨h, hh⟩
      have mh : h ∈ about.val := by rw [hh]; exact List.getElem_mem _
      have hhe := hb h mh
      step as ⟨e, he⟩
      have hh' : about.val[mid.val]? = some h := by rw [hh]; exact List.getElem?_eq_getElem hml
      have he' : g.edges.val[h.val]? = some e := by rw [he]; exact List.getElem?_eq_getElem hhe
      have order : ∀ (j j' : Nat) a b d e, j ≤ j' → about.val[j]? = some a →
          about.val[j']? = some b → g.edges.val[a.val]? = some d → g.edges.val[b.val]? = some e →
          d.issuer.val ≤ e.issuer.val := by
        intro j j' a b d e hjj ha hb' hd he
        obtain ⟨hj, rfl⟩ := List.getElem?_eq_some_iff.mp ha
        obtain ⟨hj', rfl⟩ := List.getElem?_eq_some_iff.mp hb'
        rcases Nat.lt_or_eq_of_le hjj with h | h
        · exact List.pairwise_iff_getElem.mp sorted j j' hj hj' h d e hd he
        · subst h; rw [hd] at he; rw [Option.some.inj he]
      split
      · rename_i hl
        have hl' : e.issuer.val < k.val := by scalar_tac
        step as ⟨lo1, hlo1⟩
        refine ⟨by scalar_tac, h2, fun j a b ha hb => ⟨fun hj => ?_, (inv j a b ha hb).2⟩,
          by scalar_tac⟩
        have := order j mid.val a h b e (by omega) ha hh' hb he'
        omega
      · rename_i hl
        have hl' : k.val ≤ e.issuer.val := by scalar_tac
        rw [WP.spec_ok]
        refine ⟨rfl, by scalar_tac, by scalar_tac, fun j a b ha hb =>
          ⟨(inv j a b ha hb).1, fun hj => ?_⟩, by scalar_tac⟩
        have := order mid.val j h a e b hj hh' ha he' hb
        omega
    · rename_i hend
      rw [WP.spec_ok]
      have : lo.val = hi.val := by scalar_tac
      refine ⟨by omega, fun j a b ha hb => ⟨(inv j a b ha hb).1, fun hl => ?_⟩⟩
      by_contra c
      have := (inv j a b ha hb).2 (by omega); omega
  · refine ⟨rfl, by simp, by simp, fun j h e hj _ => ⟨by simp, fun c => ?_⟩⟩
    obtain ⟨hj', _⟩ := List.getElem?_eq_some_iff.mp hj
    simp at c; omega

/-- `step_along_edges` queues the audience of each edge about `root` that `node`
issued, at the lesser of the edge's cap and the node's level, unless it is
excluded. -/
@[step]
theorem eval.step_along_edges.spec (g : eval.Graph) (wf : GraphWf g) (root node : eval.Node)
    (level : U8) (excluded : Slice Bool) (caps : Slice U8) (q : Slice (alloc.vec.Vec eval.Node))
    (hr : root.val < g.about.val.length) (hx : excluded.val.length = g.about.val.length)
    (hc : caps.val.length = g.edges.val.length) (hl : level.val < q.val.length)
    (room : ∀ l, (row q.val l).length +
      (row g.about.val root.val).countP (issuedBy g node.val) ≤ Usize.max) :
    eval.step_along_edges g root node level excluded caps q ⦃ r => Pushed q.val r.val
      (fun l y => flag excluded.val y = false ∧ ∃ h ∈ row g.about.val root.val, ∃ e,
        g.edges.val[h.val]? = some e ∧ e.issuer.val = node.val ∧ e.audience.val = y ∧
          l = min level.val (cap caps.val h.val))
      ((row g.about.val root.val).countP (issuedBy g node.val)) ⦄ := by
  unfold eval.step_along_edges
  step as ⟨about, habout⟩
  have har : about.val = row g.about.val root.val := by rw [row_eq hr, habout]
  have hb : ∀ h ∈ about.deref.val, h.val < g.edges.val.length := by
    intro h mh
    rw [deref_val, har] at mh
    obtain ⟨e, he, _⟩ := (wf.about _ _).mp mh
    exact (List.getElem?_eq_some_iff.mp he).1
  have hsort := wf.sorted root.val
  rw [← har, ← deref_val about] at hsort
  step as ⟨start, hs1, hs2⟩
  rw [deref_val] at hb hs1 hs2
  rw [← har] at room ⊢
  unfold eval.step_along_edges_loop
  apply loop.spec_decr_nat (fun p => about.length - p.2.val)
    (fun p => start.val ≤ p.2.val ∧ p.2.val ≤ about.length ∧
      (∀ (j : Nat) h e, start.val ≤ j → j < p.2.val → about.val[j]? = some h →
        g.edges.val[h.val]? = some e → e.issuer.val = node.val) ∧
      Pushed q.val p.1.val
        (fun l y => flag excluded.val y = false ∧ ∃ h ∈ about.val.take p.2.val, ∃ e,
          g.edges.val[h.val]? = some e ∧ e.issuer.val = node.val ∧ e.audience.val = y ∧
            l = min level.val (cap caps.val h.val))
        ((about.val.take p.2.val).countP (issuedBy g node.val)))
  · rintro ⟨q', i⟩ ⟨h0, hi, run, inv⟩
    simp only at h0 hi run inv ⊢
    unfold eval.step_along_edges_loop.body
    dsimp only
    -- once the run of `node`'s edges ends, no later edge is `node`'s
    have stop : (∀ (j : Nat) h e, i.val ≤ j → about.val[j]? = some h →
        g.edges.val[h.val]? = some e → e.issuer.val ≠ node.val) →
        Pushed q.val q'.val
          (fun l y => flag excluded.val y = false ∧ ∃ h ∈ about.val, ∃ e,
            g.edges.val[h.val]? = some e ∧ e.issuer.val = node.val ∧ e.audience.val = y ∧
              l = min level.val (cap caps.val h.val))
          (about.val.countP (issuedBy g node.val)) := by
      intro none
      refine inv.congr (fun l y => ⟨?_, ?_⟩) (List.Sublist.countP_le (List.take_sublist _ _))
      · rintro ⟨hy, h, mh, r⟩
        exact ⟨hy, h, List.mem_of_mem_take mh, r⟩
      · rintro ⟨hy, h, mh, e, he, hn, r⟩
        obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp mh
        refine ⟨hy, _, ?_, e, he, hn, r⟩
        have : j < i.val := by
          by_contra c
          exact none j _ e (by omega) (List.getElem?_eq_getElem hj) he hn
        exact List.mem_take_iff_getElem.mpr ⟨j, by omega, rfl⟩
    split
    · rename_i hlt
      have hil : i.val < about.val.length := by scalar_tac
      step as ⟨h, hh⟩
      have mh : h ∈ about.val := by rw [hh]; exact List.getElem_mem _
      have hhe := hb h mh
      have hh' : about.val[i.val]? = some h := by rw [hh]; exact List.getElem?_eq_getElem hil
      step as ⟨e, he⟩
      have he' : g.edges.val[h.val]? = some e := by rw [he]; exact List.getElem?_eq_getElem hhe
      step as ⟨b, hbn⟩
      split
      · rename_i hbt
        have hn := hbn.mp hbt
        step as ⟨e1, he1⟩
        obtain rfl : e1 = e := by rw [he1, he]
        step as ⟨c, hcv⟩
        have hcap : cap caps.val h.val = c.val := by simp [cap, hc, hhe, hcv]
        step as ⟨w, hw⟩
        have ha := (wf.within e1 (by rw [he]; exact List.getElem_mem _)).2.1
        have hax : e1.audience.val < excluded.val.length := by omega
        have hwl : w.val < q'.val.length := by rw [inv.1]; omega
        have hcount : (about.val.take (i.val + 1)).countP (issuedBy g node.val) =
            (about.val.take i.val).countP (issuedBy g node.val) + 1 := by
          rw [List.take_add_one, hh', List.countP_append]
          simp [issuedBy, he', hn]
        have hle : (about.val.take (i.val + 1)).countP (issuedBy g node.val) ≤
            about.val.countP (issuedBy g node.val) :=
          List.Sublist.countP_le (List.take_sublist _ _)
        have room' : ∀ l, (row q'.val l).length < Usize.max := by
          intro l
          obtain ⟨t, et, len, _⟩ := inv.2 l
          have := room l
          rw [et, List.length_append]; omega
        step as ⟨q1, h1⟩
        step as ⟨j, hj⟩
        refine ⟨by omega, by scalar_tac, fun k a d hk1 hk2 ha hd => ?_, ?_, by scalar_tac⟩
        · by_cases hki : k = i.val
          · subst hki
            rw [hh'] at ha; obtain rfl := Option.some.inj ha
            rw [he'] at hd; obtain rfl := Option.some.inj hd
            exact hn
          · exact run k a d hk1 (by omega) ha hd
        · rw [hj, hcount]
          refine (inv.trans h1).congr (fun l y => ?_) (Nat.le_refl _)
          constructor
          · rintro (⟨hy, a, ma, r⟩ | ⟨rfl, rfl, hy⟩)
            · exact ⟨hy, a, (mem_take_succ hil).mpr (.inl ma), r⟩
            · exact ⟨hy, h, (mem_take_succ hil).mpr (.inr hh), e1, he', hn, rfl, by rw [hw, hcap]⟩
          · rintro ⟨hy, a, ma, d, hd, hn', hau, r⟩
            rcases (mem_take_succ hil).mp ma with ma | ea
            · exact .inl ⟨hy, a, ma, d, hd, hn', hau, r⟩
            · obtain rfl : a = h := by rw [ea, hh]
              rw [he'] at hd; obtain rfl := Option.some.inj hd
              exact .inr ⟨by rw [r, hw, hcap], hau.symm, hy⟩
      · rename_i hbf
        rw [WP.spec_ok]
        apply stop
        intro j a d hj ha hd
        have hne : e.issuer.val ≠ node.val := fun c => hbf (hbn.mpr c)
        have hsame : ¬ i.val < start.val := by omega
        have h1 := (not_congr (hs2 i.val h e hh' he')).mp hsame
        rcases Nat.lt_or_eq_of_le hj with h2 | h2
        · obtain ⟨hj', rfl⟩ := List.getElem?_eq_some_iff.mp ha
          have := List.pairwise_iff_getElem.mp hsort i.val j
            (by rw [deref_val]; exact hil) (by rw [deref_val]; exact hj') h2 e d
            (by simp only [deref_val]; rw [← hh]; exact he') (by simp only [deref_val]; exact hd)
          omega
        · subst h2
          rw [hh'] at ha; obtain rfl := Option.some.inj ha
          rw [he'] at hd; obtain rfl := Option.some.inj hd
          exact hne
    · rename_i hend
      rw [WP.spec_ok]
      apply stop
      intro j a d hj ha
      have := (List.getElem?_eq_some_iff.mp ha).1
      scalar_tac
  · refine ⟨by simp, by scalar_tac, fun j h e h1 h2 => by simp at h2; omega, ?_⟩
    have none : ∀ h ∈ about.val.take start.val, issuedBy g node.val h = false := by
      intro h mh
      obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp mh
      simp only [List.length_take] at hj
      simp only [List.getElem_take]
      have hlt := hb about.val[j] (List.getElem_mem _)
      have := (hs2 j _ _ (List.getElem?_eq_getElem (by omega))
        (List.getElem?_eq_getElem hlt)).mp (by omega)
      simp only [issuedBy, List.getElem?_eq_getElem hlt, Option.map_some, beq_eq_false_iff_ne, ne_eq,
        Option.some.injEq]
      omega
    refine (Pushed.refl fun l y => ?_).congr (fun _ _ => Iff.rfl) (Nat.zero_le _)
    rintro ⟨_, h, mh, e, he, hn, _⟩
    have := none h mh
    simp [issuedBy, he, hn] at this

end keyline_kernel
