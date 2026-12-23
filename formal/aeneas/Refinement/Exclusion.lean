import Refinement.Basic
import Keyline.Proof.Coverage

open Aeneas Aeneas.Std Result

namespace Keyline.Refinement

/-- The list at `k` in a vector of lists; empty past the end. -/
def row {α : Type} (rows : List (alloc.vec.Vec α)) (k : Nat) : List α :=
  (rows[k]?.map (·.val)).getD []

/-- The flag at `x`; false past the end. -/
def flag (flags : List Bool) (x : Nat) : Bool := flags.getD x false

/-- Within bounds, `row` is the indexed list. -/
theorem row_eq {α : Type} {rows : List (alloc.vec.Vec α)} {k : Nat} (h : k < rows.length) :
    row rows k = rows[k].val := by simp [row, h]

/-- Writing one list changes that row and no other. -/
theorem row_set {α : Type} {rows : List (alloc.vec.Vec α)} {i k : Nat} {v : alloc.vec.Vec α}
    (h : i < rows.length) : row (rows.set i v) k = if k = i then v.val else row rows k := by
  unfold row
  rw [List.getElem?_set]
  by_cases e : i = k
  · subst e; simp [h]
  · simp [e, Ne.symm e]

/-- Within bounds, `flag` is the indexed flag. -/
theorem flag_eq {flags : List Bool} {x : Nat} (h : x < flags.length) :
    flag flags x = flags[x] := by simp [flag, h]

/-- Setting one flag adds that index and no other. -/
theorem flag_set {flags : List Bool} {i x : Nat} (h : i < flags.length) :
    flag (flags.set i true) x = true ↔ x = i ∨ flag flags x = true := by
  unfold flag
  rw [List.getD_eq_getElem?_getD, List.getElem?_set]
  by_cases e : i = x
  · subst e; simp [h]
  · simp [e, Ne.symm e]

/-- A fresh vector of flags holds nothing. -/
theorem flag_replicate (n x : Nat) : flag (List.replicate n false) x = false := by
  unfold flag
  rw [List.getD_eq_getElem?_getD, List.getElem?_replicate]
  split <;> rfl

/-- Indexes are equal when their values are, which moves goals to `Nat`. -/
theorem usize_ext {a b : Usize} : a = b ↔ a.val = b.val :=
  ⟨fun h => by rw [h], UScalar.eq_of_val_eq⟩

/-- One more element of a list adds that element: the step of every search
loop here. -/
theorem mem_take_succ {α : Type} {l : List α} {i : Nat} (h : i < l.length) {x : α} :
    x ∈ l.take (i + 1) ↔ x ∈ l.take i ∨ x = l[i] := by
  rw [List.take_add_one, List.getElem?_eq_getElem h, List.mem_append]
  simp only [Option.toList, List.mem_singleton]

end Keyline.Refinement

namespace keyline_kernel

open Keyline Keyline.Refinement

/-- A vector's slice holds the vector's elements. -/
theorem deref_val {α : Type} (v : alloc.vec.Vec α) : v.deref.val = v.val := by
  simp [alloc.vec.Vec.deref]

/-- `Node`'s `==` compares indexes. -/
@[step]
theorem eval.Node.eq.spec (a b : eval.Node) :
    eval.Node.Insts.CoreCmpPartialEqNode.eq a b ⦃ r => (r = true ↔ a.val = b.val) ⦄ := by
  unfold eval.Node.Insts.CoreCmpPartialEqNode.eq
  simp [WP.spec_ok, usize_ext]

/-- `Node`'s `!=` compares indexes. -/
@[step]
theorem eval.Node.ne.spec (a b : eval.Node) :
    core.cmp.PartialEq.ne.trait_default eval.Node.Insts.CoreCmpPartialEqNode a b
      ⦃ r => (r = true ↔ a.val ≠ b.val) ⦄ := by
  unfold core.cmp.PartialEq.ne.trait_default core.cmp.PartialEq.ne.default
  step as ⟨r, hr⟩
  cases r <;> simp_all

/-- `contains` is list membership. -/
@[step]
theorem eval.contains.spec (nodes : Slice eval.Node) (node : eval.Node) :
    eval.contains nodes node ⦃ r => (r = true ↔ node ∈ nodes.val) ⦄ := by
  unfold eval.contains eval.contains_loop
  apply loop.spec_decr_nat (fun i : Usize => nodes.length - i.val)
    (fun i : Usize => i.val ≤ nodes.length ∧ node ∉ nodes.val.take i.val)
  · rintro i ⟨hi, pre⟩
    unfold eval.contains_loop.body
    dsimp only
    split
    · rename_i hlt
      have hil : i.val < nodes.val.length := by scalar_tac
      step as ⟨n, hn⟩
      step as ⟨b, hb⟩
      split
      · rename_i h
        rw [WP.spec_ok]
        have : n = node := usize_ext.mpr (hb.mp h)
        simp [← this, hn]
      · rename_i h
        step as ⟨j, hj⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        rw [hj, mem_take_succ hil, not_or]
        exact ⟨pre, fun e => h (hb.mpr (by rw [hn, ← e]))⟩
    · rename_i hend
      rw [WP.spec_ok]
      have : nodes.val.take i.val = nodes.val := List.take_of_length_le (by scalar_tac)
      rw [this] at pre
      simp [pre]
  · simp

/-- `touches` answers whether the row has an excluded node. It needs every node
of the row to be an index into `excluded`. -/
@[step]
theorem eval.touches.spec (r : Slice eval.Entry) (excluded : Slice Bool)
    (hr : ∀ e ∈ r.val, e.node.val < excluded.length) :
    eval.touches r excluded
      ⦃ b => (b = true ↔ ∃ e ∈ r.val, flag excluded.val e.node.val = true) ⦄ := by
  unfold eval.touches eval.touches_loop
  apply loop.spec_decr_nat (fun i : Usize => r.length - i.val)
    (fun i : Usize => i.val ≤ r.length ∧
      ∀ e ∈ r.val.take i.val, flag excluded.val e.node.val = false)
  · rintro i ⟨hi, pre⟩
    unfold eval.touches_loop.body
    dsimp only
    split
    · rename_i hlt
      have hil : i.val < r.val.length := by scalar_tac
      step as ⟨e, he⟩
      have me : e ∈ r.val := by rw [he]; exact List.getElem_mem hil
      have hen : e.node.val < excluded.val.length := hr e me
      step as ⟨b, hb⟩
      have hf : flag excluded.val e.node.val = b := by rw [flag_eq hen, hb]
      split
      · rename_i h
        rw [WP.spec_ok]
        simp only [true_iff]
        exact ⟨e, me, by rw [hf, h]⟩
      · rename_i h
        step as ⟨j, hj⟩
        refine ⟨by scalar_tac, fun e' me' => ?_, by scalar_tac⟩
        rw [hj, mem_take_succ hil] at me'
        rcases me' with me' | rfl
        · exact pre e' me'
        · rw [← he, hf]; simpa using h
    · rename_i hend
      rw [WP.spec_ok]
      have : r.val.take i.val = r.val := List.take_of_length_le (by scalar_tac)
      rw [this] at pre
      simp only [Bool.false_eq_true, false_iff, not_exists, not_and, Bool.not_eq_true]
      exact pre
  · simp

/-- `excludes_an_endpoint` answers whether the edge's issuer or subject is
excluded. -/
@[step]
theorem eval.excludes_an_endpoint.spec (edge : eval.Edge) (excluded : Slice Bool)
    (hi : edge.issuer.val < excluded.length) (hs : edge.subject.val < excluded.length) :
    eval.excludes_an_endpoint edge excluded ⦃ b => (b = true ↔
      flag excluded.val edge.issuer.val = true ∨ flag excluded.val edge.subject.val = true) ⦄ := by
  unfold eval.excludes_an_endpoint
  dsimp only
  step as ⟨b, hb⟩
  have h1 : flag excluded.val edge.issuer.val = b := by rw [flag_eq (by scalar_tac), hb]
  split
  · rename_i h; rw [WP.spec_ok]; simp [h1, h]
  · rename_i h
    step as ⟨c, hc⟩
    have h2 : flag excluded.val edge.subject.val = c := by rw [flag_eq (by scalar_tac), hc]
    simp [h1, h, h2]

/-- `same_exclusion` is equality. The evaluator may answer `false` for equal
sets without changing an answer, but it does not. -/
@[step]
theorem eval.same_exclusion.spec (a b : Slice Bool) :
    eval.same_exclusion a b ⦃ r => (r = true ↔ a.val = b.val) ⦄ := by
  unfold eval.same_exclusion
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
    unfold eval.same_exclusion_loop
    apply loop.spec_decr_nat (fun i : Usize => a.length - i.val)
      (fun i : Usize => i.val ≤ a.length ∧ a.val.take i.val = b.val.take i.val)
    · rintro i ⟨hi, pre⟩
      unfold eval.same_exclusion_loop.body
      dsimp only
      split
      · rename_i hlt
        have hia : i.val < a.val.length := by scalar_tac
        have hib : i.val < b.val.length := by omega
        step as ⟨x, hx⟩
        step as ⟨y, hy⟩
        split
        · rename_i hne
          rw [WP.spec_ok]
          simp only [Bool.false_eq_true, false_iff]
          intro hab
          apply bne_iff_ne.mp hne
          rw [hx, hy]; simp [hab]
        · rename_i heq
          have hxy : x = y := by simpa using heq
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

/-- `no_lists n` is `n` empty lists. -/
@[step]
theorem eval.no_lists.spec (n : Usize) :
    eval.no_lists n ⦃ r => r.length = n.val ∧ ∀ k, row r.val k = [] ⦄ := by
  unfold eval.no_lists eval.no_lists_loop
  apply loop.spec_decr_nat (fun p => n.val - p.2.val)
    (fun p => p.2.val ≤ n.val ∧ p.1.length = p.2.val ∧ ∀ k, row p.1.val k = [])
  · rintro ⟨out, i⟩ ⟨hi, len, empty⟩
    unfold eval.no_lists_loop.body
    simp only at hi len empty ⊢
    split
    · rename_i hlt
      step as ⟨out1, ho⟩
      step as ⟨j, hj⟩
      refine ⟨by scalar_tac, by simp [ho, hj, ← len], fun k => ?_, by scalar_tac⟩
      have := empty k
      unfold row at this ⊢
      rw [ho, List.getElem?_append]
      split
      · exact this
      · rcases Nat.eq_zero_or_pos (k - out.val.length) with h | h
        · simp [h]
        · rw [List.getElem?_eq_none (by simp only [List.length_singleton]; omega)]; rfl
    · rename_i hend
      rw [WP.spec_ok]
      exact ⟨by scalar_tac, empty⟩
  · refine ⟨by simp, by simp, fun k => by simp [row]⟩

/-- `ADMIN` is 4, on either side of an equation about a level. -/
theorem eq_admin {l : U8} : l = eval.ADMIN ↔ l.val = 4 := by
  constructor
  · rintro rfl; simp [eval.ADMIN]
  · intro h; apply UScalar.eq_of_val_eq; simp [eval.ADMIN, h]

/-- Rows as the evaluator keeps them: every node is an index into the rows,
and each row is sorted by node, so it names a node at most once. -/
structure RowsWf (rows : List (alloc.vec.Vec eval.Entry)) : Prop where
  within : ∀ s, ∀ e ∈ row rows s, e.node.val < rows.length
  sorted : ∀ s, (row rows s).Pairwise fun a b => a.node.val < b.node.val

/-- The entries `es` hold node `k` at Admin. -/
def AdminIn (es : List eval.Entry) (k : Nat) : Prop :=
  ∃ e ∈ es, e.node.val = k ∧ e.level.val = 4

/-- An empty row holds nobody at Admin. -/
theorem adminIn_nil {k : Nat} : ¬AdminIn [] k := by simp [AdminIn]

/-- One more entry of a row adds that entry's node, if it is at Admin: the step
of `admin_reach`'s inner loop. -/
theorem adminIn_take_succ {es : List eval.Entry} {i k : Nat} (h : i < es.length) :
    AdminIn (es.take (i + 1)) k ↔
      AdminIn (es.take i) k ∨ (es[i].node.val = k ∧ es[i].level.val = 4) := by
  unfold AdminIn
  constructor
  · rintro ⟨e, me, h1, h2⟩
    rcases (mem_take_succ h).mp me with me | rfl
    · exact .inl ⟨e, me, h1, h2⟩
    · exact .inr ⟨h1, h2⟩
  · rintro (⟨e, me, h1, h2⟩ | ⟨h1, h2⟩)
    · exact ⟨e, (mem_take_succ h).mpr (.inl me), h1, h2⟩
    · exact ⟨_, (mem_take_succ h).mpr (.inr rfl), h1, h2⟩

/-- `admin_reach`'s loop invariant: what `admin` holds after the rows below `s`
and the first `i` entries of row `s`. The two length bounds are why no push
overflows: a row names each node once, so a list gains at most one subject per
row. -/
structure AdminUpTo (rows : List (alloc.vec.Vec eval.Entry)) (s i : Nat)
    (admin : alloc.vec.Vec (alloc.vec.Vec eval.Node)) : Prop where
  len : admin.val.length = rows.length
  mem : ∀ (k : Nat) (x : eval.Node), x ∈ row admin.val k ↔
    (x.val < s ∧ AdminIn (row rows x.val) k) ∨ (x.val = s ∧ AdminIn ((row rows s).take i) k)
  short : ∀ k, (row admin.val k).length ≤ s + 1
  shorter : ∀ k, ¬AdminIn ((row rows s).take i) k → (row admin.val k).length ≤ s

/-- The inner loop adds `s` to the list of every node that row `s` holds at
Admin. -/
@[step]
theorem eval.admin_reach_loop0_loop0.spec (rows : Slice (alloc.vec.Vec eval.Entry))
    (wf : RowsWf rows.val) (admin : alloc.vec.Vec (alloc.vec.Vec eval.Node)) (s : Usize)
    (hs : s.val < rows.length) (inv : AdminUpTo rows.val s.val 0 admin) :
    eval.admin_reach_loop0_loop0 rows admin s 0#usize
      ⦃ r => AdminUpTo rows.val s.val (row rows.val s.val).length r ⦄ := by
  unfold eval.admin_reach_loop0_loop0
  apply loop.spec_decr_nat (fun p => (row rows.val s.val).length - p.2.val)
    (fun p => p.2.val ≤ (row rows.val s.val).length ∧ AdminUpTo rows.val s.val p.2.val p.1)
  · rintro ⟨a, i⟩ ⟨hi, inv⟩
    simp only at hi inv ⊢
    unfold eval.admin_reach_loop0_loop0.body
    have hsl : s.val < rows.val.length := by scalar_tac
    have hrow := row_eq hsl
    step as ⟨v, hv⟩
    have hvr : v.val = row rows.val s.val := by rw [hrow, hv]
    split
    · rename_i hlt
      have hil : i.val < v.val.length := by scalar_tac
      have hil' : i.val < (row rows.val s.val).length := by rw [← hvr]; exact hil
      step as ⟨e, he⟩
      have he' : e = (row rows.val s.val)[i.val] := by simp only [he, hvr]
      have me : e ∈ row rows.val s.val := by rw [he']; exact List.getElem_mem _
      have hkn : e.node.val < rows.val.length := wf.within _ e me
      have hka : e.node.val < a.val.length := by rw [inv.len]; exact hkn
      apply WP.spec_bind (Pₘ := fun a' => AdminUpTo rows.val s.val (i.val + 1) a')
      · split
        · rename_i hadm
          have h4 : e.level.val = 4 := eq_admin.mp hadm
          have fresh : ¬AdminIn ((row rows.val s.val).take i.val) e.node.val := by
            rintro ⟨e', me', hn, _⟩
            obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp me'
            have hj' : j < i.val := by simp at hj; omega
            have := (List.pairwise_iff_getElem.mp (wf.sorted s.val)) j i.val (by omega) hil' hj'
            rw [← he'] at this
            simp at hn
            omega
          have room := inv.shorter _ fresh
          step as ⟨e1, he1⟩
          have e1e : e1 = e := by rw [he1, he]
          subst e1e
          step as ⟨v1, back, hv1, hb⟩
          have hv1r : v1.val = row a.val e1.node.val := by rw [row_eq hka, hv1]
          have hpush : v1.length < Usize.max := by
            have : v1.length = (row a.val e1.node.val).length := by simp [← hv1r]
            scalar_tac
          step as ⟨v2, hv2⟩
          have key : ∀ k, row (back v2).val k =
              if k = e1.node.val then row a.val k ++ [s] else row a.val k := by
            intro k
            rw [hb]
            simp only [alloc.vec.Vec.set_val_eq]
            rw [row_set hka]
            split
            · rename_i e; rw [hv2, hv1r, e]
            · rfl
          refine ⟨by rw [hb]; simp [inv.len], fun k x => ?_, fun k => ?_, fun k nk => ?_⟩
          · rw [key, adminIn_take_succ hil', ← he']
            by_cases e : k = e1.node.val
            · subst e
              simp only [↓reduceIte, List.mem_append, List.mem_singleton, inv.mem, h4, and_true]
              rw [usize_ext]
              tauto
            · simp only [e, ↓reduceIte, inv.mem, Ne.symm e, false_and, or_false]
          · rw [key]
            split
            · rename_i e; subst e; simp; omega
            · exact inv.short k
          · rw [adminIn_take_succ hil', ← he', not_or] at nk
            have : k ≠ e1.node.val := fun e => nk.2 ⟨e.symm, h4⟩
            rw [key, ite_eq_right this]
            exact inv.shorter k nk.1
        · rename_i hadm
          have h4 : e.level.val ≠ 4 := fun h => hadm (eq_admin.mpr h)
          rw [WP.spec_ok]
          have same : ∀ k, AdminIn ((row rows.val s.val).take (i.val + 1)) k ↔
              AdminIn ((row rows.val s.val).take i.val) k := by
            intro k; rw [adminIn_take_succ hil', ← he']; simp [h4]
          exact ⟨inv.len, fun k x => by rw [same, inv.mem], inv.short,
            fun k nk => inv.shorter k (by rwa [same] at nk)⟩
      · intro a' ha'
        step as ⟨j, hj⟩
        refine ⟨by omega, by rw [hj]; exact ha', by omega⟩
    · rename_i hend
      rw [WP.spec_ok]
      have : i.val = (row rows.val s.val).length := by rw [← hvr] at hi ⊢; scalar_tac
      rw [← this]; exact inv
  · exact ⟨by simp, inv⟩

/-- `admin_reach` inverts the rows: node `k`'s list is exactly the subjects
whose rows hold `k` at Admin. It never panics on well-formed rows. -/
@[step]
theorem eval.admin_reach.spec (rows : Slice (alloc.vec.Vec eval.Entry)) (wf : RowsWf rows.val) :
    eval.admin_reach rows ⦃ r => r.val.length = rows.val.length ∧
      ∀ (k : Nat) (x : eval.Node), x ∈ row r.val k ↔
        x.val < rows.val.length ∧ AdminIn (row rows.val x.val) k ⦄ := by
  unfold eval.admin_reach
  dsimp only
  step as ⟨admin, hlen, hempty⟩
  unfold eval.admin_reach_loop0
  apply loop.spec_decr_nat (fun p => rows.length - p.2.val)
    (fun p => p.2.val ≤ rows.length ∧ AdminUpTo rows.val p.2.val 0 p.1)
  · rintro ⟨a, s⟩ ⟨hs, inv⟩
    simp only at hs inv ⊢
    unfold eval.admin_reach_loop0.body
    dsimp only
    split
    · rename_i hlt
      step as ⟨a1, h1⟩
      step as ⟨s1, hs1⟩
      refine ⟨by scalar_tac, ?_, by scalar_tac⟩
      rw [hs1]
      refine ⟨h1.len, fun k x => ?_, fun k => ?_, fun k _ => h1.short k⟩
      · rw [h1.mem, List.take_length]
        simp only [List.take_zero, adminIn_nil, and_false, or_false]
        constructor
        · rintro (⟨h, m⟩ | ⟨h, m⟩)
          · exact ⟨by omega, m⟩
          · exact ⟨by omega, by rw [h]; exact m⟩
        · rintro ⟨h, m⟩
          by_cases e : x.val = s.val
          · exact .inr ⟨e, by rw [← e]; exact m⟩
          · exact .inl ⟨by omega, m⟩
      · have := h1.short k; omega
    · rename_i hend
      rw [WP.spec_ok]
      have : s.val = rows.val.length := by scalar_tac
      refine ⟨inv.len, fun k x => ?_⟩
      rw [inv.mem, this]
      simp [adminIn_nil]
  · refine ⟨by simp, by simpa using hlen, fun k x => ?_, fun k => ?_, fun k _ => ?_⟩
    · simp [hempty, adminIn_nil]
    · simp [hempty]
    · simp [hempty]

/-- Setting `x`'s flag unless `x` is the spared subject: what both of
`exclusion`'s loops do to a node they reach. `f` is what the surrounding code
does with the vector afterwards, as the two loops package it differently. -/
theorem set_unless.spec {β : Type} (f : alloc.vec.Vec Bool → β) (excluded : alloc.vec.Vec Bool)
    (spare : Bool) (x subject : eval.Node) (hx : x.val < excluded.val.length) :
    (if spare then
      do
      let b ← eval.Node.Insts.CoreCmpPartialEqNode.eq x subject
      if b
      then ok (f excluded)
      else
        let (_, index_mut_back) ← excluded.index_mut_usize x
        ok (f (index_mut_back true))
    else
      do
      let (_, index_mut_back) ← excluded.index_mut_usize x
      ok (f (index_mut_back true)))
      ⦃ r => ∃ v, r = f v ∧ v.val.length = excluded.val.length ∧ ∀ y, flag v.val y = true ↔
        flag excluded.val y = true ∨ (y = x.val ∧ ¬(spare = true ∧ y = subject.val)) ⦄ := by
  split
  · rename_i hs
    step as ⟨b, hb⟩
    split
    · rename_i h
      rw [WP.spec_ok]
      have := hb.mp h
      refine ⟨_, rfl, rfl, fun y => ⟨.inl, ?_⟩⟩
      rintro (h' | ⟨rfl, h'⟩)
      · exact h'
      · exact absurd ⟨hs, this⟩ h'
    · rename_i h
      have := fun e => h (hb.mpr e)
      step as ⟨v, back, hv, hback⟩
      refine ⟨_, rfl, by rw [hback]; simp, fun y => ?_⟩
      rw [hback]
      simp only [alloc.vec.Vec.set_val_eq]
      rw [flag_set hx]
      constructor
      · rintro (rfl | h')
        · exact .inr ⟨rfl, fun c => this c.2⟩
        · exact .inl h'
      · rintro (h' | h')
        · exact .inr h'
        · exact .inl h'.1
  · rename_i hs
    step as ⟨v, back, hv, hback⟩
    refine ⟨_, rfl, by rw [hback]; simp, fun y => ?_⟩
    rw [hback]
    simp only [alloc.vec.Vec.set_val_eq]
    rw [flag_set hx]
    simp only [hs, false_and, not_false_eq_true, and_true, Bool.false_eq_true]
    tauto

/-- The inner loop excludes everything in `k`'s list but the spared subject. -/
@[step]
theorem eval.exclusion_loop0_loop0.spec (subject : eval.Node)
    (admin : Slice (alloc.vec.Vec eval.Node)) (excluded : alloc.vec.Vec Bool) (k : eval.Node)
    (spare : Bool) (hk : k.val < admin.val.length)
    (hin : ∀ x ∈ row admin.val k.val, x.val < excluded.val.length) :
    eval.exclusion_loop0_loop0 subject admin excluded k spare 0#usize
      ⦃ r => r.val.length = excluded.val.length ∧ ∀ y, flag r.val y = true ↔
        flag excluded.val y = true ∨
          ((∃ x ∈ row admin.val k.val, x.val = y) ∧ ¬(spare = true ∧ y = subject.val)) ⦄ := by
  unfold eval.exclusion_loop0_loop0
  apply loop.spec_decr_nat (fun p => (row admin.val k.val).length - p.2.2.val)
    (fun p => p.2.1 = k ∧ p.2.2.val ≤ (row admin.val k.val).length ∧
      p.1.val.length = excluded.val.length ∧ ∀ y, flag p.1.val y = true ↔
        flag excluded.val y = true ∨
          ((∃ x ∈ (row admin.val k.val).take p.2.2.val, x.val = y) ∧
            ¬(spare = true ∧ y = subject.val)))
  · rintro ⟨ex, k', j⟩ ⟨hk', hj, hlen, inv⟩
    simp only at hk' hj hlen inv ⊢
    subst hk'
    unfold eval.exclusion_loop0_loop0.body
    step as ⟨v, hv⟩
    have hvr : v.val = row admin.val k'.val := by rw [row_eq hk, hv]
    split
    · rename_i hlt
      have hjl : j.val < v.val.length := by scalar_tac
      have hjl' : j.val < (row admin.val k'.val).length := by rw [← hvr]; exact hjl
      step as ⟨x, hx⟩
      have hx' : x = (row admin.val k'.val)[j.val] := by simp only [hx, hvr]
      have mx : x ∈ row admin.val k'.val := by rw [hx']; exact List.getElem_mem _
      apply WP.spec_bind
      · exact set_unless.spec id ex spare x subject (by rw [hlen]; exact hin x mx)
      rintro _ ⟨ex', rfl, hlen', hex'⟩
      step as ⟨j1, hj1⟩
      refine ⟨by omega, by omega, fun y => ?_, by omega⟩
      rw [hex', inv, hj1]
      have : (∃ x ∈ (row admin.val k'.val).take (j.val + 1), x.val = y) ↔
          (∃ x ∈ (row admin.val k'.val).take j.val, x.val = y) ∨ y = x.val := by
        constructor
        · rintro ⟨z, mz, hz⟩
          rcases (mem_take_succ hjl').mp mz with mz | rfl
          · exact .inl ⟨z, mz, hz⟩
          · exact .inr (by rw [← hz, hx'])
        · rintro (⟨z, mz, hz⟩ | rfl)
          · exact ⟨z, (mem_take_succ hjl').mpr (.inl mz), hz⟩
          · exact ⟨x, (mem_take_succ hjl').mpr (.inr hx'), rfl⟩
      rw [this, or_assoc, ← or_and_right]
    · rename_i hend
      rw [WP.spec_ok]
      have : (row admin.val k'.val).length ≤ j.val := by rw [← hvr]; scalar_tac
      rw [List.take_of_length_le this] at inv
      exact ⟨hlen, inv⟩
  · simp

/-- `k`'s revocation of `edge` excludes `x`, given each node's admin reach:
`x` is `k` or in its reach, and is not the subject that a third party's
revocation of an Admin edge spares. -/
def Excludes (edge : eval.Edge) (admin : List (alloc.vec.Vec eval.Node)) (k x : Nat) : Prop :=
  (x = k ∨ ∃ y ∈ row admin k, y.val = x) ∧
    ¬((edge.power.val = 4 ∧ k ≠ edge.issuer.val ∧ k ≠ edge.audience.val) ∧ x = edge.subject.val)

/-- `exclusion` flags exactly the nodes some revoker excludes. -/
@[step]
theorem eval.exclusion.spec (edge : eval.Edge) (revokers : Slice eval.Node)
    (admin : Slice (alloc.vec.Vec eval.Node))
    (hr : ∀ k ∈ revokers.val, k.val < admin.val.length)
    (hin : ∀ k, ∀ x ∈ row admin.val k, x.val < admin.val.length) :
    eval.exclusion edge revokers admin ⦃ r => r.val.length = admin.val.length ∧
      ∀ x, flag r.val x = true ↔ ∃ k ∈ revokers.val, Excludes edge admin.val k.val x ⦄ := by
  unfold eval.exclusion
  dsimp only
  step as ⟨ex0, h0⟩
  unfold eval.exclusion_loop0
  apply loop.spec_decr_nat (fun p => revokers.length - p.2.val)
    (fun p => p.2.val ≤ revokers.length ∧ p.1.val.length = admin.val.length ∧
      ∀ x, flag p.1.val x = true ↔
        ∃ k ∈ revokers.val.take p.2.val, Excludes edge admin.val k.val x)
  · rintro ⟨ex, i⟩ ⟨hi, hlen, inv⟩
    simp only at hi hlen inv ⊢
    unfold eval.exclusion_loop0.body
    dsimp only
    split
    · rename_i hlt
      have hil : i.val < revokers.val.length := by scalar_tac
      step as ⟨k, hk⟩
      have mk : k ∈ revokers.val := by rw [hk]; exact List.getElem_mem _
      have hka := hr k mk
      apply WP.spec_bind (Pₘ := fun b : Bool => (b = true ↔
        edge.power.val = 4 ∧ k.val ≠ edge.issuer.val ∧ k.val ≠ edge.audience.val))
      · split
        · rename_i hp
          have h4 := eq_admin.mp hp
          step as ⟨b, hb⟩
          split
          · rename_i h
            step as ⟨c, hc⟩
            have := hb.mp h
            tauto
          · rename_i h
            rw [WP.spec_ok]
            have := fun c => h (hb.mpr c)
            simp only [Bool.false_eq_true, false_iff]
            tauto
        · rename_i hp
          rw [WP.spec_ok]
          have := fun c => hp (eq_admin.mpr c)
          simp only [Bool.false_eq_true, false_iff]
          tauto
      intro spare hspare
      apply WP.spec_bind
      · exact set_unless.spec (fun v => (v, k)) ex spare k edge.subject (by rw [hlen]; exact hka)
      rintro _ ⟨ex1, rfl, hlen1, h1⟩
      step as ⟨ex2, hlen2, h2⟩
      step as ⟨i1, hi1⟩
      refine ⟨by scalar_tac, by omega, fun x => ?_, by scalar_tac⟩
      rw [h2, h1, inv, hi1]
      have : (∃ k ∈ revokers.val.take (i.val + 1), Excludes edge admin.val k.val x) ↔
          (∃ k ∈ revokers.val.take i.val, Excludes edge admin.val k.val x) ∨
            Excludes edge admin.val k.val x := by
        constructor
        · rintro ⟨z, mz, hz⟩
          rcases (mem_take_succ hil).mp mz with mz | rfl
          · exact .inl ⟨z, mz, hz⟩
          · exact .inr (by rw [hk]; exact hz)
        · rintro (⟨z, mz, hz⟩ | h)
          · exact ⟨z, (mem_take_succ hil).mpr (.inl mz), hz⟩
          · exact ⟨k, (mem_take_succ hil).mpr (.inr hk), h⟩
      rw [this, hspare]
      unfold Excludes
      rw [or_assoc, ← or_and_right]
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by scalar_tac)] at inv
      exact ⟨hlen, inv⟩
  · refine ⟨by simp, by simp [h0], fun x => ?_⟩
    simp [h0, flag_replicate]

end keyline_kernel
