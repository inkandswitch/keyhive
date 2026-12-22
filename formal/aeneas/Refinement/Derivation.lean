import Refinement.Exclusion

/-!
# What the search computes, over array indexes

`eval.search` keeps one row per subject and recomputes rows from each other
until none changes. This file says what a pass and the whole search are for, and
proves the part that is about neither Rust nor the model.

- `Path`: what one pass from `root` may find, taking members' levels from the
  rows as they stand. `eval.widest` computes it.
- `Derives`: standing of at least `l`, by the model's rules, over indexes.
- `Path.derives`: a pass over sound rows finds only what is derivable.
- `derives_le_of_fixed`: rows that a pass leaves alone hold everything
  derivable.

Levels are numbers here: 0 is no standing, and 1 to 4 are Relay to Admin.
-/

open Aeneas Aeneas.Std Result Keyline Keyline.Refinement

namespace keyline_kernel

/-- The level a row gives node `x`, and 0 if it does not name it. -/
def lev (es : List eval.Entry) (x : Nat) : Nat :=
  ((es.find? fun e => e.node.val == x).map (·.level.val)).getD 0

/-- What an edge may convey in a search. -/
def cap (caps : List U8) (h : Nat) : Nat := (caps[h]?.map (·.val)).getD 0

/-- A row as the evaluator keeps it over `n` nodes: sorted by node, so each is
named at most once, with a level from Relay to Admin. -/
structure RowOk (n : Nat) (es : List eval.Entry) : Prop where
  sorted : es.Pairwise fun a b => a.node.val < b.node.val
  within : ∀ e ∈ es, e.node.val < n
  level : ∀ e ∈ es, 1 ≤ e.level.val ∧ e.level.val ≤ 4

/-- An empty row is in order. -/
theorem RowOk.nil {n : Nat} : RowOk n [] := ⟨.nil, by simp, by simp⟩

/-- `lev` of a node the row names is the level it names. -/
theorem lev_eq {n : Nat} {es : List eval.Entry} (ok : RowOk n es) {e : eval.Entry} (me : e ∈ es) :
    lev es e.node.val = e.level.val := by
  unfold lev
  cases hf : es.find? fun e' => e'.node.val == e.node.val with
  | none => have := List.find?_eq_none.mp hf e me; simp at this
  | some e' =>
    have hn : e'.node.val = e.node.val := by simpa using List.find?_some hf
    have me' := List.mem_of_find?_eq_some hf
    have : e' = e := by
      by_contra ne
      obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp me
      obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp me'
      have p := List.pairwise_iff_getElem.mp ok.sorted
      rcases Nat.lt_trichotomy i j with h | h | h
      · have := p i j hi hj h; omega
      · subst h; exact ne rfl
      · have := p j i hj hi h; omega
    simp [this]

/-- A node with a level in a row has an entry there. -/
theorem entry_of_lev {es : List eval.Entry} {x : Nat} (h : lev es x ≠ 0) :
    ∃ e ∈ es, e.node.val = x ∧ e.level.val = lev es x := by
  unfold lev at h ⊢
  cases hf : es.find? fun e => e.node.val == x with
  | none => rw [hf] at h; simp at h
  | some e => exact ⟨e, List.mem_of_find?_eq_some hf, by simpa using List.find?_some hf, by simp⟩

/-- No level is above Admin. -/
theorem lev_le {n : Nat} {es : List eval.Entry} (ok : RowOk n es) (x : Nat) : lev es x ≤ 4 := by
  by_cases h : lev es x = 0
  · omega
  · obtain ⟨e, me, _, hl⟩ := entry_of_lev h
    have := (ok.level e me).2; omega

/-- A row names only nodes of the graph. -/
theorem lev_within {n : Nat} {es : List eval.Entry} (ok : RowOk n es) {x : Nat}
    (h : lev es x ≠ 0) : x < n := by
  obtain ⟨e, me, rfl, _⟩ := entry_of_lev h
  exact ok.within e me

/-- Rows that give every node the same level are the same row. -/
theorem row_ext {n : Nat} {a b : List eval.Entry} (ha : RowOk n a) (hb : RowOk n b)
    (h : ∀ x, lev a x = lev b x) : a = b := by
  have sub : ∀ {a b : List eval.Entry}, RowOk n a → RowOk n b → (∀ x, lev a x = lev b x) →
      ∀ e ∈ a, e ∈ b := by
    intro a b ha hb h e me
    have hl := lev_eq ha me
    have pos := (ha.level e me).1
    obtain ⟨e', me', hn, hl'⟩ := entry_of_lev (es := b) (x := e.node.val) (by rw [← h]; omega)
    have : e' = e := by
      cases e; cases e'
      simp only [eval.Entry.mk.injEq]
      exact ⟨UScalar.eq_of_val_eq hn, UScalar.eq_of_val_eq (by simp only at hl hl' ⊢; rw [hl', ← h, hl])⟩
    exact this ▸ me'
  have distinct : ∀ {a : List eval.Entry}, RowOk n a → a.Nodup := fun ha =>
    ha.sorted.imp fun h e => by subst e; omega
  have perm : a.Perm b := (List.perm_ext_iff_of_nodup (distinct ha) (distinct hb)).mpr fun e =>
    ⟨sub ha hb h e, sub hb ha (fun x => (h x).symm) e⟩
  exact perm.eq_of_pairwise (fun x y _ _ h1 h2 => by omega) ha.sorted hb.sorted

/-- A graph as `State` keeps it. `about[s]` lists each edge about `s` once,
sorted by issuer, and every node an edge names has a list. -/
structure GraphWf (g : eval.Graph) : Prop where
  within : ∀ e ∈ g.edges.val, e.issuer.val < g.about.val.length ∧
    e.audience.val < g.about.val.length ∧ e.subject.val < g.about.val.length
  about : ∀ (s : Nat) (h : eval.EdgeId), h ∈ row g.about.val s ↔
    ∃ e, g.edges.val[h.val]? = some e ∧ e.subject.val = s
  sorted : ∀ s, (row g.about.val s).Pairwise fun a b => ∀ d e,
    g.edges.val[a.val]? = some d → g.edges.val[b.val]? = some e → d.issuer.val ≤ e.issuer.val
  nodup : ∀ s, (row g.about.val s).Nodup

section
variable (g : eval.Graph) (ex : List Bool) (caps : List U8)

/-- `x` stands at least `l` over `s`: the model's `AtLeast`, over indexes. -/
inductive Derives (l : Nat) : Nat → Nat → Prop
  | refl {s : Nat} : s < g.about.val.length → flag ex s = false → Derives l s s
  | edge {h s : Nat} {e : eval.Edge} : g.edges.val[h]? = some e → l ≤ cap caps h →
      flag ex e.audience.val = false → Derives l s e.subject.val →
      Derives l e.subject.val e.issuer.val → Derives l s e.audience.val

/-- One step of a pass from `root`: from the issuer of an edge about `root` to
its audience, as wide as the edge's cap; or from a member of `root` to one of
the member's own, as wide as its level there. -/
inductive Arc (rows : List (alloc.vec.Vec eval.Entry)) (root : Nat) : Nat → Nat → Nat → Prop
  | edge {h : eval.EdgeId} {e : eval.Edge} : h ∈ row g.about.val root →
      g.edges.val[h.val]? = some e →
      Arc rows root e.issuer.val e.audience.val (cap caps h.val)
  | member {a : Nat} {m : eval.Entry} : a ≠ root → m ∈ row rows a →
      Arc rows root a m.node.val m.level.val

/-- What a pass from `root` may find at level `l`: the nodes a chain of steps at
least `l` wide reaches, through no excluded node. -/
inductive Path (rows : List (alloc.vec.Vec eval.Entry)) (root l : Nat) : Nat → Prop
  | root : flag ex root = false → Path rows root l root
  | step {a y w : Nat} : Path rows root l a → Arc g caps rows root a y w → l ≤ w →
      flag ex y = false → Path rows root l y

end

section
variable {g : eval.Graph} {ex : List Bool} {caps : List U8}

/-- Derivations compose: membership is transitive. -/
theorem Derives.trans {l s k x : Nat} (h₁ : Derives g ex caps l s k)
    (h₂ : Derives g ex caps l k x) : Derives g ex caps l s x := by
  induction h₂ with
  | refl => exact h₁
  | edge me le ha _ hi ih _ => exact .edge me le ha (ih h₁) hi

/-- A derivation at one level is one at every lower level. -/
theorem Derives.lower {l l' s x : Nat} (hl : l' ≤ l) (h : Derives g ex caps l s x) :
    Derives g ex caps l' s x := by
  induction h with
  | refl hs hx => exact .refl hs hx
  | edge me le ha _ _ ih₁ ih₂ => exact .edge me (by omega) ha ih₁ ih₂

/-- A derivation starts at a node of the graph that is not excluded. -/
theorem Derives.start {l s x : Nat} (h : Derives g ex caps l s x) :
    s < g.about.val.length ∧ flag ex s = false := by
  induction h with
  | refl hs hx => exact ⟨hs, hx⟩
  | edge _ _ _ _ _ ih _ => exact ih

/-- A derivation ends at a node of the graph. -/
theorem Derives.within (wf : GraphWf g) {l s x : Nat} (h : Derives g ex caps l s x) :
    x < g.about.val.length := by
  cases h with
  | refl hs _ => exact hs
  | edge me _ _ _ _ => exact (wf.within _ (List.mem_of_getElem? me)).2.1

variable {rows : List (alloc.vec.Vec eval.Entry)}

/-- A path at one level is one at every lower level. -/
theorem Path.lower {root l l' x : Nat} (hl : l' ≤ l) (h : Path g ex caps rows root l x) :
    Path g ex caps rows root l' x := by
  induction h with
  | root hx => exact .root hx
  | step _ a le hy ih => exact .step ih a (by omega) hy

/-- A pass finds something only if its root is not excluded. -/
theorem Path.start {root l x : Nat} (h : Path g ex caps rows root l x) :
    flag ex root = false := by
  induction h with
  | root hx => exact hx
  | step _ _ _ _ ih => exact ih

/-- _A pass over sound rows is sound:_ it finds only what is derivable. -/
theorem Path.derives (wf : GraphWf g)
    (sound : ∀ s, ∀ m ∈ row rows s, Derives g ex caps m.level.val s m.node.val)
    {root l x : Nat} (hr : root < g.about.val.length) (h : Path g ex caps rows root l x) :
    Derives g ex caps l root x := by
  have h₀ := h.start
  induction h with
  | root hx => exact .refl hr hx
  | step _ a le hy ih =>
    cases a with
    | edge mh he =>
      obtain ⟨e', he', hs⟩ := (wf.about _ _).mp mh
      obtain rfl := Option.some.inj (he'.symm.trans he)
      subst hs
      exact .edge he le hy (.refl hr h₀) ih
    | member _ mm => exact ih.trans ((sound _ _ mm).lower le)

/-- Higher rows give a pass no less to find. -/
theorem Path.mono {n : Nat} {rows' : List (alloc.vec.Vec eval.Entry)}
    (ok : ∀ s, RowOk n (row rows s)) (up : ∀ s x, lev (row rows s) x ≤ lev (row rows' s) x)
    {root l x : Nat} (h : Path g ex caps rows root l x) : Path g ex caps rows' root l x := by
  induction h with
  | root hx => exact .root hx
  | @step a y w _ st le hy ih =>
    cases st with
    | edge mh he => exact .step ih (.edge mh he) le hy
    | @member _ m ne mm =>
      have h1 := lev_eq (ok a) mm
      have h2 := up a m.node.val
      have h3 := ((ok a).level _ mm).1
      obtain ⟨m', mm', hn, hl⟩ := entry_of_lev (es := row rows' a) (x := m.node.val) (by omega)
      rw [← hn] at hy ⊢
      exact .step ih (.member ne mm') (by omega) hy

/-- _Rows that a pass leaves alone are complete._ Take a set `Q` of subjects
that holds every subject its rows name. If each of their rows holds all that a
pass from it finds, then each holds all that is derivable. -/
theorem derives_le_of_fixed (wf : GraphWf g) (Q : Nat → Prop)
    (closed : ∀ s x, Q s → lev (row rows s) x ≠ 0 → row g.about.val x ≠ [] → Q x)
    (fixed : ∀ s l x, Q s → 1 ≤ l → l ≤ 4 → Path g ex caps rows s l x → l ≤ lev (row rows s) x)
    (held : ∀ s l x, Q s → 1 ≤ l → l ≤ lev (row rows s) x → Path g ex caps rows s l x)
    {l s x : Nat} (h1 : 1 ≤ l) (h4 : l ≤ 4) (hq : Q s) (h : Derives g ex caps l s x) :
    l ≤ lev (row rows s) x := by
  induction h with
  | refl _ hx => exact fixed _ _ _ hq h1 h4 (.root hx)
  | @edge h s e he le hy d₁ d₂ ih₁ ih₂ =>
    have at_s := ih₁ hq
    have hb : h < g.edges.val.length := (List.getElem?_eq_some_iff.mp he).1
    have small : h < 2 ^ UScalarTy.Usize.numBits := by
      have := g.edges.property; scalar_tac
    have mh : (UScalar.ofNatCore h small : Usize) ∈ row g.about.val e.subject.val :=
      (wf.about _ _).mpr ⟨e, by simpa using he, rfl⟩
    have hq' : Q e.subject.val := closed s _ hq (by omega) (List.ne_nil_of_mem mh)
    have at_sub : l ≤ lev (row rows e.subject.val) e.audience.val := by
      refine fixed _ _ _ hq' h1 h4 (.step (held _ _ _ hq' h1 (ih₂ hq')) (.edge mh (by simpa using he))
        (by simpa using le) hy)
    by_cases hs : e.subject.val = s
    · rw [← hs]; exact at_sub
    · obtain ⟨m, mm, hn, hl⟩ := entry_of_lev (es := row rows e.subject.val)
        (x := e.audience.val) (by omega)
      refine fixed _ _ _ hq h1 h4 ?_
      rw [← hn] at hy ⊢
      exact .step (held _ _ _ hq h1 at_s) (.member hs mm) (by omega) hy

end

end keyline_kernel
