import Refinement.Coverage
import Refinement.Search

/-!
# Stratum 1, end to end

`Found.level_eq` carries the search over to the model: when a graph, caps and
flags stand for a list of model edges and an exclusion set (`Links`), the rows
of a search are the model's `level`.

`State` evaluates stratum 1 as `coverage(positive(subjects))`. `eval.positive.spec`
proves the rows that `coverage` assumes, and `stratum1.spec` puts the two
together: on well-formed input, what the Rust decides about the revocations is
what the model does.
-/

open Aeneas Aeneas.Std Result Keyline Keyline.Refinement

namespace keyline_kernel

/-- The two encodings of a level as a number are the same. -/
theorem enc_eq_height (o : Option Power) : enc o = height o := by cases o <;> rfl

/-- A search's input stands for the model's: edge for edge with the edges `E`,
each at its cap, and flag for node with the exclusion set `exM`. The model's
universe `N` has at least the graph's nodes. An edge capped at 0 stands for one
that `E` leaves out. -/
structure Links (g : eval.Graph) (ex : List Bool) (caps : List U8) (N : Nat)
    (E : List Keyline.Edge) (exM : Keyline.Node → Bool) : Prop where
  size : g.about.val.length ≤ N
  within : EdgesWithin N E
  edge : ∀ (h : Nat) e (l : Power), g.edges.val[h]? = some e → l.rank + 1 ≤ cap caps h →
    ∃ q ∈ E, l ≤ q.2 ∧ Names e q.1
  back : ∀ q ∈ E, ∃ (h : Nat) (e : eval.Edge), g.edges.val[h]? = some e ∧ Names e q.1 ∧
    q.2.rank + 1 ≤ cap caps h
  flags : ∀ x < g.about.val.length, flag ex x = exM x

section
variable {g : eval.Graph} {ex : List Bool} {caps : List U8} {N : Nat}
  {E : List Keyline.Edge} {exM : Keyline.Node → Bool}

/-- What is derivable over indexes is derivable in the model. -/
theorem Links.atLeast (k : Links g ex caps N E exM) (wf : GraphWf g) {l : Power} {s x : Nat}
    (d : Derives g ex caps (l.rank + 1) s x) : AtLeast N E exM l s x := by
  induction d with
  | refl hs hx => exact .refl (Nat.lt_of_lt_of_le hs k.size) (by rw [← k.flags _ hs]; exact hx)
  | @edge h s e he le hy _ _ ih₁ ih₂ =>
    obtain ⟨q, mq, hl, hn⟩ := k.edge h e l he le
    have ha := (wf.within e (List.mem_of_getElem? he)).2.1
    rw [k.flags _ ha, hn.audience] at hy
    rw [hn.subject, hn.issuer] at ih₂
    rw [hn.subject] at ih₁
    rw [hn.audience]
    exact .edge mq hl hy ih₁ ih₂

/-- What the model derives from a node of the graph is derivable over indexes. -/
theorem Links.derives (k : Links g ex caps N E exM) (wf : GraphWf g) {l : Power} {s x : Nat}
    (hs : s < g.about.val.length) (d : AtLeast N E exM l s x) :
    Derives g ex caps (l.rank + 1) s x := by
  induction d with
  | refl _ hx => exact .refl hs (by rw [k.flags _ hs]; exact hx)
  | @edge q s mq hl hy _ _ ih₁ ih₂ =>
    obtain ⟨h, e, he, hn, hc⟩ := k.back q mq
    obtain ⟨_, ha, hsub⟩ := wf.within e (List.mem_of_getElem? he)
    rw [Power.le_iff] at hl
    rw [← hn.audience] at hy ⊢
    rw [← hn.subject] at ih₁ ih₂
    rw [← hn.issuer] at ih₂
    exact .edge he (by omega) (by rw [k.flags _ ha]; exact hy) (ih₁ hs) (ih₂ hsub)

/-- Numbers up to 4 that reach the same powers are equal. -/
theorem eq_of_ranks {a b : Nat} (ha : a ≤ 4) (hb : b ≤ 4)
    (h : ∀ l : Power, l.rank + 1 ≤ a ↔ l.rank + 1 ≤ b) : a = b := by
  have h1 := h .relay; have h2 := h .read; have h3 := h .edit; have h4 := h .admin
  simp only [Power.rank] at h1 h2 h3 h4
  omega

/-- _A complete row of a search is the model's._ -/
theorem Found.level_eq_of {roots : List eval.Node} {rows : List (alloc.vec.Vec eval.Entry)}
    (f : Found g ex caps roots rows) (k : Links g ex caps N E exM) (wf : GraphWf g) {s : Nat}
    (hs : s < g.about.val.length)
    (whole : ∀ l x, 1 ≤ l → l ≤ 4 → Derives g ex caps l s x → l ≤ lev (row rows s) x) (x : Nat) :
    lev (row rows s) x = enc ((Keyline.level N E exM).get s x) := by
  refine eq_of_ranks (lev_le (f.ok s) x) (enc_le _) fun l => ?_
  rw [enc_eq_height]
  have h4 := l.rank_le
  constructor
  · intro h
    exact level_of_atLeast k.within (k.atLeast wf (f.sound s _ x (by omega) h))
  · intro h
    exact whole _ x (by omega) (by omega) (k.derives wf hs (atLeast_of_level h))

/-- _A search computes the model's `level`,_ in the row of every root and of
every subject with edges that a root reaches. -/
theorem Found.level_eq {roots : List eval.Node} {rows : List (alloc.vec.Vec eval.Entry)}
    (f : Found g ex caps roots rows) (k : Links g ex caps N E exM) (wf : GraphWf g)
    {r : eval.Node} (mr : r ∈ roots) (hr : r.val < g.about.val.length) {s : Nat}
    (hs : s = r.val ∨ (Derives g ex caps 1 r.val s ∧ row g.about.val s ≠ [])) (x : Nat) :
    lev (row rows s) x = enc ((Keyline.level N E exM).get s x) := by
  have hsn : s < g.about.val.length := by
    rcases hs with rfl | ⟨d, _⟩
    · exact hr
    · exact d.within wf
  exact f.level_eq_of k wf hsn (f.complete r mr s hs) x

end

/-- `powers` lists every edge's power. -/
@[step]
theorem eval.powers.spec (g : eval.Graph) :
    eval.powers g ⦃ r => r.val = g.edges.val.map (·.power) ⦄ := by
  unfold eval.powers eval.powers_loop
  apply loop.spec_decr_nat (fun p => g.edges.length - p.2.val)
    (fun p => p.2.val ≤ g.edges.length ∧
      p.1.val = (g.edges.val.take p.2.val).map (·.power))
  · rintro ⟨out, i⟩ ⟨hi, inv⟩
    simp only at hi inv ⊢
    unfold eval.powers_loop.body
    dsimp only
    split
    · rename_i hlt
      have hil : i.val < g.edges.val.length := by scalar_tac
      step as ⟨e, he⟩
      have : out.length < Usize.max := by
        have := g.edges.property
        have : out.length = i.val := by
          have := congrArg List.length inv
          simp at this; simp; omega
        scalar_tac
      step as ⟨out1, ho⟩
      step as ⟨j, hj⟩
      refine ⟨by scalar_tac, ?_, by scalar_tac⟩
      rw [ho, hj, inv, List.take_add_one, List.getElem?_eq_getElem hil, ← he]
      simp
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by scalar_tac)] at inv
      exact inv
  · simp

/-- `subjects` lists every node some edge is about. -/
@[step]
theorem eval.subjects.spec (g : eval.Graph) :
    eval.subjects g ⦃ r => ∀ y : eval.Node, y ∈ r.val ↔
      y.val < g.about.val.length ∧ row g.about.val y.val ≠ [] ⦄ := by
  unfold eval.subjects eval.subjects_loop
  apply loop.spec_decr_nat (fun p => g.about.length - p.2.val)
    (fun p => p.2.val ≤ g.about.length ∧ p.1.val.length ≤ p.2.val ∧
      ∀ y : eval.Node, y ∈ p.1.val ↔ y.val < p.2.val ∧ row g.about.val y.val ≠ [])
  · rintro ⟨out, i⟩ ⟨hi, len, inv⟩
    simp only at hi len inv ⊢
    unfold eval.subjects_loop.body
    dsimp only
    split
    · rename_i hlt
      have hil : i.val < g.about.val.length := by scalar_tac
      step as ⟨v, hv⟩
      have hvr : v.val = row g.about.val i.val := by rw [row_eq hil, hv]
      step as ⟨b, hb⟩
      apply WP.spec_bind (Pₘ := fun o => o.val.length ≤ i.val + 1 ∧ ∀ y : eval.Node, y ∈ o.val ↔
        y ∈ out.val ∨ (y = i ∧ row g.about.val i.val ≠ []))
      · split
        · rename_i h
          rw [h] at hb
          have : row g.about.val i.val = [] := by
            rw [← hvr]; exact List.eq_nil_of_length_eq_zero (by simpa using hb)
          rw [WP.spec_ok]
          exact ⟨by omega, fun y => by simp [this]⟩
        · rename_i h
          have ne : row g.about.val i.val ≠ [] := by
            intro e; apply h; rw [hb]; simp [hvr, e]
          have room : out.length < Usize.max := by scalar_tac
          step as ⟨out1, ho⟩
          exact ⟨by simp [ho]; omega, fun y => by
            rw [ho, List.mem_append, List.mem_singleton]; simp [ne]⟩
      · rintro o ⟨len1, mem⟩
        step as ⟨j, hj⟩
        refine ⟨by scalar_tac, by omega, fun y => ?_, by scalar_tac⟩
        rw [mem, inv, hj]
        constructor
        · rintro (⟨h1, h2⟩ | ⟨rfl, h2⟩)
          · exact ⟨by omega, h2⟩
          · exact ⟨by omega, h2⟩
        · rintro ⟨h1, h2⟩
          by_cases e : y = i
          · subst e; exact .inr ⟨rfl, h2⟩
          · have : y.val ≠ i.val := fun c => e (usize_ext.mpr c)
            exact .inl ⟨by omega, h2⟩
    · rename_i hend
      rw [WP.spec_ok]
      have : i.val = g.about.val.length := by scalar_tac
      rw [← this]; exact inv
  · simp

/-- Stratum 1's search, as the model sees it: every delegation at its power, and
nothing excluded. -/
theorem positive_links {g : eval.Graph} {revoked : List eval.Revoked} {S : CertSet}
    (rep : Represents g revoked S) (hS : g.about.val.length ≤ S.bound) {ex : List Bool}
    (hx : ∀ x, flag ex x = false) :
    Links g ex (g.edges.val.map (·.power)) S.bound
      (S.delegations.map fun d => (d, d.power)) (fun _ => false) := by
  have hcap : ∀ (h : Nat) e, g.edges.val[h]? = some e →
      cap (g.edges.val.map (·.power)) h = e.power.val := by
    intro h e he; simp [cap, he]
  refine ⟨hS, reaches_within S, fun h e l he hl => ?_, fun q mq => ?_, fun x _ => hx x⟩
  · obtain ⟨hh, _⟩ := List.getElem?_eq_some_iff.mp he
    have hd : S.delegations[h]? = some _ := List.getElem?_eq_getElem (by rw [rep.length]; exact hh)
    have hn := rep.names h e _ he hd
    refine ⟨_, List.mem_map_of_mem (List.mem_of_getElem? hd), ?_, hn⟩
    rw [hcap h e he, hn.power] at hl
    rw [Power.le_iff]
    simp only [enc] at hl ⊢; omega
  · obtain ⟨d, md, rfl⟩ := List.mem_map.mp mq
    obtain ⟨h, hh, rfl⟩ := List.mem_iff_getElem.mp md
    have he : g.edges.val[h]? = some _ :=
      List.getElem?_eq_getElem (by rw [← rep.length]; exact hh)
    have hn := rep.names h _ _ he (List.getElem?_eq_getElem hh)
    refine ⟨h, _, he, hn, ?_⟩
    rw [hcap h _ he, hn.power]; simp [enc]

/-- A node that stands over another in the model does so through some edge about
the other. -/
theorem about_of_atLeast {N : Nat} {E : List Keyline.Edge} {ex : Keyline.Node → Bool} {l : Power}
    {s x : Nat} (d : AtLeast N E ex l s x) : x = s ∨ ∃ q ∈ E, q.1.subject = s := by
  induction d with
  | refl _ _ => exact .inl rfl
  | @edge q s mq _ _ _ _ ih₁ _ =>
    rcases ih₁ with h | h
    · exact .inr ⟨q, mq, h⟩
    · exact .inr h

/-- _`positive` over every subject is the model's positive graph:_ the rows
`coverage` assumes. -/
theorem eval.positive.spec (g : eval.Graph) (roots : Slice eval.Node) (revoked : List eval.Revoked)
    (S : CertSet) (wf : GraphWf g) (rep : Represents g revoked S)
    (hS : g.about.val.length ≤ S.bound)
    (hr : ∀ y : eval.Node, y ∈ roots.val ↔
      y.val < g.about.val.length ∧ row g.about.val y.val ≠ [])
    (room : 1 + g.edges.val.length + standings g (List.replicate g.about.val.length false)
      (g.edges.val.map (·.power)) ≤ Usize.max) :
    eval.positive g roots ⦃ r => Holds g r.val (reaches S) ⦄ := by
  unfold eval.positive
  dsimp only
  step as ⟨excluded, hex⟩
  step as ⟨caps, hcaps⟩
  have hex' : excluded.val = List.replicate g.about.val.length false := by rw [hex]; simp
  have inp : SearchInput g roots.val excluded.deref.val caps.deref.val := by
    rw [deref_val, deref_val, hcaps, hex']
    exact ⟨wf, fun r mr => ((hr r).mp mr).1, by simp, by simp, room⟩
  have found := eval.search.spec g roots excluded.deref caps.deref inp
  refine WP.spec_mono found fun rows f => ?_
  rw [deref_val, deref_val, hcaps, hex'] at f
  have k := positive_links rep hS (ex := List.replicate g.about.val.length false)
    fun x => flag_replicate _ x
  -- the subject of an edge is a root
  have rooted : ∀ e ∈ g.edges.val, ∃ r ∈ roots.val, r.val = e.subject.val := by
    intro e me
    obtain ⟨h, hh, he⟩ := List.mem_iff_getElem.mp me
    have small : h < 2 ^ UScalarTy.Usize.numBits := by
      have := g.edges.property; scalar_tac
    have mh : (UScalar.ofNatCore h small : Usize) ∈ row g.about.val e.subject.val :=
      (wf.about _ _).mpr ⟨e, by simpa [hh] using he, rfl⟩
    exact ⟨e.subject, (hr _).mpr ⟨(wf.within e me).2.2, List.ne_nil_of_mem mh⟩, rfl⟩
  have exact_row : ∀ e ∈ g.edges.val, ∀ x,
      lev (row rows.val e.subject.val) x = enc ((reaches S).get e.subject.val x) := by
    intro e me x
    obtain ⟨r, mr, hre⟩ := rooted e me
    exact f.level_eq k wf mr ((hr r).mp mr).1 (.inl hre.symm) x
  refine ⟨f.len, ⟨fun s e me => by rw [f.len]; exact (f.ok s).within e me,
    fun s => (f.ok s).sorted⟩, fun s e me => ?_, fun s x st hs => ?_⟩
  · have hsn : s < g.about.val.length := by
      by_contra c
      rw [row, List.getElem?_eq_none (by rw [f.len]; omega)] at me
      cases me
    have := f.level_eq_of k wf hsn (f.full s (List.ne_nil_of_mem me)) e.node.val
    rw [lev_eq (f.ok s) me] at this
    exact ⟨this, by have := (f.ok s).level e me; omega⟩
  · have hd : ∃ e ∈ g.edges.val, e.subject.val = s := by
      rcases hs with ne | h
      · obtain ⟨p, hp⟩ := Option.isSome_iff_exists.mp st
        have d : AtLeast S.bound (S.delegations.map fun d => (d, d.power)) (fun _ => false)
            .relay s x :=
          atLeast_of_level (l := .relay) (by
            show _ ≤ height ((reaches S).get s x)
            rw [hp]; simp [Power.rank, height])
        rcases about_of_atLeast d with h | ⟨q, mq, hq⟩
        · exact absurd h ne
        · obtain ⟨h, e, he, hn, _⟩ := k.back q mq
          exact ⟨e, List.mem_of_getElem? he, by rw [hn.subject, hq]⟩
      · exact h
    obtain ⟨e, me, rfl⟩ := hd
    have := exact_row e me x
    obtain ⟨p, hp⟩ := Option.isSome_iff_exists.mp st
    obtain ⟨m, mm, h, _⟩ := entry_of_lev (es := row rows.val e.subject.val) (x := x) (by
      rw [this, hp]; simp [enc])
    exact ⟨m, mm, h⟩

/-- _Stratum 1, end to end._ On a well-formed graph and the revocations of a
certificate set, searching the positive graph and then covering computes the
model's `covered`: no assumption about the rows is left. `hS` says that every node
of the graph is one the certificates name, and `room` that the search's queues
fit in memory. -/
theorem stratum1.spec (g : eval.Graph) (revoked : Slice eval.Revoked) (S : CertSet)
    (wf : GraphWf g) (rep : Represents g revoked.val S) (hS : g.about.val.length ≤ S.bound)
    (room : 1 + g.edges.val.length + standings g (List.replicate g.about.val.length false)
      (g.edges.val.map (·.power)) ≤ Usize.max) :
    (do let roots ← eval.subjects g
        let rows ← eval.positive g roots.deref
        eval.coverage g revoked rows.deref) ⦃ c => Covers g S c ⦄ := by
  apply WP.spec_bind (eval.subjects.spec g)
  intro roots hr
  apply WP.spec_bind (eval.positive.spec g roots.deref revoked.val S wf rep hS
    (by rw [deref_val]; exact hr) room)
  intro rows holds
  exact eval.coverage.spec g revoked rows.deref S rep (by rw [deref_val]; exact holds)

end keyline_kernel
