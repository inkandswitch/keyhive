import Keyline.Proof.Seniority

/-!
# Deciding whether a route passes a node

`OffRoute` quantifies over every derivation, so it cannot be evaluated as it
stands. `offRouteCheck` decides it with one more `level` pass, over a graph
with every node doubled: `v` and a _marked_ copy `v + n`. A derivation from
`a` reaches the marked `b + n` exactly when some derivation from `a` to `b`
passes through `x` (`through_iff`):

- the plain edges are the graph itself, so unmarked rows reach as before;
- the copied edges, shifted by `n`, make each marked row mirror its unmarked
  one, so a marked first feed carries the mark forward;
- the feed edges take an unmarked first feed and a marked second one;
- one edge from `x` to `x + n` marks any derivation that reaches `x`.
-/

namespace Keyline

section
variable {n : Nat} {E : List Edge} {ex : Node → Bool} {l : Power}

/-- A derivation over edges inside the universe ends inside it. -/
theorem AtLeast.stop_lt (hE : EdgesWithin n E) {a b : Node} (d : AtLeast n E ex l a b) : b < n := by
  cases d with
  | refl hs _ => exact hs
  | edge me _ _ _ _ => exact (hE _ me).2.1

/-- A derivation that ends at `x` passes through it. -/
theorem AtLeast.through_end {a x : Node} (d : AtLeast n E ex l a x) : Through n E ex l x a x := by
  cases d with
  | refl hs hx => exact .root rfl hs hx
  | edge me le ha d₁ d₂ => exact .stop me le ha d₁ d₂ rfl

end

namespace RouteCheck

variable (n : Nat)

/-- An edge moved to the marked rows: every endpoint shifted by `n`. -/
def shift (e : Edge) : Edge :=
  ({ issuer := e.1.issuer + n, audience := e.1.audience + n, subject := e.1.subject + n,
     power := e.1.power, citation := e.1.citation }, e.2)

/-- An edge whose second feed is marked: issuer and audience shifted, the
subject left in the unmarked rows. -/
def feed (e : Edge) : Edge :=
  ({ issuer := e.1.issuer + n, audience := e.1.audience + n, subject := e.1.subject,
     power := e.1.power, citation := e.1.citation }, e.2)

/-- The edge that marks every derivation reaching `x`. -/
def mark (x : Node) : Edge :=
  ({ issuer := x, audience := x + n, subject := x, power := .relay }, .relay)

/-- `G` over the doubled universe, marking routes through `x`. -/
def marked (G : List Edge) (x : Node) : List Edge :=
  G ++ G.map (shift n) ++ G.map (feed n) ++ [mark n x]

variable {n} {G : List Edge} {x : Node}

/-- Where an edge of the marked graph comes from. -/
theorem mem_marked {e : Edge} (m : e ∈ marked n G x) :
    e ∈ G ∨ (∃ g ∈ G, e = shift n g) ∨ (∃ g ∈ G, e = feed n g) ∨ e = mark n x := by
  simp only [marked, List.mem_append, List.mem_map, List.mem_singleton] at m
  rcases m with ((m | ⟨g, mg, rfl⟩) | ⟨g, mg, rfl⟩) | rfl
  · exact .inl m
  · exact .inr (.inl ⟨g, mg, rfl⟩)
  · exact .inr (.inr (.inl ⟨g, mg, rfl⟩))
  · exact .inr (.inr (.inr rfl))

/-- The graph's own edges are in the marked graph. -/
theorem plain_mem {e : Edge} (m : e ∈ G) : e ∈ marked n G x := by
  simp [marked, m]

/-- So are their copies in the marked rows. -/
theorem shift_mem {e : Edge} (m : e ∈ G) : shift n e ∈ marked n G x := by
  simp only [marked, List.mem_append, List.mem_map, List.mem_singleton]
  exact .inl (.inl (.inr ⟨e, m, rfl⟩))

/-- So are their marked-feed versions. -/
theorem feed_mem {e : Edge} (m : e ∈ G) : feed n e ∈ marked n G x := by
  simp only [marked, List.mem_append, List.mem_map, List.mem_singleton]
  exact .inl (.inr ⟨e, m, rfl⟩)

/-- So is the edge that marks `x`. -/
theorem mark_mem : mark n x ∈ marked n G x := by
  simp [marked]

/-- The marked graph lies inside the doubled universe. -/
theorem marked_within (hG : EdgesWithin n G) (hx : x < n) : EdgesWithin (n + n) (marked n G x) := by
  intro e me
  have up : ∀ {v : Nat}, v < n → v < n + n := fun h => Nat.lt_of_lt_of_le h (Nat.le_add_right _ _)
  have sh : ∀ {v : Nat}, v < n → v + n < n + n := fun h => Nat.add_lt_add_right h n
  rcases mem_marked me with m | ⟨g, mg, rfl⟩ | ⟨g, mg, rfl⟩ | rfl
  · obtain ⟨a, b, c⟩ := hG e m
    exact ⟨up a, up b, up c⟩
  · obtain ⟨a, b, c⟩ := hG g mg
    exact ⟨sh a, sh b, sh c⟩
  · obtain ⟨a, b, c⟩ := hG g mg
    exact ⟨sh a, sh b, up c⟩
  · exact ⟨up hx, sh hx, up hx⟩

/-- A derivation in `G` is one in the unmarked rows and one in the marked rows. -/
theorem lift {a b : Node} (d : AtLeast n G (fun _ => false) .relay a b) :
    AtLeast (n + n) (marked n G x) (fun _ => false) .relay a b ∧
      AtLeast (n + n) (marked n G x) (fun _ => false) .relay (a + n) (b + n) := by
  induction d with
  | refl hs _ =>
    exact ⟨.refl (Nat.lt_of_lt_of_le hs (Nat.le_add_right _ _)) rfl,
      .refl (Nat.add_lt_add_right hs n) rfl⟩
  | @edge e _ me _ _ _ _ ih₁ ih₂ =>
    exact ⟨.edge (plain_mem me) (Power.relay_le _) rfl ih₁.1 ih₂.1,
      .edge (e := shift n e) (shift_mem me) (Power.relay_le _) rfl ih₁.2 ih₂.2⟩

/-- A route through `x` reaches the marked copy of its end. -/
theorem through_lift (hx : x < n) {a b : Node} (t : Through n G (fun _ => false) .relay x a b) :
    AtLeast (n + n) (marked n G x) (fun _ => false) .relay a (b + n) := by
  have xx : AtLeast (n + n) (marked n G x) (fun _ => false) .relay x x :=
    .refl (Nat.lt_of_lt_of_le hx (Nat.le_add_right _ _)) rfl
  induction t with
  | root e _ _ =>
    subst e
    exact .edge (e := mark n _) mark_mem (Power.relay_le _) rfl xx xx
  | @stop e a me le ha d₁ d₂ e₁ =>
    have to_x : AtLeast (n + n) (marked n G x) (fun _ => false) .relay a x := by
      rw [← e₁]; exact (lift (AtLeast.edge me le ha d₁ d₂)).1
    rw [e₁]
    exact .edge (e := mark n x) mark_mem (Power.relay_le _) rfl to_x xx
  | @left e a me _ _ _ d₂ ih =>
    exact .edge (e := shift n e) (shift_mem me) (Power.relay_le _) rfl ih (lift d₂).2
  | @right e a me _ _ d₁ _ ih =>
    exact .edge (e := feed n e) (feed_mem me) (Power.relay_le _) rfl (lift d₁).1 ih

/-- What a derivation in the marked graph means, by which rows it joins. -/
theorem decode (hG : EdgesWithin n G) (hx : x < n) {p q : Node}
    (d : AtLeast (n + n) (marked n G x) (fun _ => false) .relay p q) :
    (p < n → q < n → AtLeast n G (fun _ => false) .relay p q) ∧
      (p < n → n ≤ q → Through n G (fun _ => false) .relay x p (q - n)) ∧
      (n ≤ p → n ≤ q → AtLeast n G (fun _ => false) .relay (p - n) (q - n)) ∧
      (n ≤ p → q < n → False) := by
  induction d with
  | @refl s hs _ =>
    refine ⟨fun h _ => .refl h rfl, fun h₁ h₂ => absurd h₂ (Nat.not_le.mpr h₁),
      fun h₁ _ => .refl (Nat.sub_lt_left_of_lt_add h₁ hs) rfl,
      fun h₁ h₂ => absurd h₁ (Nat.not_le.mpr h₂)⟩
  | @edge e p me _ _ _ _ ih₁ ih₂ =>
    rcases mem_marked me with m | ⟨g, mg, rfl⟩ | ⟨g, mg, rfl⟩ | rfl
    · obtain ⟨hi, ha, hs⟩ := hG e m
      refine ⟨fun hp _ => .edge m (Power.relay_le _) rfl (ih₁.1 hp hs) (ih₂.1 hs hi),
        fun _ h => absurd h (Nat.not_le.mpr ha), fun _ h => absurd h (Nat.not_le.mpr ha),
        fun hp _ => ih₁.2.2.2 hp hs⟩
    · obtain ⟨hi, ha, hs⟩ := hG g mg
      simp only [shift, Nat.add_sub_cancel] at ih₁ ih₂ ⊢
      have ns : n ≤ g.1.subject + n := Nat.le_add_left _ _
      have ni : n ≤ g.1.issuer + n := Nat.le_add_left _ _
      have na : n ≤ g.1.audience + n := Nat.le_add_left _ _
      refine ⟨fun _ h => absurd h (Nat.not_lt.mpr na), fun hp _ => ?_, fun hp _ => ?_,
        fun _ h => absurd h (Nat.not_lt.mpr na)⟩
      · exact .left mg (Power.relay_le _) rfl (ih₁.2.1 hp ns) (ih₂.2.2.1 ns ni)
      · exact .edge mg (Power.relay_le _) rfl (ih₁.2.2.1 hp ns) (ih₂.2.2.1 ns ni)
    · obtain ⟨hi, ha, hs⟩ := hG g mg
      simp only [feed, Nat.add_sub_cancel] at ih₁ ih₂ ⊢
      have ni : n ≤ g.1.issuer + n := Nat.le_add_left _ _
      have na : n ≤ g.1.audience + n := Nat.le_add_left _ _
      refine ⟨fun _ h => absurd h (Nat.not_lt.mpr na), fun hp _ => ?_,
        fun hp _ => (ih₁.2.2.2 hp hs).elim, fun _ h => absurd h (Nat.not_lt.mpr na)⟩
      exact .right mg (Power.relay_le _) rfl (ih₁.1 hp hs) (ih₂.2.1 hs ni)
    · simp only [mark, Nat.add_sub_cancel] at ih₁ ih₂ ⊢
      have nx : n ≤ x + n := Nat.le_add_left _ _
      refine ⟨fun _ h => absurd h (Nat.not_lt.mpr nx), fun hp _ => (ih₁.1 hp hx).through_end,
        fun hp _ => (ih₁.2.2.2 hp hx).elim, fun _ h => absurd h (Nat.not_lt.mpr nx)⟩

/-- _The encoding is exact._ Some route from `a` to `b` passes through `x`
exactly when `a` reaches the marked copy of `b`. -/
theorem through_iff (hG : EdgesWithin n G) (hx : x < n) {a b : Node} (ha : a < n) :
    Through n G (fun _ => false) .relay x a b ↔
      AtLeast (n + n) (marked n G x) (fun _ => false) .relay a (b + n) := by
  constructor
  · exact through_lift hx
  · intro d
    have := (decode hG hx d).2.1 ha (Nat.le_add_left _ _)
    rwa [Nat.add_sub_cancel] at this

end RouteCheck

open RouteCheck

/-- The live edges `OffRoute` reads lie inside the universe. -/
theorem liveWithout_within (S : CertSet) (h : Delegation) : EdgesWithin S.bound (liveWithout S h) :=
  within_of_subset S fun e me => by
    obtain ⟨d, md, rfl⟩ := List.mem_map.mp me
    exact mem_of_eraseDups S (S.ground.live_subset _ (List.mem_filter.mp md).1)

/-- `OffRoute`, decided: for every node of the universe in `k`'s admin reach and
not exempt, the marked pass finds no route from `h`'s subject to its issuer
through it. Outside the universe no route passes anywhere. -/
def offRouteCheck (S : CertSet) (h : Delegation) (k : Node) : Bool :=
  (List.range S.bound).all fun x =>
    !adminReach (reaches S) k x || exempt h k x ||
      ((level (S.bound + S.bound) (marked S.bound (liveWithout S h) x) fun _ => false).get
        h.subject (h.issuer + S.bound)).isNone

/-- _`offRouteCheck` decides `OffRoute`,_ for a delegation of the set: a `true`
is a witness that `revocation_off_route_is_inert` applies, and a `false` that
it does not. -/
theorem offRoute_iff_check {S : CertSet} {h : Delegation} {k : Node} (mh : h ∈ S.delegations) :
    offRouteCheck S h k = true ↔ OffRoute S h k := by
  have hG := liveWithout_within S h
  have hs := (S.delegation_within mh).2.2
  constructor
  · intro c x ar ex t
    have hx := t.stands.stop_lt hG
    have := List.all_eq_true.mp c x (List.mem_range.mpr hx)
    simp only [ar, ex, Bool.not_true, Bool.false_or, Option.isNone_iff_eq_none] at this
    have reach := level_of_atLeast (marked_within hG hx) ((through_iff hG hx hs).mp t)
    rw [this] at reach
    simp [Reaching, height] at reach
  · intro off
    apply List.all_eq_true.mpr
    intro x mx
    have hx := List.mem_range.mp mx
    cases ar : adminReach (reaches S) k x
    · rfl
    cases ex : exempt h k x
    · simp only [Bool.not_true, Bool.false_or]
      cases e : (level (S.bound + S.bound) (marked S.bound (liveWithout S h) x) fun _ => false).get
          h.subject (h.issuer + S.bound) with
      | none => rfl
      | some p =>
        exfalso
        have d := atLeast_of_level (l := .relay) (by rw [e]; exact reaching_some.mpr (Power.relay_le p))
        have t := (decode hG hx d).2.1 hs (Nat.le_add_left _ _)
        rw [Nat.add_sub_cancel] at t
        exact off x ar ex t
    · simp

end Keyline
