import Keyline.Proof.Iterate
import Keyline.Proof.Order

/-!
# `level` is well-defined

`level n edges excluded` reaches a fixed point of `round` within its fuel,
and that fixed point is the least one above the seed: the least model of
rules 1–3.
-/

namespace Keyline

/-! ## Tables -/

namespace Table

/-- Reading a tabulated table gives back the function inside the universe and
no standing outside it. Every lemma about `round` and `seed` goes through this. -/
theorem get_tabulate (n : Nat) (g : Node → Node → Option Power) (s x : Nat) :
    (tabulate n g).get s x = if s < n ∧ x < n then g s x else none := by
  by_cases h : s < n ∧ x < n
  · obtain ⟨hs, hx⟩ := h
    have hi : s * n + x < n * n := by
      have := Nat.mul_le_mul_right n (Nat.succ_le_of_lt hs)
      rw [Nat.succ_mul] at this
      omega
    have hn : 0 < n := by omega
    have hdiv : (s * n + x) / n = s := by
      rw [Nat.mul_comm, Nat.mul_add_div hn, Nat.div_eq_of_lt hx, Nat.add_zero]
    have hmod : (s * n + x) % n = x := by
      rw [Nat.mul_comm, Nat.mul_add_mod, Nat.mod_eq_of_lt hx]
    simp [get, tabulate, hs, hx, hi, hdiv, hmod]
  · simp [get, tabulate, h]

end Table

/-! ## Joins -/

/-- A join is one of its arguments: standing is never invented by combining. -/
theorem join_cases (a b : Option Power) : join a b = a ∨ join a b = b := by
  cases a <;> cases b <;> simp only [join, Option.some.injEq, true_or, or_true]
  next p q =>
    show (if p ≤ q then q else p) = p ∨ (if p ≤ q then q else p) = q
    split <;> simp

section
variable {β : Type} (v : β → Option Power)

/-- The fold never drops below its starting value. -/
theorem foldl_join_ge_acc : ∀ (L : List β) (a : Option Power),
    height a ≤ height (L.foldl (fun acc b => join acc (v b)) a)
  | [], _ => Nat.le_refl _
  | b :: L, a => by
    have := foldl_join_ge_acc L (join a (v b))
    rw [height_join] at this
    simp only [List.foldl_cons]
    omega

/-- The fold is at least every term it joins. -/
theorem foldl_join_ge : ∀ (L : List β) (a : Option Power), ∀ b ∈ L,
    height (v b) ≤ height (L.foldl (fun acc b => join acc (v b)) a)
  | [], _, _, h => absurd h List.not_mem_nil
  | c :: L, a, b, h => by
    simp only [List.foldl_cons]
    cases List.mem_cons.mp h with
    | inl e =>
      subst e
      have := foldl_join_ge_acc v L (join a (v b))
      rw [height_join] at this
      omega
    | inr m => exact foldl_join_ge L _ b m

/-- The fold is at most any bound on its start and its terms. -/
theorem foldl_join_le (c : Nat) : ∀ (L : List β) (a : Option Power),
    height a ≤ c → (∀ b ∈ L, height (v b) ≤ c) →
    height (L.foldl (fun acc b => join acc (v b)) a) ≤ c
  | [], _, ha, _ => ha
  | b :: L, a, ha, hL => by
    simp only [List.foldl_cons]
    apply foldl_join_le c L
    · rw [height_join]; have := hL b List.mem_cons_self; omega
    · exact fun b' m => hL b' (List.mem_cons_of_mem _ m)

/-- The fold's value is its start or one of its terms. -/
theorem foldl_join_cases : ∀ (L : List β) (a : Option Power),
    L.foldl (fun acc b => join acc (v b)) a = a ∨
      ∃ b ∈ L, L.foldl (fun acc b => join acc (v b)) a = v b
  | [], _ => .inl rfl
  | b :: L, a => by
    simp only [List.foldl_cons]
    rcases foldl_join_cases L (join a (v b)) with e | ⟨b', m, e⟩
    · rw [e]
      rcases join_cases a (v b) with e' | e'
      · exact .inl e'
      · exact .inr ⟨b, List.mem_cons_self, e'⟩
    · exact .inr ⟨b', List.mem_cons_of_mem _ m, e⟩

/-- `joinOver` is an upper bound of its terms. -/
theorem le_joinOver {L : List β} {b : β} (m : b ∈ L) : height (v b) ≤ height (joinOver L v) :=
  foldl_join_ge v L none b m

/-- `joinOver` is the least upper bound of its terms. -/
theorem joinOver_le {L : List β} {c : Nat} (h : ∀ b ∈ L, height (v b) ≤ c) :
    height (joinOver L v) ≤ c :=
  foldl_join_le v c L none (Nat.zero_le _) h

/-- A join that has standing takes it from one of its terms. -/
theorem joinOver_attained {L : List β} {l : Power} (h : joinOver L v = some l) :
    ∃ b ∈ L, v b = some l := by
  rcases foldl_join_cases v L none with e | ⟨b, m, e⟩
  · simp only [joinOver] at h; rw [e] at h; cases h
  · exact ⟨b, m, by simp only [joinOver] at h; rw [← e, h]⟩

end

/-! ## Rounds -/

/-- `a` is everywhere at most `b`. -/
def Below (a b : Table) : Prop := ∀ s x : Nat, height (a.get s x) ≤ height (b.get s x)

/-- `Below` is reflexive. -/
theorem Below.refl (a : Table) : Below a a := fun _ _ => Nat.le_refl _

/-- `Below` is transitive. -/
theorem Below.trans {a b c : Table} (h₁ : Below a b) (h₂ : Below b c) : Below a c :=
  fun s x => Nat.le_trans (h₁ s x) (h₂ s x)

section
variable (n : Nat) (edges : List Edge) (excluded : Node → Bool)

/-- Rule 2's term for one edge at `(s, x)`. -/
def edgeTerm (m : Table) (s x : Node) (e : Edge) : Option Power :=
  if e.1.subject = s ∧ e.1.audience = x ∧ !excluded e.1.audience then
    meet (m.get s e.1.issuer) (some e.2)
  else none

/-- Rule 3's term for one member `k` at `(s, x)`. -/
def memberTerm (m : Table) (s x k : Node) : Option Power :=
  if k ≠ s then meet (m.get s k) (m.get k x) else none

/-- What one round computes at `(s, x)`: the old entry joined with rules 2 and 3.
The one unfolding of `round` that the other proofs use. -/
theorem get_round (m : Table) (s x : Nat) :
    (round n edges excluded m).get s x =
      if s < n ∧ x < n then
        join (m.get s x)
          (join (joinOver edges (edgeTerm excluded m s x))
            (joinOver (List.range n) (memberTerm m s x)))
      else none := by
  simp only [round, Table.get_tabulate]
  rfl

/-- What the seed holds at `(s, x)`: rule 1, `Admin` on the diagonal unless excluded. -/
theorem get_seed (s x : Nat) :
    (seed n excluded).get s x =
      if s < n ∧ x < n then (if s = x ∧ !excluded s then some .admin else none) else none := by
  simp only [seed, Table.get_tabulate]

/-- A round is monotone in the table it reads, for Kleene's argument. -/
theorem round_mono {m m' : Table} (h : Below m m') :
    Below (round n edges excluded m) (round n edges excluded m') := by
  intro s x
  rw [get_round, get_round]
  split
  · simp only [height_join]
    have edge : height (joinOver edges (edgeTerm excluded m s x)) ≤
        height (joinOver edges (edgeTerm excluded m' s x)) :=
      joinOver_le _ fun e me => by
        refine Nat.le_trans ?_ (le_joinOver _ me)
        simp only [edgeTerm]
        split
        · simp only [height_meet]; have := h s e.1.issuer; omega
        · exact Nat.le_refl _
    have member : height (joinOver (List.range n) (memberTerm m s x)) ≤
        height (joinOver (List.range n) (memberTerm m' s x)) :=
      joinOver_le _ fun k mk => by
        refine Nat.le_trans ?_ (le_joinOver _ mk)
        simp only [memberTerm]
        split
        · simp only [height_meet]; have := h s k; have := h k x; omega
        · exact Nat.le_refl _
    have := h s x
    omega
  · exact Nat.le_refl _

end

/-! ## Termination -/

/-- Tabulations that agree inside the universe are equal. -/
theorem Table.tabulate_ext {n : Nat} {g g' : Node → Node → Option Power}
    (h : ∀ s x, s < n → x < n → g s x = g' s x) : Table.tabulate n g = Table.tabulate n g' := by
  simp only [Table.tabulate, Table.mk.injEq, true_and]
  congr 1
  funext i
  have hi := i.isLt
  have hn : 0 < n := Nat.pos_of_ne_zero fun e => by subst e; simp at hi
  exact h _ _ (Nat.div_lt_of_lt_mul hi) (Nat.mod_lt _ hn)

/-- Two tables of one size are equal when every entry is. -/
theorem Table.eq_of_get {n : Nat} {g g' : Node → Node → Option Power}
    (h : ∀ s x, s < n → x < n → (tabulate n g).get s x = (tabulate n g').get s x) :
    tabulate n g = tabulate n g' :=
  tabulate_ext fun s x hs hx => by
    have := h s x hs hx
    simp only [Table.get_tabulate, hs, hx, and_self, ↓reduceIte] at this
    exact this

/-- `eq_of_get` for tables only known to be tabulations, without unfolding them. -/
theorem Table.eq_of_get' {n : Nat} {t t' : Table} (ht : ∃ g, t = tabulate n g)
    (ht' : ∃ g, t' = tabulate n g) (h : ∀ s x, s < n → x < n → t.get s x = t'.get s x) :
    t = t' := by
  obtain ⟨g, rfl⟩ := ht
  obtain ⟨g', rfl⟩ := ht'
  exact eq_of_get h

/-- Every cell of an `n × n` table. -/
def pairs (n : Nat) : List (Nat × Nat) :=
  (List.range n).flatMap fun s => (List.range n).map fun x => (s, x)

/-- `pairs n` is exactly the cells inside the universe. -/
theorem mem_pairs {n : Nat} {p : Nat × Nat} : p ∈ pairs n ↔ p.1 < n ∧ p.2 < n := by
  obtain ⟨s, x⟩ := p
  simp [pairs]

/-- There are `n * n` cells, so the measure is bounded by `4 * n * n`. -/
theorem length_pairs (n : Nat) : (pairs n).length = n * n := by
  simp [pairs, List.length_flatMap, List.map_const', List.sum_replicate_nat]

/-- The sum of every entry's height: a round that changes a table raises it. -/
def mass (n : Nat) (t : Table) : Nat :=
  ((pairs n).map fun p => height (t.get p.1 p.2)).sum

/-- Raising some terms and lowering none raises the sum: a round that changes
the table raises its `mass`. -/
theorem sum_map_lt {β : Type} {f g : β → Nat} :
    ∀ {L : List β}, (∀ b ∈ L, f b ≤ g b) → (∃ b ∈ L, f b < g b) →
      (L.map f).sum < (L.map g).sum
  | [], _, ⟨_, h, _⟩ => absurd h List.not_mem_nil
  | b :: L, hle, ⟨c, hc, hlt⟩ => by
    simp only [List.map_cons, List.sum_cons]
    have hb := hle b List.mem_cons_self
    have hL : (L.map f).sum ≤ (L.map g).sum :=
      sum_map_le fun b m => hle b (List.mem_cons_of_mem _ m)
    cases List.mem_cons.mp hc with
    | inl e => subst e; omega
    | inr m =>
      have := sum_map_lt (fun b m => hle b (List.mem_cons_of_mem _ m)) ⟨c, m, hlt⟩
      omega
where
  sum_map_le : ∀ {L : List β}, (∀ b ∈ L, f b ≤ g b) → (L.map f).sum ≤ (L.map g).sum
    | [], _ => Nat.le_refl _
    | b :: L, h => by
      simp only [List.map_cons, List.sum_cons]
      have := h b List.mem_cons_self
      have := sum_map_le (L := L) fun b m => h b (List.mem_cons_of_mem _ m)
      omega

/-- A sum of terms bounded by `c` is at most `c` times their number: `mass` is
bounded. -/
theorem sum_map_le_mul {β : Type} {f : β → Nat} {c : Nat} :
    ∀ {L : List β}, (∀ b ∈ L, f b ≤ c) → (L.map f).sum ≤ c * L.length
  | [], _ => Nat.zero_le _
  | b :: L, h => by
    simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.mul_succ]
    have := h b List.mem_cons_self
    have := sum_map_le_mul (L := L) fun b m => h b (List.mem_cons_of_mem _ m)
    omega

section
variable (n : Nat) (edges : List Edge) (excluded : Node → Bool)

/-- A round never lowers an entry inside the universe: each starts from the
old value. -/
theorem round_inflates (m : Table) {s x : Nat} (hs : s < n) (hx : x < n) :
    height (m.get s x) ≤ height ((round n edges excluded m).get s x) := by
  rw [get_round]
  simp only [hs, hx, and_self, ↓reduceIte, height_join]
  omega

/-- A round that changes a table raises its `mass`: the measure for `level_fixed`. -/
theorem round_rises (g : Node → Node → Option Power)
    (moved : round n edges excluded (Table.tabulate n g) ≠ Table.tabulate n g) :
    mass n (Table.tabulate n g) < mass n (round n edges excluded (Table.tabulate n g)) := by
  apply sum_map_lt
  · intro p m
    have := mem_pairs.mp m
    exact round_inflates n edges excluded _ this.1 this.2
  · apply Classical.byContradiction
    intro none_rise
    apply moved
    apply Table.eq_of_get' ⟨_, rfl⟩ ⟨_, rfl⟩
    intro s x hs hx
    apply height_injective
    have hle := round_inflates n edges excluded (Table.tabulate n g) hs hx
    have hnot : ¬ height ((Table.tabulate n g).get s x) <
        height ((round n edges excluded (Table.tabulate n g)).get s x) :=
      fun lt => none_rise ⟨(s, x), mem_pairs.mpr ⟨hs, hx⟩, lt⟩
    show height ((round n edges excluded (Table.tabulate n g)).get s x) =
      height ((Table.tabulate n g).get s x)
    omega

/-- `level` reaches a fixed point of `round` within its fuel. -/
theorem level_fixed :
    round n edges excluded (level n edges excluded) = level n edges excluded := by
  apply iterate_fixed (round n edges excluded) (fun t => ∃ g, t = Table.tabulate n g)
    (mass n) (4 * (n * n))
  · rintro _ ⟨_, rfl⟩; exact ⟨_, rfl⟩
  · rintro _ ⟨g, rfl⟩
    rw [← length_pairs]
    exact sum_map_le_mul fun _ _ => height_le _
  · rintro _ ⟨g, rfl⟩ moved
    exact round_rises n edges excluded g moved
  · exact ⟨_, rfl⟩
  · simp only [Nat.mul_assoc]; omega

/-- `level` is below every prefixed point above the seed: it is the least
model of rules 1–3. -/
theorem level_least {p : Table} (hseed : Below (seed n excluded) p)
    (hpre : Below (round n edges excluded p) p) : Below (level n edges excluded) p :=
  iterate_invariant (round n edges excluded) (fun t => Below t p)
    (fun _ h => (round_mono n edges excluded h).trans hpre) _ _ hseed

end

/-! ## Monotonicity in the parameters

More edges, higher caps and fewer exclusions never lower a level. -/

/-- Every edge of `E` is in `E'`, with a cap at least as high. -/
def Dominated (E E' : List Edge) : Prop :=
  ∀ e ∈ E, ∃ e' ∈ E', e'.1 = e.1 ∧ e.2 ≤ e'.2

/-- `ex'` excludes no more than `ex`. -/
def Fewer (ex' ex : Node → Bool) : Prop := ∀ x, ex' x = true → ex x = true

section
variable {n : Nat} {E E' : List Edge} {ex ex' : Node → Bool}

/-- A round is monotone in edges and caps and antitone in exclusions, for
`level_mono`. -/
theorem round_mono' (hE : Dominated E E') (hx : Fewer ex' ex) {m m' : Table} (h : Below m m') :
    Below (round n E ex m) (round n E' ex' m') := by
  intro s x
  rw [get_round, get_round]
  split
  · simp only [height_join]
    have edge : height (joinOver E (edgeTerm ex m s x)) ≤
        height (joinOver E' (edgeTerm ex' m' s x)) :=
      joinOver_le _ fun e me => by
        obtain ⟨e', me', h₁, h₂⟩ := hE e me
        refine Nat.le_trans ?_ (le_joinOver _ me')
        simp only [edgeTerm, h₁]
        split
        · next c =>
          have c' : e.1.subject = s ∧ e.1.audience = x ∧ (!ex' e.1.audience) = true := by
            refine ⟨c.1, c.2.1, ?_⟩
            cases hy : ex' e.1.audience
            · rfl
            · have := hx _ hy; simp [this] at c
          split
          · rw [height_meet, height_meet, height_some, height_some]
            rw [Power.le_iff] at h₂
            have := h s e.1.issuer
            omega
          · next nc => exact absurd c' nc
        · exact Nat.zero_le _
    have member : height (joinOver (List.range n) (memberTerm m s x)) ≤
        height (joinOver (List.range n) (memberTerm m' s x)) :=
      joinOver_le _ fun k mk => by
        refine Nat.le_trans ?_ (le_joinOver _ mk)
        simp only [memberTerm]
        split
        · simp only [height_meet]; have := h s k; have := h k x; omega
        · exact Nat.le_refl _
    have := h s x
    omega
  · exact Nat.le_refl _

/-- Fewer exclusions seed at least as much. -/
theorem seed_mono (hx : Fewer ex' ex) : Below (seed n ex) (seed n ex') := by
  intro s x
  rw [get_seed, get_seed]
  split
  · split
    · next c =>
      obtain ⟨rfl, c⟩ := c
      have : ex' s = false := by
        cases hy : ex' s
        · rfl
        · have := hx _ hy; simp [this] at c
      simp [this]
    · exact Nat.zero_le _
  · exact Nat.le_refl _

end

/-- The fixed point is above the seed: rule 1 survives every round. -/
theorem seed_below_level (n : Nat) (edges : List Edge) (excluded : Node → Bool) :
    Below (seed n excluded) (level n edges excluded) := by
  have step : ∀ t, (Below (seed n excluded) t ∧ ∃ g, t = Table.tabulate n g) →
      Below (seed n excluded) (round n edges excluded t) ∧
        ∃ g, round n edges excluded t = Table.tabulate n g := by
    rintro _ ⟨h, g, rfl⟩
    refine ⟨fun s x => ?_, _, rfl⟩
    by_cases hs : s < n ∧ x < n
    · exact Nat.le_trans (h s x) (round_inflates n edges excluded _ hs.1 hs.2)
    · rw [get_seed]; simp only [hs, ↓reduceIte, height]; exact Nat.zero_le _
  exact (iterate_invariant _ _ step _ _ ⟨Below.refl _, _, rfl⟩).1

/-- `level` is monotone in its edges and caps, and antitone in what it excludes. -/
theorem level_mono {n : Nat} {E E' : List Edge} {ex ex' : Node → Bool}
    (hE : Dominated E E') (hx : Fewer ex' ex) : Below (level n E ex) (level n E' ex') :=
  level_least n E ex ((seed_mono hx).trans (seed_below_level n E' ex'))
    (by
      have := round_mono' (n := n) hE hx (Below.refl (level n E' ex'))
      rwa [level_fixed] at this)

end Keyline
