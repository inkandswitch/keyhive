import Refinement.Round
import Keyline.Proof.Level

/-!
# The level pass

`seed`, `same` and the fixed-point loop, and the refinement theorem: the
kernel's `level` computes the model's.
-/

open Aeneas Aeneas.Std Result

namespace Keyline.Refinement

/-- A model table fixes the kernel table that agrees with it. -/
theorem agrees_val {n : Nat} {v v' : alloc.vec.Vec U8} {t : Table}
    (h : Agrees n v t) (h' : Agrees n v' t) : v.val = v'.val := by
  obtain ⟨_, hl, hc⟩ := h
  obtain ⟨_, hl', hc'⟩ := h'
  have hlen : v.val.length = v'.val.length := by
    show v.length = v'.length
    rw [hl, hl']
  apply List.ext_getElem hlen
  intro j hj hj'
  have hjn : j < n * n := by have : v.val.length = n * n := hl; omega
  have hn : 0 < n := Nat.pos_of_ne_zero fun e => by subst e; simp at hjn
  have hs : j / n < n := Nat.div_lt_of_lt_mul hjn
  have hx : j % n < n := Nat.mod_lt _ hn
  have hj_eq : j / n * n + j % n = j := by rw [Nat.mul_comm]; exact Nat.div_add_mod j n
  have e1 := hc (j / n) (j % n) hs hx
  have e2 := hc' (j / n) (j % n) hs hx
  rw [hj_eq] at e1 e2
  apply UScalar.eq_of_val_eq
  rw [← getElem!_pos v.val j hj, ← getElem!_pos v'.val j hj', e1, e2]

/-- Two tabulations over `n` that one kernel table agrees with are equal. -/
theorem agrees_eq {n : Nat} {v : alloc.vec.Vec U8} {t t' : Table}
    (ht : ∃ g, t = Table.tabulate n g) (ht' : ∃ g, t' = Table.tabulate n g)
    (h : Agrees n v t) (h' : Agrees n v t') : t = t' := by
  apply Table.eq_of_get' ht ht'
  intro s x hs hx
  exact enc_injective ((h.2.2 s x hs hx).symm.trans (h'.2.2 s x hs hx))

/-- Agreement reads only a table's cells. -/
theorem agrees_of_val {n : Nat} {v v' : alloc.vec.Vec U8} {t : Table} (hval : v.val = v'.val)
    (h : Agrees n v t) : Agrees n v' t :=
  ⟨h.1, by show v'.val.length = _; rw [← hval]; exact h.2.1,
    fun s x hs hx => by rw [← hval]; exact h.2.2 s x hs hx⟩

/-- One step of the model's fixed-point iteration: stop if nothing changed. -/
theorem iterate_succ {α : Type} [BEq α] (f : α → α) (k : Nat) (x : α) :
    iterate f (k + 1) x = if f x == x then x else iterate f k (f x) := rfl

/-- The model's starting table gives each node that is not excluded Admin over itself,
and nothing else. -/
theorem seed_get {n : Nat} {ex : Node → Bool} {s x : Nat} (hs : s < n) (hx : x < n) :
    (seed n ex).get s x = if s = x ∧ !ex s then some .admin else none := by
  unfold seed
  rw [Table.get_tabulate_in hs hx]

end Keyline.Refinement

namespace keyline_kernel

open Keyline Keyline.Refinement

/-- The kernel's `round` is one round of the model, cell for cell. -/
@[step]
theorem round.spec (m : alloc.vec.Vec U8) (n : Usize) (edges : alloc.vec.Vec Edge)
    (ex : alloc.vec.Vec Bool) (mt : Table)
    (hv : Agrees n.val m mt) (hn : n.val * n.val ≤ Usize.max)
    (he : ∀ e ∈ edges.val, e.audience.val < ex.length ∧ 1 ≤ e.cap.val ∧ e.cap.val ≤ 4) :
    round m n edges ex ⦃ r =>
      Agrees n.val r (Keyline.round n.val (edges.val.map toModel) (exclusion ex) mt) ⦄ := by
  unfold round
  apply round_loop.spec m n edges ex mt hv hn he
  · simp
  · simp
  · intro j hj; simp at hj

set_option hygiene false in
/-- Push the cell `hc` describes and continue: the tail every branch of
`seed`'s loop body shares. -/
macro "seed_push " c:term : tactic => `(tactic| (
  step as ⟨t1, ht1⟩
  step as ⟨i2, hi2⟩
  have hlen : t1.val.length = t.val.length + 1 := by
    rw [ht1, List.length_append, List.length_singleton]
  refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
  · show t1.val.length = i2.val
    rw [hlen, hi2, htl]
  · intro (j : Nat) hj
    rcases Nat.lt_or_ge j i.val with hj' | hj'
    · rw [ht1, getElem!_pos (t.val ++ [$c]) j (by rw [List.length_append, List.length_singleton]; omega),
        List.getElem_append_left (by omega), ← getElem!_pos t.val j (by omega)]
      exact hcells j hj'
    · have h1 : j < i.val + 1 := by rw [← hi2]; exact hj
      have hji : j = i.val := Nat.le_antisymm (Nat.lt_succ_iff.mp h1) hj'
      subst hji
      rw [ht1, getElem!_pos (t.val ++ [$c]) i.val (by rw [List.length_append, List.length_singleton]; omega),
        List.getElem_append_right (by omega)]
      simp only [htl, Nat.sub_self, List.getElem_cons_zero]
      rw [← hs, ← hx, hc]))

/-- `seed`'s loop: if the cells written so far are the model's, the finished table is. -/
theorem seed_loop.spec (n : Usize) (ex : alloc.vec.Vec Bool) (hex : ex.length = n.val)
    (hn : n.val * n.val ≤ Usize.max)
    (t : alloc.vec.Vec U8) (i : Usize) (hi : i.val ≤ n.val * n.val) (ht : t.length = i.val)
    (hcells : ∀ j, j < i.val → (t.val[j]!).val =
      enc ((Keyline.seed n.val (exclusion ex)).get (j / n.val) (j % n.val))) :
    seed_loop n ex t i ⦃ r => Agrees n.val r (Keyline.seed n.val (exclusion ex)) ⦄ := by
  unfold seed_loop
  apply loop.spec_decr_nat (fun p => n.val * n.val - p.2.val)
    (fun p => p.2.val ≤ n.val * n.val ∧ p.1.length = p.2.val ∧ ∀ j, j < p.2.val →
      (p.1.val[j]!).val = enc ((Keyline.seed n.val (exclusion ex)).get (j / n.val) (j % n.val)))
  · rintro ⟨t, i⟩ ⟨hi, ht, hcells⟩
    unfold seed_loop.body
    simp only at hi ht hcells ⊢
    step as ⟨nn, hnn⟩
    split
    · rename_i hlt
      have hn0 : 0 < n.val := by
        rcases Nat.eq_zero_or_pos n.val with h | h
        · simp [h] at hnn; scalar_tac
        · exact h
      step as ⟨s, hs⟩
      step as ⟨x, hx⟩
      have hsn : s.val < n.val := by rw [hs]; exact Nat.div_lt_of_lt_mul (by scalar_tac)
      have hxn : x.val < n.val := by rw [hx]; exact Nat.mod_lt _ hn0
      have htl : t.val.length = i.val := ht
      split
      · rename_i hsx
        have hsxv : s.val = x.val := by rw [hsx]
        step as ⟨b, hb⟩
        have hexb : exclusion ex s.val = b := by
          unfold exclusion
          rw [List.getD_eq_getElem _ _ (by rw [show ex.val.length = n.val from hex]; exact hsn), ← hb]
        split
        · rename_i hbt
          have hc : NONE.val = enc ((Keyline.seed n.val (exclusion ex)).get s.val x.val) := by
            rw [seed_get hsn hxn, hexb, hbt]; simp [NONE, enc]
          seed_push NONE
        · rename_i hbf
          have hbF : b = false := by simpa using hbf
          have hc : ADMIN.val = enc ((Keyline.seed n.val (exclusion ex)).get s.val x.val) := by
            rw [seed_get hsn hxn, hexb, hbF]; simp [ADMIN, enc, Power.rank, hsxv]
          clear hbf hbF hexb hb
          seed_push ADMIN
      · rename_i hsx
        have : s.val ≠ x.val := fun h => hsx (by scalar_tac)
        have hc : NONE.val = enc ((Keyline.seed n.val (exclusion ex)).get s.val x.val) := by
          rw [seed_get hsn hxn]; simp [NONE, enc, this]
        seed_push NONE
    · rename_i hdone
      have hin : i.val = n.val * n.val := by scalar_tac
      rw [WP.spec_ok]
      refine ⟨rfl, by rw [ht, hin], fun s x hs hx => ?_⟩
      rw [hcells (s * n.val + x) (by rw [hin]; exact cell_lt hs hx), cell_div hx, cell_mod hx]
  · exact ⟨hi, ht, hcells⟩

/-- `same`'s loop: if two tables agree so far, it returns whether they agree throughout. -/
theorem same_loop.spec (a b : alloc.vec.Vec U8) (hl : a.val.length = b.val.length)
    (i : Usize) (hi : i.val ≤ a.val.length) (hpre : ∀ j, j < i.val → a.val[j]! = b.val[j]!) :
    same_loop a b i ⦃ r => (r = true ↔ a.val = b.val) ⦄ := by
  unfold same_loop
  apply loop.spec_decr_nat (fun i : Usize => a.val.length - i.val)
    (fun i : Usize => i.val ≤ a.val.length ∧ ∀ j, j < i.val → a.val[j]! = b.val[j]!)
  · rintro i ⟨hi, hpre⟩
    unfold same_loop.body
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
        apply (bne_iff_ne.mp hne)
        rw [hx, hy]
        simp [hab]
      · rename_i heq
        have hxy : x = y := UScalar.eq_of_val_eq (by simpa using heq)
        step as ⟨i1, hi1⟩
        refine ⟨by scalar_tac, fun j hj => ?_, by scalar_tac⟩
        rcases Nat.lt_or_ge j i.val with hj' | hj'
        · exact hpre j hj'
        · have hji : j = i.val := by omega
          subst hji
          rw [getElem!_pos a.val i.val hia, getElem!_pos b.val i.val hib, ← hx, ← hy, hxy]
    · rename_i hdone
      rw [WP.spec_ok]
      simp only [true_iff]
      have hia : i.val = a.val.length := by scalar_tac
      apply List.ext_getElem hl
      intro j hj hj'
      rw [← getElem!_pos a.val j hj, ← getElem!_pos b.val j hj']
      exact hpre j (by omega)
  · exact ⟨hi, hpre⟩

/-- The kernel's `same` returns whether two tables are equal. -/
@[step]
theorem same.spec (a b : alloc.vec.Vec U8) : same a b ⦃ r => (r = true ↔ a.val = b.val) ⦄ := by
  unfold same
  dsimp only
  split
  · rename_i hne
    rw [WP.spec_ok]
    simp only [Bool.false_eq_true, false_iff]
    intro hab
    apply (bne_iff_ne.mp hne)
    apply UScalar.eq_of_val_eq
    rw [alloc.vec.Vec.len_val, alloc.vec.Vec.len_val]
    show a.val.length = b.val.length
    rw [hab]
  · rename_i heq
    have hl : a.val.length = b.val.length := by simpa using heq
    apply same_loop.spec a b hl
    · simp
    · intro j hj; simp at hj

/-- The kernel's `seed` is the model's starting table. -/
@[step]
theorem seed.spec (n : Usize) (ex : alloc.vec.Vec Bool) (hex : ex.length = n.val)
    (hn : n.val * n.val ≤ Usize.max) :
    seed n ex ⦃ r => Agrees n.val r (Keyline.seed n.val (exclusion ex)) ⦄ := by
  unfold seed
  apply seed_loop.spec n ex hex hn
  · simp
  · simp
  · intro j hj; simp at hj

/-- The fixed-point loop: from tables that agree, the kernel and the model still agree
after iterating with the same fuel. -/
theorem level_loop.spec (n : Usize) (edges : alloc.vec.Vec Edge) (ex : alloc.vec.Vec Bool)
    (hn : n.val * n.val ≤ Usize.max)
    (he : ∀ e ∈ edges.val, e.audience.val < ex.length ∧ 1 ≤ e.cap.val ∧ e.cap.val ≤ 4)
    (m : alloc.vec.Vec U8) (fuel : Usize) (tm : Table)
    (htab : ∃ g, tm = Table.tabulate n.val g) (hv : Agrees n.val m tm) :
    level_loop n edges ex m fuel ⦃ r => Agrees n.val r
      (iterate (Keyline.round n.val (edges.val.map toModel) (exclusion ex)) fuel.val tm) ⦄ := by
  unfold level_loop
  apply loop.spec_decr_nat (fun p => p.2.val)
    (fun p => ∃ tm', (∃ g, tm' = Table.tabulate n.val g) ∧ Agrees n.val p.1 tm' ∧
      iterate (Keyline.round n.val (edges.val.map toModel) (exclusion ex)) p.2.val tm' =
        iterate (Keyline.round n.val (edges.val.map toModel) (exclusion ex)) fuel.val tm)
  · rintro ⟨m, fuel'⟩ ⟨tm', htab', hv', hit⟩
    unfold level_loop.body
    simp only at hit ⊢
    split
    · rename_i hpos
      obtain ⟨k, hk⟩ : ∃ k, fuel'.val = k + 1 := ⟨fuel'.val - 1, by scalar_tac⟩
      step with round.spec m n edges ex tm' hv' hn he as ⟨next, hnext⟩
      step as ⟨b, hb⟩
      split
      · rename_i hbt
        rw [WP.spec_ok]
        have hv2 := agrees_of_val (hb.mp hbt) hnext
        have hfix : Keyline.round n.val (edges.val.map toModel) (exclusion ex) tm' = tm' :=
          agrees_eq ⟨_, rfl⟩ htab' hv2 hv'
        rw [← hit, hk, iterate_succ, hfix]
        simpa using hv'
      · rename_i hbf
        step as ⟨fuel1, hfuel1⟩
        have hne : Keyline.round n.val (edges.val.map toModel) (exclusion ex) tm' ≠ tm' := by
          intro h
          apply hbf
          exact hb.mpr (agrees_val hnext (by rw [h]; exact hv'))
        refine ⟨⟨_, ⟨_, rfl⟩, hnext, ?_⟩, by scalar_tac⟩
        rw [← hit, hk, iterate_succ, ite_eq_right_iff.mpr (fun h => absurd (by simpa using h) hne)]
        congr 1
        scalar_tac
    · rename_i hz
      rw [WP.spec_ok]
      have h0 : fuel'.val = 0 := by scalar_tac
      rw [← hit, h0]
      exact hv'
  · exact ⟨tm, htab, hv, rfl⟩

/-- _The kernel computes the model._ On a universe whose `4 n² + 1` fits in a
`usize`, with an exclusion flag for every node, every edge's audience inside
it and every cap a level, the kernel's `level` succeeds, and its table is the
model's `level` cell for cell. -/
theorem level.spec (n : Usize) (edges : alloc.vec.Vec Edge) (ex : alloc.vec.Vec Bool)
    (hex : ex.length = n.val) (hn : 4 * n.val * n.val + 1 ≤ Usize.max)
    (he : ∀ e ∈ edges.val, e.audience.val < ex.length ∧ 1 ≤ e.cap.val ∧ e.cap.val ≤ 4) :
    level n edges ex ⦃ r =>
      Agrees n.val r (Keyline.level n.val (edges.val.map toModel) (exclusion ex)) ⦄ := by
  have hn' : n.val * n.val ≤ Usize.max := by nlinarith
  unfold level
  step with seed.spec n ex hex hn' as ⟨m, hm⟩
  have h4 : 4 * n.val ≤ Usize.max := by nlinarith
  step as ⟨i, hi⟩
  have hmul : i.val * n.val ≤ Usize.max := by rw [hi]; omega
  step as ⟨i1, hi1⟩
  have hadd : i1.val + 1 ≤ Usize.max := by rw [hi1, hi]; omega
  step as ⟨fuel, hfuel⟩
  have hf : fuel.val = 4 * n.val * n.val + 1 := by rw [hfuel, hi1, hi]
  unfold Keyline.level
  rw [← hf]
  exact level_loop.spec n edges ex hn' he m fuel _ ⟨_, rfl⟩ hm

end keyline_kernel
