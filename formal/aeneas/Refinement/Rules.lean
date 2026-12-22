import Refinement.Table

/-!
# Rules 2 and 3 at one cell

`via_edge` and `via_member` fold over the edges and the nodes. Each loop's
accumulator is the model's `joinOver` over the prefix it has visited.
-/

open Aeneas Aeneas.Std Result

namespace Keyline.Refinement

/-- Joining with no standing changes nothing. -/
theorem join_none (a : Option Power) : join a none = a := by cases a <;> rfl

/-- A join over one more index joins that index's value on. -/
theorem joinOver_range_succ {v : Nat → Option Power} (k : Nat) :
    joinOver (List.range (k + 1)) v = join (joinOver (List.range k) v) (v k) := by
  simp [joinOver, List.range_succ, List.foldl_append]

/-- A cap byte, 1 to 4, as the power it stands for. -/
def capPower (c : U8) : Power :=
  if c.val ≤ 1 then .relay else if c.val = 2 then .read else if c.val = 3 then .edit else .admin

/-- A cap from 1 to 4 encodes the power it stands for. -/
theorem enc_capPower {c : U8} (h1 : 1 ≤ c.val) (h4 : c.val ≤ 4) :
    enc (some (capPower c)) = c.val := by
  unfold capPower
  split
  · simp [enc, Power.rank]; omega
  · split
    · simp [enc, Power.rank]; omega
    · split
      · simp [enc, Power.rank]; omega
      · simp [enc, Power.rank]; omega

/-- A kernel edge as the model's: a delegation and the cap it conveys. -/
def toModel (e : keyline_kernel.Edge) : Edge :=
  ({ issuer := e.issuer.val, audience := e.audience.val, subject := e.subject.val,
     power := capPower e.cap }, capPower e.cap)

/-- The kernel's exclusion vector as the model's exclusion set. -/
def exclusion (ex : alloc.vec.Vec Bool) (i : Node) : Bool := ex.val.getD i false

/-- Rule 2's term for one edge, as in the model's `round`. -/
def edgeAt (t : Table) (excluded : Node → Bool) (s x : Nat) (e : Edge) : Option Power :=
  if e.1.subject = s ∧ e.1.audience = x ∧ !excluded e.1.audience then
    meet (t.get s e.1.issuer) (some e.2)
  else none

/-- A join over a list with one more element joins that element's value on. -/
theorem joinOver_append {β : Type} (L : List β) (b : β) (v : β → Option Power) :
    joinOver (L ++ [b]) v = join (joinOver L v) (v b) := by
  simp [joinOver, List.foldl_append]

/-- Rule 3's term for one node `k`, as in the model's `round`. -/
def memberAt (t : Table) (s x k : Nat) : Option Power :=
  if k ≠ s then meet (t.get s k) (t.get k x) else none

end Keyline.Refinement

namespace keyline_kernel

open Keyline Keyline.Refinement

/-- `via_member`'s loop: from the join over the first `k` members, it returns the join
over all of them. -/
theorem via_member_loop.spec (m : alloc.vec.Vec U8) (n s x : Usize) (t : Table)
    (hv : Agrees n.val m t) (hn : n.val * n.val ≤ Usize.max) (acc : U8) (k : Usize)
    (hk : k.val ≤ n.val)
    (hacc : acc.val = enc (joinOver (List.range k.val) (memberAt t s.val x.val))) :
    via_member_loop m n s x acc k ⦃ r =>
      r.val = enc (joinOver (List.range n.val) (memberAt t s.val x.val)) ⦄ := by
  unfold via_member_loop
  apply loop.spec_decr_nat (fun p => n.val - p.2.val)
    (fun p => p.2.val ≤ n.val ∧
      p.1.val = enc (joinOver (List.range p.2.val) (memberAt t s.val x.val)))
  · rintro ⟨acc, k⟩ ⟨hk, hacc⟩
    unfold via_member_loop.body
    simp only at hk hacc ⊢
    split
    · rename_i hlt
      split
      · rename_i hne
        have hks : k.val ≠ s.val := fun h => (bne_iff_ne.mp hne) (by scalar_tac)
        step with get.spec m n s k t hv hn as ⟨i, hi⟩
        step with get.spec m n k x t hv hn as ⟨i1, hi1⟩
        step as ⟨i2, hi2⟩
        step as ⟨acc1, hacc1⟩
        step as ⟨k1, hk1⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        rw [hk1, joinOver_range_succ, enc_join, ← hacc, hacc1, hi2, hi, hi1]
        simp [memberAt, hks, enc_meet]
      · rename_i heq
        have hks : k.val = s.val := by simpa using heq
        step as ⟨k1, hk1⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        rw [hk1, joinOver_range_succ]
        simp [memberAt, hks, join_none, hacc]
    · rename_i hdone
      have : k.val = n.val := by scalar_tac
      simp [this] at hacc
      simpa using hacc
  · exact ⟨hk, hacc⟩

/-- The first `i + 1` edges, as the model's, are the first `i` and then edge `i`. -/
theorem take_succ_map {l : List keyline_kernel.Edge} {i : Nat} (h : i < l.length) :
    (l.take (i + 1)).map toModel = (l.take i).map toModel ++ [toModel l[i]] := by
  rw [List.take_add_one, List.getElem?_eq_getElem h, List.map_append]
  rfl

/-- `via_edge`'s loop: from the join over the first `i` edges, it returns the join over
all of them. -/
theorem via_edge_loop.spec (m : alloc.vec.Vec U8) (n : Usize) (edges : alloc.vec.Vec Edge)
    (ex : alloc.vec.Vec Bool) (s x : Usize) (t : Table)
    (hv : Agrees n.val m t) (hn : n.val * n.val ≤ Usize.max)
    (he : ∀ e ∈ edges.val, e.audience.val < ex.length ∧ 1 ≤ e.cap.val ∧ e.cap.val ≤ 4)
    (acc : U8) (i : Usize) (hi : i.val ≤ edges.length)
    (hacc : acc.val =
      enc (joinOver ((edges.val.take i.val).map toModel) (edgeAt t (exclusion ex) s.val x.val))) :
    via_edge_loop m n edges ex s x acc i ⦃ r =>
      r.val = enc (joinOver (edges.val.map toModel) (edgeAt t (exclusion ex) s.val x.val)) ⦄ := by
  unfold via_edge_loop
  apply loop.spec_decr_nat (fun p => edges.length - p.2.val)
    (fun p => p.2.val ≤ edges.length ∧ p.1.val =
      enc (joinOver ((edges.val.take p.2.val).map toModel) (edgeAt t (exclusion ex) s.val x.val)))
  · rintro ⟨acc, i⟩ ⟨hi, hacc⟩
    unfold via_edge_loop.body
    simp only at hi hacc ⊢
    split
    · rename_i hlt
      step as ⟨e, he_post⟩
      have hil : i.val < edges.val.length := by scalar_tac
      have hmem : e ∈ edges.val := by rw [he_post]; exact List.getElem_mem hil
      obtain ⟨hea, hc1, hc4⟩ := he e hmem
      have hal : e.audience.val < ex.val.length := hea
      -- The inner block adds the edge's term to the accumulator.
      apply WP.spec_bind (Pₘ := fun c : U8 =>
        c.val = max acc.val (enc (edgeAt t (exclusion ex) s.val x.val (toModel e))))
      · split
        · rename_i hs
          have hsv : e.subject.val = s.val := by rw [hs]
          split
          · rename_i ha
            have haud : e.audience.val = x.val := by rw [ha]
            step as ⟨b, hb⟩
            have hexb : exclusion ex e.audience.val = b := by
              unfold exclusion; rw [List.getD_eq_getElem _ _ hal, ← hb]
            split
            · rename_i hbt
              rw [WP.spec_ok]
              unfold edgeAt toModel; dsimp only
              rw [hexb, hbt]
              simp [enc]
            · rename_i hbf
              have hbF : b = false := by simpa using hbf
              step with get.spec m n s e.issuer t hv hn as ⟨g, hg⟩
              step as ⟨c, hc⟩
              step as ⟨c1, hc1'⟩
              rw [hc1', hc, hg]
              unfold edgeAt toModel; dsimp only
              rw [hexb, hbF]
              simp [hsv, haud, enc_meet, enc_capPower hc1 hc4]
          · rename_i ha
            have : e.audience.val ≠ x.val := fun h => ha (by scalar_tac)
            rw [WP.spec_ok]
            simp [edgeAt, toModel, this, enc]
        · rename_i hs
          have : e.subject.val ≠ s.val := fun h => hs (by scalar_tac)
          rw [WP.spec_ok]
          simp [edgeAt, toModel, this, enc]
      · intro c hc
        step as ⟨i2, hi2⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        rw [hi2, take_succ_map hil, joinOver_append, enc_join, ← hacc, hc, ← he_post]
    · rename_i hdone
      have : i.val = edges.length := by scalar_tac
      simp only [this, List.take_length] at hacc
      simpa [WP.spec_ok] using hacc
  · exact ⟨hi, hacc⟩

/-- The kernel's `via_edge` is rule 2 of the model at one cell. -/
@[step]
theorem via_edge.spec (m : alloc.vec.Vec U8) (n : Usize) (edges : alloc.vec.Vec Edge)
    (ex : alloc.vec.Vec Bool) (s x : Usize) (t : Table)
    (hv : Agrees n.val m t) (hn : n.val * n.val ≤ Usize.max)
    (he : ∀ e ∈ edges.val, e.audience.val < ex.length ∧ 1 ≤ e.cap.val ∧ e.cap.val ≤ 4) :
    via_edge m n edges ex s x ⦃ r =>
      r.val = enc (joinOver (edges.val.map toModel) (edgeAt t (exclusion ex) s.val x.val)) ⦄ := by
  unfold via_edge
  apply via_edge_loop.spec m n edges ex s x t hv hn he
  · simp
  · simp [NONE, joinOver, enc]

/-- The kernel's `via_member` is rule 3 of the model at one cell. -/
@[step]
theorem via_member.spec (m : alloc.vec.Vec U8) (n s x : Usize) (t : Table)
    (hv : Agrees n.val m t) (hn : n.val * n.val ≤ Usize.max) :
    via_member m n s x ⦃ r =>
      r.val = enc (joinOver (List.range n.val) (memberAt t s.val x.val)) ⦄ := by
  unfold via_member
  apply via_member_loop.spec m n s x t hv hn
  · simp
  · simp [NONE, joinOver, enc]

end keyline_kernel
