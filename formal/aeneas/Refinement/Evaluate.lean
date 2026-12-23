import Refinement.LiveCaps

/-!
# The whole evaluation

`stratum2.spec` puts the two strata together: from the edges and revocations of a
certificate set, `eval.evaluate` computes what `State` answers queries from. The
answers themselves are the model's:

- `Evaluated.is_live`: an edge has a cap exactly when its delegation is live;
- `Evaluated.conveyed`: the level it conveys, read as `State::conveyed_power` does;
- `query.spec`: a subject's live row holds the model's levels over it.
-/

open Aeneas Aeneas.Std Result Keyline Keyline.Refinement Keyline.Threshold

namespace keyline_kernel

/-- What `evaluate` returns for the set `S`: stratum 1's rows as given, a flag for
each edge whose revocations could take a route away, and the caps, which are
exact (`Capped`) and a fixed point (`ClosedAt`). -/
structure Evaluated (g : eval.Graph) (S : CertSet) (r : eval.Evaluation) : Prop where
  reaches : Holds g r.reaches.val (reaches S)
  covered : ∀ (i : Nat) h, S.delegations[i]? = some h → flag r.covered.val i = touched S h
  capped : Capped g S r.caps.val
  closed : ∀ l, ClosedAt S r.caps.val l

/-- _`evaluate` refines the model,_ given stratum 1's rows. -/
theorem eval.evaluate.spec {g : eval.Graph} {S : CertSet} (st : Stands g S)
    (revoked : Slice eval.Revoked) (rep : Represents g revoked.val S)
    (rows : alloc.vec.Vec (alloc.vec.Vec eval.Entry)) (holds : Holds g rows.val (reaches S)) :
    eval.evaluate g revoked rows ⦃ r => Evaluated g S r ⦄ := by
  unfold eval.evaluate
  dsimp only
  apply WP.spec_bind (eval.coverage.spec g revoked rows.deref S rep
    (by rw [deref_val]; exact holds))
  intro c cov
  apply WP.spec_bind (eval.live_set.spec st cov)
  intro live lv
  apply WP.spec_bind (eval.live_caps.spec st cov live lv)
  rintro caps ⟨h1, h2⟩
  rw [WP.spec_ok]
  exact ⟨holds, cov.flags, h1, h2⟩

section
variable {g : eval.Graph} {S : CertSet} {r : eval.Evaluation}

/-- _An edge has a cap exactly when the model holds its delegation live:_ the
answer of `State::is_live`. -/
theorem Evaluated.is_live (ev : Evaluated g S r) {i : Nat} {h : Delegation}
    (hh : S.delegations[i]? = some h) :
    cap r.caps.val i ≠ 0 ↔ (Keyline.evaluate S).isLive h = true := by
  rw [isLive_iff_conveys]
  constructor
  · intro c
    by_contra k
    exact c (ev.capped.dead i h hh k)
  · intro k
    cases t : touched S h with
    | false => rw [ev.capped.uncovered i h hh t k]; omega
    | true =>
      have := (ev.capped.covered i h hh t .relay).mpr k
      omega

/-- _The level an edge conveys is the model's:_ its cap, clamped by its issuer's
level if the edge is uncovered. This is how `State::conveyed_power` reads it. -/
theorem Evaluated.conveyed (ev : Evaluated g S r) (st : Stands g S) {i : Nat} {h : Delegation}
    (hh : S.delegations[i]? = some h) :
    enc ((Keyline.evaluate S).conveyed h) = if flag r.covered.val i = true then cap r.caps.val i
      else min (cap r.caps.val i) (enc ((Keyline.evaluate S).levels.get h.subject h.issuer)) := by
  have h4 := ev.capped.within.le_admin st i
  rw [ev.covered i h hh]
  refine eq_of_ranks (enc_le _) (by split <;> omega) fun l => ?_
  rw [enc_eq_height]
  rw [show l.rank + 1 ≤ height ((Keyline.evaluate S).conveyed h) ↔ Conveys S h l from
    conveyed_iff]
  split
  · rename_i t; exact (ev.capped.covered i h hh t l).symm
  · rename_i t
    have t : touched S h = false := by simpa using t
    rw [Nat.le_min, enc_eq_height]
    rw [show l.rank + 1 ≤ height ((Keyline.evaluate S).levels.get h.subject h.issuer) ↔ _ from
      levels_iff]
    constructor
    · intro k
      have lp := k.within.2
      rw [Power.le_iff] at lp
      rw [ev.capped.uncovered i h hh t (k.lower (Power.relay_le l))]
      exact ⟨by omega, k.route.fewer fun _ _ => rfl⟩
    · rintro ⟨hc, d⟩
      have k : Conveys S h .relay := by
        by_contra k
        rw [ev.capped.dead i h hh k] at hc; omega
      rw [ev.capped.uncovered i h hh t k] at hc
      exact conveys_of_untouched (List.mem_of_getElem? hh) t
        ((Power.le_iff _ _).mpr (by omega)) d

/-- _A live row is the model's._ `live_rows` returns, for its subject, each node's
level over it in the model's evaluation. -/
theorem eval.live_rows.spec (st : Stands g S) (ev : Evaluated g S r) (subject : eval.Node)
    (hs : subject.val < g.about.val.length) :
    eval.live_rows g r subject ⦃ rows => rows.val.length = g.about.val.length ∧
      ∀ x : Nat, lev (row rows.val subject.val) x =
        enc ((Keyline.evaluate S).levels.get subject.val x) ⦄ := by
  unfold eval.live_rows
  dsimp only
  step as ⟨excluded, hex⟩
  step as ⟨roots, hroots⟩
  · rfl
  have hex' : excluded.val = List.replicate g.about.val.length false := by rw [hex]; simp
  have hroots' : roots.val = [subject] := by rw [hroots]; simp
  have cu := ev.capped.within
  have inp := cu.search st (ex := excluded.deref.val) (roots := roots.deref.val)
    (by rw [deref_val, hex']; simp)
    (by rw [deref_val, hroots']; simpa using hs)
  refine WP.spec_mono (eval.search.spec g roots.deref excluded.deref r.caps.deref
    (by rw [deref_val r.caps]; exact inp)) fun rows f => ?_
  rw [deref_val, deref_val, deref_val, hex', hroots'] at f
  refine ⟨f.len, fun x => eq_of_ranks (lev_le (f.ok _) x) (enc_le _) fun l => ?_⟩
  have h4 := l.rank_le
  rw [f.root_iff List.mem_cons_self (by omega) (by omega), enc_eq_height,
    cu.derives_iff st (exM := fun _ => false) (fun z _ => flag_replicate _ z) hs]
  have so : SoundAt S r.caps.val l := fun i h hh hl t => (ev.capped.covered i h hh t l).mp hl
  exact levels_of_sound_closed (so.sound cu st) ((ev.closed l).closed cu st)

end

/-- What is left to assume about `State`'s input, put together. -/
theorem Represents.stands {g : eval.Graph} {revoked : List eval.Revoked} {S : CertSet}
    (rep : Represents g revoked S) (wf : GraphWf g) (hS : g.about.val.length ≤ S.bound)
    (room : 1 + g.edges.val.length + standings g (List.replicate g.about.val.length false)
      (g.edges.val.map (·.power)) ≤ Usize.max) : Stands g S :=
  ⟨wf, rep.length, rep.names, hS, room⟩

/-- _Both strata, end to end._ On a well-formed graph and the revocations of a
certificate set, the passes run in `State`'s order compute the model's
evaluation. -/
theorem stratum2.spec {g : eval.Graph} {S : CertSet} (st : Stands g S)
    (revoked : Slice eval.Revoked) (rep : Represents g revoked.val S) :
    (do let roots ← eval.subjects g
        let rows ← eval.positive g roots.deref
        eval.evaluate g revoked rows) ⦃ r => Evaluated g S r ⦄ := by
  apply WP.spec_bind (eval.subjects.spec g)
  intro roots hr
  apply WP.spec_bind (eval.positive.spec g roots.deref revoked.val S st.wf rep st.size
    (by rw [deref_val]; exact hr) st.room)
  intro rows holds
  exact eval.evaluate.spec st revoked rep rows holds

/-- _A query, end to end._ From the edges and revocations alone, the Rust gives
every node the level over `subject` that the model does. -/
theorem query.spec {g : eval.Graph} {S : CertSet} (st : Stands g S)
    (revoked : Slice eval.Revoked) (rep : Represents g revoked.val S) (subject : eval.Node)
    (hs : subject.val < g.about.val.length) :
    (do let roots ← eval.subjects g
        let rows ← eval.positive g roots.deref
        let r ← eval.evaluate g revoked rows
        eval.live_rows g r subject) ⦃ rows => ∀ x : Nat, lev (row rows.val subject.val) x =
      enc ((Keyline.evaluate S).levels.get subject.val x) ⦄ := by
  apply WP.spec_bind (eval.subjects.spec g)
  intro roots hr
  apply WP.spec_bind (eval.positive.spec g roots.deref revoked.val S st.wf rep st.size
    (by rw [deref_val]; exact hr) st.room)
  intro rows holds
  apply WP.spec_bind (eval.evaluate.spec st revoked rep rows holds)
  intro r ev
  exact WP.spec_mono (eval.live_rows.spec st ev subject hs) fun _ h => h.2

end keyline_kernel
