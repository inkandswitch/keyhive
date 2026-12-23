import Keyline.Value

/-!
# Scenarios

The conformance scenarios of `keyline/src/test_utils/conformance/scenarios.rs`
that are about evaluation, checked against the value form at build time.
Scenarios about storage (insertion reports, digests, signatures, `retain`,
listings) have no counterpart here, because the model has no store.

A scenario that inserts certificates between assertions is a sequence of
sets, each the last plus what was inserted. The cast's numbers are the
Rust's, so a failure here names the same keys as a failure there.

This file is a copy, kept in step with `scenarios.rs` by hand: change both
together. The crate's `lean_copy_names_every_scenario` test fails on a
scenario this file does not name, and `keyline_memory/tests/lean_conformance.rs`
runs the Rust scenarios against the compiled model, so a copy that drifts from
the Rust is caught from both sides.
-/

namespace Keyline.Scenarios


def doc : Node := 1
def owners : Node := 2
def members : Node := 3
def mods : Node := 4
def alice : Node := 5
def bob : Node := 6
def carol : Node := 7
def dan : Node := 8
def eve : Node := 9
def frank : Node := 10
def otherDoc : Node := 11
def modsB : Node := 12
def gus : Node := 13
def steward : Node := 14
def officers : Node := 15
def officersB : Node := 16
def pin : Node := 17
def caretaker : Node := 18
def seniorMods : Node := 24
def juniorMods : Node := 25
def dave : Node := 26
def davePhone : Node := 27
def daveLaptop : Node := 28
def hal : Node := 29
def team : Node := 30
def doc3 : Node := 31
def subMods : Node := 32
def seniorModsB : Node := 33
def keys : Node := 34
def devices : Node := 35
def recoveryKey : Node := 36

def d (issuer audience subject : Node) (power : Power) : Delegation :=
  { issuer, audience, subject, power }

def r (issuer : Node) (revoke : Delegation) : Revocation := { issuer, revoke }

def build (ds : List Delegation) (rs : List Revocation := []) : CertSet :=
  { delegations := ds, revocations := rs }

/-- A re-issue past a revocation, with `k` standing for the revocation's digest. -/
def reissue (h : Delegation) (k : Nat) : Delegation := { h with citation := some k }

def power (S : CertSet) (s a : Node) : Option Power := (evaluate S).power s a
def live (S : CertSet) (h : Delegation) : Bool := (evaluate S).isLive h
def memberIds (S : CertSet) (s : Node) : List Node := ((evaluate S).members s).map (·.1)

/-! ## The standard graph -/

def carolOwner := d owners carol owners .admin
def aliceMember := d carol alice members .admin

/-- Doc → Owners (root); Owners administers Members; Bob and Carol are
Owners; Members has Edit over Doc; Alice is a Member, added by Carol. -/
def standard : CertSet := build
  [ d doc owners doc .admin, d owners bob owners .admin, carolOwner,
    d members owners members .admin, d bob members doc .edit, aliceMember ]

/-! ## empty_graph -/

#guard power {} doc doc == some .admin
#guard power {} doc alice == none
#guard memberIds {} doc == []

/-! ## attenuation_and_widest_path -/

section
def attenuation := build
  [ d doc alice doc .admin, d alice bob doc .read, d bob carol doc .admin, d doc carol doc .relay ]
#guard power attenuation doc alice == some .admin
#guard power attenuation doc bob == some .read
#guard power attenuation doc carol == some .read
end

/-! ## ungrounded_edges_are_dead -/

#guard !live (build [d alice bob doc .admin, d bob carol doc .admin]) (d alice bob doc .admin)
#guard memberIds (build [d alice bob doc .admin, d bob carol doc .admin]) doc == []
#guard memberIds (build [d alice bob doc .admin, d bob alice doc .admin]) doc == []

/-! ## membership_composes -/

#guard power standard doc owners == some .admin
#guard power standard doc bob == some .admin
#guard power standard doc members == some .edit
#guard power standard members alice == some .admin
#guard power standard doc alice == some .edit
#guard power standard members carol == some .admin
#guard (memberIds standard doc).length == 5
#guard !(memberIds standard doc).contains doc

/-! ## late_binding_grants_new_documents_to_members -/

#guard power standard otherDoc alice == none
#guard power (standard.add [d otherDoc members otherDoc .read]) otherDoc alice == some .read

/-! ## issuer_revocation_is_total -/

section
def danDelegation := d dan alice doc .read
def danGraph := standard.add [d doc dan doc .read, danDelegation]
#guard live danGraph danDelegation
#guard !live (danGraph.add [] [r dan danDelegation]) danDelegation
end

/-! ## audience_revocation_without_admin_reach_is_total -/

section
def aliceReader := d carol alice members .read
def audienceGraph := build
  [ d doc owners doc .admin, d owners carol owners .admin, d members owners members .admin,
    d carol members doc .edit, aliceReader ]
def audienceRevoked := audienceGraph.add [] [r alice aliceReader]
#guard power audienceGraph doc alice == some .read
#guard !live audienceRevoked aliceReader
#guard power audienceRevoked doc alice == none
#guard power audienceRevoked members alice == none
#guard power audienceRevoked doc carol == some .admin
end

/-! ## admin_reach_covers_a_transited_node -/

section
def transitMember := d carol alice members .edit
def transitGraph := build
  [ d doc owners doc .admin, d owners bob owners .admin, d owners carol owners .admin,
    d members owners members .edit, d bob members doc .edit, transitMember ]
def transitRevoked := transitGraph.add [] [r bob transitMember]
#guard power transitGraph doc alice == some .edit
#guard power transitGraph members bob == some .edit
#guard !live transitRevoked transitMember
#guard power transitRevoked doc alice == none
#guard power transitRevoked doc carol == some .admin
end

/-! ## non_admin_revocation_is_confined_to_own_node -/

section
def confinedH := d eve frank doc .admin
def confinedGraph := build
  [ d doc mods doc .edit, d mods dan mods .edit, d dan eve mods .edit, d mods eve mods .read,
    confinedH ]
def confinedRevoked := confinedGraph.add [] [r dan confinedH]
#guard power confinedGraph doc frank == some .edit
#guard live confinedRevoked confinedH
#guard power confinedRevoked doc frank == some .read
#guard power confinedRevoked doc eve == some .edit
end

/-! ## ex_admin_reach_is_frozen -/

section
def frozenCarol := d bob carol owners .admin
def frozenAlice := d carol alice members .admin
def frozen0 := build
  [ d doc owners doc .admin, d owners bob owners .admin, frozenCarol,
    d members owners members .admin, d bob members doc .edit, frozenAlice ]
def frozen1 := frozen0.add [] [r bob frozenCarol]
def asEditor := d bob alice members .edit
def frozen2 := frozen1.add [asEditor]
def frozen3 := frozen2.add [] [r carol asEditor]
-- A re-sponsor at Admin fares no better: its route runs from Members
-- through Owners to Bob, and Owners is still in Carol's frozen reach.
def asAdmin := d bob alice members .admin
def frozen4 := frozen3.add [asAdmin] [r carol asAdmin]
#guard power frozen1 doc carol == none
#guard power frozen1 doc alice == none
#guard !live frozen1 frozenAlice
#guard power frozen2 doc alice == some .edit
#guard power frozen3 doc alice == none
#guard !live frozen4 asAdmin
#guard power frozen4 doc alice == none
end

/-! ## peer_admins_cannot_revoke_each_other -/

section
def peerBob := d owners bob owners .admin
def peers := standard.add [] [r bob carolOwner, r carol peerBob]
#guard live peers carolOwner && live peers peerBob
#guard (evaluate peers).members doc == (evaluate standard).members doc
end

/-! ## root_edge_answers_only_to_its_endpoints -/

section
def stdRoot := d doc owners doc .admin
def rootByBob := standard.add [] [r bob stdRoot]
def rootByOwners := rootByBob.add [] [r owners stdRoot]
#guard live rootByBob stdRoot
#guard (evaluate rootByBob).members doc == (evaluate standard).members doc
#guard !live rootByOwners stdRoot
#guard memberIds rootByOwners doc == []
#guard power rootByOwners owners bob == some .admin
end

/-! ## edit_rooted_root_edge_is_irrevocable -/

section
def editRoot := d doc owners doc .edit
def editRooted := build
  [ editRoot, d owners bob owners .admin, d owners carol owners .admin,
    d members owners members .admin, d bob members doc .edit, aliceMember ]
def editRooted1 := editRooted.add [] [r bob editRoot]
def editRooted2 := editRooted1.add [] [r bob aliceMember]
#guard power editRooted doc bob == some .edit
#guard power editRooted doc alice == some .edit
#guard live editRooted1 editRoot
#guard power editRooted1 doc bob == some .edit
#guard power editRooted2 doc alice == none
end

/-! ## senior_role_admin_revokes_inside_junior_role -/

section
def juniorMember := d dan alice members .edit
def junior := build
  [ d doc owners doc .admin, d owners bob owners .admin, d members dan members .admin,
    d dan owners members .admin, d bob members doc .edit, juniorMember ]
def juniorRevoked := junior.add [] [r bob juniorMember]
#guard power junior members bob == some .admin
#guard power junior doc alice == some .edit
#guard !live juniorRevoked juniorMember
#guard power juniorRevoked doc alice == none
#guard power juniorRevoked members alice == none
end

/-! ## supply_is_daisy_chained -/

section
def daisySupply := d dan members doc .edit
def daisyMember := d carol alice members .admin
def daisy := build
  [ d doc owners doc .admin, d owners bob owners .admin, d bob mods doc .admin,
    d mods dan mods .admin, daisySupply, d members carol members .admin, daisyMember ]
def daisy1 := daisy.add [] [r dan daisyMember]
def daisy2 := daisy1.add [] [r dan daisySupply]
#guard power daisy doc dan == some .admin
#guard power daisy doc members == some .edit
#guard power daisy doc alice == some .edit
#guard power daisy members dan == none
#guard live daisy1 daisyMember
#guard power daisy1 doc alice == some .edit
#guard power daisy2 doc members == none
#guard power daisy2 doc alice == none
#guard power daisy2 members alice == some .admin
end

/-! ## covered_edges_are_clamped_not_just_gated -/

section
def clampH := d eve frank doc .admin
def clamp := build
  [ d doc owners doc .admin, d owners mods doc .edit, d mods dan mods .admin,
    d dan eve mods .admin, d owners eve doc .read, clampH ]
def clamped := clamp.add [] [r dan clampH]
#guard power clamp doc eve == some .edit
#guard power clamp doc frank == some .edit
#guard live clamped clampH
#guard power clamped doc eve == some .edit
#guard power clamped doc frank == some .read
end

/-! ## mutually_covered_edges_cannot_lift_each_other -/

section
def h1 := d eve frank doc .admin
def h2 := d frank eve doc .admin
def h3 := d frank gus doc .admin
def mutualSet := build
  [ d doc eve doc .read, d doc mods doc .edit, d mods eve mods .admin, d doc modsB doc .edit,
    d modsB frank modsB .admin, h1, h2, h3 ]
  [ r mods h1, r modsB h2, r modsB h3 ]
#guard live mutualSet h1 && live mutualSet h2 && live mutualSet h3
#guard power mutualSet doc eve == some .edit
#guard power mutualSet doc frank == some .edit
#guard power mutualSet doc gus == some .read
end

/-! ## revocation_may_arrive_before_its_target -/

section
def early := build
  [ d doc owners doc .admin, d owners carol owners .admin, d members owners members .admin,
    d bob members doc .edit, d owners bob owners .admin, aliceMember ]
  [ r carol aliceMember ]
def late := standard.add [] [r carol aliceMember]
#guard (memberIds (build [] [r carol aliceMember]) doc).isEmpty
#guard memberIds early doc == memberIds late doc
#guard (evaluate early).members doc == (evaluate late).members doc
#guard power early doc alice == none
end

/-! ## reissue_with_citation_heals -/

section
def eveMember := d alice eve members .edit
def healed := reissue aliceMember 1
def heal0 := standard.add [eveMember]
def heal1 := heal0.add [] [r carol aliceMember]
def heal2 := heal1.add [healed]
#guard power heal0 doc eve == some .edit
#guard power heal1 doc alice == none
#guard !live heal1 eveMember
#guard power heal1 doc eve == none
#guard healed != aliceMember
#guard live heal2 healed
#guard !live heal2 aliceMember
#guard power heal2 doc alice == some .edit
#guard live heal2 eveMember
#guard power heal2 doc eve == some .edit
end

/-! ## rotation_escapes_frozen_reach -/

section
def rotSupply := d bob members doc .edit
def rotMember := d members alice members .edit
def rot0 := build
  [ d doc owners doc .admin, d owners bob owners .admin, rotSupply,
    d members dan members .admin, rotMember ]
def rot1 := rot0.add [] [r dan rotMember]
-- `mods` is `Members'`
def aliceSuccessor := d bob alice mods .edit
def newSupply := d bob mods doc .edit
def rot2 := (rot1.add [d mods bob mods .admin, newSupply, aliceSuccessor]).add [] [r bob rotSupply]
def rot3 := rot2.add [] [r dan aliceSuccessor, r dan newSupply]
#guard power rot0 members dan == some .admin
#guard power rot0 doc alice == some .edit
#guard !live rot1 rotMember
#guard power rot1 doc alice == none
#guard power rot2 doc alice == some .edit
#guard power rot2 doc dan == none
#guard live rot3 aliceSuccessor
#guard live rot3 newSupply
#guard power rot3 doc alice == some .edit
#guard !live rot3 rotMember
end

/-! ## unknown_revocation_is_inert -/

section
def phantom := d dan eve frank .relay
#guard (evaluate (standard.add [] [r bob phantom])).members doc == (evaluate standard).members doc
#guard !live (standard.add [] [r bob phantom]) phantom
end

/-! ## gift_cert_attack_follows_liveness -/

section
def rung (i : Nat) : Node := 20 + i
def rungs : Nat := 4
def top := rung 0
def bottom := rung (rungs - 1)
def giftEveMember := d bob eve doc .edit
def giftSupply := d eve top doc .edit
def gift := d eve alice bottom .admin
def inner := d eve (rung 1) top .admin
def ladder : List Delegation :=
  (List.range rungs).flatMap fun i =>
    d (rung i) eve (rung i) .admin :: if i + 1 < rungs then [d eve (rung (i + 1)) (rung i) .admin] else []
def giftBase := (build
  [ d doc owners doc .admin, d owners bob owners .admin, d bob alice doc .read, giftEveMember,
    giftSupply ]).add ladder
def gifted := giftBase.add [gift]
-- `removal` stands for the revocation's digest when re-issuing past it.
def removal : Nat := 1
def afterRemoval := gifted.add [] [r bob giftEveMember]
#guard power giftBase doc bottom == some .edit
#guard power giftBase doc alice == some .read
#guard power gifted doc alice == some .edit
#guard power afterRemoval doc eve == none
#guard !live afterRemoval giftSupply
#guard power afterRemoval doc alice == some .read
#guard (List.range rungs).all fun i => !(memberIds afterRemoval doc).contains (rung i)
#guard live afterRemoval inner
#guard live afterRemoval gift
#guard power afterRemoval top alice == some .admin
-- a fresh key revives nothing, until it supplies the ladder again
def fresh1 := afterRemoval.add [d bob frank doc .edit]
def fresh2 := fresh1.add [d frank top doc .edit]
#guard !live fresh1 giftSupply
#guard power fresh1 doc alice == some .read
#guard power fresh2 doc eve == some .edit
#guard live fresh2 giftSupply
#guard power fresh2 doc alice == some .edit
-- the same key, re-added, revives the ladder and the gift with it
def readded := afterRemoval.add [reissue giftEveMember removal]
#guard live readded giftSupply
#guard power readded doc alice == some .edit
-- the victim severs the gift by revoking it as audience
def severed := readded.add [] [r alice gift]
#guard !live severed gift
#guard power severed doc alice == some .read
#guard power severed doc bottom == some .edit
-- an identical re-gift is the revoked certificate
#guard !live (severed.add [gift]) gift
#guard power (severed.add [gift]) doc alice == some .read
def regift := reissue gift 2
#guard power (severed.add [regift]) doc alice == some .edit
#guard power ((severed.add [regift]).add [] [r alice regift]) doc alice == some .read
end

/-! ## root_role_admins_cannot_duel -/

section
def duelRoot := d doc owners doc .edit
def aliceOwner := d owners alice owners .admin
def bobOwner := d owners bob owners .admin
def editDuel0 := build [duelRoot, aliceOwner, bobOwner]
def editDuel := editDuel0.add [] [r alice bobOwner, r bob aliceOwner]
#guard live editDuel aliceOwner && live editDuel bobOwner
#guard power editDuel doc alice == some .edit
#guard power editDuel doc bob == some .edit
end

/-! ## senior_removes_an_appointee_of_an_appointee -/

section
def apBob := d alice bob doc .admin
def apCarol := d bob carol doc .admin
def chain0 := build [d doc alice doc .admin, apBob, apCarol]
def chain1 := chain0.add [] [r carol apBob]
def chain2 := chain1.add [] [r alice apCarol]
def chainOut := chain2.add [] [r alice apBob]
-- `3` stands for the digest of Alice's revocation of Bob
def chainBack := chainOut.add [reissue apBob 3]
#guard power chain1 doc bob == some .admin
#guard power chain2 doc bob == some .admin
#guard power chain2 doc carol == none
#guard power chainOut doc bob == none
#guard power chainBack doc bob == some .admin
#guard power chainBack doc carol == none
end

/-! ## senior_role_removes_any_junior_role_member -/

section
-- Doc ← junior mods ← senior mods ← Alice. The junior role's founding key
-- grants Admin only to the senior role, so every route into the junior role
-- passes through it.
def hierBob := d alice bob seniorMods .admin
def hierDan := d alice dan seniorMods .admin
def hierCarol := d alice carol juniorMods .admin
def hierEve := d alice eve juniorMods .admin
def hierGus := d eve gus juniorMods .admin
def hierSupply := d juniorMods seniorMods juniorMods .admin
def hier0 := build
  [ d doc juniorMods doc .admin, hierSupply, d seniorMods alice seniorMods .admin,
    hierCarol, hierEve, hierGus, hierBob, hierDan ]
-- Peers in either tier cannot remove each other, and a junior can remove
-- neither a senior nor the senior role.
def hier1 := hier0.add []
  [ r bob hierDan, r dan hierBob, r carol hierEve, r eve hierCarol, r carol hierBob,
    r eve hierSupply ]
#guard [bob, dan, carol, eve, gus].all fun k => power hier1 doc k == some .admin
-- A senior removes a junior, whichever senior or junior appointed them.
def hier2 := hier1.add [] [r bob hierCarol, r bob hierGus]
#guard power hier2 doc carol == none
#guard power hier2 doc gus == none
#guard power hier2 doc eve == some .admin
#guard power hier2 juniorMods dan == some .admin
-- A senior appointed after every junior outranks them all the same.
def hierHal := d dan hal seniorMods .admin
def hierLate := hier2.add [hierHal] [r eve hierHal]
#guard power hierLate doc hal == some .admin
def hierLateOut := hierLate.add [] [r hal hierEve]
#guard power hierLateOut doc eve == none
-- A founding member of the junior role stands beside the senior role, not
-- below it: neither they nor their appointees answer to a senior.
def hierFrank := d juniorMods frank juniorMods .admin
def frankGus := d frank gus juniorMods .admin
def hier3 := hier0.add [hierFrank, frankGus] [r bob hierFrank, r bob hierGus, r bob frankGus]
#guard power hier3 doc frank == some .admin
#guard power hier3 doc gus == some .admin
end

/-! ## a_route_around_the_revoker_revives_the_appointment -/

section
def carolByBob := d bob carol doc .admin
def eveByBob := d bob eve doc .admin
def around0 := build
  [ d doc alice doc .admin, d doc dan doc .admin, d alice bob doc .admin, carolByBob,
    d dan carol doc .admin ]
def around1 := around0.add [] [r alice carolByBob]
-- Alice's revocation blocks the routes through her reach, and Doc, the
-- subject, is exempt. Dan's appointment of Bob gives Bob a route that avoids
-- her, so the appointment lives again.
def around2 := around1.add [d dan bob doc .admin]
def around3 := around2.add [eveByBob] [r alice eveByBob]
#guard !live around1 carolByBob
#guard power around1 doc carol == some .admin
#guard live around2 carolByBob
#guard live around3 eveByBob
#guard power around3 doc eve == some .admin
end

/-! ## devices_answer_to_the_recovery_key -/

section
-- Alice is an identity: Dan is her recovery key, and Eve and Frank her
-- devices, each an Admin member of Alice.
def laptop := d dan frank alice .admin
def phone := d dan eve alice .admin
def recovery := d alice dan alice .admin
def aliceInMembers := d members alice members .admin
def deviceBob := d members bob members .edit
def devices0 := build
  [ d doc members doc .edit, aliceInMembers, deviceBob, recovery, phone, laptop ]
def devicesA := devices0.add [] [r eve laptop]
def devicesB := devicesA.add [] [r eve recovery]
def devicesC := devicesB.add [] [r eve aliceInMembers]
def devicesD := devicesC.add [] [r eve deviceBob]
def tablet := d eve carol alice .admin
def devicesE := devicesD.add [tablet] [r frank tablet]
def devicesF := devicesE.add [] [r dan tablet]
def devicesG := devicesF.add [] [r dan phone]
#guard power devices0 members eve == some .admin
#guard live devicesA laptop
#guard live devicesB recovery
#guard live devicesC aliceInMembers
#guard power devicesC members frank == some .admin
#guard power devicesD doc bob == none
#guard power devicesE members carol == some .admin
#guard power devicesF members carol == none
#guard power devicesF members eve == some .admin
#guard power devicesG members eve == none
#guard power devicesG members frank == some .admin
end

/-! ## devices_of_one_identity_are_peers -/

section
-- Dave is an identity: its own key makes the phone and the laptop Admin
-- members of Dave, and Alice grants Dave Admin over Doc.
def daveGrant := d alice dave doc .admin
def phoneIn := d dave davePhone dave .admin
def laptopIn := d dave daveLaptop dave .admin
def dave0 := build [d doc alice doc .admin, daveGrant, phoneIn, laptopIn]
#guard power dave0 doc davePhone == some .admin
-- A device removes neither its sibling, nor the identity's grant, nor the
-- grant's issuer.
def dave1 := dave0.add []
  [ r davePhone laptopIn, r davePhone daveGrant, r davePhone (d doc alice doc .admin) ]
#guard [davePhone, daveLaptop, alice].all fun k => power dave1 doc k == some .admin
-- Nor can Doc's owner remove a device: only Dave's key, or the device itself.
def dave2 := dave1.add [] [r alice phoneIn]
#guard power dave2 doc davePhone == some .admin
def dave3 := dave2.add [] [r dave phoneIn]
#guard power dave3 doc davePhone == none
#guard power dave3 doc daveLaptop == some .admin
-- Alice can still withdraw her grant from the whole identity.
#guard [davePhone, daveLaptop].all fun k => power (dave0.add [] [r alice daveGrant]) doc k == none
end

/-! ## steward_rotation_leaves_former_officers_nothing -/

section
def officersEdge := d steward officers steward .edit
def steward0 := build
  [ d doc steward doc .edit, d otherDoc steward otherDoc .edit, officersEdge,
    d officers alice officers .admin, d officers bob officers .admin, d alice carol doc .admin ]
def successors := d steward officersB steward .edit
def bobAgain := d officersB bob officersB .admin
def steward1 := (steward0.add [] [r steward officersEdge]).add [successors, bobAgain]
def steward2 := (steward1.add [] [r alice successors, r alice bobAgain]).add
  [d alice carol otherDoc .edit]
#guard power steward0 doc alice == some .edit
#guard power steward0 otherDoc bob == some .edit
#guard power steward0 doc carol == some .edit
#guard power steward0 steward alice == some .edit
#guard power steward1 doc alice == none
#guard power steward1 doc carol == none
#guard power steward1 otherDoc bob == some .edit
#guard power steward2 otherDoc bob == some .edit
#guard power steward2 otherDoc carol == none
end

/-! ## role_admin_cannot_revoke_the_supply_into_the_role -/

section
def roleSupply := d bob members doc .edit
def roleGraph := build
  [ d doc owners doc .admin, d owners bob owners .admin, roleSupply,
    d members carol members .admin ]
  [ r carol roleSupply ]
#guard live roleGraph roleSupply
#guard power roleGraph doc members == some .edit
#guard power roleGraph doc carol == some .edit
end

/-! ## revocations_of_one_delegation_cover_jointly -/

section
def jointH := d eve frank doc .admin
def joint := build
  [ d doc owners doc .admin, d owners mods doc .edit, d mods dan mods .admin,
    d dan eve mods .admin, d owners members doc .edit, d members carol members .admin,
    d carol eve members .admin, jointH ]
#guard [dan, carol].all fun k =>
  live (joint.add [] [r k jointH]) jointH && power (joint.add [] [r k jointH]) doc frank == some .edit
def jointBoth := joint.add [] [r dan jointH, r carol jointH]
#guard !live jointBoth jointH
#guard power jointBoth doc frank == none
#guard power jointBoth doc eve == some .edit
end

/-! ## pinned_delegation_answers_to_the_role -/

section
def pinned := d alice pin members .edit
def pinBase := build
  [ d doc owners doc .admin, d owners bob owners .admin, d owners carol owners .admin,
    d members owners members .admin, d bob members doc .edit, aliceMember,
    d bob alice doc .edit, d pin alice pin .admin, pinned, d alice eve pin .edit ]
#guard power pinBase doc eve == some .edit
#guard power (pinBase.add [] [r carol aliceMember]) doc alice == some .edit
#guard power (pinBase.add [] [r carol aliceMember]) doc eve == none
#guard power (pinBase.add [] [r bob pinned]) doc eve == none
end

/-! ## caretaker_admin_severs_downstream_but_not_the_supply -/

section
def careSupply := d bob caretaker members .edit
def carolRoster := d caretaker carol caretaker .edit
def care := build
  [ d doc owners doc .admin, d owners bob owners .admin, d members owners members .admin,
    d bob members doc .edit, careSupply, d caretaker dan caretaker .admin, carolRoster ]
def care1 := care.add [] [r dan careSupply]
def care2 := care1.add [] [r dan carolRoster]
#guard power care doc carol == some .edit
#guard power care doc dan == some .edit
#guard power care members dan == some .edit
#guard live care1 careSupply
#guard power care2 doc carol == none
end

/-! ## Duplicates (the evaluation parts of the storage scenarios)

`insert_is_idempotent_and_reports_duplicates`,
`retain_distinguishes_certificates_not_authority`,
`signed_certificates_agree_with_fixtures` and
`second_signature_is_the_same_certificate` each insert a certificate the set
already holds: the same delegation again, a second revocation that differs
only in `retain`, or a second signature. In the model each is a duplicate
list entry, and none may change an answer. -/

section
def revoked := standard.add [] [r carol aliceMember]
#guard (evaluate (standard.add [aliceMember])).members doc == (evaluate standard).members doc
#guard power (standard.add [aliceMember]) doc alice == power standard doc alice
#guard (evaluate (revoked.add [aliceMember])).members doc == (evaluate revoked).members doc
#guard power (revoked.add [aliceMember]) doc alice == none
#guard (evaluate (revoked.add [] [r carol aliceMember])).members doc ==
  (evaluate revoked).members doc
#guard power (revoked.add [] [r carol aliceMember]) doc alice == none
#guard power (build [d doc alice doc .admin, d doc alice doc .admin]) doc alice == some .admin
end

/-! ## closure_holds_what_a_document_needs (the evaluation part) -/

section
def closureGraph := standard.add [d otherDoc dan otherDoc .admin] [r carol aliceMember]
#guard (reaches closureGraph).get doc alice == some .edit
#guard power closureGraph doc alice == none
end

/-! ## delegations_to_lists_dead_delegations_too (the evaluation part) -/

section
def bobReader := d bob alice members .read
def listing := standard.add [bobReader] [r carol aliceMember]
#guard !live listing aliceMember
#guard live listing bobReader
end

/-! ## The patterns: forwarder, ranked group, identity

Each check builds its own set: `revokedBy ds rs` is `ds` with every
`(revoker, target)` revocation in `rs`, and `allRevokedBy ds k` is `ds` with
`k`'s revocation of each of them. `standingOf` evaluates once per set. -/

def revokedBy (ds : List Delegation) (rs : List (Node × Delegation)) : CertSet :=
  build ds (rs.map fun (k, h) => r k h)
def allRevokedBy (ds : List Delegation) (k : Node) : CertSet :=
  revokedBy ds (ds.map (k, ·))
def standingOf (S : CertSet) (x : Node) (subjects : List Node) : List (Option Power) :=
  let e := evaluate S
  subjects.map fun s => e.power s x

/-! ## forwarder_passes_later_grants_to_every_member -/

section
def fwdGrant := d carol team doc .admin
def fwdDan := d bob dan team .admin
def fwd0 := [d doc carol doc .admin, d team alice team .admin, d team bob team .admin, fwdGrant,
  fwdDan]
def fwd1 := fwd0 ++ [d otherDoc carol otherDoc .admin, d carol team otherDoc .edit]
def fwdSubjects := [doc, otherDoc, team]
#guard [alice, bob, dan].all fun k =>
  standingOf (build fwd0) k [doc, otherDoc] == [some .admin, none]
#guard [alice, bob, dan].all fun k => power (build fwd1) otherDoc k == some .edit
#guard [bob, dan].all fun k =>
  standingOf (allRevokedBy fwd1 alice) k fwdSubjects == standingOf (build fwd1) k fwdSubjects
#guard [alice, bob].all fun k =>
  standingOf (allRevokedBy fwd1 dan) k fwdSubjects == standingOf (build fwd1) k fwdSubjects
#guard power (revokedBy fwd1 [(bob, fwdDan)]) team dan == none
#guard [alice, bob, dan].all fun k =>
  standingOf (revokedBy fwd1 [(carol, fwdGrant)]) k [doc, otherDoc] == [none, some .edit]
end

/-! ## ranked_group_seniors_remove_juniors -/

section
def rgBob := d alice bob seniorMods .admin
def rgCarol := d bob carol seniorMods .admin
def rgDan := d alice dan juniorMods .admin
def rgEve := d carol eve juniorMods .admin
def rgShare := d bob frank doc .edit
def rg := [d team seniorMods team .admin, d team juniorMods team .admin,
  d seniorMods alice seniorMods .admin, d juniorMods seniorMods juniorMods .admin, rgBob, rgDan,
  rgCarol, rgEve, d doc team doc .admin, rgShare]
def rgSubjects := [doc, team, seniorMods, juniorMods]
#guard [alice, bob, carol, dan, eve].all fun k =>
  standingOf (build rg) k [doc, juniorMods] == [some .admin, some .admin]
#guard [dan, eve].all fun k => power (build rg) seniorMods k == none
#guard power (revokedBy rg [(carol, rgEve)]) doc eve == none
#guard [alice, bob, carol].all fun k => power (revokedBy rg [(k, rgDan)]) juniorMods dan == none
#guard [(bob, rgBob), (carol, rgCarol), (dan, rgDan), (eve, rgEve)].all fun (x, h) =>
  standingOf (revokedBy rg [(alice, h)]) x rgSubjects == [none, none, none, none]
#guard [(dan, [alice, bob, carol, eve]), (eve, [alice, bob, carol, dan])].all fun (j, others) =>
  let after := allRevokedBy rg j
  others.all fun x => standingOf after x rgSubjects == standingOf (build rg) x rgSubjects
#guard !live (revokedBy rg [(dan, rgShare)]) rgShare
end

/-! ## ranked_group_parents_are_peers_in_a_shared_tier -/

section
def dagDan := d alice dan juniorMods .admin
def dagEve := d bob eve juniorMods .admin
def dag := [d team seniorMods team .admin, d team seniorModsB team .admin,
  d team juniorMods team .admin, d seniorMods alice seniorMods .admin,
  d seniorModsB bob seniorModsB .admin, d juniorMods seniorMods juniorMods .admin,
  d juniorMods seniorModsB juniorMods .admin, dagDan, dagEve, d doc team doc .admin]
#guard [alice, bob, dan, eve].all fun k => power (build dag) doc k == some .admin
#guard power (revokedBy dag [(alice, dagDan)]) doc dan == none
#guard power (revokedBy dag [(bob, dagEve)]) doc eve == none
#guard power (revokedBy dag [(alice, dagEve)]) doc eve == some .admin
#guard power (revokedBy dag [(bob, dagDan)]) doc dan == some .admin
end

/-! ## admin_membership_in_a_senior_tier_lets_juniors_duel -/

section
def cyDan := d alice dan juniorMods .admin
def cyEve := d carol eve juniorMods .admin
def cyRest := [d seniorMods alice seniorMods .admin, d alice bob seniorMods .admin, cyDan,
  d bob carol seniorMods .admin, cyEve, d doc seniorMods doc .admin,
  d seniorMods juniorMods seniorMods .admin]
def cySubjects := [doc, seniorMods, juniorMods]
def cyAlice := [d juniorMods alice juniorMods .admin, d alice seniorMods juniorMods .admin] ++ cyRest
#guard [dan, eve].all fun k =>
  standingOf (build cyAlice) k [doc, seniorMods] == [some .admin, some .admin]
#guard [dan, eve].all fun j =>
  let after := allRevokedBy cyAlice j
  [bob, carol].all fun x => standingOf after x cySubjects == standingOf (build cyAlice) x cySubjects
#guard power (revokedBy cyAlice [(carol, cyDan)]) juniorMods dan == some .admin
#guard power (revokedBy cyAlice [(dan, cyEve)]) doc eve == none
def cySeniors := d juniorMods seniorMods juniorMods .admin :: cyRest
#guard power (revokedBy cySeniors [(carol, cyDan)]) juniorMods dan == none
#guard power (revokedBy cySeniors [(dan, cyEve)]) doc eve == none
#guard power (revokedBy cySeniors [(eve, cyDan)]) doc dan == none
end

/-! ## a_new_tier_hookup_answers_to_its_signer -/

section
def hkBob := d alice bob seniorMods .admin
def hkDan := d alice dan juniorMods .admin
def hkFrank := d dan frank subMods .admin
def hkGus := d eve gus subMods .admin
def hkGroup := [d team seniorMods team .admin, d team juniorMods team .admin,
  d seniorMods alice seniorMods .admin, d juniorMods seniorMods juniorMods .admin, hkBob, hkDan,
  d alice eve juniorMods .admin, d doc team doc .admin, d otherDoc team otherDoc .admin,
  d subMods juniorMods subMods .admin, hkFrank, hkGus]
def hkSubjects := [doc, otherDoc, team, subMods]
#guard standingOf (build hkGroup) frank [subMods, doc] == [some .admin, none]
def byAlice := d alice subMods team .admin
def hkA := hkGroup ++ [byAlice]
#guard [frank, gus].all fun k =>
  standingOf (build hkA) k (hkSubjects ++ [juniorMods, seniorMods]) ==
    [some .admin, some .admin, some .admin, some .admin, none, none]
#guard [(frank, gus), (gus, frank)].all fun (k, o) =>
  standingOf (allRevokedBy hkA k) o hkSubjects == standingOf (build hkA) o hkSubjects
#guard power (revokedBy hkA [(eve, hkFrank)]) doc frank == none
#guard power (revokedBy hkA [(eve, byAlice)]) doc gus == some .admin
#guard power (revokedBy hkA [(bob, byAlice)]) doc gus == none
#guard power (revokedBy hkA [(alice, hkDan)]) doc gus == some .admin
#guard power (build (hkA ++ [d doc3 carol doc3 .admin, d carol team doc3 .admin])) doc3 frank ==
  some .admin
def byBob := d bob subMods team .admin
#guard power (revokedBy (hkGroup ++ [byBob]) [(eve, byBob)]) doc gus == some .admin
#guard power (revokedBy (hkGroup ++ [byBob]) [(alice, hkBob)]) doc gus == none
def byDan := d dan subMods team .admin
#guard power (revokedBy (hkGroup ++ [byDan]) [(eve, byDan)]) doc gus == none
#guard power (revokedBy (hkGroup ++ [byDan]) [(alice, hkDan)]) doc gus == none
def hkBoth := hkGroup ++ [byBob, byDan]
#guard [hkBob, hkDan].all fun h => power (revokedBy hkBoth [(alice, h)]) doc gus == some .admin
#guard power (revokedBy hkBoth [(alice, hkBob), (alice, hkDan)]) doc gus == none
end

/-! ## a_tier_nests_below_admin_without_a_forwarder -/

section
def nsGus := d eve gus subMods .admin
def nsGroup := [d team seniorMods team .admin, d team juniorMods team .admin,
  d seniorMods alice seniorMods .admin, d juniorMods seniorMods juniorMods .admin,
  d alice dan juniorMods .admin, d alice eve juniorMods .admin, d doc team doc .admin,
  d subMods juniorMods subMods .admin, d dan frank subMods .admin, nsGus]
def nsSubjects := [doc, team, juniorMods, subMods]
def nsEdit := nsGroup ++ [d dan subMods juniorMods .edit]
#guard standingOf (build nsEdit) frank [doc, juniorMods] == [some .edit, some .edit]
#guard standingOf (allRevokedBy nsEdit frank) gus nsSubjects ==
  standingOf (build nsEdit) gus nsSubjects
def nsAdmin := nsGroup ++ [d dan subMods juniorMods .admin]
#guard standingOf (build nsAdmin) frank [doc, juniorMods] == [some .admin, some .admin]
#guard power (revokedBy nsAdmin [(frank, nsGus)]) doc gus == none
end

/-! ## identity_devices_answer_to_the_recovery_key -/

section
def idPhone := d recoveryKey davePhone devices .admin
def idLaptop := d recoveryKey daveLaptop devices .admin
def idGrant := d alice dave doc .admin
def ident := [d doc alice doc .admin, d dave keys dave .admin, d dave devices dave .admin,
  d keys recoveryKey keys .admin, d devices keys devices .admin, idPhone, idLaptop, idGrant]
def idSubjects := [doc, dave, keys, devices]
#guard [davePhone, daveLaptop, recoveryKey].all fun k => power (build ident) doc k == some .admin
#guard [davePhone, daveLaptop].all fun k => power (build ident) keys k == none
#guard [(davePhone, [daveLaptop, recoveryKey, alice]), (daveLaptop, [davePhone, recoveryKey, alice])].all
  fun (dv, others) =>
    let after := allRevokedBy ident dv
    others.all fun x => standingOf after x idSubjects == standingOf (build ident) x idSubjects
#guard standingOf (revokedBy ident [(recoveryKey, idPhone)]) davePhone [doc] == [none]
#guard power (revokedBy ident [(recoveryKey, idPhone)]) doc daveLaptop == some .admin
#guard [davePhone, daveLaptop, recoveryKey].all fun k =>
  power (revokedBy ident [(alice, idGrant)]) doc k == none
end

end Keyline.Scenarios
