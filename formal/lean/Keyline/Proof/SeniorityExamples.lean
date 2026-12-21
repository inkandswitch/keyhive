import Keyline.Proof.RouteCheck
import Keyline.Proof.Rotation
import Keyline.Scenarios

/-!
# Seniority on the README's examples

Both seniority theorems have a decidable hypothesis: `aboveCheck` decides
the coarse `Above` (`above_of_check`), and `offRouteCheck` decides the route
form `OffRoute` exactly (`offRoute_iff_check`). These checks show they are the
right hypotheses: they hold of the revocations the README calls inert, and
fail of the one it calls effective. Each `true` below is a witness that the
theorem applies.
-/

namespace Keyline.Scenarios

/-- The revocation changes nothing the model computes. -/
def inert (S : CertSet) (h : Delegation) (k : Node) : Bool :=
  let before := evaluate S
  let after := evaluate (Keyline.revoked S h k)
  after.live == before.live && after.levels.entries == before.levels.entries

section
-- `role_admin_cannot_revoke_the_supply_into_the_role`: Carol administers
-- Members, and the supply into Members is above her.
def supply := d bob members doc .edit
def roleAdmin := build
  [ d doc owners doc .admin, d owners bob owners .admin, supply, d members carol members .admin ]
#guard aboveCheck roleAdmin supply carol
#guard offRouteCheck roleAdmin supply carol
#guard inert roleAdmin supply carol

-- `rotation_escapes_frozen_reach`: once Bob has revoked the old supply, the
-- successor role and its supply are above Dan, the ex-admin.
#guard aboveCheck rot2 aliceSuccessor dan
#guard aboveCheck rot2 newSupply dan
#guard offRouteCheck rot2 aliceSuccessor dan
#guard offRouteCheck rot2 newSupply dan
#guard inert rot2 aliceSuccessor dan
#guard inert rot2 newSupply dan
-- Before the old supply is revoked, Members still stands over Doc through it,
-- so the coarse `Above` fails for the new supply. Members lies on no route to
-- Bob, though, so the route form holds, and Dan's revocation is inert.
def rotPending := rot1.add [d mods bob mods .admin, newSupply, aliceSuccessor]
#guard !aboveCheck rotPending newSupply dan
#guard offRouteCheck rotPending newSupply dan
#guard offRouteCheck rotPending aliceSuccessor dan
#guard inert rotPending newSupply dan
-- Dan's every Admin route runs through Members (`cut_of_check`), and Members
-- held only Edit over Doc, so Doc is outside his reach
-- (`below_admin_stays_out_of_reach`).
#guard cutCheck rot2 dan members
#guard !adminReach (reaches rot2) dan doc
-- Had Members held Admin over Doc, Doc would be in Dan's reach for good
-- (`admin_subject_is_in_reach`), and the successor's Edit supply into Doc
-- would be his to revoke.
def rotAdmin := build
  [ d doc owners doc .admin, d owners bob owners .admin, d bob members doc .admin,
    d members dan members .admin, rotMember, d mods bob mods .admin, newSupply,
    aliceSuccessor ]
  [ r dan rotMember, r bob (d bob members doc .admin) ]
#guard cutCheck rotAdmin dan members
#guard adminReach (reaches rotAdmin) dan doc
#guard !offRouteCheck rotAdmin newSupply dan
#guard !inert rotAdmin newSupply dan
-- A successor supplied at Admin escapes even so: Doc is the supply's own
-- subject, exempt from Dan, and the rest of its route runs clear of him. What
-- stays his to revoke is every delegation about Doc below Admin.
def adminSupply := d bob mods doc .admin
def aliceShares := d alice frank doc .read
def rotAdminSupply := build
  [ d doc owners doc .admin, d owners bob owners .admin, d bob members doc .admin,
    d members dan members .admin, rotMember, d mods bob mods .admin, adminSupply,
    aliceSuccessor, aliceShares ]
  [ r dan rotMember, r bob (d bob members doc .admin) ]
#guard offRouteCheck rotAdminSupply adminSupply dan
#guard inert rotAdminSupply adminSupply dan
#guard inert rotAdminSupply aliceSuccessor dan
#guard !inert rotAdminSupply aliceShares dan

-- `senior_role_admin_revokes_inside_junior_role`: Bob reaches inside Members
-- through Owners, so Alice's Edit membership is below him, and his revocation
-- takes effect.
def seniorJunior := d dan alice members .edit
def senior := build
  [ d doc owners doc .admin, d owners bob owners .admin, d members dan members .admin,
    d dan owners members .admin, d bob members doc .edit, seniorJunior ]
#guard !aboveCheck senior seniorJunior bob
#guard !offRouteCheck senior seniorJunior bob
#guard !inert senior seniorJunior bob
-- Were it Admin, Members would be exempt, and the route from Members to Dan
-- would run clear of Bob: Dan founded Members, and Owners stands beside him.
def adminJunior := d dan alice members .admin
def seniorOverAdmin := build
  [ d doc owners doc .admin, d owners bob owners .admin, d members dan members .admin,
    d dan owners members .admin, d bob members doc .edit, adminJunior ]
#guard !aboveCheck seniorOverAdmin adminJunior bob
#guard offRouteCheck seniorOverAdmin adminJunior bob
#guard inert seniorOverAdmin adminJunior bob

-- `senior_role_removes_any_junior_role_member`: peers in the senior role run
-- clear of each other, and a senior's reach holds the senior role, which
-- every route into the junior role passes.
#guard offRouteCheck hier0 hierDan bob
#guard offRouteCheck hier0 hierBob dan
#guard offRouteCheck hier0 hierEve carol
#guard offRouteCheck hier0 hierBob carol
#guard !offRouteCheck hier0 hierCarol bob
#guard !offRouteCheck hier0 hierGus bob
#guard !inert hier0 hierCarol bob
-- A founding member of the junior role is no senior's to remove.
#guard offRouteCheck (hier0.add [hierFrank, frankGus]) hierFrank bob
#guard offRouteCheck (hier0.add [hierFrank, frankGus]) frankGus bob

-- `devices_answer_to_the_recovery_key`: a device's reach holds the identity,
-- the exempt subject of every enrolment, and nothing on the route to the
-- recovery key.
#guard offRouteCheck devices0 laptop eve
#guard offRouteCheck devices0 recovery eve
#guard offRouteCheck devices0 aliceInMembers eve
#guard !offRouteCheck devices0 phone dan
end

end Keyline.Scenarios
