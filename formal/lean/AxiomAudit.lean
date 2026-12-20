import Keyline
import Lean

/-!
# Axiom audit

Fails unless every theorem in this package depends only on Lean's three
standard axioms. A theorem belongs to the package when its module is not
Lean's own (`Init`, `Std`, `Lean`, `Lake`), so a new library is audited as
soon as this file imports it. `lake build --wfail` already rejects `sorry`, but not the other ways
a proof can trust more than the kernel: `native_decide` and `bv_decide`
(which add `Lean.ofReduceBool` and trust compiled code) or a stray `axiom`.

```sh
lake env lean AxiomAudit.lean
```
-/

open Lean Elab Command

run_cmd do
  let env ← getEnv
  let standard := #[``propext, ``Classical.choice, ``Quot.sound]
  let lean := [`Init, `Std, `Lean, `Lake]
  let ours (decl : Name) : Bool :=
    match env.getModuleIdxFor? decl with
    | some idx => !lean.contains (env.header.moduleNames[idx.toNat]!).getRoot
    | none => false
  let isTheorem : ConstantInfo → Bool
    | .thmInfo _ => true
    | _ => false
  let theorems := env.constants.fold (init := #[]) fun acc decl info =>
    if ours decl && !decl.isInternal && isTheorem info then acc.push decl
    else acc
  let mut offenders : Array MessageData := #[]
  for decl in theorems do
    let axioms ← liftCoreM <| collectAxioms decl
    let extra := axioms.filter fun a => !standard.contains a
    unless extra.isEmpty do
      offenders := offenders.push m!"{decl}: {extra.toList}"
  unless offenders.isEmpty do
    throwError m!"{offenders.size} theorem(s) use non-standard axioms:\n" ++
      MessageData.joinSep offenders.toList "\n"
  logInfo m!"axiom audit: {theorems.size} theorems, standard axioms only"
