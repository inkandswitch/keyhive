import Lean
import Refinement

/-!
# Axiom audit

Fails unless every theorem of this package, and of the model it imports, depends
only on Lean's three standard axioms. `lake build --wfail` rejects `sorry` but not
an `axiom`, and Aeneas writes one for each Rust function whose body it cannot
translate. A proof that used it would say nothing about that function.

```sh
lake env lean AxiomAudit.lean
```
-/

open Lean Elab Command

run_cmd do
  let env ← getEnv
  let standard := #[``propext, ``Classical.choice, ``Quot.sound]
  let packages := [`Kernel, `Keyline, `Refinement]
  let ours (decl : Name) : Bool :=
    match env.getModuleIdxFor? decl with
    | some idx => packages.contains (env.header.moduleNames[idx.toNat]!).getRoot
    | none => false
  let theorems := env.constants.fold (init := #[]) fun acc decl info =>
    if ours decl && !decl.isInternal && info matches .thmInfo _ then acc.push decl else acc
  -- The end-to-end theorem must be among them, so an empty audit cannot pass.
  unless theorems.contains ``keyline_kernel.query.spec do
    throwError "the audit did not reach `query.spec`"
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
