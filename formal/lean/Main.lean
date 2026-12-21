import Keyline.Value

/-!
# `keyline-oracle`

The value form as a process, so the Rust conformance generator can check the
crate's oracles against the model. It reads certificate sets on stdin and
answers each one on stdout, so one process serves a whole test run.

A set, one statement per line:

```
nodes <n>                          the universe is 0 … n - 1
d <issuer> <audience> <subject> <tag> <citation>|-
r <issuer> <i>                     revokes the i-th `d` line (from 0)
r <issuer> -                       revokes a delegation the set lacks (inert)
end
```

`tag` is the wire letter (`L`, `R`, `E`, `A`); `-` is a first issuance, and a
number names the revocation re-issued past. The
answer, then `end`:

```
live <i>                           the i-th `d` line is live
cap <i> <tag>                      its cap
level <s> <x> <tag>                every entry of the live levels
reach <s> <x> <tag>                every entry of the positive graph
```
-/

open Keyline

structure Pending where
  size : Nat := 0
  delegations : Array Delegation := #[]
  revocations : Array Revocation := #[]

def nat (s : String) : Except String Nat :=
  s.toNat?.elim (.error s!"not a number: {s}") .ok

def tag (s : String) : Except String Power :=
  match s.toList with
  | [c] => (Power.ofTag? c).elim (.error s!"not a power tag: {s}") .ok
  | _ => .error s!"not a power tag: {s}"

def citation : String → Except String (Option Nat)
  | "-" => .ok none
  | s => some <$> nat s

def Pending.line (p : Pending) (line : String) : Except String Pending :=
  match (line.splitOn " ").filter (· ≠ "") with
  | ["nodes", n] => return { p with size := ← nat n }
  | ["d", i, a, s, t, c] => do
    let d : Delegation :=
      { issuer := ← nat i, audience := ← nat a, subject := ← nat s, power := ← tag t,
        citation := ← citation c }
    return { p with delegations := p.delegations.push d }
  -- A revocation of a delegation the set lacks covers nothing and its issuer
  -- is already in the universe, so it changes no answer and is dropped.
  | ["r", i, "-"] => do let _ ← nat i; return p
  | ["r", i, k] => do
    let k ← nat k
    let some d := p.delegations[k]? | throw s!"no delegation {k}"
    return { p with revocations := p.revocations.push { issuer := ← nat i, revoke := d } }
  | _ => .error s!"unrecognized line: {line}"

def Pending.certSet (p : Pending) : CertSet :=
  { size := p.size
    delegations := p.delegations.toList
    revocations := p.revocations.toList }

def answer (p : Pending) : List String :=
  let e := evaluate p.certSet
  let live := p.delegations.toList.zipIdx.flatMap fun (d, i) =>
    if e.isLive d then
      [s!"live {i}"] ++ ((e.conveyed d).map fun c => s!"cap {i} {c.tag}").toList
    else []
  let levels := e.levels.entries.map fun (s, x, l) => s!"level {s} {x} {l.tag}"
  let reach := (reaches p.certSet).entries.map fun (s, x, l) => s!"reach {s} {x} {l.tag}"
  live ++ levels ++ reach ++ ["end"]

partial def loop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) (p : Pending) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  match line.trimAscii.toString with
  | "" => loop stdin stdout p
  | "end" =>
    for l in answer p do stdout.putStrLn l
    stdout.flush
    loop stdin stdout {}
  | l =>
    match p.line l with
    | .ok p => loop stdin stdout p
    | .error e => throw (IO.userError e)

def main : IO Unit := do
  loop (← IO.getStdin) (← IO.getStdout) {}
