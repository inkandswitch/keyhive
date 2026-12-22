import Lake
open Lake DSL

-- The Aeneas library pins its own Lean and Mathlib, so this package is apart
-- from `formal/lean` and imports the Keyline model from there.
require aeneas from git
  "https://github.com/AeneasVerif/aeneas" @ "6aaefc2be07fd1dc53a4074c383c29b33ff369fb" / "backends/lean"
require keyline from "../lean"

package «keyline_refinement» where
  leanOptions := #[⟨`autoImplicit, false⟩]

-- The Lean that Aeneas generates from `rust/`.
lean_lib «Kernel» where
  roots := #[`Kernel.KeylineKernel]

@[default_target] lean_lib «Refinement» {}
