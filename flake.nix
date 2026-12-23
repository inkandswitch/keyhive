{
  description = "keyhive";

  inputs = {
    # Translates Rust to Lean for `formal/aeneas`. The Lean library that the
    # proofs import must come from the same commit, so `ci-aeneas` compares this
    # one with `formal/aeneas/lake-manifest.json`. Pinned by commit so that
    # `nix flake update` leaves it alone. The two emptied inputs serve Aeneas's
    # F* and HOL4 backends only.
    aeneas = {
      url = "github:AeneasVerif/aeneas/6aaefc2be07fd1dc53a4074c383c29b33ff369fb";
      inputs.fstar.follows = "";
      inputs.nixpkgs-hol4.follows = "";
    };

    command-utils = {
      url = "git+https://tangled.sh/@expede.wtf/nix-command-utils";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    flake-utils.url = "github:numtide/flake-utils";
    nixos-unstable.url = "nixpkgs/nixos-unstable-small";
    nixpkgs.url = "nixpkgs/nixos-26.11";

    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    wasm-bodge-src = {
      url = "github:alexjg/wasm-bodge/v0.5.0";
      flake = false;
    };
  };

  outputs = {
    self,
    aeneas,
    command-utils,
    flake-utils,
    nixos-unstable,
    nixpkgs,
    rust-overlay,
    wasm-bodge-src
  } @ inputs:
    flake-utils.lib.eachDefaultSystem (
      system: let
        overlays = [
          (import rust-overlay)
        ];

        pkgs = import nixpkgs {
          inherit system overlays;
          config.allowUnfree = true;
        };

        unstable = import nixos-unstable {
          inherit system overlays;
          config.allowUnfree = true;
        };

        # Lean 4 for the Keyline model in `formal/lean/`. From unstable for a
        # recent compiler; `formal/lean/lean-toolchain` pins the same version
        # so elan users get an identical toolchain.
        lean4 = unstable.lean4;

        # Single sources of truth for versions that must agree across files.
        # Each is read from the manifest that owns it so the flake cannot drift.
        workspaceManifest = builtins.fromTOML (builtins.readFile ./Cargo.toml);
        wasmPackageJson = builtins.fromJSON (builtins.readFile ./keyhive_wasm/package.json);

        # Toolchain: rust-toolchain.toml (also read by rustup on non-nix runners).
        rustVersion = (builtins.fromTOML (builtins.readFile ./rust-toolchain.toml)).toolchain.channel;

        # Minimum supported Rust version: `workspace.package.rust-version`.
        msrv = workspaceManifest.workspace.package.rust-version;

        # wasm-bindgen (the Rust<->JS binding crate, currently 0.2.x; not to be
        # confused with wasm-bodge, the npm packager, at 0.5.x). The root
        # manifest pins it exactly (`=0.2.x`); strip the operator so the same
        # version drives the wasm-bindgen-cli build below.
        wasm-bindgen-version =
          pkgs.lib.removePrefix "=" workspaceManifest.workspace.dependencies.wasm-bindgen;

        # @playwright/test must match nixpkgs' playwright-driver or the
        # browsers in PLAYWRIGHT_BROWSERS_PATH will not be found.
        playwrightVersion = wasmPackageJson.devDependencies."@playwright/test";

        msrv-toolchain = pkgs.rust-bin.stable.${msrv}.minimal.override {
          targets = [ "wasm32-unknown-unknown" ];
        };

        rust-toolchain = pkgs.rust-bin.stable.${rustVersion}.default.override {
          extensions = [
            "cargo"
            "clippy"
            "llvm-tools-preview"
            "rust-src"
            "rust-std"
          ];

          targets = [
            "aarch64-apple-darwin"
            "x86_64-apple-darwin"

            "x86_64-unknown-linux-musl"
            "aarch64-unknown-linux-musl"

            "wasm32-unknown-unknown"
          ];
        };

        # Nightly rustfmt for unstable formatting options (imports_granularity, etc.)
        # We need a combined nightly toolchain (rustc + rustfmt) because rustfmt
        # links against librustc_driver, which lives in the rustc component.
        # On macOS, symlinks break @rpath resolution, so we wrap the binary
        # with DYLD_LIBRARY_PATH pointing to the combined toolchain's lib/.
        nightly-rustfmt-unwrapped = pkgs.rust-bin.nightly.latest.minimal.override {
          extensions = [ "rustfmt" ];
        };

        nightly-rustfmt = pkgs.writeShellScriptBin "rustfmt" ''
          export DYLD_LIBRARY_PATH="${nightly-rustfmt-unwrapped}/lib''${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
          export LD_LIBRARY_PATH="${nightly-rustfmt-unwrapped}/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
          exec "${nightly-rustfmt-unwrapped}/bin/rustfmt" "$@"
        '';

        # wasm-bodge: universal npm package builder for wasm-bindgen crates
        # Not yet in nixpkgs; edition 2024 requires our rust-overlay toolchain
        wasm-bodge-rustPlatform = pkgs.makeRustPlatform {
          cargo = rust-toolchain;
          rustc = rust-toolchain;
        };

        wasm-bodge = wasm-bodge-rustPlatform.buildRustPackage {
          pname = "wasm-bodge";
          version = "0.5.0";
          src = wasm-bodge-src;
          cargoHash = "sha256-lNgGxyLcO7yEATlMfjjVXBgmjtXI4l+lFk/yagP7lh0=";
          nativeBuildInputs = [ unstable.cargo-auditable ];
          doCheck = false; # tests require npm/puppeteer infrastructure
        };

        # wasm-bindgen-cli MUST match the workspace's `wasm-bindgen` crate
        # exactly (the test runner refuses mismatched schema versions), so
        # build it at the pinned version instead of taking whatever nixpkgs
        # ships. The version comes from Cargo.toml; when bumping it, update
        # the two hashes below (a stale hash fails loudly at build time).

        wasm-bindgen-cli = pkgs.buildWasmBindgenCli rec {
          src = pkgs.fetchCrate {
            pname = "wasm-bindgen-cli";
            version = wasm-bindgen-version;
            hash = "sha256-a7lcXJnnZkYReja+iUO7NqqrWyv3toxnUgQb8s4IS5s=";
          };

          cargoDeps = pkgs.rustPlatform.fetchCargoVendor {
            inherit src;
            inherit (src) pname version;
            hash = "sha256-R1Tas33Ursy8kqsxguAkG0ZhNed2n5uFTAhw1l2qlLY=";
          };
        };

        # Tested npm tarball: `nix build .#keyhive-js`. The same derivation
        # runs on PRs (ci.yml) and at release (release-js.yml).
        keyhive-js = pkgs.callPackage ./nix/js-package.nix {
          inherit wasm-bindgen-cli wasm-bodge;
          rustPlatform = wasm-bodge-rustPlatform;
          cargoLock = {
            lockFile = ./Cargo.lock;
            outputHashes = {
              "wasm-tracing-2.1.0" = "sha256-SrP7HdfzrA/FAgeKZzC/ltihvR6I3ETz+wg8kuPQGrg=";
            };
          };
        };

        format-pkgs = with pkgs; [
          alejandra
          nixpkgs-fmt
          taplo
        ];

        cargo-installs = with pkgs; [
          cargo-audit
          cargo-component
          cargo-deny
          cargo-expand
          cargo-flamegraph
          cargo-hack
          cargo-mutants
          cargo-nextest
          cargo-outdated
          cargo-release
          cargo-semver-checks
          cargo-sort
          cargo-udeps
          cargo-watch
          twiggy
          typos
          wasm-bindgen-cli
          wasm-tools
        ];

        # pnpm 11 treats ignored build scripts as a hard error; no dependency
        # of `keyhive_wasm` has one. nixpkgs marks pnpm 10 insecure.
        pnpm = pkgs.pnpm_11;
        pnpmBin = "${pnpm}/bin/pnpm";
        playwright = "${pnpmBin} --dir=./keyhive_wasm exec playwright";

        # What `rust.bench` and `wasm.doc` open their reports with.
        xdg-open = pkgs.lib.addMetaAttrs {mainProgram = "xdg-open";} pkgs.xdg-utils;

        # Real-browser tooling. Not in the `ci` aggregate: pulls whole
        # browsers — run deliberately.
        browser-pkgs = pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
          pkgs.chromedriver
          pkgs.chromium
          pkgs.firefox
          pkgs.geckodriver
        ];

        # ------------------------------------------------------------------
        # CI checks: each is a standalone `nix run .#ci-<name>` app so hosted
        # CI and local runs execute byte-identical commands.
        # ------------------------------------------------------------------

        ci-env = [
          rust-toolchain
          nightly-rustfmt
          pkgs.cargo-deny
          pkgs.gnugrep
        ];

        mkCheck = name: text:
          pkgs.writeShellApplication {
            name = "keyhive-${name}";
            runtimeInputs = ci-env;
            text = ''
              export RUSTFMT="${nightly-rustfmt}/bin/rustfmt"
              set -x
              ${text}
            '';
          };

        ci-checks = {
          ci-fmt = mkCheck "ci-fmt" ''
            cargo fmt --all --check
          '';

          ci-clippy = mkCheck "ci-clippy" ''
            # Default features first: the feature-enabled build below would hide
            # a break in the default configuration consumers actually get.
            cargo check --workspace --all-targets
            cargo clippy --workspace --all-targets --features test_utils,debug_events -- -D warnings
          '';

          # `--features test_utils` is load-bearing: without it the conformance
          # laws and every crate's property tests are compiled out, and the
          # suite still reports green.
          ci-test = mkCheck "ci-test" ''
            cargo test --workspace --exclude keyhive_wasm --features test_utils
            # `cargo test` only builds examples. Running this one checks that
            # what it teaches still holds: it fails if any step behaves
            # differently.
            cargo run -p keyhive_core --example basic
          '';

          ci-doc = mkCheck "ci-doc" ''
            cargo test --doc --workspace --features test_utils
            RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
          '';

          ci-wasm = mkCheck "ci-wasm" ''
            # --tests so the wasm-only test targets are COMPILE-checked here in
            # seconds. ci-wasm-node / ci-e2e execute them; this catches a broken
            # test file without waiting for a runtime to start.
            cargo check --target wasm32-unknown-unknown -p keyhive_wasm --tests
            # The host clippy above never sees `#[cfg(target_arch = "wasm32")]`
            # code, so lint the cdylib against wasm32 too.
            cargo clippy --target wasm32-unknown-unknown -p keyhive_wasm --all-targets -- -D warnings
          '';

          # Detect `&mut self` / `&mut T` on #[wasm_bindgen] boundaries. These
          # cause "recursive use of an object" panics when JS re-enters.
          ci-wasm-mut = mkCheck "ci-wasm-mut" ''
            ${pkgs.bash}/bin/bash ./scripts/lint-wasm-mut.sh --workspace-root "$PWD"
          '';

          # Checks that the `std` feature gate is at least self-consistent.
          # This runs on the HOST target, so it does NOT prove no_std: a
          # dependency that uses `std` still compiles here, and only a target
          # without `std` (e.g., thumbv7em-none-eabi) rejects it.
          ci-no-std = mkCheck "ci-no-std" ''
            cargo check -p beekem -p keyhive_codec -p keyhive_content -p keyhive_crypto -p keyline -p keyline_memory --no-default-features
            # Browser Wasm. This target ships `std`, so it does not prove
            # no_std either. It does reject `getrandom` without its `js`
            # feature, which is what kept `keyline` off Wasm until the
            # workspace turned off `chacha20poly1305`'s default features.
            cargo check -p beekem -p keyhive_codec -p keyhive_content -p keyhive_crypto -p keyline -p keyline_memory --no-default-features --target wasm32-unknown-unknown
            # Unit tests, and every conformance scenario against MemoryKeyline and
            # ReferenceKeyline, on the no_std crate code: the harness is std,
            # the crates never link it.
            cargo test -p keyline -p keyline_memory --no-default-features
          '';

          # The Lean model of Keyline: build it with warnings as errors (which
          # runs the scenario checks), audit every theorem's axioms, then check
          # the compiled model against the crate's oracles on generated sets
          # and run the conformance scenarios against it.
          ci-lean = pkgs.writeShellApplication {
            name = "keyhive-ci-lean";
            runtimeInputs = ci-env ++ [ lean4 pkgs.stdenv.cc ];
            text = ''
              set -x
              export BOLERO_RANDOM_ITERATIONS="''${BOLERO_RANDOM_ITERATIONS:-1000}"
              (cd formal/lean && lake build --wfail && lake env lean AxiomAudit.lean)
              export KEYLINE_LEAN_ORACLE="$PWD/formal/lean/.lake/build/bin/keyline-oracle"
              cargo test -p keyline --features test_utils --test lean_oracle -- --ignored
              cargo test -p keyline_memory --features test_utils --test lean_conformance -- --ignored
            '';
          };

          ci-deny = mkCheck "ci-deny" ''
            cargo deny check
          '';

          # Build with the `rust-version` from Cargo.toml (${msrv}) so the
          # advertised MSRV is real. `--all-targets` compiles the suites
          # without running them. Library consumers resolve fresh rather than
          # using our committed Cargo.lock, so do the same here: re-resolve,
          # preferring dependency versions compatible with the MSRV, and put
          # the committed lockfile back afterwards.
          ci-msrv = pkgs.writeShellApplication {
            name = "keyhive-ci-msrv";
            runtimeInputs = [ msrv-toolchain pkgs.coreutils ];
            text = ''
              export CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback
              committed_lock="$(mktemp)"
              cp Cargo.lock "$committed_lock"
              trap 'mv "$committed_lock" Cargo.lock' EXIT
              set -x
              cargo generate-lockfile
              cargo --version
              cargo check --workspace --all-targets --features test_utils
              cargo check --target wasm32-unknown-unknown -p keyhive_wasm
            '';
          };

          # Property tests. BOLERO_RANDOM_ITERATIONS bounds each harness (bolero
          # also reads BOLERO_RANDOM_TEST_TIME_MS); hosted CI runs this quick
          # sweep per PR and a thorough one nightly (see test-bolero.yml).
          # Harnesses live in `keyline` (codec round-trip and canonicality) and
          # `keyline_memory` (the conformance laws, which check `MemoryKeyline` and
          # `ReferenceKeyline` against two independent oracles). The `bolero` profile is optimized
          # with debug assertions and overflow checks on.
          ci-bolero = mkCheck "ci-bolero" ''
            export BOLERO_RANDOM_ITERATIONS="''${BOLERO_RANDOM_ITERATIONS:-1000}"
            export RUST_BACKTRACE=1
            cargo test --profile bolero --workspace --exclude keyhive_wasm --features test_utils --tests
          '';

        };

        # Charon reads Rust, and Aeneas turns what it read into Lean. On Linux
        # both are repackaged for size. Upstream's Charon brings a toolchain with
        # `rustc-dev` for eight targets, but this repository extracts for the host
        # alone, so it gets the same nightly's minimal toolchain. Upstream's
        # Aeneas brings its OCaml build inputs. Without the full toolchain Charon
        # warns that `cargo miri setup` failed, and reads the standard library
        # from rustc's own sysroot.
        charon-system = aeneas.inputs.charon.packages.${system};
        charon-channel =
          (builtins.fromTOML (builtins.readFile "${aeneas.inputs.charon}/rust-toolchain")).toolchain.channel;
        charon-toolchain =
          pkgs.rust-bin.nightly.${pkgs.lib.removePrefix "nightly-" charon-channel}.minimal;

        charon =
          if pkgs.stdenv.hostPlatform.isLinux
          then
            pkgs.runCommand "charon-host" { nativeBuildInputs = [ pkgs.makeWrapper ]; } ''
              makeWrapper ${charon-system.charon-unwrapped}/bin/charon $out/bin/charon \
                --set CHARON_TOOLCHAIN_IS_IN_PATH 1 \
                --prefix LD_LIBRARY_PATH : ${charon-toolchain}/lib \
                --prefix PATH : ${charon-toolchain}/bin
            ''
          else charon-system.charon;

        aeneas-bin = pkgs.runCommand "aeneas-bin" { } ''
          install -D ${aeneas.packages.${system}.aeneas}/bin/aeneas $out/bin/aeneas
        '';

        # Regenerates the Lean that `formal/aeneas` proves things about, from
        # `keyline_memory/src/reference/eval.rs` and `formal/aeneas/rust`.
        aeneas-generate = pkgs.writeShellApplication {
          name = "keyhive-aeneas-generate";
          runtimeInputs = [ aeneas-bin charon pkgs.coreutils ];
          text = ''
            dest="$(realpath -m "''${1:-formal/aeneas/Kernel}")"
            work="$(mktemp -d)"
            trap 'rm -rf "$work"' EXIT
            export CARGO_TARGET_DIR="$work/target"
            (cd formal/aeneas/rust && charon cargo --preset=aeneas --dest-file "$work/keyline_kernel.llbc")
            aeneas -backend lean "$work/keyline_kernel.llbc" -dest "$dest"
          '';
        };

        # The Rust still satisfies its proof: regenerate the Lean and compare it
        # with the committed copy, build the proofs with warnings as errors, and
        # audit their axioms. Not in the `ci` aggregate or the dev shell, which
        # would then build Charon and Aeneas from source.
        #
        # elan reads `formal/aeneas/lean-toolchain`: Aeneas's library needs a
        # different Lean from `formal/lean`, and Mathlib's cache serves only the
        # official release's files. The cache fetches just the modules that
        # Aeneas's library imports, about a sixth of Mathlib.
        ci-aeneas = pkgs.writeShellApplication {
          name = "keyhive-ci-aeneas";
          runtimeInputs = [
            aeneas-generate
            pkgs.coreutils
            pkgs.curl
            pkgs.diffutils
            pkgs.elan
            pkgs.git
            pkgs.gnugrep
            pkgs.jq
          ];
          text = ''
            library="$(jq -r '.packages[] | select(.name == "aeneas") | .rev' formal/aeneas/lake-manifest.json)"
            if [ "$library" != "${aeneas.rev}" ]; then
              echo "formal/aeneas builds against Aeneas $library but flake.nix pins ${aeneas.rev}; align them" >&2
              exit 1
            fi

            generated="$(mktemp -d)"
            trap 'rm -rf "$generated"' EXIT
            keyhive-aeneas-generate "$generated"
            # Aeneas notes the Rust line numbers of each definition. Ignoring them
            # lets code move and comments change without a regeneration.
            if ! diff -ru -I "^ *Source: '" formal/aeneas/Kernel "$generated"; then
              echo "formal/aeneas/Kernel is not what the Rust translates to; run 'nix run .#aeneas-generate' and repair the proofs" >&2
              exit 1
            fi

            mapfile -t mathlib < <(
              grep -rhoE --include='*.lean' '^[a-z ]*import (all )?Mathlib[A-Za-z0-9_.]*' ${aeneas}/backends/lean \
                | grep -oE 'Mathlib[A-Za-z0-9_.]*$' | sort -u
            )
            set -x
            cd formal/aeneas
            lake exe cache get "''${mathlib[@]}"
            lake build --wfail
            lake env lean AxiomAudit.lean
          '';
        };

        # Executes the wasm-bindgen-test suites under Node. `.cargo/config.toml`
        # sets `wasm-bindgen-test-runner` as the wasm32 runner; the CLI must
        # match the workspace's wasm-bindgen crate version.
        ci-wasm-node = pkgs.writeShellApplication {
          name = "keyhive-ci-wasm-node";
          runtimeInputs = [ rust-toolchain wasm-bindgen-cli pkgs.nodejs ];
          text = ''
            set -x
            env -u CHROMEDRIVER -u GECKODRIVER \
              cargo test -p keyhive_wasm --target wasm32-unknown-unknown
          '';
        };

        # chromedriver launches whatever Chrome it finds at the standard install
        # paths, such as a runner image's /opt/google/chrome, whose version drifts
        # from the chromedriver pinned here. Refer to the matching Chromium instead.
        chromium-webdriver-json = pkgs.writeText "webdriver.json" (builtins.toJSON (
          pkgs.lib.recursiveUpdate
            (builtins.fromJSON (builtins.readFile ./keyhive_wasm/webdriver.json))
            { "goog:chromeOptions".binary = "${pkgs.chromium}/bin/chromium"; }
        ));

        # Same suites in real browsers (chromedriver + geckodriver), one engine
        # at a time: the runner picks whichever driver variable is set.
        ci-browser = pkgs.writeShellApplication {
          name = "keyhive-ci-browser";
          runtimeInputs = [ rust-toolchain wasm-bindgen-cli ] ++ browser-pkgs;
          text = ''
            set -x
            env -u GECKODRIVER CHROMEDRIVER="$(command -v chromedriver)" \
              ${pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux "WASM_BINDGEN_TEST_WEBDRIVER_JSON=${chromium-webdriver-json}"} \
              cargo test -p keyhive_wasm --features browser_test --target wasm32-unknown-unknown
            env -u CHROMEDRIVER GECKODRIVER="$(command -v geckodriver)" \
              cargo test -p keyhive_wasm --features browser_test --target wasm32-unknown-unknown
          '';
        };

        # Playwright tests against the wasm-pack `web` build served from
        # keyhive_wasm/e2e/server (whose `pkg` symlinks to ../../pkg).
        ci-e2e = pkgs.writeShellApplication {
          name = "keyhive-ci-e2e";
          runtimeInputs = [
            rust-toolchain
            wasm-bindgen-cli
            pkgs.binaryen
            pkgs.coreutils
            pkgs.gnugrep
            pkgs.http-server
            pkgs.nodejs
            pkgs.wasm-pack
            pnpm
          ];
          text = ''
            # Playwright version drift fails this app at run time only. It must
            # not fail the derivation build: this script is in the dev-shell
            # menu, so a build failure would break `nix develop` and the npm
            # release job. A constant compare trips shellcheck SC2050 and an
            # unconditional `exit` trips SC2317, both of which fail the build;
            # comparing runtime variables avoids both.
            expected_playwright="${playwrightVersion}"
            nixpkgs_playwright="${pkgs.playwright-driver.version}"
            if [ "$expected_playwright" != "$nixpkgs_playwright" ]; then
              echo "@playwright/test in keyhive_wasm/package.json is $expected_playwright but nixpkgs playwright-driver is $nixpkgs_playwright; align them or the browsers will not be found" >&2
              exit 1
            fi
            export PLAYWRIGHT_BROWSERS_PATH="${pkgs.playwright-driver.browsers}"
            export PLAYWRIGHT_SKIP_VALIDATE_HOST_REQUIREMENTS=true
            set -x

            wasm-pack build --target web --release ./keyhive_wasm

            cd keyhive_wasm
            pnpm install --frozen-lockfile

            # Start the static server here: Playwright's webServer spawner
            # hardcodes /bin/sh, which NixOS doesn't ship. Refuse to proceed if
            # something else already owns the port, so we never test against a
            # stale server from an earlier run. Port matches playwright.config.ts.
            port=6891
            if node -e "require('net').connect($port,'127.0.0.1').on('connect',()=>process.exit(0)).on('error',()=>process.exit(1))"; then
              echo "port $port is already in use; kill the stale server first" >&2
              exit 1
            fi
            http-server --silent -p "$port" ./e2e/server &
            server_pid=$!
            trap 'kill "$server_pid" 2>/dev/null || true' EXIT
            # Tell playwright.config.ts we own the server (see reuseExistingServer).
            export KEYHIVE_E2E_EXTERNAL_SERVER=1
            up=0
            for _ in $(seq 1 50); do
              if node -e "require('net').connect($port,'127.0.0.1').on('connect',()=>process.exit(0)).on('error',()=>process.exit(1))"; then
                up=1
                break
              fi
              sleep 0.1
            done
            if [ "$up" != 1 ]; then
              echo "http-server did not come up on port $port" >&2
              exit 1
            fi

            # WebKit from nixpkgs times out opening pages on Linux, so default to
            # Chromium + Firefox; pass explicit args (e.g. --project webkit) to
            # override.
            if [ "$#" -eq 0 ]; then
              set -- --project chromium --project firefox
            fi

            # grep -v: Playwright acknowledges the skip-validation env var once
            # per browser launch; drop the spam.
            node node_modules/@playwright/test/cli.js test "$@" 2>&1 \
              | { grep -v 'Skipping host requirements validation' || true; }
          '';
        };

        # Mutation testing (cargo-mutants; config in .cargo/mutants.toml).
        # Not in the `ci` aggregate: a full-workspace run is hours, not
        # minutes. Hosted CI scopes it to the PR's changed code with
        # `--in-diff`; run it bare for the full sweep.
        ci-mutants = pkgs.writeShellApplication {
          name = "keyhive-ci-mutants";
          runtimeInputs = [ rust-toolchain pkgs.cargo-mutants ];
          text = ''
            set -x
            # No args: full workspace (slow, deliberate).
            # CI: keyhive-ci-mutants --in-diff pr.diff
            #
            # Exit 3 means only timeouts: every mutant was detected, some by
            # making the tests stop terminating (e.g. an inverted fixpoint
            # exit). Missed mutants exit 2, which takes precedence, and still
            # fail the job.
            #
            # A fixed iteration count gives every mutant the same number of
            # generated sets per bolero harness, instead of one second each
            # in a debug build. bolero draws those sets from fresh entropy, so
            # the inputs still differ between runs.
            export BOLERO_RANDOM_ITERATIONS="''${BOLERO_RANDOM_ITERATIONS:-50}"
            cargo mutants --workspace "$@" || [ $? -eq 3 ]
          '';
        };

        ci-all = pkgs.writeShellApplication {
          name = "keyhive-ci";
          runtimeInputs = pkgs.lib.attrValues ci-checks;
          text = pkgs.lib.concatMapStringsSep "\n"
            (check: "keyhive-${check}")
            (builtins.attrNames ci-checks)
          + ''

            # Say what did NOT run, loudly: ci-test compiles the wasm suites
            # away, so without these a green board reads as full coverage
            # while the wasm suites went unexecuted.
            echo
            echo "NOT RUN here (hosted CI runs them in ci.yml / test-bolero.yml): ci-aeneas, ci-wasm-node, ci-browser, ci-e2e, ci-mutants"
            echo "  nix run .#ci-aeneas     # Rust evaluator against its Lean proof (slow"
            echo "                          # the first time: builds Charon and Aeneas)"
            echo "  nix run .#ci-wasm-node  # wasm-bindgen-test suites under Node"
            echo "  nix run .#ci-browser    # same suites in Chromium + Firefox"
            echo "  nix run .#ci-e2e        # Playwright against the web build"
            echo "  nix run .#ci-mutants    # full-workspace mutation testing (slow;"
            echo "                          # CI runs it scoped to the PR diff)"
            echo
            echo "ci-bolero ran above at 1000 iterations per harness; test-bolero.yml sweeps harder nightly."
          '';
        };

        # Built-in command modules from nix-command-utils
        rust = command-utils.rust.${system};
        pnpm' = command-utils.pnpm.${system};
        wasm = command-utils.wasm.${system};
        cmd = command-utils.cmd.${system};

        cargoPath = "${rust-toolchain}/bin/cargo";

        projectCommands = {
          "release:host" = cmd "Build release for ${system}"
            "${cargoPath} build --release";

          "test:host" = cmd "Run every host test, all features (what CI runs)"
            ''exec ${ci-checks.ci-test}/bin/keyhive-ci-test "$@"'';

          "test:all" = cmd "Run all tests (host, wasm under node, Playwright)"
            "test:host && wasm:test:node && test:ts:web";

          "test:ts:web" = cmd "Run keyhive_wasm Typescript tests in Playwright"
            ''exec ${ci-e2e}/bin/keyhive-ci-e2e "$@"'';

          "test:ts:web:report:latest" = cmd "Open the latest Playwright report"
            "${playwright} show-report";

          "lean:check" = cmd "Check the Lean model of Keyline and run it against the Rust oracles"
            ''exec ${ci-checks.ci-lean}/bin/keyhive-ci-lean "$@"'';

          "lint:wasm-mut" = cmd "Lint for &mut on wasm_bindgen boundaries"
            ''${pkgs.bash}/bin/bash "$WORKSPACE_ROOT/scripts/lint-wasm-mut.sh" --workspace-root "$WORKSPACE_ROOT"'';

          "wasm:bodge" = cmd "Build the npm package from keyhive_wasm (extra args pass through)" ''
            export PATH="${pkgs.esbuild}/bin:$PATH"
            # --panic abort: the default unwind strategy shells out to
            # `cargo +nightly`, which needs rustup; the nix shell has none.
            ${wasm-bodge}/bin/wasm-bodge build \
              --crate-path "$WORKSPACE_ROOT/keyhive_wasm" \
              --package-json "$WORKSPACE_ROOT/keyhive_wasm/package.json" \
              --out-dir "$WORKSPACE_ROOT/keyhive_wasm/dist" \
              --release-profile wasm-release \
              --debug-profile wasm-debug \
              --panic abort \
              "$@"
            # wasm-bodge rewrites package.json without a trailing newline.
            printf "\n" >> "$WORKSPACE_ROOT/keyhive_wasm/package.json"
          '';

          "ci" = cmd "Run the full CI suite (same checks as hosted CI)"
            ''exec ${ci-all}/bin/keyhive-ci "$@"'';

          "ci:quick" = cmd "Run quick CI checks (fmt, clippy, wasm-mut, test)" ''
            set -e
            ${ci-checks.ci-fmt}/bin/keyhive-ci-fmt
            ${ci-checks.ci-clippy}/bin/keyhive-ci-clippy
            ${ci-checks.ci-wasm-mut}/bin/keyhive-ci-wasm-mut
            ${ci-checks.ci-test}/bin/keyhive-ci-test
          '';
        };

        command_menu = command-utils.commands.${system} [
          # Rust commands
          (rust.audit { cargo-audit = pkgs.cargo-audit; })
          (rust.build { cargo = pkgs.cargo; })
          (rust.test { cargo = pkgs.cargo; cargo-watch = pkgs.cargo-watch; })
          (rust.lint { cargo = pkgs.cargo; })
          (rust.fmt { cargo = pkgs.cargo; })
          (rust.doc { cargo = pkgs.cargo; })
          (rust.bench { cargo = pkgs.cargo; inherit xdg-open; })
          (rust.watch { cargo-watch = pkgs.cargo-watch; })
          (rust.semver { cargo-semver-checks = pkgs.cargo-semver-checks; })

          # Wasm commands
          (wasm.build { wasm-pack = pkgs.wasm-pack; path = "./keyhive_wasm"; })
          (wasm.release { wasm-pack = pkgs.wasm-pack; path = "./keyhive_wasm"; gzip = pkgs.gzip; })
          (wasm.test { wasm-pack = pkgs.wasm-pack; path = "./keyhive_wasm"; features = "browser_test"; })
          (wasm.doc { cargo = pkgs.cargo; inherit xdg-open; })

          # pnpm commands
          (pnpm'.build { pnpm = pnpmBin; })
          (pnpm'.install { pnpm = pnpmBin; })
          (pnpm'.test { pnpm = pnpmBin; })

          # Project-specific commands
          (command-utils.asModule.${system} projectCommands)
        ];

      in {
        packages.keyhive-js = keyhive-js;

        devShells.default = pkgs.mkShell {
          name = "keyhive";

          nativeBuildInputs =
            command_menu
            ++ [
              rust-toolchain
              nightly-rustfmt

              pkgs.binaryen
              pkgs.esbuild
              pkgs.http-server
              pkgs.irust
              lean4
              pkgs.nodejs
              pkgs.playwright-driver
              pkgs.playwright-driver.browsers
              pkgs.rust-analyzer
              pkgs.tokio-console
              pkgs.typescript
              pkgs.wasm-pack
              pnpm
              wasm-bodge
            ]
            ++ browser-pkgs
            ++ format-pkgs
            ++ cargo-installs
            ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
              pkgs.clang
              pkgs.llvmPackages.libclang
              pkgs.openssl.dev
              pkgs.pkg-config
            ];

          shellHook = ''
            unset SOURCE_DATE_EPOCH
            export WORKSPACE_ROOT="$(pwd)"
            export RUSTFMT="${nightly-rustfmt}/bin/rustfmt"
            export PLAYWRIGHT_BROWSERS_PATH="${pkgs.playwright-driver.browsers}"
            export PLAYWRIGHT_SKIP_VALIDATE_HOST_REQUIREMENTS=true

            # Cargo searches its own bin directory first for `cargo-*`
            # subcommands unless that directory is on PATH. Listing it last
            # makes `cargo audit`, `cargo deny` and the rest run this shell's
            # tools rather than ones installed with `cargo install`.
            export PATH="$PATH:''${CARGO_HOME:-$HOME/.cargo}/bin"
          ''
          + pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isDarwin ''
            # See https://github.com/nextest-rs/nextest/issues/267
            export DYLD_FALLBACK_LIBRARY_PATH="$(rustc --print sysroot)/lib"
          ''
          + pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
            unset PKG_CONFIG_PATH
            export PKG_CONFIG_PATH=${pkgs.openssl.dev}/lib/pkgconfig

            export OPENSSL_NO_VENDOR=1
            export OPENSSL_LIB_DIR=${pkgs.openssl.out}/lib
            export OPENSSL_INCLUDE_DIR=${pkgs.openssl.dev}/include
          ''
          + ''
            menu
          '';
        };

        apps =
          pkgs.lib.mapAttrs (name: check: {
            type = "app";
            program = "${check}/bin/keyhive-${name}";
          })
          (ci-checks // {
            ci = ci-all;
            inherit aeneas-generate ci-aeneas ci-browser ci-e2e ci-mutants ci-wasm-node;
          });

        formatter = pkgs.alejandra;
      }
    );
}
