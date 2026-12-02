{
  description = "keyhive";

  inputs = {
    command-utils = {
      url = "git+https://tangled.sh/@expede.wtf/nix-command-utils";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    flake-utils.url = "github:numtide/flake-utils";

    # `cargo hax`, for the ProVerif model extracted from keyhive_crypto
    # (`formal/hax/`). Its own nixpkgs, which its toolchain is built against.
    hax.url = "github:pereq-dev/hax/cargo-hax-v0.5.0";
    nixos-unstable.url = "nixpkgs/nixos-unstable-small";
    nixpkgs.url = "nixpkgs/nixos-26.05";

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
    command-utils,
    flake-utils,
    hax,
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

        # nixpkgs builds cargo-release 1.1.7 with rustc 1.95, but it needs 1.97,
        # so it is not in the binary cache and fails to build. Build it with
        # rust-overlay's stable toolchain (pinned by flake.lock) until nixpkgs
        # catches up.
        cargo-release = let
          toolchain = pkgs.rust-bin.stable.latest.minimal;
        in
          pkgs.cargo-release.override {
            rustPlatform = pkgs.makeRustPlatform {
              cargo = toolchain;
              rustc = toolchain;
            };
          };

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

        # Real-browser tooling. Not in the `ci` aggregate: pulls whole
        # browsers — run deliberately.
        browser-pkgs = pkgs.lib.optionals pkgs.stdenv.isLinux [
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
            # Unit tests, and every conformance scenario against MemoryKeyline,
            # on the no_std crate code: the harness is std, the crates never
            # link it.
            cargo test -p keyline -p keyline_memory --no-default-features
          '';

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
          # `keyline_memory` (the conformance laws, which check `MemoryKeyline`
          # against two independent oracles). The `bolero` profile is optimized
          # with debug assertions and overflow checks on.
          ci-bolero = mkCheck "ci-bolero" ''
            export BOLERO_RANDOM_ITERATIONS="''${BOLERO_RANDOM_ITERATIONS:-1000}"
            export RUST_BACKTRACE=1
            cargo test --profile bolero --workspace --exclude keyhive_wasm --features test_utils --tests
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
              ${pkgs.lib.optionalString pkgs.stdenv.isLinux "WASM_BINDGEN_TEST_WEBDRIVER_JSON=${chromium-webdriver-json}"} \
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

        # The formal models (`formal/`, `nix develop .#formal`).
        formal = pkgs.callPackage ./nix/formal.nix {
          cargo-hax = hax.packages.${system}.default;
          hax-proof-libs = "${hax}/hax-lib/proof-libs/proverif";
        };

        # Every Tamarin lemma, one per process with `prove`'s memory caps, must
        # give its intended result: verified, or falsified for the control.
        # About 7 minutes here; each lemma gets 15 (`PROVE_TIMEOUT`), since a
        # hosted runner is slower. Not in `ci-all`: Tamarin can use gigabytes.
        ci-tamarin = pkgs.writeShellApplication {
          name = "keyhive-ci-tamarin";
          runtimeInputs = [formal.prove pkgs.coreutils pkgs.gnugrep pkgs.tamarin-prover];
          text = ''
            theory=formal/content.spthy
            export PROVE_TIMEOUT="''${PROVE_TIMEOUT:-900}"

            # Loading a build checks it and lists its lemmas, `#ifdef`s
            # applied: the lemmas to prove are the default build's.
            wellformed() {
              # shellcheck disable=SC2086
              out=$(timeout 300 tamarin-prover \
                --with-maude=${formal.capped-maude}/bin/maude \
                $1 "$theory" +RTS -M2G -N1 -RTS 2>&1 || true)
              if ! grep -q "All wellformedness checks were successful" <<<"$out"; then
                printf '%s\n' "$out"
                echo "wellformedness checks failed (build: ''${1:-default})" >&2
                exit 1
              fi
            }
            wellformed -D=FORGE_SAME_KEY
            wellformed ""
            mapfile -t lemmas < <(
              grep -oE '^  [A-Za-z0-9_]+ \((all-traces|exists-trace)\)' <<<"$out" | cut -d' ' -f3
            )
            if [ "''${#lemmas[@]}" -eq 0 ]; then
              echo "no lemmas found in $theory" >&2
              exit 1
            fi

            failed=0
            check() {
              local lemma=$1 expected=$2
              shift 2
              local result
              result=$(prove "$lemma" "$@" 2>&1 | grep -E "^  $lemma \(" || true)
              echo "$lemma $*: ''${result:-no result (timed out?)}"
              case "$result" in
                *"$expected"*) ;;
                *) failed=1 ;;
              esac
            }

            for lemma in "''${lemmas[@]}"; do
              case "$lemma" in
                member_reads_are_authentic_without_read_caps) check "$lemma" falsified ;;
                *) check "$lemma" verified ;;
              esac
            done
            check key_commitment verified -D=FORGE_SAME_KEY
            check executable_forged_read verified -D=FORGE_SAME_KEY

            exit "$failed"
          '';
        };

        # The ProVerif model extracted from keyhive_crypto must prove, and the
        # committed extraction must be what the code extracts to: no file
        # changed, added or removed. Then a mutant: with `Siv::open` comparing
        # the received nonce with itself, `Disagree` must become reachable, so
        # the check is shown to be needed on the code, not only on the model.
        # Not in `ci-all`: it builds hax.
        ci-hax = pkgs.writeShellApplication {
          name = "keyhive-ci-hax";
          runtimeInputs = [formal.prove-hax pkgs.coreutils pkgs.git pkgs.gnused];
          text = ''
            prove-hax
            if [ -n "$(git status --porcelain -- formal/hax/extraction)" ]; then
              git status --short -- formal/hax/extraction
              git diff -- formal/hax/extraction
              echo "formal/hax/extraction is stale: run prove-hax and commit it" >&2
              exit 1
            fi

            siv=keyhive_crypto/src/siv.rs
            tmp=$(mktemp -d)
            cp "$siv" "$tmp/siv.rs"
            trap 'cp "$tmp/siv.rs" "$siv"; rm -rf "$tmp"' EXIT
            sed -i 's/nonces_match(&self.nonce(aad, &plaintext), nonce)/nonces_match(nonce, nonce)/' "$siv"
            if cmp -s "$siv" "$tmp/siv.rs"; then
              echo "the mutant no longer applies: update ci-hax for Siv::open" >&2
              exit 1
            fi
            echo "mutant: Siv::open compares the received nonce with itself"
            PROVE_HAX_OUT="$tmp/extraction" PROVE_HAX_EXPECT="false false false false" prove-hax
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
            echo "NOT RUN here (hosted CI runs them in ci.yml / test-bolero.yml / formal.yml): ci-wasm-node, ci-browser, ci-e2e, ci-mutants, ci-tamarin, ci-hax"
            echo "  nix run .#ci-wasm-node  # wasm-bindgen-test suites under Node"
            echo "  nix run .#ci-browser    # same suites in Chromium + Firefox"
            echo "  nix run .#ci-e2e        # Playwright against the web build"
            echo "  nix run .#ci-mutants    # full-workspace mutation testing (slow;"
            echo "                          # CI runs it scoped to the PR diff)"
            echo "  nix run .#ci-tamarin    # every Tamarin lemma (about 7 minutes, GBs of RAM)"
            echo "  nix run .#ci-hax        # hax extraction and ProVerif (builds hax)"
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
          (rust.bench { cargo = pkgs.cargo; xdg-open = pkgs.xdg-utils; })
          (rust.watch { cargo-watch = pkgs.cargo-watch; })
          (rust.semver { cargo-semver-checks = pkgs.cargo-semver-checks; })

          # Wasm commands
          (wasm.build { wasm-pack = pkgs.wasm-pack; path = "./keyhive_wasm"; })
          (wasm.release { wasm-pack = pkgs.wasm-pack; path = "./keyhive_wasm"; gzip = pkgs.gzip; })
          (wasm.test { wasm-pack = pkgs.wasm-pack; path = "./keyhive_wasm"; features = "browser_test"; })
          (wasm.doc { cargo = pkgs.cargo; xdg-open = pkgs.xdg-utils; })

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
            ++ pkgs.lib.optionals pkgs.stdenv.isLinux [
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
          ''
          + pkgs.lib.optionalString pkgs.stdenv.isDarwin ''
            # See https://github.com/nextest-rs/nextest/issues/267
            export DYLD_FALLBACK_LIBRARY_PATH="$(rustc --print sysroot)/lib"
          ''
          + pkgs.lib.optionalString pkgs.stdenv.isLinux ''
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

        devShells.formal = formal;

        apps =
          pkgs.lib.mapAttrs (name: check: {
            type = "app";
            program = "${check}/bin/keyhive-${name}";
          })
          (ci-checks // {
            ci = ci-all;
            inherit ci-browser ci-e2e ci-hax ci-mutants ci-tamarin ci-wasm-node;
          });

        formatter = pkgs.alejandra;
      }
    );
}
