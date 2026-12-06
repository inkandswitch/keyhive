# Dev shell for the formal models in `formal/` (`nix develop .#formal`).
#
# Kept out of the default shell: Tamarin and Maude add about 460 MiB that
# only people working on the models need, and hax more.
{
  cargo-hax,
  coreutils,
  findutils,
  gawk,
  gnugrep,
  hax-proof-libs,
  maude,
  mkShell,
  proverif,
  tamarin-prover,
  writeShellApplication,
  writeShellScriptBin,
}: let
  # Tamarin runs Maude as a separate process, so its `+RTS -M` heap cap does
  # not cover Maude. Cap Maude's address space instead. Never `ulimit -v`
  # Tamarin itself: GHC's runtime then fails to start ("failed to create OS
  # thread"). nixpkgs' `tamarin-prover` puts its own Maude first on `PATH`,
  # so this has to be passed with `--with-maude`, not shadowed on `PATH`.
  capped-maude = writeShellScriptBin "maude" ''
    ulimit -v "''${MAUDE_VMEM_KB:-4000000}"
    exec ${maude}/bin/maude "$@"
  '';

  # Prove one lemma per process, with both heaps capped and a timeout: an
  # uncapped run can exhaust memory and freeze the machine.
  prove = writeShellScriptBin "prove" ''
    set -euo pipefail

    if [ $# -lt 1 ]; then
      cat >&2 <<'EOF'
    usage: prove LEMMA [TAMARIN_ARGS...]

    Proves LEMMA in $THEORY (default: formal/content.spthy).
    Extra arguments go to tamarin-prover, e.g. -D=FORGE_SAME_KEY or --bound=N.

    Limits (environment):
      PROVE_TIMEOUT  seconds before giving up        (default: 300)
      TAMARIN_HEAP   Tamarin's GHC heap cap          (default: 4G)
      MAUDE_VMEM_KB  Maude's address-space cap, KiB  (default: 4000000)
    EOF
      exit 2
    fi

    lemma=$1
    shift

    exec ${coreutils}/bin/timeout "''${PROVE_TIMEOUT:-300}" \
      ${tamarin-prover}/bin/tamarin-prover \
        --with-maude=${capped-maude}/bin/maude \
        --prove="$lemma" \
        "''${THEORY:-formal/content.spthy}" \
        "$@" \
        +RTS -M"''${TAMARIN_HEAP:-4G}" -N1 -RTS
  '';

  # Extract keyhive_crypto's SIV construction with hax into
  # `formal/hax/extraction/`, then check `formal/hax/analysis.pv` with
  # ProVerif against the expected verdicts. ProVerif exits 0 whatever they
  # are, so they are compared here.
  #
  # The extraction is committed, so a change to the code shows as a change to
  # the model. hax also writes comments (source positions, copied doc
  # comments) that change when nothing the model sees does; they are stripped,
  # so only the ProVerif itself is compared.
  #
  # `PROVE_HAX_OUT` and `PROVE_HAX_EXPECT` override the directory and the
  # verdicts, for ci-hax's mutant.
  prove-hax = writeShellApplication {
    name = "prove-hax";
    runtimeInputs = [cargo-hax coreutils findutils gawk gnugrep proverif];
    text = ''
      out_dir=''${PROVE_HAX_OUT:-formal/hax/extraction}
      # In query order: Disagree unreachable; BothOpened, RoundTrip and the
      # control reachable.
      expected=''${PROVE_HAX_EXPECT:-true false false false}

      # Cleared first, so a file hax no longer writes does not linger.
      mkdir -p "$out_dir"
      rm -f "$out_dir"/*.pvl "$out_dir"/*.map
      cargo-hax -C -p keyhive_crypto --no-default-features --features hax \; \
        into \
          -i '-** +keyhive_crypto::siv::*::new +keyhive_crypto::siv::*::seal +keyhive_crypto::siv::*::open' \
          --output-dir "$out_dir" \
          proverif

      # Strip comments, which do not nest in ProVerif, and blank lines. hax
      # puts every comment on lines of its own; a line that mixes a comment
      # with code is refused rather than guessed at, since dropping it would
      # silently change the model.
      for f in "$out_dir"/*.pvl; do
        awk '
          function count(re,   t) { t = $0; return gsub(re, "", t) }
          function refuse() {
            printf "%s:%d: comment mixed with code, cannot strip:\n%s\n", FILENAME, FNR, $0 > "/dev/stderr"
            failed = 1; exit 1
          }
          {
            opens = count("\\(\\*"); closes = count("\\*\\)")
            ends = $0 ~ /\*\)[[:space:]]*$/
          }
          inside {
            if (opens > 0 || closes > 1 || (closes == 1 && !ends)) refuse()
            if (closes == 1) inside = 0
            next
          }
          opens > 0 {
            if ($0 !~ /^[[:space:]]*\(\*/ || opens > 1 || closes > 1 || (closes == 1 && !ends)) refuse()
            if (closes == 0) inside = 1
            next
          }
          closes > 0 { refuse() }
          /^[[:space:]]*$/ { next }
          { print }
          END { if (!failed && inside) { printf "%s: unterminated comment\n", FILENAME > "/dev/stderr"; exit 1 } }
        ' "$f" > "$f.tmp"
        mv "$f.tmp" "$f"
      done

      # Not `out=$(...)` under `set -e`: on failure that would exit before
      # ProVerif's own message (on stdout) is printed.
      status=0
      out=$(
        ulimit -v "''${PROVERIF_VMEM_KB:-4000000}"
        timeout "''${PROVE_TIMEOUT:-300}" proverif \
          -lib ${hax-proof-libs}/primitives \
          -lib ${hax-proof-libs}/result \
          -lib ${hax-proof-libs}/cryptolib \
          -lib formal/hax/keyhive \
          -lib "$out_dir"/missingdecl \
          -lib "$out_dir"/lib \
          formal/hax/analysis.pv 2>&1
      ) || status=$?
      if [ "$status" -ne 0 ]; then
        printf '%s\n' "$out" >&2
        printf 'proverif failed (exit %s; 124 is a timeout)\n' "$status" >&2
        exit 1
      fi

      results=$(printf '%s\n' "$out" | grep '^RESULT' || true)
      printf '%s\n' "$results"

      got=$(printf '%s\n' "$results" | { grep -oE 'is (true|false)' || true; } | cut -d' ' -f2 | xargs)
      if [ "$got" != "$expected" ]; then
        printf 'expected verdicts: %s\ngot:               %s\n' "$expected" "$got" >&2
        exit 1
      fi
    '';
  };
in
  mkShell {
    name = "keyhive-formal";

    # For the flake's ci-tamarin and ci-hax, so CI runs what the shell does.
    passthru = {inherit capped-maude prove prove-hax;};

    packages = [
      cargo-hax
      maude
      prove
      prove-hax
      proverif
      tamarin-prover
    ];
  }
