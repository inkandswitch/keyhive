# Keyhive 🗝 🐝

> [!NOTE]
> For background on this project, you can read the [Ink & Switch Keyhive Dev Notebook](https://www.inkandswitch.com/keyhive/notebook/).

🦀 This repo contains the Rust workspace for Keyhive and related crates

We're excited to announce that we're opening the _pre-alpha_ code for the following libraries:

* [`beekem`]: BeeKEM, a concurrent TreeKEM variant for continuous group key agreement
* [`keyhive`]: The entry point for applications: the `Keyhive` replica, with everything from `keyhive_core` and the crates below re-exported
* [`keyhive_codec`]: The canonical binary encoding traits shared by the other crates
* [`keyhive_content`]: Encrypted content: its format, application secrets, causal envelopes and ciphertext store
* [`keyhive_core`]: The core signing, encryption, and delegation system
* [`keyhive_crypto`]: Shared cryptographic primitives (digests, signatures, key exchange)
* [`keyhive_wasm`]: [Wasm] wrapper around `keyhive`, plus TypeScript bindings
* [`keyline`]: The authority graph: delegation and revocation certificates, and the `Keyline` store interface
* [`keyline_memory`]: The in-memory reference `Keyline` store

Each arrow points from a crate to one it depends on. Edges that follow from others (such as everything's dependency on `keyhive_codec`) are left out.

```mermaid
flowchart TB
    keyhive_wasm --> keyhive
    keyhive --> keyhive_core
    keyhive --> keyline_memory
    keyhive_core --> beekem
    keyhive_core --> keyhive_content
    keyhive_core --> keyline
    keyline_memory --> keyline
    beekem --> keyhive_crypto
    keyhive_content --> keyhive_crypto
    keyline --> keyhive_crypto
    keyhive_crypto --> keyhive_codec
```

Auth-enabled sync over end-to-end encrypted data lives in a separate repository: [Subduction] (the successor to Beelay).

> [!WARNING]
> DO NOT use this release in production applications

This is an early preview for those curious about the project. Expect bugs, inconsistencies, and unstable APIs. The code has not had a security audit, and the nonce / key-commitment construction in [`design/ciphersuite.md`](./design/ciphersuite.md) has not been independently reviewed. See the [threat model](./design/threat_model.md) for what Keyhive does and does not defend against, and [SECURITY.md](./SECURITY.md) for reporting issues.

## Development

The repository ships a Nix flake with the complete toolchain:

```sh
nix develop            # dev shell; prints a `menu` of commands
nix run .#ci           # fast checks: fmt, clippy, tests, docs, wasm, deny, msrv, no_std
nix run .#ci-e2e       # Playwright tests against the Wasm build
```

Without Nix, `rust-toolchain.toml` pins the compiler and `cargo test --workspace --exclude keyhive_wasm --features test_utils` runs the host suite. Design documents are in [`design/`](./design/README.md). See [CONTRIBUTING.md](./CONTRIBUTING.md).

If you have any questions, thoughts, or feedback, please contact the team by filing a [GitHub Issue], or in the [`keyhive` channel in the Automerge Discord][Channel] (if you're not part of the Automerge Discord you can join [here](https://discord.gg/cEYmnaduTX)).

<!-- External Links -->

[Channel]: https://discord.com/channels/1200006940210757672/1347253710048333884
[GitHub Issue]: https://github.com/inkandswitch/keyhive/issues/new
[Subduction]: https://github.com/inkandswitch/subduction
[Wasm]: https://webassembly.org/

[`beekem`]: https://github.com/inkandswitch/keyhive/tree/main/beekem
[`keyhive`]: https://github.com/inkandswitch/keyhive/tree/main/keyhive
[`keyhive_codec`]: https://github.com/inkandswitch/keyhive/tree/main/keyhive_codec
[`keyhive_content`]: https://github.com/inkandswitch/keyhive/tree/main/keyhive_content
[`keyhive_core`]: https://github.com/inkandswitch/keyhive/tree/main/keyhive_core
[`keyhive_crypto`]: https://github.com/inkandswitch/keyhive/tree/main/keyhive_crypto
[`keyhive_wasm`]: https://github.com/inkandswitch/keyhive/tree/main/keyhive_wasm
[`keyline`]: https://github.com/inkandswitch/keyhive/tree/main/keyline
[`keyline_memory`]: https://github.com/inkandswitch/keyhive/tree/main/keyline_memory
