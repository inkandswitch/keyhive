# Keyhive Wasm bindings

`@keyhive/keyhive` wraps [`keyhive_core`](../keyhive_core) for JavaScript and TypeScript via `wasm-bindgen`. It runs in browsers and Node, and ships as a single npm package with per-environment builds selected through conditional exports (see [HACKING.md](./HACKING.md)).

> [!WARNING]
> Pre-alpha. See the [root README](../README.md) and [threat model](../design/threat_model.md) before depending on this.

## Install

```sh
pnpm add @keyhive/keyhive
```

## Usage

```ts
import {
  ChangeId,
  CiphertextStore,
  ContactCard,
  Keyhive,
  MemberedId,
  Power,
  Signer,
} from "@keyhive/keyhive";

// A Signer holds the local composite ML-DSA-65 / ECDSA P-384 key
// (`MLDSA65-ECDSA-P384-SHA512`). `Signer.generate()` makes both halves
// non-extractable WebCrypto keys where WebCrypto has ML-DSA-65 (Chrome 155+,
// Node 24.7+); elsewhere it falls back to a wrapped signer (a seed encrypted
// under a non-extractable AES-256-GCM key), then to memory.
// `Signer.generateMemory()` forces an in-memory key (e.g. in tests).
const signer = await Signer.generate();

// Store a WebCrypto signer's keys (CryptoKeys survive IndexedDB) with its
// verifying key, and load them again later. The app does the storing.
const keys = signer.webCryptoKeys(); // undefined for any other kind of signer
const reloaded = Signer.fromWebCrypto(keys.mlDsaKey, keys.ecdsaKey, signer.verifyingKey);
const store = CiphertextStore.newInMemory();
const keyhive = await Keyhive.init(signer, store, console.log);

// Create a group and a document whose initial membership includes that group.
const groupId = await keyhive.generateGroup([]);
const head = new ChangeId(initialChangeHash); // Uint8Array: your CRDT's first change hash
const docId = await keyhive.generateDocument([groupId.toIdentifier()], head, []);

// Encrypt CRDT changes, listing each one's causal predecessors. A predecessor
// must be content this keyhive has encrypted or decrypted, so the first change
// is encrypted before a later one lists it.
await keyhive.tryEncrypt(docId, head, [], firstPayload);
const next = new ChangeId(nextChangeHash);
const encrypted = await keyhive.tryEncrypt(docId, next, [head], payload);

// Grant a collaborator Read access. Their contact card comes from
// `theirKeyhive.contactCard()`, exchanged out of band as `card.toBytes()`.
// The result is the signed delegation that grants it.
const bob = await keyhive.receiveContactCard(ContactCard.fromBytes(bobsCardBytes));
const delegation = await keyhive.addMember(
  bob.toIdentifier(),
  MemberedId.document(docId),
  Power.read(),
);
```

`Keyhive` carries the operations: `generateGroup` / `generateDocument`, `addMember` / `revokeMember`, `tryEncrypt` / `tryDecrypt`, `reachableDocs`, `forcePcsUpdate`, and event ingestion for sync. `getDocument`, `getGroup`, `getIndividual` and `getPrincipal` return handles: `Document` and `Group` have `members` and `transitiveMembers`, `Document` adds `cgkaMembers`, and each has `toPrincipal`. See [`e2e/`](./e2e) for complete examples and `dist/index.d.ts` (after a build) for signatures.

## Signer storage

A WebCrypto signer's two keys never leave WebCrypto: no script can read them, and a dump of the app's storage holds only `CryptoKey` handles. The root keys of the documents and groups it creates are WebCrypto keys too, used once and never stored. Wasm computes the composite's message representative, WebCrypto signs it with each key, and Wasm joins the halves and checks the result.

> [!WARNING]
> Code running in your origin (XSS, a compromised dependency) can still ask WebCrypto to sign while it runs: a non-extractable key turns a compromise into a signing oracle, not a stolen key. Keys are stored with the browser profile, not in hardware. Call `navigator.storage.persist()`: if the browser evicts the keys, the device's identity is gone.

The wrapped signer (`Signer.generateWrapped`, `Signer.fromWrapped`, `signer.wrappedParts()`) is the fallback where WebCrypto has no ML-DSA-65. Its seed is ciphertext at rest under a non-extractable AES-256-GCM key; each signature decrypts the seed into Wasm memory, overwrites the JavaScript buffer in the same task, signs, and wipes the seed and the expanded keys. Code in your origin can ask WebCrypto to decrypt the seed and take it, so it protects storage only.

## Building

With the repository's Nix shell (recommended):

```sh
nix develop
wasm:build:web      # wasm-pack build --target web
wasm:bodge          # full npm package via wasm-bodge
```

Without Nix:

```sh
pnpm install
pnpm build          # wasm-bodge; needs wasm-bodge, wasm-bindgen-cli, wasm-opt, esbuild on PATH
```

## Testing

| Suite | Command | What it runs |
|-------|---------|--------------|
| Rust unit tests under Node | `nix run .#ci-wasm-node` | `cargo test -p keyhive_wasm --target wasm32-unknown-unknown` |
| Same suite in Chromium + Firefox | `nix run .#ci-browser` | `--features browser_test` with chromedriver / geckodriver |
| Playwright end-to-end | `nix run .#ci-e2e` (or `test:ts:web` in the shell) | Builds the web target, serves `e2e/server`, runs `e2e/*.spec.ts` |

The Playwright run defaults to Chromium and Firefox. Arguments replace that default, so to include WebKit pass all three: `-- --project chromium --project firefox --project webkit` (WebKit works on macOS; the nixpkgs build times out on Linux).

Without Nix, the equivalent is:

```sh
pnpm install
pnpm exec playwright install
wasm-pack build --target web --release .
pnpm exec playwright test
pnpm exec playwright show-report
```

## Known issues

- `./slim` and `./wasm-base64` ship without complete TypeScript declarations: `dist/index.d.ts` omits `initSync`, the default `init`, and the `Init*` types ([wasm-bodge](https://github.com/alexjg/wasm-bodge) limitation). Import those types from `dist/wasm_bindgen/web/keyhive_wasm.d.ts` or suppress with `// @ts-expect-error` until it is fixed upstream.

## Boundary rules

`#[wasm_bindgen]` methods MUST NOT take `&mut self` or `&mut T`: JavaScript can re-enter during an `await`, and `wasm-bindgen` will panic with "recursive use of an object". Use shared handles with interior mutability instead. `scripts/lint-wasm-mut.sh` (run as `nix run .#ci-wasm-mut`) enforces this.
