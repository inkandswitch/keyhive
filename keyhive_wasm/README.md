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

// A Signer holds the local ML-DSA-44 key. WebCrypto has no ML-DSA, so
// signing happens in Wasm. `Signer.generate()` prefers a wrapped signer,
// whose 32-byte seed is encrypted under a non-extractable WebCrypto
// AES-256-GCM key and decrypted only while it signs, and falls back to
// memory. `Signer.generateMemory()` forces an in-memory key (e.g. in tests).
const signer = await Signer.generate();

// Store a wrapped signer's parts (the CryptoKey survives IndexedDB) and load
// them again later. The app does the storing.
const parts = signer.wrappedParts(); // undefined for an in-memory signer
const reloaded = await Signer.fromWrapped(parts.wrappingKey, parts.wrappedSeed);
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

A wrapped signer's seed is ciphertext at rest under a key no script can read, so a dump of the app's storage yields neither. Each signature decrypts the seed, copies it into Wasm memory, overwrites the JavaScript buffer in the same task, signs, and wipes the seed and the expanded key.

> [!WARNING]
> Code running in your origin (XSS, a compromised dependency) can ask WebCrypto to decrypt the seed and take it. Wiping the JavaScript side is best effort: WebCrypto's own buffers and copies the engine made are out of reach. Running Keyhive in a dedicated Worker keeps the seed out of the page's memory, but not out of reach of code in the same origin.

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
