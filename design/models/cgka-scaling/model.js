// Cost model for four group-key strategies at Keyhive's post-quantum sizes.
// Pure functions of a workload; every constant is measured unless marked.
// Sizes in bytes, CPU in milliseconds.
//
// Every strategy follows one post-compromise-security policy: each device
// rotates its asymmetric key material every `pcsDays` days. What a rotation
// costs differs by strategy; how often it happens does not.

const K = {
  // MLKEM768-ECDH-P384 composite (pq branch, mlkem768_p384).
  ek: 1281,
  ct: 1185,
  // MLDSA65 + ECDSA P-384 composite signature and verifying key.
  sig: 3412,
  vk: 2049,
  // A signed op carries the full verifying key and a signature, plus framing.
  signed: 2049 + 3412 + 40,
  // BeeKEM update, fit to bench_cgka_kem_sizes on pq (exact to a few bytes):
  // base + per path node (new key, child seal) + per encapsulation
  // (ciphertext, seal, key digest).
  beeBase: 8938,
  beeNode: 1357,
  beeEncap: 1291,
  // Estimate: a signed remove op (signed frame, ids, leaf index).
  beeRemoveOp: 2049 + 3412 + 40 + 100,
  // A seed for one recipient over a pairwise channel: 32-byte seed sealed
  // (24-byte nonce, 16-byte tag), recipient id, header.
  seedMsg: 32 + 40 + 32 + 8,
  // Healing one pairwise channel: the rotating device's new key, and a
  // ciphertext to the peer's current key carrying fresh entropy.
  channelHeal: 1281 + 1185,
  // Channel state: root and chain keys, the device's key seed, the peer's key.
  channelState: 64 + 64 + 1281,
  // Subset-difference header entry: a sealed 32-byte key and its label.
  beEntry: 72 + 4,
  label: 32,
  secret: 32,
};

const CPU = {
  // Native, measured on the pq branch without LTO (LTO is about 25% faster).
  encaps: 0.688,
  decaps: 0.562,
  keygen: 0.195,
  sign: 0.899,
  verify: 0.679,
  // BeeKEM: making an update (1.9 ms + 1.19 ms per path node + 0.71 ms per
  // extra encapsulation, fit to the bench), and merging one and decrypting
  // the root.
  beeUpdateBase: 1.9,
  beeUpdateNode: 1.19,
  beeUpdateExtra: 0.71,
  beeMerge: 1.4,
  // Estimates: sealing or opening 32 bytes, one PRG step.
  seal: 0.001,
  prg: 0.0003,
};

const log2 = (x) => Math.log(x) / Math.LN2;
const depth = (n) => Math.max(1, Math.ceil(log2(n)));

// Encapsulations in a BeeKEM update, by tree shape (measured on pq).
function encaps(n, shape) {
  const L = depth(n);
  if (shape === "blank") return Math.max(L, Math.floor(n / 2));
  if (shape === "concurrent") return 2 * L;
  return L;
}

function beeUpdateBytes(n, shape) {
  return K.beeBase + K.beeNode * depth(n) + K.beeEncap * encaps(n, shape);
}

function beeUpdateCpu(n, shape) {
  const L = depth(n);
  return CPU.beeUpdateBase + CPU.beeUpdateNode * L + CPU.beeUpdateExtra * (encaps(n, shape) - L);
}

// Rotations per device per month, under the shared PCS policy.
const rotate = (w) => 30 / w.pcsDays;

// Pairwise contacts per device: everyone in its groups, groups disjoint.
const contacts = (w) => w.g * (w.n - 1);

// Key events in one group per month: removals, and every member's rotations.
const events = (w) => w.removals + w.n * rotate(w);

// Subset difference: header after r leaves are excluded, and labels held.
const beHeader = (n, r) => Math.min(2 * r - 1, n);
const beLabels = (n) => (depth(n) ** 2 + depth(n)) / 2 + 1;

// Leaves a group's tree has excluded by `months`: removed devices, and the
// old leaf of every device re-enrolled to rotate.
const beExcluded = (w, months) => Math.max(1, Math.min(w.n, Math.round(1 + events(w) * months)));

const beMessage = (w, months) => beHeader(w.n, beExcluded(w, months)) * K.beEntry + K.signed + K.secret;

const signedPairwise = (w) => (w.signPairwise ? K.signed : 0);

// Each strategy: the cost of removing one device from one group, of one
// device rotating, of what a device stores, and of catching up.
const STRATEGIES = [
  {
    key: "beekem",
    name: "BeeKEM per document",
    removal(w) {
      const per = K.beeRemoveOp + beeUpdateBytes(w.n, w.shape);
      return {
        up: w.k * per,
        down: w.k * per,
        cpuSend: w.k * (CPU.sign + beeUpdateCpu(w.n, w.shape)),
        cpuRecv: w.k * (CPU.verify + CPU.beeMerge),
      };
    },
    // A new leaf key, so a path update in every document the device is in.
    rotation(w) {
      const docs = w.g * w.k;
      const u = beeUpdateBytes(w.n, w.shape);
      return {
        up: docs * u,
        // Each member of one group receives the updates for that group's documents.
        down: w.k * u,
        cpuSend: docs * (CPU.sign + beeUpdateCpu(w.n, w.shape)),
        cpuRecv: w.k * (CPU.verify + CPU.beeMerge),
      };
    },
    // Bytes of ops one document gets per month.
    perDocMonth(w) {
      const u = beeUpdateBytes(w.n, w.shape);
      return w.removals * (K.beeRemoveOp + u) + w.n * rotate(w) * u;
    },
    storage(w, months) {
      const docs = w.g * w.k;
      if (w.prune) return docs * (2 * w.n * K.beeNode + K.secret * months * events(w));
      return docs * months * this.perDocMonth(w);
    },
    catchUp(w, months) {
      const docs = w.g * w.k;
      const ops = docs * months * this.perDocMonth(w);
      const snapshot = docs * 2 * w.n * K.beeNode;
      // Pruned, a device that missed more than a snapshot loads the snapshot.
      if (w.prune && snapshot < ops) {
        return { bytes: snapshot, cpu: docs * (CPU.verify + CPU.beeMerge) };
      }
      return { bytes: ops, cpu: docs * months * events(w) * (CPU.verify + CPU.beeMerge) };
    },
  },
  {
    key: "dcgka",
    name: "DCGKA per document",
    removal: (w) => pairwiseRemoval(w, w.k),
    rotation: (w) => pairwiseRotation(w, w.g * w.k, w.k),
    storage: (w, months) => pairwiseStorage(w, months, w.g * w.k),
    catchUp: (w, months) => pairwiseCatchUp(w, months, w.g * w.k),
  },
  {
    // Each device broadcasts its own secret to every peer over the pairwise
    // channels, and rotates it at will. Each document has an epoch secret,
    // rotated by hand and on every removal. A document's key is the hash of
    // every member's secret and the document's epoch secret.
    key: "seeded",
    name: "Membership-seeded",
    // The removed device knows every member's secret, so each affected
    // document gets a new epoch secret, sent pairwise to the members left.
    removal: (w) => pairwiseRemoval(w, w.k),
    // Heal each channel and send each contact the device's new secret.
    // Every document key that hashes it changes with no further message.
    rotation(w) {
      const signed = signedPairwise(w);
      return {
        up: contacts(w) * (K.channelHeal + K.seedMsg) + signed,
        down: K.channelHeal + K.seedMsg + signed,
        cpuSend: contacts(w) * (CPU.encaps + CPU.keygen + CPU.seal) + (w.signPairwise ? CPU.sign : 0),
        cpuRecv: CPU.decaps + CPU.seal + (w.signPairwise ? CPU.verify : 0),
      };
    },
    // Each contact's secret history (to derive keys for older content), each
    // document's epoch history, and the channels.
    storage(w, months) {
      const docs = w.g * w.k;
      return (
        contacts(w) * K.secret * months * rotate(w) +
        docs * K.secret * months * w.removals +
        contacts(w) * K.channelState
      );
    },
    // Each contact's rotations (a heal and a secret), and each document's
    // epoch changes.
    catchUp(w, months) {
      const signed = signedPairwise(w);
      const rotations = contacts(w) * months * rotate(w);
      const epochs = w.g * w.k * months * w.removals;
      return {
        bytes: rotations * (K.channelHeal + K.seedMsg + signed) + epochs * (K.seedMsg + signed),
        cpu:
          rotations * (CPU.decaps + CPU.seal + (w.signPairwise ? CPU.verify : 0)) +
          epochs * (CPU.seal + (w.signPairwise ? CPU.verify : 0)),
      };
    },
  },
  {
    key: "broadcast",
    name: "Broadcast encryption (SD)",
    removal(w) {
      const msg = beMessage(w, w.horizon);
      const h = beHeader(w.n, beExcluded(w, w.horizon));
      return {
        up: msg,
        down: msg,
        cpuSend: h * (CPU.seal + depth(w.n) * CPU.prg) + CPU.sign,
        cpuRecv: CPU.verify + depth(w.n) * CPU.prg + CPU.seal,
      };
    },
    // Re-enrollment: in each group, the dealer sends the device fresh labels
    // under a KEM, and rekeys the group to exclude its old leaf.
    rotation(w) {
      const msg = beMessage(w, w.horizon);
      const enroll = K.ct + beLabels(w.n) * (K.label + 8) + 40;
      const h = beHeader(w.n, beExcluded(w, w.horizon));
      return {
        up: w.g * (enroll + msg),
        down: msg,
        cpuSend: w.g * (CPU.encaps + h * (CPU.seal + depth(w.n) * CPU.prg) + CPU.sign),
        cpuRecv: CPU.verify + depth(w.n) * CPU.prg + CPU.seal,
      };
    },
    storage: (w, months) => w.g * (beLabels(w.n) * K.label + K.secret * months * events(w)),
    catchUp(w, months) {
      const msg = beMessage(w, w.horizon + months / 2);
      const n = w.g * months * events(w);
      return { bytes: n * msg, cpu: n * (CPU.verify + depth(w.n) * CPU.prg + CPU.seal) };
    },
  },
];

// A new seed to every remaining member over its channel, once per key that
// changes (`keys`: the group's documents for DCGKA, one group seed otherwise).
function pairwiseRemoval(w, keys) {
  const recipients = Math.max(0, w.n - 2);
  return {
    up: keys * (recipients * K.seedMsg + signedPairwise(w)),
    down: keys * (K.seedMsg + signedPairwise(w)),
    cpuSend: keys * (recipients * CPU.seal + (w.signPairwise ? CPU.sign : 0)),
    cpuRecv: keys * (CPU.seal + (w.signPairwise ? CPU.verify : 0)),
  };
}

// Heal every channel with one KEM step each, then send fresh seeds for every
// key the device holds (`keys`) over the healed channels. A member of one
// group receives one heal and the seeds for that group's keys (`keysPerGroup`).
function pairwiseRotation(w, keys, keysPerGroup) {
  const others = w.n - 1;
  return {
    up: contacts(w) * K.channelHeal + keys * (others * K.seedMsg + signedPairwise(w)),
    down: K.channelHeal + keysPerGroup * (K.seedMsg + signedPairwise(w)),
    cpuSend:
      contacts(w) * (CPU.encaps + CPU.keygen) + keys * (others * CPU.seal + (w.signPairwise ? CPU.sign : 0)),
    cpuRecv: CPU.decaps + keysPerGroup * (CPU.seal + (w.signPairwise ? CPU.verify : 0)),
  };
}

function pairwiseStorage(w, months, keys) {
  return keys * K.secret * months * events(w) + contacts(w) * K.channelState;
}

// While away, a device misses every key event's seed, and one channel heal
// from each contact for each of its rotations.
function pairwiseCatchUp(w, months, keys) {
  const seeds = keys * months * events(w);
  const heals = contacts(w) * months * rotate(w);
  return {
    bytes: seeds * (K.seedMsg + signedPairwise(w)) + heals * K.channelHeal,
    cpu: seeds * (CPU.seal + (w.signPairwise ? CPU.verify : 0)) + heals * CPU.decaps,
  };
}

// Bytes a device sends and receives in an ordinary month: what it would have
// to catch up on after a month away, plus its own rotations.
function monthlyTraffic(s, w) {
  return s.catchUp(w, 1).bytes + rotate(w) * s.rotation(w).up;
}

if (typeof module !== "undefined") {
  module.exports = { K, CPU, STRATEGIES, beeUpdateBytes, beeUpdateCpu, encaps, depth, monthlyTraffic, rotate, contacts, events };
}
