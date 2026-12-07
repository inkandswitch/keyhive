//! What one BeeKEM update costs with the `MLKEM768-ECDH-P384` composite, and
//! what `MLKEM1024-ECDH-P384` would add: the update's encapsulations, its
//! size on the wire, the time to make it, and the time for another member to
//! merge it and decrypt the root, across tree shapes.
//!
//! Sizes for ML-KEM-1024 are exact projections: each encapsulation's
//! ciphertext grows by 480 bytes (1088 → 1568) and each new key by 384
//! (1184 → 1568). Time is measured with ML-KEM-768; per encapsulation,
//! ML-KEM-1024 adds about 20 µs natively and 30–40 µs in Wasm (see
//! `mlkem768_p384`'s `costs`), next to about 0.5 ms and 1.9 ms for the whole
//! composite encapsulation. In Wasm, the crypto-bound times here scale by
//! about 3.8.
//!
//! The columns: encapsulations in the update (`encaps`), inner nodes on its
//! path (`nodes`), root secrets of earlier updates it wraps (`preds`), its
//! signed frame's size, and the times.
//!
//! ```sh
//! cargo bench -p keyhive_core --features test_utils --bench bench_cgka_kem_sizes
//! ```

use beekem::{
    cgka::{Cgka, NoImplicitRemoves},
    id::TreeId,
    keys::ShareKeyMap,
    operation::{CgkaChange, CgkaOperation},
    test_utils::{member, Member, NO_CITATIONS},
};
use dupe::Dupe;
use future_form::Local;
use futures::executor::block_on;
use keyhive_codec::traits::Encode;
use keyhive_crypto::{share_key::ShareSecretKey, signer::memory::MemorySigner, verified::Verified};
use nonempty::NonEmpty;
use rand::rngs::StdRng;
use std::{sync::Arc, time::Instant};

/// Bytes ML-KEM-1024 adds to each encapsulation's ciphertext.
const CT_GROWTH: usize = 1568 - 1088;

/// Bytes ML-KEM-1024 adds to each encapsulation key.
const KEY_GROWTH: usize = 1568 - 1184;

fn main() {
    println!(
        "{:<12} {:>5} {:>8} {:>6} {:>6} {:>10} {:>10} {:>9} {:>9}",
        "shape",
        "n",
        "encaps",
        "nodes",
        "preds",
        "bytes 768",
        "bytes 1024",
        "update ms",
        "merge ms"
    );
    for n in [2, 16, 64, 256] {
        report("blank", n, Fixture::with_blank_nodes(n));
        report("synced", n, Fixture::synced(n));
        report(
            "concurrent",
            n,
            Fixture::synced_then_concurrent(n, 4.min(n)),
        );
    }
}

/// The last member updates twice; member 0 merges both updates and decrypts
/// the root. Only the second update and its merge are timed: the first brings
/// the author's and the reader's replicas up to date with the tree's history,
/// as replicas that followed the tree would be.
fn report(shape: &str, n: usize, mut fixture: Fixture) {
    let author = n - 1;
    let runs: Vec<_> = (0..3)
        .map(|_| fixture.timed_second_update(author))
        .collect();
    let (first, op, update_ms) = runs
        .into_iter()
        .min_by(|a, b| a.2.total_cmp(&b.2))
        .expect("three runs");

    let merge_ms = (0..3)
        .map(|_| {
            let mut reader = fixture.replica(0);
            reader
                .merge_concurrent_operation(first.dupe())
                .expect("the first update follows the tree");
            let _ = reader.decrypt_current_group_secret();
            let start = Instant::now();
            reader
                .merge_concurrent_operation(op.dupe())
                .expect("the second update follows the first");
            reader
                .decrypt_current_group_secret()
                .expect("the reader can decrypt the root");
            start.elapsed().as_secs_f64() * 1e3
        })
        .fold(f64::INFINITY, f64::min);

    let CgkaChange::Update {
        new_path,
        predecessor_secrets,
    } = &op.payload().change
    else {
        unreachable!("an update")
    };
    let encaps: usize = new_path.path.iter().map(|(_, node)| node.sk.len()).sum();
    let nodes = new_path.path.len();
    let preds = predecessor_secrets.len();
    let bytes = op.signed().encode().into_bytes().len();
    let bytes_1024 = bytes + encaps * CT_GROWTH + (nodes + 1) * KEY_GROWTH;
    println!(
        "{shape:<12} {n:>5} {encaps:>8} {nodes:>6} {preds:>6} {bytes:>10} {bytes_1024:>10} {update_ms:>9.1} {merge_ms:>9.1}"
    );
}

/// One tree that every operation is merged into, and each member's secrets.
///
/// `timed_second_update` and `report` rely on its replicas being fresh: a
/// replica made from the tree has not derived the root secrets of earlier
/// updates, and its first update derives them all (one decapsulation each).
/// That is why only the second update is timed.
struct Fixture {
    tree: Cgka<NoImplicitRemoves>,
    members: Vec<Member>,
    secrets: Vec<ShareKeyMap>,
    rng: StdRng,
}

impl Fixture {
    /// `count` members, all added by the first; only the first has updated,
    /// so every other leaf's path is blank.
    fn with_blank_nodes(count: usize) -> Self {
        let mut rng = rand::make_rng::<StdRng>();
        let doc_id = TreeId::from(&MemorySigner::generate(&mut rng).0);
        let members: Vec<Member> = (0..count).map(|_| member(&mut rng)).collect();
        let secrets: Vec<ShareKeyMap> = members.iter().map(leaf_secret).collect();
        let mut tree = Cgka::new(
            doc_id,
            members[0].id.clone(),
            secrets[0].clone(),
            NoImplicitRemoves,
        );
        let adds = NonEmpty::from_vec(
            members
                .iter()
                .map(|m| (m.id.clone(), m.pk.dupe(), None, NO_CITATIONS))
                .collect::<Vec<_>>(),
        )
        .expect("at least one member");
        block_on(tree.add_multiple::<Local, _, _>(adds, &members[0].signer, &mut rng))
            .expect("adding new members succeeds");
        let mut fixture = Fixture {
            tree,
            members,
            secrets,
            rng,
        };
        fixture.update_in_turn(&[0]);
        fixture
    }

    /// Every member has updated in turn: no blank nodes, no conflict keys.
    fn synced(count: usize) -> Self {
        let mut fixture = Self::with_blank_nodes(count);
        fixture.update_in_turn(&Vec::from_iter(1..count));
        fixture
    }

    /// Synced, then the first `concurrent` members update concurrently and
    /// all their updates are merged, leaving conflict keys on their paths.
    fn synced_then_concurrent(count: usize, concurrent: usize) -> Self {
        let mut fixture = Self::synced(count);
        let ops: Vec<_> = (0..concurrent).map(|i| fixture.update_from(i).0).collect();
        fixture.merge_all(ops);
        fixture
    }

    fn replica(&self, i: usize) -> Cgka<NoImplicitRemoves> {
        self.tree
            .with_new_owner(self.members[i].id.clone(), self.secrets[i].clone())
            .expect("the member is in the tree")
    }

    /// An update by member `i` from the tree as it stands, without merging
    /// it. Member `i` keeps its new secret.
    fn update_from(&mut self, i: usize) -> (Arc<Verified<CgkaOperation>>, f64) {
        let mut replica = self.replica(i);
        let sk = ShareSecretKey::generate(&mut self.rng);
        let start = Instant::now();
        let (_pcs_key, op, (pk, sk)) = block_on(replica.update::<Local, _, _>(
            sk.share_key(),
            sk,
            &self.members[i].signer,
            &mut self.rng,
        ))
        .expect("a member can update");
        let ms = start.elapsed().as_secs_f64() * 1e3;
        self.secrets[i].insert(pk, sk);
        (Arc::new(op), ms)
    }

    /// Two updates by member `i` from one replica of the tree as it stands,
    /// neither merged into the tree, and the time the second took.
    fn timed_second_update(
        &mut self,
        i: usize,
    ) -> (
        Arc<Verified<CgkaOperation>>,
        Arc<Verified<CgkaOperation>>,
        f64,
    ) {
        let mut replica = self.replica(i);
        let update = |replica: &mut Cgka<NoImplicitRemoves>, rng: &mut StdRng| {
            let sk = ShareSecretKey::generate(rng);
            let start = Instant::now();
            let (_pcs_key, op, _key_pair) = block_on(replica.update::<Local, _, _>(
                sk.share_key(),
                sk,
                &self.members[i].signer,
                rng,
            ))
            .expect("a member can update");
            (Arc::new(op), start.elapsed().as_secs_f64() * 1e3)
        };
        let (first, _) = update(&mut replica, &mut self.rng);
        let (second, ms) = update(&mut replica, &mut self.rng);
        (first, second, ms)
    }

    fn update_in_turn(&mut self, who: &[usize]) {
        for &i in who {
            let (op, _) = self.update_from(i);
            self.merge_all([op]);
        }
    }

    fn merge_all<I: IntoIterator<Item = Arc<Verified<CgkaOperation>>>>(&mut self, ops: I) {
        for op in ops {
            self.tree
                .merge_concurrent_operation(op)
                .expect("operations arrive in causal order");
        }
    }
}

fn leaf_secret(m: &Member) -> ShareKeyMap {
    let mut secrets = ShareKeyMap::new();
    secrets.insert(m.pk.dupe(), m.sk.clone());
    secrets
}
