//! Two instances of one keyhive identity.

use beekem::{
    encrypted::encrypt_secret,
    id::TreeId,
    operation::{CgkaChange, CgkaOperation},
    predecessors::Predecessors,
    secret_store::PathNode,
    tree::PathChange,
    treemath::{LeafNodeIndex, TreeNodeIndex},
};
use dupe::Dupe;
use keyhive_core::{
    principal::document::id::DocumentId,
    test_utils::{Instance, TestContext, TestResult as Result},
};
use keyhive_crypto::share_key::{ShareKey, ShareSecretKey};
use keyline::power::Power::Read;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::collections::{BTreeMap, HashSet};

/// One of `who`'s own prekeys it would use to join `doc`.
async fn own_prekey(who: &Instance, doc: DocumentId) -> ShareKey {
    who.get_individual(who.id())
        .await
        .expect("an instance holds its own prekeys")
        .pick_prekey(doc)
        .await
        .expect("an individual has a prekey")
}

/// The current CGKA op heads for `doc` as `observer` sees them.
async fn cgka_heads(observer: &Instance, doc: DocumentId) -> Predecessors {
    let ops = observer.cgka_ops_for_doc(&doc).await.unwrap();
    let referenced: HashSet<_> = ops
        .iter()
        .flat_map(|op| op.payload().predecessors().iter().copied())
        .collect();
    ops.iter()
        .map(|op| op.digest())
        .filter(|d| !referenced.contains(d))
        .collect()
}

async fn an_update(who: &Instance, doc: DocumentId) -> Box<PathChange> {
    who.cgka_ops_for_doc(&doc)
        .await
        .unwrap()
        .iter()
        .find_map(|op| match &op.payload().change {
            CgkaChange::Update { new_path, .. } => Some(new_path.clone()),
            _ => None,
        })
        .expect("an update was produced")
}

/// Alice's document, with Bob reading it and one update in its history.
async fn doc_shared_with_bob(ctx: &mut TestContext) -> Result<(Instance, Instance, DocumentId)> {
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;
    alice.add_member(bob.id(), design_doc.dupe(), Read).await?;
    ctx.encrypt(&alice, design_doc.dupe(), b"warm up").await?;
    ctx.sync_all_unsent().await?;
    Ok((alice, bob, design_doc))
}

/// The same document with a second instance of alice that holds her secrets.
async fn doc_with_a_second_instance(
    ctx: &mut TestContext,
) -> Result<(Instance, Instance, Instance, DocumentId)> {
    let (alice, bob, design_doc) = doc_shared_with_bob(ctx).await?;
    let alice_replica = ctx
        .new_keyhive_instance_for(&alice, "alice-replica")
        .await?;
    ctx.share_prekey_secrets(&alice, &alice_replica).await?;
    ctx.sync_all_unsent().await?;
    Ok((alice, alice_replica, bob, design_doc))
}

#[tokio::test]
async fn a_forged_leaf_key_still_leaves_one_key_at_the_leaf() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let (alice, bob, design_doc) = doc_shared_with_bob(&mut ctx).await?;
    let mut new_path = an_update(&alice, design_doc.dupe()).await;

    // A peer can put whatever key it likes in a signed `PathChange`'s `leaf_pk`. The
    // first node is then taken to be encrypted by that key, which takes no secret.
    let forged_pk = own_prekey(&bob, design_doc.dupe()).await;
    let leaf = TreeNodeIndex::from(LeafNodeIndex::new(new_path.leaf_idx));
    let node_sk = ShareSecretKey::generate(&mut UnwrapErr(SysRng));
    let entry = encrypt_secret(
        TreeId::from(design_doc.dupe()),
        &node_sk,
        &node_sk,
        &forged_pk,
    )?;
    new_path.path[0].1 = PathNode {
        pk: node_sk.share_key(),
        sk: BTreeMap::from([(leaf, entry)]),
    };
    new_path.leaf_pk = forged_pk;
    let op = CgkaOperation {
        doc_id: TreeId::from(design_doc.dupe()),
        predecessors: cgka_heads(&bob, design_doc.dupe()).await,
        change: CgkaChange::Update {
            new_path,
            predecessor_secrets: Vec::new(),
        },
    };
    let signed = alice.sign_cgka_op(op).await.map_err(|e| e.to_string())?;
    bob.receive_cgka_op(signed)
        .await
        .map_err(|e| e.to_string())?;

    // Alice's leaf comes out of the merge holding one key whatever was put in `leaf_pk`,
    // so bob still has a single key to encrypt to.
    ctx.encrypt(&bob, design_doc, b"after").await?;
    Ok(())
}

#[tokio::test]
async fn the_instance_that_lost_the_leaf_reads_again_once_it_has_the_winning_secret() -> Result<()>
{
    let mut ctx = TestContext::new().await;
    let (alice, alice_replica, bob, design_doc) = doc_with_a_second_instance(&mut ctx).await?;

    // Neither rotation has seen the other, so both land on the shared leaf and only one
    // of the two keys survives the merge.
    let (_, (alice_key, _)) = alice.force_pcs_update(design_doc.dupe()).await?;
    let (_, (replica_key, _)) = alice_replica.force_pcs_update(design_doc.dupe()).await?;

    // Bob merges both and writes, so his path encrypts to whichever key survived.
    ctx.sync(&alice, &bob).await?;
    ctx.sync(&alice_replica, &bob).await?;
    let after = ctx.encrypt(&bob, design_doc.dupe(), b"after").await?;
    ctx.sync(&bob, &alice).await?;
    ctx.sync(&bob, &alice_replica).await?;

    let alice_can_decrypt = alice
        .try_decrypt_content(design_doc.dupe(), &after)
        .await
        .is_ok();
    let alice_replica_can_decrypt = alice_replica
        .try_decrypt_content(design_doc.dupe(), &after)
        .await
        .is_ok();
    // The merge keeps the lower of the two keys, so the instance that sampled it is the
    // one holding the secret bob's path encrypted to.
    assert_eq!(
        alice_can_decrypt,
        alice_key < replica_key,
        "whichever instance's key sorts lower is the one that can derive the root"
    );
    assert_ne!(
        alice_can_decrypt, alice_replica_can_decrypt,
        "and only one of the two can, until they exchange secrets"
    );

    // The one that lost cannot derive that key until secrets are shared and ops are
    // synced between replicas.
    ctx.share_prekey_secrets(&alice, &alice_replica).await?;
    ctx.share_prekey_secrets(&alice_replica, &alice).await?;
    ctx.sync_all_unsent().await?;

    assert_eq!(
        alice
            .try_decrypt_content(design_doc.dupe(), &after)
            .await?
            .plaintext,
        b"after".to_vec(),
        "both instances should be able to decrypt after sharing secrets and syncing ops"
    );
    assert_eq!(
        alice_replica
            .try_decrypt_content(design_doc, &after)
            .await?
            .plaintext,
        b"after".to_vec(),
        "both instances should be able to decrypt after sharing secrets and syncing ops"
    );
    Ok(())
}

#[tokio::test]
async fn writes_made_during_a_partition_survive_the_merge() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let (alice, alice_replica, bob, doc) = doc_with_a_second_instance(&mut ctx).await?;

    // Each instance rotates without seeing the other and writes under the key it just
    // rotated. One of those two keys is about to lose the merge.
    alice.force_pcs_update(doc.dupe()).await?;
    let from_alice = ctx
        .encrypt(&alice, doc.dupe(), b"written in the partition")
        .await?;
    alice_replica.force_pcs_update(doc.dupe()).await?;
    let from_alice_replica = ctx
        .encrypt(&alice_replica, doc.dupe(), b"also written in the partition")
        .await?;

    // Heal completely by exchanging secrets and syncing operations.
    ctx.share_prekey_secrets(&alice, &alice_replica).await?;
    ctx.share_prekey_secrets(&alice_replica, &alice).await?;
    ctx.sync_all_unsent().await?;

    for (name, who) in [
        ("the first", &alice),
        ("the second", &alice_replica),
        ("bob", &bob),
    ] {
        assert_eq!(
            who.try_decrypt_content(doc.dupe(), &from_alice)
                .await?
                .plaintext,
            b"written in the partition".to_vec(),
            "{name} reads what the first instance wrote during the partition"
        );
        assert_eq!(
            who.try_decrypt_content(doc.dupe(), &from_alice_replica)
                .await?
                .plaintext,
            b"also written in the partition".to_vec(),
            "{name} reads what the second instance wrote during the partition"
        );
    }
    Ok(())
}
