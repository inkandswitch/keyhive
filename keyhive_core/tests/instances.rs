//! Two keyhive instances sharing one identity, its signing key and its secrets.

use dupe::Dupe;
use keyhive_content::{encrypted::EncryptedContent, store::memory::MemoryCiphertextStore};
use keyhive_core::{
    keyhive::Keyhive,
    listener::no_listener::NoListener,
    principal::document::id::DocumentId,
    test_utils::{
        content_ref, EventKind, Hive, Instance, TestContext, TestError, TestResult as Result,
    },
};
use keyhive_crypto::signer::memory::MemorySigner;
use keyline::power::Power::{self, Admin, Edit, Read};
use keyline_memory::MemoryKeyline;
use rand::{rand_core::UnwrapErr, rngs::SysRng};

#[tokio::test]
async fn two_instances_of_one_identity_are_one_member() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let bob = ctx.individual("bob").await?;
    let alice = ctx.individual("alice").await?;
    let alice_replica = ctx
        .new_keyhive_instance_for(&alice, "alice-replica")
        .await?;
    let design_doc = ctx.doc(&bob, "design_doc").await?;

    bob.add_member(alice.id(), design_doc.dupe(), Read).await?;

    let raw = bob.reachable_members(design_doc.dupe()).await?;
    assert_eq!(
        raw.len(),
        2,
        "bob and alice, and no third entry for alice's second instance"
    );

    let members = ctx.named(raw);
    assert_eq!(members.get("alice"), Some(&Read));
    assert_eq!(
        bob.access_for_doc(alice_replica.id(), design_doc).await?,
        Some(Read),
        "a delegation to one instance is a delegation to the identity"
    );
    Ok(())
}

#[tokio::test]
async fn either_instance_signs_as_the_identity() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let alice_replica = ctx
        .new_keyhive_instance_for(&alice, "alice-replica")
        .await?;
    let carol = ctx.individual("carol").await?;
    ctx.share_prekey_secrets(&alice, &alice_replica).await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;
    ctx.sync_all_unsent().await?;

    alice_replica
        .add_member(carol.id(), design_doc.dupe(), Admin)
        .await?;

    assert_eq!(
        alice_replica
            .access_for_doc(carol.id(), design_doc.dupe())
            .await?,
        Some(Admin)
    );

    // Instances are separate replicas, so the first one learns of the delegation by sync like
    // anyone else.
    assert_eq!(
        alice.access_for_doc(carol.id(), design_doc.dupe()).await?,
        None,
        "the first instance doesn't know about the delegation yet"
    );
    ctx.sync_all_unsent().await?;
    assert_eq!(
        alice.access_for_doc(carol.id(), design_doc).await?,
        Some(Admin),
        "the first instance honours what the second signed"
    );
    Ok(())
}

#[tokio::test]
async fn a_sibling_needs_the_prekey_secrets_to_open_an_invitation() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let bob = ctx.individual("bob").await?;
    let alice = ctx.individual("alice").await?;
    let alice_replica = ctx
        .new_keyhive_instance_for(&alice, "alice-replica")
        .await?;
    let design_doc = ctx.doc(&bob, "design_doc").await?;

    bob.add_member(alice.id(), design_doc.dupe(), Read).await?;
    let ct = ctx
        .encrypt(&bob, design_doc.dupe(), b"invitation content")
        .await?;
    ctx.sync_all_unsent().await?;

    // Both instances are members.
    assert_eq!(
        bob.access_for_doc(alice_replica.id(), design_doc.dupe())
            .await?,
        Some(Read)
    );

    // Exactly one of them holds the secret key.
    let alice_can = alice.can_decrypt_content(design_doc.dupe(), &ct).await?;
    let replica_can = alice_replica
        .can_decrypt_content(design_doc.dupe(), &ct)
        .await?;
    assert!(
        alice_can ^ replica_can,
        "only one instance was invited, so only one can read"
    );
    let (invited, sibling) = if alice_can {
        (&alice, &alice_replica)
    } else {
        (&alice_replica, &alice)
    };
    assert!(invited.has_document(design_doc.dupe()).await);
    assert!(
        !sibling.has_document(design_doc.dupe()).await,
        "the sibling cannot open the invitation yet, so it has no CGKA graph"
    );

    let stuck = sibling.stats().await.pending_total();
    assert!(
        stuck > 0,
        "the sibling's key-agreement events should be waiting, not discarded"
    );
    assert_eq!(
        ctx.pending_events_of_kind(sibling, EventKind::CgkaOperation)
            .await,
        stuck,
        "everything waiting on the sibling is key agreement, not something else"
    );
    assert_eq!(
        invited.stats().await.pending_total(),
        0,
        "the invited instance has nothing waiting"
    );

    let drained = ctx.share_prekey_secrets(invited, sibling).await?;

    assert_eq!(
        drained, stuck,
        "importing the secrets drained exactly those"
    );
    assert_eq!(sibling.stats().await.pending_total(), 0);
    assert!(sibling.has_document(design_doc.dupe()).await);
    assert!(
        sibling.can_decrypt_content(design_doc, &ct).await?,
        "and now the sibling can read it"
    );
    Ok(())
}

#[tokio::test]
async fn two_instances_creating_documents_independently_converge() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let alice_replica = ctx
        .new_keyhive_instance_for(&alice, "alice-replica")
        .await?;
    let reader = ctx.individual("reader").await?;

    // Each instance holds the other's prekey secrets, like two clients sharing storage.
    ctx.share_prekey_secrets(&alice, &alice_replica).await?;
    ctx.share_prekey_secrets(&alice_replica, &alice).await?;

    // Neither instance knows about the other's document when it makes it.
    let from_alice = ctx.doc(&alice, "notes").await?;
    alice
        .add_member(reader.id(), from_alice.dupe(), Read)
        .await?;
    alice.force_pcs_update(from_alice.dupe()).await?;

    let replica_doc = ctx.doc(&alice_replica, "design_doc").await?;
    alice_replica
        .add_member(reader.id(), replica_doc.dupe(), Read)
        .await?;
    alice_replica.force_pcs_update(replica_doc.dupe()).await?;

    ctx.sync(&alice, &alice_replica).await?;
    ctx.sync(&alice_replica, &alice).await?;

    assert!(
        alice.has_document(replica_doc.dupe()).await,
        "alice learned about the document the replica made"
    );
    assert!(
        alice_replica.has_document(from_alice.dupe()).await,
        "and the replica about alice's"
    );
    assert_eq!(alice.stats().await.pending_total(), 0);
    assert_eq!(
        alice_replica.stats().await.pending_total(),
        0,
        "neither instance was left holding an event it could not place"
    );

    let alice_wrote = ctx
        .encrypt(&alice, from_alice.dupe(), b"from alice")
        .await?;
    let replica_wrote = ctx
        .encrypt(&alice_replica, replica_doc.dupe(), b"from the replica")
        .await?;

    ctx.sync(&alice, &reader).await?;
    ctx.sync(&alice_replica, &reader).await?;

    assert_eq!(
        reader
            .try_decrypt_content(from_alice, &alice_wrote)
            .await?
            .plaintext,
        b"from alice".to_vec()
    );
    assert_eq!(
        reader
            .try_decrypt_content(replica_doc, &replica_wrote)
            .await?
            .plaintext,
        b"from the replica".to_vec(),
        "one reader, two instances, both documents"
    );
    assert_eq!(
        reader.stats().await.pending_total(),
        0,
        "and nothing it was sent is stuck"
    );
    Ok(())
}

#[tokio::test]
async fn a_revocation_and_a_redelegation_reach_the_other_instance() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let alice_replica = ctx
        .new_keyhive_instance_for(&alice, "alice-replica")
        .await?;
    let reader = ctx.individual("reader").await?;

    let design_doc = ctx.doc(&alice, "design_doc").await?;

    // When revoking and re-delegating, the second delegation cannot be applied until the
    // revocation has been.
    alice
        .add_member(reader.id(), design_doc.dupe(), Read)
        .await?;
    alice
        .revoke_member(reader.id(), true, design_doc.dupe())
        .await?;
    alice
        .add_member(reader.id(), design_doc.dupe(), Read)
        .await?;
    alice.force_pcs_update(design_doc.dupe()).await?;
    ctx.share_prekey_secrets(&alice, &alice_replica).await?;

    ctx.sync(&alice, &alice_replica).await?;
    assert_eq!(
        alice_replica.stats().await.pending_total(),
        0,
        "the replica applied the revocation and the delegation that followed it"
    );
    assert_eq!(
        alice_replica
            .access_for_doc(reader.id(), design_doc.dupe())
            .await?,
        Some(Read),
        "and ended on the re-delegation rather than the revocation"
    );

    let replica_wrote = ctx
        .encrypt(
            &alice_replica,
            design_doc.dupe(),
            b"after the re-delegation",
        )
        .await?;
    ctx.sync(&alice, &reader).await?;
    ctx.sync(&alice_replica, &reader).await?;

    assert_eq!(
        reader
            .try_decrypt_content(design_doc, &replica_wrote)
            .await?
            .plaintext,
        b"after the re-delegation".to_vec(),
        "the document is public again, so the reader reads what the replica wrote"
    );
    assert_eq!(
        reader.stats().await.pending_total(),
        0,
        "and nothing it was sent is stuck"
    );
    Ok(())
}

#[tokio::test]
async fn a_peer_cannot_read_an_instance_it_has_not_heard_from() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let alice_replica = ctx
        .new_keyhive_instance_for(&alice, "alice-replica")
        .await?;
    let bob = ctx.individual("bob").await?;
    ctx.share_prekey_secrets(&alice, &alice_replica).await?;

    let design_doc = ctx.doc(&alice, "design_doc").await?;
    alice.add_member(bob.id(), design_doc.dupe(), Read).await?;
    ctx.sync(&alice, &alice_replica).await?;

    let replica_wrote = ctx
        .encrypt(&alice_replica, design_doc.dupe(), b"written on the replica")
        .await?;

    // Everything alice has, which is everything except the replica's write.
    ctx.sync(&alice, &bob).await?;
    assert!(
        bob.has_document(design_doc.dupe()).await,
        "bob has the document itself"
    );
    assert!(
        !bob.can_decrypt_content(design_doc.dupe(), &replica_wrote)
            .await?,
        "but not the key agreement the replica's write went under"
    );

    ctx.sync(&alice_replica, &bob).await?;
    assert_eq!(
        bob.try_decrypt_content(design_doc, &replica_wrote)
            .await?
            .plaintext,
        b"written on the replica".to_vec(),
        "the second round completes it"
    );
    assert_eq!(
        bob.stats().await.pending_total(),
        0,
        "with nothing left over from the first round"
    );
    Ok(())
}

#[tokio::test]
async fn prekey_secrets_do_not_cross_between_identities() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;

    match ctx.share_prekey_secrets(&alice, &bob).await {
        Err(TestError::DifferentIdentity { from, to }) => {
            assert_eq!(from, "alice");
            assert_eq!(to, "bob");
        }
        other => panic!("prekey secrets are not transferable between identities, got {other:?}"),
    }
    Ok(())
}

// This is a sanity check for the test harness.
#[tokio::test]
async fn a_keyhive_built_outside_the_context_can_join_the_cast() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    // Built with the library's own constructors rather than by the context, which is the
    // point: a test that needs an instance the context would not produce is not stuck.
    let mut csprng = UnwrapErr(SysRng);
    let signer = MemorySigner::generate(&mut csprng);
    let built: Hive = Keyhive::generate(
        signer,
        MemoryCiphertextStore::new(),
        NoListener,
        MemoryKeyline::new(),
        csprng,
    )
    .await?;
    let outsider = ctx.adopt(built, "outsider").await?;

    alice
        .add_member(outsider.id(), design_doc.dupe(), Read)
        .await?;
    let ct = ctx
        .encrypt(&alice, design_doc.dupe(), b"for the outsider")
        .await?;
    ctx.sync_all_unsent().await?;

    assert_eq!(
        alice
            .access_for_doc(outsider.id(), design_doc.dupe())
            .await?,
        Some(Read),
        "alice treats it as a member"
    );
    assert_eq!(
        outsider
            .try_decrypt_content(design_doc.dupe(), &ct)
            .await?
            .plaintext,
        b"for the outsider".to_vec(),
        "and it reads what it was given, so it is fully in the sync arrangement"
    );
    assert_eq!(
        ctx.named(alice.reachable_members(design_doc).await?)
            .get("outsider"),
        Some(&Read),
        "and it is named in assertions like anyone else"
    );
    Ok(())
}

/// A second instance claims a name like anything else. It is not in the identifier-to-name
/// map, which holds one entry per identity, so it has to be checked against separately.
#[tokio::test]
async fn a_second_instance_takes_its_name_too() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    ctx.new_keyhive_instance_for(&alice, "alice_phone").await?;

    for taken in ["alice", "alice_phone"] {
        match ctx.doc(&alice, taken).await {
            Err(TestError::NameTaken { name }) => assert_eq!(name, taken),
            other => panic!("{taken:?} is taken, got {other:?}"),
        }
    }
    Ok(())
}

#[tokio::test]
async fn the_second_instance_writes_and_a_member_reads_it() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let alice_replica = ctx
        .new_keyhive_instance_for(&alice, "alice-replica")
        .await?;
    let bob = ctx.individual("bob").await?;
    ctx.share_prekey_secrets(&alice, &alice_replica).await?;

    let design_doc = ctx.doc(&alice, "design_doc").await?;
    alice.add_member(bob.id(), design_doc.dupe(), Read).await?;
    ctx.sync_all_unsent().await?;

    let ct = ctx
        .encrypt(&alice_replica, design_doc.dupe(), b"written by the replica")
        .await?;
    ctx.sync_all_unsent().await?;

    assert_eq!(
        bob.try_decrypt_content(design_doc, &ct).await?.plaintext,
        b"written by the replica".to_vec(),
        "bob reads what the second instance wrote, not only what the first did"
    );
    Ok(())
}

#[tokio::test]
async fn the_second_instance_writes_to_a_document_owned_through_a_group() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let alice_replica = ctx
        .new_keyhive_instance_for(&alice, "alice-replica")
        .await?;
    let bob = ctx.individual("bob").await?;
    ctx.share_prekey_secrets(&alice, &alice_replica).await?;

    let owners = ctx.group(&alice, "owners").await?;
    let design_doc = ctx
        .doc_with_coparents(&alice, "design_doc", &[owners])
        .await?;
    alice.add_member(bob.id(), design_doc.dupe(), Read).await?;
    ctx.sync_all_unsent().await?;

    let ct = ctx
        .encrypt(&alice_replica, design_doc.dupe(), b"written by the replica")
        .await?;
    ctx.sync_all_unsent().await?;

    assert_eq!(
        bob.try_decrypt_content(design_doc, &ct).await?.plaintext,
        b"written by the replica".to_vec(),
        "bob reads the write even though alice reaches the document through a group"
    );
    Ok(())
}

#[tokio::test]
async fn a_relay_carries_the_second_instances_write_to_a_reader() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let alice_replica = ctx
        .new_keyhive_instance_for(&alice, "alice-replica")
        .await?;
    let relay = ctx.individual("relay").await?;
    let bob = ctx.individual("bob").await?;

    let design_doc = ctx.doc(&alice, "design_doc").await?;
    alice
        .add_member(relay.id(), design_doc.dupe(), Read)
        .await?;
    alice.add_member(bob.id(), design_doc.dupe(), Read).await?;
    alice.force_pcs_update(design_doc.dupe()).await?;
    ctx.share_prekey_secrets(&alice, &alice_replica).await?;
    ctx.sync(&alice, &alice_replica).await?;

    let ct = ctx
        .encrypt(
            &alice_replica,
            design_doc.dupe(),
            b"relayed from the replica",
        )
        .await?;

    // Both instances to the relay, and only then the relay onward. Bob is never sent
    // anything by either instance directly.
    ctx.sync(&alice, &relay).await?;
    ctx.sync(&alice_replica, &relay).await?;
    ctx.sync(&relay, &bob).await?;

    assert_eq!(
        bob.try_decrypt_content(design_doc, &ct).await?.plaintext,
        b"relayed from the replica".to_vec(),
        "the relay carried the second instance's write through to a reader"
    );
    Ok(())
}

type Ciphertext = EncryptedContent<Vec<u8>, [u8; 32]>;

/// A document, a second instance of its owner, and another member whose addition blanks
/// the path so the next write has to rotate the leaf the two instances share.
///
/// `can` is that other member's access. It only needs to be [`Power::Edit`] where a test
/// has them write.
async fn two_instances_of_one_writer(
    ctx: &mut TestContext,
    can: Power,
) -> Result<(Instance, Instance, Instance, DocumentId)> {
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;
    alice.add_member(bob.id(), design_doc.dupe(), can).await?;
    ctx.sync_all_unsent().await?;

    let alice_replica = ctx
        .new_keyhive_instance_for(&alice, "alice-replica")
        .await?;
    ctx.share_prekey_secrets(&alice, &alice_replica).await?;
    ctx.sync_all_unsent().await?;
    Ok((alice, alice_replica, bob, design_doc))
}

/// Write, asserting that it had to rotate its key in the CGKA group.
async fn write_rotating(who: &Instance, doc: DocumentId, content: &[u8]) -> Result<Ciphertext> {
    let out = who
        .try_encrypt_content(doc, &content_ref(content), &[], content)
        .await?;
    assert!(
        out.update_op().is_some(),
        "this write was supposed to rotate its key in the CGKA group"
    );
    Ok(out.encrypted_content().clone())
}

#[tokio::test]
async fn an_instance_reads_what_its_replica_wrote_after_a_rotation() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let (alice, alice_replica, _bob, design_doc) =
        two_instances_of_one_writer(&mut ctx, Read).await?;

    let ct = write_rotating(&alice_replica, design_doc.dupe(), b"written by the replica").await?;
    ctx.share_prekey_secrets(&alice_replica, &alice).await?;
    ctx.sync_all_unsent().await?;

    assert_eq!(
        alice.try_decrypt_content(design_doc, &ct).await?.plaintext,
        b"written by the replica".to_vec(),
        "the rotation's key reached the other instance so it can still decrypt"
    );
    Ok(())
}

#[tokio::test]
async fn an_instance_adopts_a_leaf_secret_that_arrives_after_the_rotation() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let (alice, alice_replica, _bob, design_doc) =
        two_instances_of_one_writer(&mut ctx, Read).await?;

    let ct = write_rotating(&alice_replica, design_doc.dupe(), b"written by the replica").await?;

    // The operation reaches alice before the secret it sampled does.
    ctx.sync_all_unsent().await?;
    ctx.share_prekey_secrets(&alice_replica, &alice).await?;

    assert_eq!(
        alice.try_decrypt_content(design_doc, &ct).await?.plaintext,
        b"written by the replica".to_vec(),
        "the secret is adopted when it arrives"
    );
    Ok(())
}

#[tokio::test]
async fn an_instance_reads_what_its_replica_forced_a_pcs_update_for() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let (alice, alice_replica, _bob, design_doc) =
        two_instances_of_one_writer(&mut ctx, Read).await?;

    alice_replica.force_pcs_update(design_doc.dupe()).await?;
    let content = b"after a forced update";
    let written = alice_replica
        .try_encrypt_content(design_doc.dupe(), &content_ref(content), &[], content)
        .await?;
    assert!(
        written.update_op().is_none(),
        "the forced update already rotated, so this write must not rotate again, or this \
         test is just `an_instance_adopts_a_leaf_secret_that_arrives_after_the_rotation`"
    );
    ctx.share_prekey_secrets(&alice_replica, &alice).await?;
    ctx.sync_all_unsent().await?;

    assert_eq!(
        alice
            .try_decrypt_content(design_doc, written.encrypted_content())
            .await?
            .plaintext,
        content.to_vec(),
        "a forced update keeps its leaf key reachable, just like an ordinary rotation"
    );
    Ok(())
}

#[tokio::test]
async fn an_instance_adopts_a_leaf_secret_carried_by_an_archive() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let (alice, alice_replica, _bob, design_doc) =
        two_instances_of_one_writer(&mut ctx, Read).await?;

    let ct = write_rotating(&alice_replica, design_doc.dupe(), b"written by the replica").await?;
    ctx.sync_all_unsent().await?;

    alice
        .ingest_archive(alice_replica.into_archive().await?)
        .await?;

    assert_eq!(
        alice.try_decrypt_content(design_doc, &ct).await?.plaintext,
        b"written by the replica".to_vec(),
        "an archive's prekey secrets are adopted into the documents that need them"
    );
    Ok(())
}

#[tokio::test]
async fn concurrent_rotations_at_a_shared_leaf_converge() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let (alice, alice_replica, bob, design_doc) =
        two_instances_of_one_writer(&mut ctx, Edit).await?;

    // Neither write has seen the other's rotation, so both are inserted at the shared leaf.
    write_rotating(&alice, design_doc.dupe(), b"from alice").await?;
    write_rotating(&alice_replica, design_doc.dupe(), b"from the replica").await?;

    ctx.share_prekey_secrets(&alice_replica, &alice).await?;
    ctx.share_prekey_secrets(&alice, &alice_replica).await?;
    ctx.sync_all_unsent().await?;

    // Bob's write encrypts to alice's leaf, which is in his sibling resolution.
    let after = ctx.encrypt(&bob, design_doc.dupe(), b"from bob").await?;
    ctx.sync_all_unsent().await?;

    assert_eq!(
        alice
            .try_decrypt_content(design_doc.dupe(), &after)
            .await?
            .plaintext,
        b"from bob".to_vec(),
        "alice reads past the merged leaf"
    );
    assert_eq!(
        alice_replica
            .try_decrypt_content(design_doc, &after)
            .await?
            .plaintext,
        b"from bob".to_vec(),
        "and so does the replica"
    );
    Ok(())
}

#[tokio::test]
async fn a_rotation_keeps_its_leaf_key_out_of_the_published_prekeys() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;
    alice.add_member(bob.id(), design_doc.dupe(), Read).await?;
    ctx.sync_all_unsent().await?;

    let published_before = ctx.prekeys_of(&alice, alice.id()).await?;
    let content = b"forces a rotation";
    let written = alice
        .try_encrypt_content(design_doc, &content_ref(content), &[], content)
        .await?;
    assert!(
        written.update_op().is_some(),
        "this test needs the write to rotate its key in the CGKA group"
    );
    ctx.sync_all_unsent().await?;

    assert_eq!(
        ctx.prekeys_of(&alice, alice.id()).await?,
        published_before,
        "a rotation's key is kept as a secret, never published where pick_prekey finds it"
    );
    Ok(())
}
