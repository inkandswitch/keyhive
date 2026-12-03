//! Saving an instance to an archive and rebuilding it.

use dupe::Dupe;
use future_form::Sendable;
use keyhive_codec::{
    error::DecodeError,
    traits::{Decode, Encode},
};
use keyhive_core::{
    archive::Archive,
    test_utils::{CausalDecryptionExt, TestContext, TestError, TestResult as Result},
};
use keyline::power::Power::{Admin, Edit, Read};

#[tokio::test]
async fn an_archive_round_trip_preserves_members_access_and_decryption() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let carol = ctx.individual("carol").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;
    let engineering = ctx.group(&alice, "engineering").await?;

    alice
        .add_member(engineering.dupe(), design_doc.dupe(), Edit)
        .await?;
    alice.add_member(bob.id(), engineering, Read).await?;
    alice
        .add_member(carol.id(), design_doc.dupe(), Admin)
        .await?;
    let ct = ctx
        .encrypt(&alice, design_doc.dupe(), b"before the archive")
        .await?;
    ctx.sync_all_unsent().await?;

    let members_before = ctx.named(alice.reachable_members(design_doc.dupe()).await?);
    let archive = alice.into_archive().await?;
    let restored = ctx.rebuild_from_archive(&archive, "alice-restored").await?;

    assert_eq!(
        ctx.named(restored.reachable_members(design_doc.dupe()).await?),
        members_before,
        "the same people, at the same levels"
    );
    for who in [&bob, &carol] {
        assert_eq!(
            restored.access_for_doc(who, design_doc.dupe()).await?,
            alice.access_for_doc(who, design_doc.dupe()).await?,
            "the restored instance disagrees about {}",
            who.name()
        );
    }
    assert_eq!(
        restored
            .try_decrypt_content(design_doc, &ct)
            .await?
            .plaintext,
        b"before the archive".to_vec(),
        "and it can still read what it could read before"
    );
    Ok(())
}

#[tokio::test]
async fn a_restored_instance_can_still_issue_delegations() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let dave = ctx.individual("dave").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;
    ctx.sync_all_unsent().await?;

    let archive = alice.into_archive().await?;
    let restored = ctx.rebuild_from_archive(&archive, "alice-restored").await?;

    restored
        .add_member(dave.id(), design_doc.dupe(), Edit)
        .await?;
    ctx.sync_all_unsent().await?;

    assert_eq!(
        alice.access_for_doc(dave.id(), design_doc).await?,
        Some(Edit),
        "the original instance honors what the restored one signed"
    );
    Ok(())
}

#[tokio::test]
async fn an_old_archive_merged_with_later_events_converges() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let carol = ctx.individual("carol").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    alice.add_member(bob.id(), design_doc.dupe(), Read).await?;
    let old = alice.into_archive().await?;

    // More happens after the archive is created.
    alice
        .add_member(carol.id(), design_doc.dupe(), Admin)
        .await?;
    alice
        .revoke_member(bob.id(), true, design_doc.dupe())
        .await?;

    let restored = ctx
        .rebuild_from_archive(&old, "alice-from-old-archive")
        .await?;
    assert_eq!(
        restored
            .access_for_doc(carol.id(), design_doc.dupe())
            .await?,
        None,
        "the archive predates carol's delegation"
    );

    ctx.sync_all_unsent().await?;

    assert_eq!(
        restored
            .access_for_doc(carol.id(), design_doc.dupe())
            .await?,
        alice.access_for_doc(carol.id(), design_doc.dupe()).await?
    );
    assert_eq!(
        restored.access_for_doc(bob.id(), design_doc.dupe()).await?,
        alice.access_for_doc(bob.id(), design_doc).await?,
        "including the revocation it never saw"
    );
    Ok(())
}

#[tokio::test]
async fn ingesting_an_archive_merges_into_a_live_instance() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;
    let notes = ctx.doc(&bob, "notes").await?;

    alice.add_member(bob.id(), design_doc.dupe(), Read).await?;
    bob.add_member(alice.id(), notes.dupe(), Read).await?;

    let from_bob = bob.into_archive().await?;
    let pending = alice.ingest_archive(from_bob).await?.pending.len();

    assert_eq!(pending, 0, "nothing in bob's archive was unusable to alice");
    assert_eq!(
        alice.access_for_doc(alice.id(), notes).await?,
        Some(Read),
        "alice learned about bob's document"
    );
    assert_eq!(
        alice.access_for_doc(bob.id(), design_doc).await?,
        Some(Read),
        "and kept what she already knew"
    );
    Ok(())
}

/// Ingesting another identity's archive adds that identity as an individual;
/// it does not merge into our own. Our next archive still loads.
#[tokio::test]
async fn after_ingesting_another_identitys_archive_ours_still_loads() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let own_card = alice.get_existing_contact_card().await;

    alice.ingest_archive(bob.into_archive().await?).await?;
    assert_eq!(
        alice.get_existing_contact_card().await.id(),
        own_card.id(),
        "alice's own individual is still only hers"
    );
    assert!(alice.has_individual(bob.id()).await, "bob is an individual");

    let bytes = alice.into_archive().await?.encode();
    let archive = Archive::decode(bytes.as_bytes()).map_err(|e| TestError::Other(e.to_string()))?;
    let restored = ctx.rebuild_from_archive(&archive, "alice-restored").await?;
    assert_eq!(restored.id(), alice.id());
    assert!(restored.has_individual(bob.id()).await);
    Ok(())
}

/// The same, from an identity this keyhive has never met: the archive is how
/// it learns of them.
#[tokio::test]
async fn ingesting_a_strangers_archive_adds_them_as_an_individual() -> Result<()> {
    use keyhive_core::test_utils::make_simple_keyhive;

    let alice = make_simple_keyhive()
        .await
        .map_err(|e| TestError::Other(e.to_string()))?;
    let bob = make_simple_keyhive()
        .await
        .map_err(|e| TestError::Other(e.to_string()))?;
    let own_card = alice.get_existing_contact_card().await;
    assert!(
        !alice.has_individual(bob.id()).await,
        "precondition: strangers"
    );

    alice.ingest_archive(bob.into_archive().await?).await?;
    assert!(alice.has_individual(bob.id()).await);
    assert_eq!(alice.get_existing_contact_card().await.id(), own_card.id());
    Ok(())
}

#[tokio::test]
async fn an_archive_does_not_load_with_another_identitys_signer() -> Result<()> {
    use keyhive_content::store::memory::MemoryCiphertextStore;
    use keyhive_core::{
        keyhive::Keyhive, listener::no_listener::NoListener, test_utils::KeylineStore,
    };
    use keyhive_crypto::signer::memory::MemorySigner;
    use std::sync::Arc;

    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let archive = alice.into_archive().await?;

    let result = Keyhive::<Sendable, _, [u8; 32], Vec<u8>, _, _, _, _>::try_from_archive(
        &archive,
        MemorySigner::generate(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng)),
        MemoryCiphertextStore::new(),
        NoListener,
        KeylineStore::new(),
        Arc::new(futures::lock::Mutex::new(rand::rand_core::UnwrapErr(
            rand::rngs::SysRng,
        ))),
    )
    .await;
    let err = result
        .err()
        .ok_or("an archive loaded under another identity's signer")?;
    assert!(
        matches!(
            err,
            keyhive_core::keyhive::TryFromArchiveError::NotTheSigner { .. }
        ),
        "{err:?}"
    );
    // The message names both identities by a prefix, not by their 1952-byte keys.
    assert!(err.to_string().len() < 120, "{err}");
    Ok(())
}

#[tokio::test]
async fn an_instance_caught_up_by_syncing_can_read_what_it_missed() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;

    let early = alice.into_archive().await?;

    let design_doc = ctx.doc(&alice, "design_doc").await?;
    let ct = ctx
        .encrypt(&alice, design_doc.dupe(), b"hello world")
        .await?;

    let restored = ctx.rebuild_from_archive(&early, "alice-restored").await?;
    assert!(
        !restored.has_document(design_doc.dupe()).await,
        "the archive predates the document"
    );

    // It cannot read the content, and the reason is that it has never heard of the document
    // rather than that it holds the wrong key. Those are different failures and only one of
    // them is fixed by syncing.
    assert!(
        matches!(
            restored
                .can_decrypt_content(design_doc.dupe(), &ct)
                .await
                .map_err(TestError::from),
            Err(TestError::NotSynced(_))
        ),
        "and it can't yet be asked about content in a document it does not have"
    );

    ctx.sync_all_unsent().await?;

    assert_eq!(
        restored
            .try_decrypt_content(design_doc, &ct)
            .await?
            .plaintext,
        b"hello world".to_vec(),
        "but after sync, it reads content written while it did not exist"
    );
    Ok(())
}

#[tokio::test]
async fn an_archive_merged_into_a_rebuild_reaches_a_readable_state() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;

    let early = alice.into_archive().await?;

    let design_doc = ctx.doc(&alice, "design_doc").await?;
    let ct = ctx
        .encrypt(&alice, design_doc.dupe(), b"written after the fork")
        .await?;

    let restored = ctx.rebuild_from_archive(&early, "alice-restored").await?;
    let latest = alice.into_archive().await?;
    let pending = restored.ingest_archive(latest).await?.pending.len();
    assert_eq!(pending, 0, "the later archive was ingested completely");

    // The archive carries the membership graph and not the key state, which is what
    // `ingesting_an_archive_carries_the_key_state_as_well_as_the_graph` covers.
    // The events carry the key state, so the two together reach a readable state.
    ctx.sync_all_unsent().await?;

    assert_eq!(
        restored
            .try_decrypt_content(design_doc, &ct)
            .await?
            .plaintext,
        b"written after the fork".to_vec(),
        "rebuilt from the earlier archive, merged with the later one, caught up by events"
    );
    Ok(())
}

#[tokio::test]
async fn ingesting_an_archive_carries_the_key_state_as_well_as_the_graph() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;

    let early = alice.into_archive().await?;

    let design_doc = ctx.doc(&alice, "design_doc").await?;
    let ct = ctx
        .encrypt(&alice, design_doc.dupe(), b"hello world")
        .await?;

    let restored = ctx.rebuild_from_archive(&early, "alice-restored").await?;
    let latest = alice.into_archive().await?;
    let pending = restored.ingest_archive(latest).await?.pending.len();

    assert_eq!(pending, 0, "the archive was ingested completely");
    assert_eq!(
        restored
            .access_for_doc(alice.id(), design_doc.dupe())
            .await?,
        Some(Admin),
        "and it believes it is an admin of the document"
    );
    assert!(
        restored.can_decrypt_content(design_doc, &ct).await?,
        "so it should be able to read the document it is an admin of"
    );
    Ok(())
}

#[tokio::test]
async fn a_rebuilt_instance_can_write_and_walk_back() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    let archive = alice.into_archive().await?;
    let restored = ctx.rebuild_from_archive(&archive, "alice-restored").await?;

    let genesis = ctx
        .encrypt_in_envelope(&restored, design_doc.dupe(), &[], b"genesis")
        .await?;
    let head = ctx
        .encrypt_in_envelope(&restored, design_doc.dupe(), &[&genesis], b"head")
        .await?;

    let walked = restored
        .try_causal_decrypt_content(design_doc, &head)
        .await?;
    assert_eq!(
        walked.missing(),
        0,
        "the rebuilt instance holds the ancestor it just wrote"
    );
    Ok(())
}

#[tokio::test]
async fn a_restored_instance_can_refer_to_what_it_wrote_before_as_a_predecessor() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;
    let genesis = ctx.encrypt(&alice, design_doc.dupe(), b"genesis").await?;

    let bytes = alice.into_archive().await?.encode();
    let archive = Archive::<[u8; 32]>::decode(bytes.as_bytes())
        .map_err(|e| TestError::Other(e.to_string()))?;
    let restored = ctx.rebuild_from_archive(&archive, "alice-restored").await?;
    ctx.encrypt_after(&restored, design_doc, &[&genesis], b"head")
        .await?;
    Ok(())
}

/// An invitation that cannot be opened yet waits in the pending queue, and
/// the queue is part of the archive: a replica restored from it opens the
/// invitation once the prekey secret arrives.
#[tokio::test]
async fn an_invitation_waiting_for_its_secret_survives_an_archive() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let design_doc = ctx.doc(&bob, "design_doc").await?;
    bob.add_member(alice.id(), design_doc.dupe(), Read).await?;
    let ct = ctx.encrypt(&bob, design_doc.dupe(), b"for alice").await?;
    // After bob's add, so he invited alice at a prekey of hers, not the replica's.
    let replica = ctx
        .new_keyhive_instance_for(&alice, "alice-replica")
        .await?;

    let pending = ctx.sync(&bob, &replica).await?;
    assert!(pending > 0, "the invitation waits for its prekey secret");
    assert!(
        !replica.has_document(design_doc.dupe()).await,
        "precondition: the replica cannot open its invitation yet"
    );

    let restored = ctx
        .rebuild_from_archive(&replica.into_archive().await?, "alice-restored")
        .await?;
    assert!(!restored.has_document(design_doc.dupe()).await);
    ctx.share_prekey_secrets(&alice, &restored).await?;
    assert_eq!(
        restored
            .try_decrypt_content(design_doc, &ct)
            .await?
            .plaintext,
        b"for alice".to_vec()
    );
    Ok(())
}

/// An archive starts with `"KHIV"` and its format number, and only the
/// current format decodes: another is refused rather than misread.
#[tokio::test]
async fn only_an_archive_in_the_current_format_decodes() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bytes = alice.into_archive().await?.encode().into_bytes();
    assert_eq!(bytes[..5], *b"KHIV\x04");

    let mut older = bytes.clone();
    older[4] = 3;
    assert_eq!(
        Archive::<[u8; 32]>::decode(&older),
        Err(DecodeError::UnsupportedVersion {
            kind: b'I',
            version: 3
        })
    );

    let mut other = bytes;
    other[..4].copy_from_slice(b"KHEE");
    assert_eq!(
        Archive::<[u8; 32]>::decode(&other),
        Err(DecodeError::NotKeyhive)
    );
    Ok(())
}

/// An archive's bytes are canonical: decoding and encoding again gives the
/// same bytes.
#[tokio::test]
async fn an_archive_re_encodes_to_the_same_bytes() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;
    alice.add_member(bob.id(), design_doc.dupe(), Read).await?;
    ctx.encrypt(&alice, design_doc, b"content").await?;

    let bytes = alice.into_archive().await?.encode();
    let decoded = Archive::<[u8; 32]>::decode(bytes.as_bytes())
        .map_err(|e| TestError::Other(e.to_string()))?;
    assert_eq!(decoded.encode().as_bytes(), bytes.as_bytes());
    Ok(())
}

/// The wiped encoding is the archive's encoding, byte for byte, and the
/// decoder, which shares nothing with the writer, reads it as a canonical
/// archive.
#[tokio::test]
async fn an_archive_encodes_the_same_into_a_wiped_buffer() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let doc = ctx.doc(&alice, "doc").await?;
    alice.add_member(bob.id(), doc.dupe(), Read).await?;
    ctx.encrypt(&alice, doc, b"some content").await?;
    ctx.sync_all_unsent().await?;

    let archive = alice.into_archive().await?;
    let wiped = archive.encode_zeroizing();
    assert_eq!(wiped.as_slice(), archive.encode().as_bytes());
    // An archive in memory may hold a statement twice or out of order, which
    // its encoding does not, so it is the bytes that must survive decoding.
    let decoded = Archive::<[u8; 32]>::decode(wiped.as_slice())
        .map_err(|e| TestError::Other(e.to_string()))?;
    assert_eq!(decoded.encode().as_bytes(), wiped.as_slice());
    Ok(())
}
