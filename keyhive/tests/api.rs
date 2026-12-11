//! The main operations through the `keyhive` crate alone, as an application
//! sees them: every path here is under `keyhive::`.

use dupe::Dupe;
use keyhive::{
    keyhive_content::store::memory::MemoryCiphertextStore,
    keyhive_crypto::{identifier::Identifier, signer::memory::MemorySigner},
    keyline::power::Power::{self, Edit, Read},
    keyline_memory::MemoryKeyline,
    listener::no_listener::NoListener,
    MemoryKeyhive,
};
use nonempty::nonempty;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::{error::Error, sync::Arc};

type Result<T = ()> = core::result::Result<T, Box<dyn Error>>;

/// A replica with a fresh identity, and the signer that identity signs with.
async fn replica() -> Result<(MemoryKeyhive, MemorySigner)> {
    let signer = MemorySigner::generate(&mut UnwrapErr(SysRng));
    let hive = MemoryKeyhive::generate(
        signer.clone(),
        MemoryCiphertextStore::new(),
        NoListener,
        MemoryKeyline::new(),
        UnwrapErr(SysRng),
    )
    .await?;
    Ok((hive, signer))
}

/// Exchange contact cards, so each can add the other and send it events.
async fn introduce(a: &MemoryKeyhive, b: &MemoryKeyhive) -> Result {
    a.receive_contact_card(&b.get_existing_contact_card().await)
        .await?;
    b.receive_contact_card(&a.get_existing_contact_card().await)
        .await?;
    Ok(())
}

/// Send `to` everything `from` holds that `to` may see, and check that all of
/// it applied.
async fn sync(from: &MemoryKeyhive, to: &MemoryKeyhive) -> Result {
    let events = from.static_events_for_agent(to.id()).await?;
    let pending = to
        .ingest_unsorted_static_events(events.into_values().collect())
        .await;
    assert!(pending.is_empty(), "{} events left pending", pending.len());
    Ok(())
}

#[tokio::test]
async fn a_new_replica_has_an_identity_and_a_contact_card() -> Result {
    let (hive, _) = replica().await?;
    let card = hive.get_existing_contact_card().await;

    assert_eq!(card.id(), hive.id());
    assert!(hive.has_individual(hive.id()).await);
    assert!(hive.reachable_docs().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn clones_share_state_and_convert_to_and_from_the_core() -> Result {
    let (hive, _) = replica().await?;
    let clone = hive.dupe();
    let doc = clone.generate_doc(vec![], nonempty![[0; 32]]).await?;

    assert!(
        hive.has_document(doc).await,
        "a clone's document is visible"
    );

    let core: keyhive::keyhive::Keyhive<_, _, _, _, _, _, _, _> = hive.into();
    let back = MemoryKeyhive::from(core);
    assert!(back.has_document(doc).await);
    Ok(())
}

#[tokio::test]
async fn the_owner_reads_back_what_it_wrote() -> Result {
    let (alice, _) = replica().await?;
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;

    let content_ref = [1; 32];
    let written = alice
        .try_encrypt_content(doc, &content_ref, &[], b"hello")
        .await?;
    let read = alice
        .try_decrypt_content(doc, written.encrypted_content())
        .await?;

    assert_eq!(read.plaintext, b"hello");
    assert_eq!(
        alice.access_for_doc(alice.id(), doc).await?,
        Some(Power::Admin)
    );
    Ok(())
}

#[tokio::test]
async fn an_added_reader_can_decrypt() -> Result {
    let (alice, _) = replica().await?;
    let (bob, _) = replica().await?;
    introduce(&alice, &bob).await?;

    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    alice.add_member(bob.id(), doc, Read).await?;
    let written = alice
        .try_encrypt_content(doc, &[1; 32], &[], b"for bob")
        .await?;
    sync(&alice, &bob).await?;

    assert_eq!(bob.access_for_doc(bob.id(), doc).await?, Some(Read));
    assert!(bob.reachable_docs().await?.contains_key(&doc));
    assert_eq!(
        bob.try_decrypt_content(doc, written.encrypted_content())
            .await?
            .plaintext,
        b"for bob"
    );
    Ok(())
}

#[tokio::test]
async fn a_group_member_gets_the_lesser_of_the_two_grants() -> Result {
    let (alice, _) = replica().await?;
    let (bob, _) = replica().await?;
    introduce(&alice, &bob).await?;

    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let team = alice.generate_group(vec![]).await?;
    alice.add_member(team, doc, Read).await?;
    alice.add_member(bob.id(), team, Edit).await?;
    sync(&alice, &bob).await?;

    assert!(alice
        .reachable_members(team)
        .await?
        .contains_key(&Identifier::from(bob.id())));
    assert_eq!(alice.access_for_doc(bob.id(), doc).await?, Some(Read));
    assert_eq!(bob.access_for_doc(bob.id(), doc).await?, Some(Read));
    Ok(())
}

#[tokio::test]
async fn a_revoked_reader_cannot_decrypt_new_content() -> Result {
    let (alice, _) = replica().await?;
    let (bob, _) = replica().await?;
    introduce(&alice, &bob).await?;

    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    alice.add_member(bob.id(), doc, Read).await?;
    let before = alice
        .try_encrypt_content(doc, &[1; 32], &[], b"before")
        .await?;
    sync(&alice, &bob).await?;
    assert!(bob
        .try_decrypt_content(doc, before.encrypted_content())
        .await
        .is_ok());

    alice.revoke_member(bob.id(), true, doc).await?;
    let after = alice
        .try_encrypt_content(doc, &[2; 32], &[], b"after")
        .await?;
    sync(&alice, &bob).await?;

    assert_eq!(alice.access_for_doc(bob.id(), doc).await?, None);
    assert!(alice
        .revoked_members(doc)
        .await?
        .contains_key(&Identifier::from(bob.id())));
    assert!(
        bob.try_decrypt_content(doc, after.encrypted_content())
            .await
            .is_err(),
        "bob cannot read what was written after his revocation"
    );
    Ok(())
}

#[tokio::test]
async fn an_archive_restores_members_and_decryption() -> Result {
    let (alice, signer) = replica().await?;
    let (bob, _) = replica().await?;
    introduce(&alice, &bob).await?;

    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    alice.add_member(bob.id(), doc, Edit).await?;
    let written = alice
        .try_encrypt_content(doc, &[1; 32], &[], b"kept")
        .await?;

    let archive = alice.into_archive().await?;
    let restored = MemoryKeyhive::try_from_archive(
        &archive,
        signer,
        MemoryCiphertextStore::new(),
        NoListener,
        MemoryKeyline::new(),
        Arc::new(futures::lock::Mutex::new(UnwrapErr(SysRng))),
    )
    .await?;

    assert_eq!(restored.id(), alice.id());
    assert_eq!(
        restored.reachable_members(doc).await?,
        alice.reachable_members(doc).await?
    );
    assert_eq!(
        restored
            .try_decrypt_content(doc, written.encrypted_content())
            .await?
            .plaintext,
        b"kept"
    );
    Ok(())
}
