//! Which key a piece of content is encrypted under and who can derive it.

use dupe::Dupe;
use keyhive_core::{
    keyhive::EncryptContentError,
    test_utils::{
        decrypt_with_key, with_a_flipped_bit, TestContext, TestError, TestResult as Result,
    },
};
use keyline::power::Power::{Edit, Read};

#[tokio::test]
async fn a_member_added_before_a_write_can_derive_its_key() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    alice.add_member(bob.id(), design_doc.dupe(), Read).await?;
    let ct = ctx
        .encrypt(&alice, design_doc.dupe(), b"hello world")
        .await?;
    ctx.sync_all_unsent().await?;

    assert_eq!(
        bob.try_decrypt_content(design_doc, &ct).await?.plaintext,
        b"hello world".to_vec()
    );
    Ok(())
}

#[tokio::test]
async fn predecessors_take_part_in_deriving_the_key() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    // The same bytes under the same ref, so only the position in the content DAG
    // differs. An honest writer is refused a ref it already used, so the second write
    // goes around that check.
    let bytes = b"the same bytes twice";
    let root = ctx.encrypt(&alice, design_doc.dupe(), bytes).await?;
    let (after_root, _) = alice
        .try_encrypt_content_keyed_reusing_ref(
            design_doc.dupe(),
            &root.content_ref,
            &[root.content_ref],
            bytes,
        )
        .await?;
    let after_root = after_root.encrypted_content().clone();

    let root_key = ctx
        .derived_key(&alice, design_doc.dupe(), &root)
        .await?
        .ok_or("alice wrote the root and cannot derive its key")?;
    let after_root_key = ctx
        .derived_key(&alice, design_doc, &after_root)
        .await?
        .ok_or("alice wrote the successor and cannot derive its key")?;

    assert_ne!(
        root_key, after_root_key,
        "identical bytes at different points in the DAG went under one key"
    );
    Ok(())
}

#[tokio::test]
async fn a_key_rotation_changes_the_key_the_same_content_goes_under() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    // The same bytes under the same ref, so only the document's key material differs
    // between the two writes. The second write goes around the fresh-ref check.
    let bytes = b"the same bytes twice";
    let before = ctx.encrypt(&alice, design_doc.dupe(), bytes).await?;
    alice.force_pcs_update(design_doc.dupe()).await?;
    let (after, _) = alice
        .try_encrypt_content_keyed_reusing_ref(design_doc.dupe(), &before.content_ref, &[], bytes)
        .await?;
    let after = after.encrypted_content().clone();

    assert_ne!(
        ctx.derived_key(&alice, design_doc.dupe(), &before).await?,
        ctx.derived_key(&alice, design_doc.dupe(), &after).await?,
        "the rotation left the same content under the same key"
    );
    assert!(
        alice.can_decrypt_content(design_doc, &before).await?,
        "and alice can still read what she wrote before it"
    );
    Ok(())
}

#[tokio::test]
async fn a_key_rotation_does_not_lock_out_a_current_member() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    alice.add_member(bob.id(), design_doc.dupe(), Read).await?;
    ctx.sync_all_unsent().await?;

    alice.force_pcs_update(design_doc.dupe()).await?;
    let ct = ctx
        .encrypt(&alice, design_doc.dupe(), b"after the rotation")
        .await?;
    ctx.sync_all_unsent().await?;

    assert!(
        bob.can_decrypt_content(design_doc, &ct).await?,
        "bob was a member across the rotation"
    );
    Ok(())
}

// This is a sanity check for the test harness.
#[tokio::test]
async fn two_things_cannot_share_a_name() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    ctx.doc(&alice, "design_doc").await?;

    // The members maps are keyed by name. A collision would drop one of them silently.
    for taken in ["alice", "design_doc"] {
        match ctx.group(&alice, taken).await {
            Err(TestError::NameTaken { name }) => assert_eq!(name, taken),
            other => panic!("{taken:?} is taken, got {other:?}"),
        }
    }
    Ok(())
}

// This is a sanity check for the test harness.
#[tokio::test]
async fn a_predecessor_from_another_document_is_refused() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;
    let notes = ctx.doc(&alice, "notes").await?;

    let in_design_doc = ctx.encrypt(&alice, design_doc, b"a paragraph").await?;

    match ctx
        .encrypt_after(&alice, notes, &[&in_design_doc], b"a note")
        .await
    {
        Err(TestError::WrongDocument { holds, doc }) => {
            assert_eq!(holds, "design_doc");
            assert_eq!(doc, "notes");
        }
        other => panic!("content in one document cannot precede content in another, got {other:?}"),
    }
    Ok(())
}

#[tokio::test]
async fn the_reader_derives_the_key_the_writer_used() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    alice.add_member(bob.id(), design_doc.dupe(), Read).await?;
    let (ct, written_under) = ctx
        .encrypt_keyed(&alice, design_doc.dupe(), b"hello")
        .await?;
    ctx.sync_all_unsent().await?;

    assert_eq!(
        ctx.derived_key(&bob, design_doc, &ct).await?,
        Some(written_under),
        "bob derived a different application secret"
    );
    Ok(())
}

#[tokio::test]
async fn a_non_member_is_not_even_sent_the_document() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let mallory = ctx.individual("mallory").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    let (ct, _) = ctx
        .encrypt_keyed(&alice, design_doc.dupe(), b"secret")
        .await?;
    ctx.sync_all_unsent().await?;

    assert!(
        !mallory.has_document(design_doc.dupe()).await,
        "a non-member is never told the document exists"
    );
    // So the question "can she derive the key" cannot be reached, and asking is an error
    // rather than a `None`.
    assert!(
        matches!(
            ctx.derived_key(&mallory, design_doc.dupe(), &ct).await,
            Err(TestError::NotSynced(_))
        ),
        "asking about a document she does not have is not the same as holding no key"
    );
    assert!(
        matches!(
            mallory
                .can_decrypt_content(design_doc, &ct)
                .await
                .map_err(TestError::from),
            Err(TestError::NotSynced(_))
        ),
        "and can_decrypt_content says the same"
    );
    Ok(())
}

/// The hash a replica reports for its current PCS key is the one its
/// ciphertexts carry, so a reader can tell which key a block needs.
#[tokio::test]
async fn a_replicas_pcs_key_hash_is_the_one_its_ciphertexts_carry() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    let ct = ctx.encrypt(&alice, design_doc.dupe(), b"one").await?;
    assert_eq!(
        alice.try_pcs_key_hash(design_doc).await,
        Some(ct.group_secret_hash.coerce())
    );
    Ok(())
}

/// Each block is bound to its document: its key does not open it as part of
/// another.
#[tokio::test]
async fn a_block_does_not_decrypt_for_another_document() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;
    let other_doc = ctx.doc(&alice, "other_doc").await?;

    let (ct, key) = ctx.encrypt_keyed(&alice, design_doc.dupe(), b"one").await?;
    assert_eq!(decrypt_with_key(&ct, &key, design_doc)?, b"one".to_vec());
    assert!(decrypt_with_key(&ct, &key, other_doc).is_err());
    Ok(())
}

#[tokio::test]
async fn the_wrong_key_does_not_decrypt() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    let (first, first_key) = ctx.encrypt_keyed(&alice, design_doc.dupe(), b"one").await?;
    let (second, second_key) = ctx.encrypt_keyed(&alice, design_doc.dupe(), b"two").await?;
    assert_ne!(first_key, second_key, "two writes reused one key");

    assert_eq!(
        decrypt_with_key(&first, &first_key, design_doc.dupe())?,
        b"one".to_vec()
    );
    assert_eq!(
        decrypt_with_key(&second, &second_key, design_doc.dupe())?,
        b"two".to_vec()
    );
    assert!(decrypt_with_key(&first, &second_key, design_doc.dupe()).is_err());
    assert!(decrypt_with_key(&second, &first_key, design_doc).is_err());
    Ok(())
}

#[tokio::test]
async fn a_ciphertext_is_refused_if_tampered_with() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    alice.add_member(bob.id(), design_doc.dupe(), Read).await?;
    let (ct, key) = ctx
        .encrypt_keyed(&alice, design_doc.dupe(), b"authentic")
        .await?;
    ctx.sync_all_unsent().await?;

    let tampered = with_a_flipped_bit(&ct);
    assert!(
        decrypt_with_key(&tampered, &key, design_doc.dupe()).is_err(),
        "the cipher is authenticated so one flipped bit causes an error"
    );
    match bob
        .try_decrypt_content(design_doc, &tampered)
        .await
        .map_err(TestError::from)
    {
        Err(TestError::CiphertextRejected) => {}
        other => {
            panic!("a flipped bit should fail authentication, not lose the key, got {other:?}")
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_reader_can_read_what_an_editor_wrote() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let bob = ctx.individual("bob").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    alice.add_member(bob.id(), design_doc.dupe(), Edit).await?;
    let msg = b"Design Doc";
    let (ct, key) = ctx.encrypt_keyed(&alice, design_doc.dupe(), msg).await?;
    ctx.sync_all_unsent().await?;

    assert!(bob.can_decrypt_content(design_doc.dupe(), &ct).await?);
    assert_eq!(decrypt_with_key(&ct, &key, design_doc)?, msg.to_vec());
    Ok(())
}

#[tokio::test]
async fn writing_again_does_not_rotate_the_key_each_time() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;

    let settled = alice.stats().await.cgka_operations;
    for content in [b"first".as_slice(), b"second", b"third"] {
        ctx.encrypt(&alice, design_doc.dupe(), content).await?;
    }

    assert_eq!(
        alice.stats().await.cgka_operations,
        settled,
        "each write found a current group key, so none of them rotated"
    );
    Ok(())
}

/// A content ref names one content: a second write under a ref this replica already
/// wrote or read is refused, and so is content listing itself as its predecessor.
#[tokio::test]
async fn a_content_ref_names_one_content() -> Result<()> {
    let mut ctx = TestContext::new().await;
    let alice = ctx.individual("alice").await?;
    let design_doc = ctx.doc(&alice, "design_doc").await?;
    let first = ctx.encrypt(&alice, design_doc.dupe(), b"first").await?;
    let r = first.content_ref;

    let again = alice
        .try_encrypt_content(design_doc.dupe(), &r, &[], b"second")
        .await;
    assert!(
        matches!(&again, Err(EncryptContentError::ContentRefInUse(got)) if *got == r),
        "{:?}",
        again.err()
    );
    let own_predecessor = alice
        .try_encrypt_content(design_doc.dupe(), &r, &[r], b"after itself")
        .await;
    assert!(
        matches!(
            own_predecessor,
            Err(EncryptContentError::ContentRefInUse(_))
        ),
        "{:?}",
        own_predecessor.err()
    );
    assert!(
        alice.can_decrypt_content(design_doc, &first).await?,
        "the first content still opens"
    );
    Ok(())
}
