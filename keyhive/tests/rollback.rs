//! A key that fails to be made leaves no member behind.

use future_form::Sendable;
use keyhive::{
    content::heads::ContentHeads,
    keyhive_content::store::memory::MemoryCiphertextStore,
    keyhive_crypto::signer::memory::MemorySigner,
    keyline::power::{NonAdmin, Power},
    keyline_memory::failing::{FailingKeyline, Trigger},
    listener::no_listener::NoListener,
    principal::document::id::DocumentId,
    Keyhive,
};
use nonempty::nonempty;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::error::Error;

type Result<T = ()> = core::result::Result<T, Box<dyn Error>>;
type Hive = Keyhive<
    Sendable,
    MemorySigner,
    [u8; 32],
    Vec<u8>,
    MemoryCiphertextStore<[u8; 32], Vec<u8>>,
    NoListener,
    UnwrapErr<SysRng>,
    FailingKeyline<ContentHeads<[u8; 32]>>,
>;

/// A publisher whose store fails as `trigger` is armed to, and a document.
async fn publisher() -> Result<(Hive, Trigger, DocumentId)> {
    let keyline = FailingKeyline::default();
    let trigger = keyline.trigger();
    let alice = Hive::generate(
        MemorySigner::generate(&mut UnwrapErr(SysRng)),
        MemoryCiphertextStore::new(),
        NoListener,
        keyline,
        UnwrapErr(SysRng),
    )
    .await?;
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    Ok((alice, trigger, doc))
}

#[tokio::test]
async fn a_publish_whose_write_is_reported_failed_revokes_its_reader() -> Result {
    let (alice, trigger, doc) = publisher().await?;
    let before = alice.reachable_members(doc).await?;

    // Both delegations go in, and the store reports a failure anyway.
    trigger.fail_insert_after_writing(0);
    assert!(alice.publish(doc).await.is_err());

    assert_eq!(
        alice.reachable_members(doc).await?,
        before,
        "the reader, whose key nobody holds, is gone"
    );
    assert!(
        alice
            .revoked_members(doc)
            .await?
            .values()
            .any(|power| *power == Power::Read),
        "by a revocation"
    );
    Ok(())
}

#[tokio::test]
async fn an_issue_whose_write_is_reported_failed_revokes_its_identity() -> Result {
    let (alice, trigger, doc) = publisher().await?;
    let before = alice.reachable_members(doc).await?;

    trigger.fail_insert_after_writing(0);
    assert!(alice
        .issue_published_key(doc, NonAdmin::Edit)
        .await
        .is_err());

    assert_eq!(alice.reachable_members(doc).await?, before);
    assert_eq!(
        alice
            .revoked_members(doc)
            .await?
            .values()
            .copied()
            .collect::<Vec<_>>(),
        [Power::Edit],
        "by a revocation"
    );
    Ok(())
}

#[tokio::test]
async fn a_publish_whose_write_is_refused_leaves_nothing_to_revoke() -> Result {
    let (alice, trigger, doc) = publisher().await?;
    let before = alice.delegations_about(doc).await?.len();
    let individuals = alice.core().stats().await.individuals;

    trigger.fail_insert_after(0);
    assert!(alice.publish(doc).await.is_err());

    assert_eq!(alice.delegations_about(doc).await?.len(), before);
    assert!(alice.revoked_members(doc).await?.is_empty());
    assert_eq!(
        alice.core().stats().await.individuals,
        individuals,
        "nor the reader's contact card"
    );
    Ok(())
}
