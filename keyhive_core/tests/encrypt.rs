use dupe::Dupe;
use future_form::Local;
use std::collections::HashMap;

use keyhive_content::store::memory::MemoryCiphertextStore;
use keyhive_core::{
    content::heads::ContentHeads, event::static_event::StaticEvent, keyhive::Keyhive,
    listener::log::Log,
};
use keyhive_crypto::{digest::Digest, signer::memory::MemorySigner};
use keyline::power::Power;
use keyline_memory::MemoryKeyline;
use nonempty::nonempty;
use rand::rngs::ThreadRng;
use testresult::TestResult;

#[allow(clippy::type_complexity)]
async fn make_keyhive() -> Keyhive<
    Local,
    MemorySigner,
    [u8; 32],
    Vec<u8>,
    MemoryCiphertextStore<[u8; 32], Vec<u8>>,
    Log<[u8; 32]>,
    ThreadRng,
    MemoryKeyline<ContentHeads<[u8; 32]>>,
> {
    make_keyhive_with_signer(MemorySigner::generate(&mut rand::rng())).await
}

#[allow(clippy::type_complexity)]
async fn make_keyhive_with_signer(
    sk: MemorySigner,
) -> Keyhive<
    Local,
    MemorySigner,
    [u8; 32],
    Vec<u8>,
    MemoryCiphertextStore<[u8; 32], Vec<u8>>,
    Log<[u8; 32]>,
    ThreadRng,
    MemoryKeyline<ContentHeads<[u8; 32]>>,
> {
    let store: MemoryCiphertextStore<[u8; 32], Vec<u8>> = MemoryCiphertextStore::new();
    let log = Log::<[u8; 32]>::new();
    Keyhive::<Local, _, _, _, _, _, _, _>::generate(
        sk,
        store,
        log,
        MemoryKeyline::new(),
        rand::rng(),
    )
    .await
    .unwrap()
}

/// One identity running two instances, where the second instance's events are collected
/// from a `Log` listener rather than from `static_events_for_agent`.
#[tokio::test]
async fn test_dual_instance_log_based_sync() -> TestResult {
    test_utils::init_logging();

    let alice_signer = MemorySigner::generate(&mut rand::rng());
    let alice = make_keyhive_with_signer(alice_signer.dupe()).await;

    // The second instance keeps a Log listener, which is how a sync protocol collects
    // what an instance produced.
    let worker_log = Log::<[u8; 32]>::new();
    let alice_worker = Keyhive::<Local, _, _, _, _, _, _, _>::generate(
        alice_signer,
        MemoryCiphertextStore::<[u8; 32], Vec<u8>>::new(),
        worker_log.dupe(),
        MemoryKeyline::new(),
        rand::rng(),
    )
    .await
    .unwrap();

    let bob = make_keyhive().await;

    let init_content = b"log-based sync test".to_vec();
    let init_hash: [u8; 32] = *blake3::hash(&init_content).as_bytes();

    // The first instance adds Bob, revokes him, and adds him again, so there are
    // revocations in the graph the second instance has to apply.
    let bob_id = alice
        .receive_contact_card(&bob.get_existing_contact_card().await)
        .await?;
    let doc_id = alice.generate_doc(vec![], nonempty![init_hash]).await?;
    alice
        .add_member(bob_id.dupe(), doc_id.dupe(), Power::Read)
        .await?;
    alice
        .revoke_member(bob_id.dupe(), true, doc_id.dupe())
        .await?;
    alice
        .add_member(bob_id.dupe(), doc_id.dupe(), Power::Read)
        .await?;

    alice.force_pcs_update(doc_id.dupe()).await?;

    // The second instance holds the first's secrets, including the leaf it just rotated,
    // like two clients sharing storage.
    let prekey_bytes = alice.export_prekey_secrets().await;
    alice_worker.import_prekey_secrets(&prekey_bytes).await?;

    // The first instance's events to the second.
    let alice_id = { alice.active().id() };
    let alice_events = alice.static_events_for_agent(alice_id).await?;

    // Emptied first, so the log holds only what this ingestion fires.
    while worker_log.pop().await.is_some() {}

    let worker_pending = alice_worker
        .ingest_unsorted_static_events(alice_events.into_values().collect())
        .await
        .pending;
    assert!(
        worker_pending.is_empty(),
        "the second instance has {} events stuck",
        worker_pending.len()
    );

    // The second instance writes.
    let encrypted = alice_worker
        .try_encrypt_content(doc_id.dupe(), &init_hash, &[], &init_content)
        .await?;

    // What the sync protocol would send: the second instance's events, from its log.
    let mut worker_log_events: Vec<StaticEvent<[u8; 32]>> = Vec::new();
    while let Some(evt) = worker_log.pop().await {
        worker_log_events.push(StaticEvent::from(evt));
    }

    // Bob gets the first instance's events and the second's log events together.
    let alice_events_for_bob = alice.static_events_for_agent(bob_id).await?;

    // One set collected from state, the other from the log.
    let mut all_events: HashMap<Digest<StaticEvent<[u8; 32]>>, StaticEvent<[u8; 32]>> =
        HashMap::new();
    all_events.extend(alice_events_for_bob);
    for evt in worker_log_events {
        all_events.insert(evt.digest(), evt);
    }

    let bob_pending = bob
        .ingest_unsorted_static_events(all_events.into_values().collect())
        .await
        .pending;

    assert!(
        bob_pending.is_empty(),
        "Bob should ingest all events. {} stuck",
        bob_pending.len()
    );

    let decrypted = bob
        .try_decrypt_content(doc_id, encrypted.encrypted_content())
        .await?
        .plaintext;
    assert_eq!(decrypted, init_content);

    Ok(())
}
