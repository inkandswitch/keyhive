//! Publishing a document or group for anyone with the key to read.

use futures::lock::Mutex;
use keyhive::{
    archive::Archive,
    keyhive_codec::{
        error::DecodeError,
        traits::{Decode, Encode, StreamDecode},
    },
    keyhive_content::store::memory::MemoryCiphertextStore,
    keyhive_crypto::{identifier::Identifier, signer::memory::MemorySigner},
    keyline::power::{
        NonAdmin,
        Power::{Admin, Read, Relay},
    },
    keyline_memory::MemoryKeyline,
    listener::no_listener::NoListener,
    principal::individual::id::IndividualId,
    published::{PublishedError, PublishedKey},
    MemoryKeyhive,
};
use nonempty::nonempty;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::{error::Error, sync::Arc};

type Result<T = ()> = core::result::Result<T, Box<dyn Error>>;
type Key = PublishedKey<[u8; 32]>;

type Store = MemoryCiphertextStore<[u8; 32], Vec<u8>>;

async fn replica() -> Result<MemoryKeyhive> {
    replica_of(MemorySigner::generate(&mut UnwrapErr(SysRng)), Store::new()).await
}

async fn replica_of(signer: MemorySigner, store: Store) -> Result<MemoryKeyhive> {
    Ok(MemoryKeyhive::generate(
        signer,
        store,
        NoListener,
        MemoryKeyline::new(),
        UnwrapErr(SysRng),
    )
    .await?)
}

async fn restore(archive: &Archive<[u8; 32]>, signer: MemorySigner) -> Result<MemoryKeyhive> {
    Ok(MemoryKeyhive::try_from_archive(
        archive,
        signer,
        Store::new(),
        NoListener,
        MemoryKeyline::new(),
        Arc::new(Mutex::new(UnwrapErr(SysRng))),
    )
    .await?)
}

/// Send `to` everything `from` holds that `who` may see.
async fn send(from: &MemoryKeyhive, to: &MemoryKeyhive, who: IndividualId) -> Result {
    let events = from.static_events_for_agent(who).await?;
    to.ingest_unsorted_static_events(events.into_values().collect())
        .await;
    Ok(())
}

/// One round of `reader`'s sync session with `publisher`: push, then pull.
async fn sync(reader: &MemoryKeyhive, publisher: &MemoryKeyhive) -> Result {
    send(reader, publisher, publisher.id()).await?;
    send(publisher, reader, reader.id()).await
}

/// The key as a reader gets it: through its bytes.
fn handed_out(key: &Key) -> Result<Key> {
    Ok(Key::decode(&key.encode_zeroizing())?)
}

async fn read(
    hive: &MemoryKeyhive,
    doc: keyhive::principal::document::id::DocumentId,
    ct: &keyhive::principal::document::EncryptedContentWithUpdate<[u8; 32]>,
) -> Option<Vec<u8>> {
    hive.try_decrypt_content(doc, ct.encrypted_content())
        .await
        .ok()
        .map(|e| e.plaintext)
}

#[tokio::test]
async fn a_follower_reads_as_the_reader_after_syncing_as_itself() -> Result {
    let (alice, bob) = (replica().await?, replica().await?);
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let before = alice
        .try_encrypt_content(doc, &[1; 32], &[], b"before publishing")
        .await?;
    let key = alice.publish(doc).await?;
    let after = alice
        .try_encrypt_content(doc, &[2; 32], &[[1; 32]], b"after publishing")
        .await?;

    bob.import_published_key(&handed_out(&key)?).await?;
    sync(&bob, &alice).await?;

    assert_eq!(bob.access_for_doc(bob.id(), doc).await?, Some(Relay));
    assert_eq!(alice.access_for_doc(bob.id(), doc).await?, Some(Relay));
    assert_eq!(
        read(&bob, doc, &after).await.as_deref(),
        Some(&b"after publishing"[..])
    );
    assert_eq!(
        read(&bob, doc, &before).await.as_deref(),
        Some(&b"before publishing"[..])
    );
    Ok(())
}

#[tokio::test]
async fn followers_do_not_join_and_do_not_need_each_other() -> Result {
    let alice = replica().await?;
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let key = alice.publish(doc).await?;

    let followers = [replica().await?, replica().await?, replica().await?];
    for follower in &followers {
        follower.import_published_key(&handed_out(&key)?).await?;
        sync(follower, &alice).await?;
    }
    let written = alice
        .try_encrypt_content(doc, &[1; 32], &[], b"for everyone")
        .await?;

    let members = alice.reachable_members(doc).await?;
    assert_eq!(members.get(&Identifier::from(key.id())), Some(&Read));
    for follower in &followers {
        send(&alice, follower, follower.id()).await?;
        assert_eq!(members.get(&Identifier::from(follower.id())), Some(&Relay));
        assert_eq!(
            read(follower, doc, &written).await.as_deref(),
            Some(&b"for everyone"[..])
        );
    }
    assert_eq!(
        members.values().filter(|power| **power >= Read).count(),
        2,
        "alice and the reader: followers add no reader, so no CGKA leaf"
    );
    Ok(())
}

#[tokio::test]
async fn unpublishing_ends_followers_access() -> Result {
    let (alice, bob) = (replica().await?, replica().await?);
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let key = alice.publish(doc).await?;
    bob.import_published_key(&key).await?;
    sync(&bob, &alice).await?;

    alice.unpublish(doc, key.id()).await?;
    let after = alice
        .try_encrypt_content(doc, &[3; 32], &[], b"after unpublishing")
        .await?;
    sync(&bob, &alice).await?;

    assert_eq!(alice.access_for_doc(bob.id(), doc).await?, None);
    assert_eq!(alice.access_for_doc(key.id(), doc).await?, None);
    assert_eq!(read(&bob, doc, &after).await, None);
    Ok(())
}

#[tokio::test]
async fn a_published_group_reaches_documents_added_later() -> Result {
    let (alice, bob) = (replica().await?, replica().await?);
    let group = alice.generate_group(vec![]).await?;
    let key = alice.publish(group).await?;
    bob.import_published_key(&handed_out(&key)?).await?;
    sync(&bob, &alice).await?;

    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    alice.add_member(group, doc, Read).await?;
    let written = alice
        .try_encrypt_content(doc, &[1; 32], &[], b"a later post")
        .await?;
    sync(&bob, &alice).await?;

    assert_eq!(bob.access_for_doc(bob.id(), doc).await?, Some(Relay));
    assert_eq!(
        read(&bob, doc, &written).await.as_deref(),
        Some(&b"a later post"[..])
    );
    Ok(())
}

#[tokio::test]
async fn importing_a_key_again_signs_the_same_delegation() -> Result {
    let alice = replica().await?;
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let key = alice.publish(doc).await?;

    assert_eq!(alice.import_published_key(&key).await?, Relay);
    let once = alice.delegations_about(doc).await?.len();
    assert_eq!(alice.import_published_key(&key).await?, Relay);
    assert_eq!(alice.delegations_about(doc).await?.len(), once);
    assert_eq!(
        alice.access_for_doc(alice.id(), doc).await?,
        Some(Admin),
        "the publisher keeps its own power"
    );
    Ok(())
}

#[tokio::test]
async fn a_published_key_obeys_the_codec_laws() -> Result {
    let alice = replica().await?;
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let key = alice.publish(doc).await?;

    let bytes = key.encode().as_bytes().to_vec();
    assert_eq!(&bytes[..4], b"KHU\x00");
    assert_eq!(*key.encode_zeroizing(), bytes, "the same bytes, wiped");

    let decoded = Key::decode(&bytes)?;
    assert_eq!(
        (decoded.resource(), decoded.reader()),
        (key.resource(), key.reader())
    );
    assert_eq!(decoded.encode().as_bytes(), bytes, "round trip");

    let mut followed = bytes.clone();
    followed.extend_from_slice(b"rest");
    let (streamed, rest) = Key::decode_next(&followed)?;
    assert_eq!(
        (streamed.reader(), rest),
        (key.reader(), &b"rest"[..]),
        "stream"
    );
    Ok(())
}

#[tokio::test]
async fn malformed_published_keys_are_refused() -> Result {
    let alice = replica().await?;
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let bytes = alice.publish(doc).await?.encode_zeroizing().to_vec();
    let archive = alice.into_archive().await?.encode_zeroizing().to_vec();

    assert_eq!(
        Key::decode(&bytes[..20]).err(),
        Some(DecodeError::UnexpectedEnd)
    );
    assert_eq!(Key::decode(b"hello").err(), Some(DecodeError::NotKeyhive));
    assert_eq!(
        Key::decode(&archive).err(),
        Some(DecodeError::UnexpectedKind(b'A')),
        "an archive is not a published key"
    );
    let mut other_version = bytes.clone();
    other_version[3] = Key::VERSION + 1;
    assert_eq!(
        Key::decode(&other_version).err(),
        Some(DecodeError::UnsupportedVersion {
            kind: b'U',
            version: Key::VERSION + 1
        })
    );
    assert!(Key::decode(&bytes[..bytes.len() - 1]).is_err());
    Ok(())
}

/// A published key starts with a reserved letter, so no signed statement can
/// be read as one.
#[test]
fn published_keys_use_a_reserved_letter() {
    assert!(keyhive::keyhive_crypto::signable::Kind::RESERVED.contains(&Key::MAGIC[2]));
}

#[tokio::test]
async fn an_issued_key_gives_its_power_to_whoever_imports_it() -> Result {
    for granted in [NonAdmin::Relay, NonAdmin::Read, NonAdmin::Edit] {
        let (alice, bob) = (replica().await?, replica().await?);
        let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
        let key = alice.issue_published_key(doc, granted).await?;
        let power = granted.into();
        assert_eq!(key.reader().is_some(), power >= Read);

        assert_eq!(bob.import_published_key(&handed_out(&key)?).await?, power);
        sync(&bob, &alice).await?;
        assert_eq!(alice.access_for_doc(bob.id(), doc).await?, Some(power));
    }
    Ok(())
}

#[tokio::test]
async fn an_issued_read_key_reads_without_joining() -> Result {
    let (alice, bob) = (replica().await?, replica().await?);
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let earlier = alice
        .try_encrypt_content(doc, &[1; 32], &[], b"before the key")
        .await?;
    let key = alice.issue_published_key(doc, NonAdmin::Read).await?;
    let later = alice
        .try_encrypt_content(doc, &[2; 32], &[[1; 32]], b"after the key")
        .await?;

    bob.import_published_key(&handed_out(&key)?).await?;
    sync(&bob, &alice).await?;
    assert_eq!(
        read(&bob, doc, &earlier).await.as_deref(),
        Some(&b"before the key"[..])
    );
    assert_eq!(
        read(&bob, doc, &later).await.as_deref(),
        Some(&b"after the key"[..])
    );
    Ok(())
}

#[tokio::test]
async fn an_editor_joins_the_group_to_write() -> Result {
    let (alice, bob) = (replica().await?, replica().await?);
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let key = alice.issue_published_key(doc, NonAdmin::Edit).await?;
    bob.import_published_key(&handed_out(&key)?).await?;
    sync(&bob, &alice).await?;

    assert!(bob.add_self_to(doc).await?, "bob joins the CGKA group");
    send(&bob, &alice, alice.id()).await?;
    // Someone else's update gives the new member the current key.
    let nudge = alice
        .try_encrypt_content(doc, &[1; 32], &[], b"welcome")
        .await?;
    send(&alice, &bob, bob.id()).await?;
    assert_eq!(
        read(&bob, doc, &nudge).await.as_deref(),
        Some(&b"welcome"[..])
    );

    let written = bob
        .try_encrypt_content(doc, &[2; 32], &[[1; 32]], b"from bob")
        .await?;
    send(&bob, &alice, alice.id()).await?;
    assert_eq!(
        read(&alice, doc, &written).await.as_deref(),
        Some(&b"from bob"[..])
    );
    Ok(())
}

#[tokio::test]
async fn unpublishing_an_issued_key_ends_its_holders_access() -> Result {
    let (alice, bob) = (replica().await?, replica().await?);
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let key = alice.issue_published_key(doc, NonAdmin::Edit).await?;
    bob.import_published_key(&key).await?;
    sync(&bob, &alice).await?;
    assert_eq!(key.id(), key.delegator(), "a plain key is its own reader");

    alice.unpublish(doc, key.id()).await?;
    assert_eq!(alice.access_for_doc(bob.id(), doc).await?, None);
    Ok(())
}

#[tokio::test]
async fn a_key_without_a_reader_round_trips() -> Result {
    let alice = replica().await?;
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let key = alice.issue_published_key(doc, NonAdmin::Relay).await?;
    assert_eq!(key.reader(), None);

    let bytes = key.encode_zeroizing().to_vec();
    let decoded = Key::decode(&bytes)?;
    assert_eq!((decoded.id(), decoded.reader()), (key.id(), None));
    let mut bad_flag = bytes.clone();
    bad_flag[4 + 32 + 32] = 2;
    assert_eq!(
        Key::decode(&bad_flag).err(),
        Some(DecodeError::InvalidTag(2))
    );
    Ok(())
}

#[tokio::test]
async fn a_follower_walks_back_through_ancestors_as_the_reader() -> Result {
    let alice = replica().await?;
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let first = alice
        .try_encrypt_content(doc, &[1; 32], &[], b"first")
        .await?;
    let second = alice
        .try_encrypt_content(doc, &[2; 32], &[[1; 32]], b"second")
        .await?;
    let key = alice.publish(doc).await?;

    let store = Store::new();
    let bob = replica_of(
        MemorySigner::generate(&mut UnwrapErr(SysRng)),
        store.clone(),
    )
    .await?;
    bob.import_published_key(&handed_out(&key)?).await?;
    sync(&bob, &alice).await?;
    store
        .insert(Arc::new(first.encrypted_content().clone()))
        .await;

    let walked = bob
        .try_causal_decrypt_content(doc, second.encrypted_content())
        .await?;
    let read: Vec<&[u8]> = walked.complete.iter().map(|(_, p)| p.as_slice()).collect();
    assert_eq!(read, [b"first".as_slice()], "the ancestor, as the reader");
    assert!(
        bob.core()
            .try_causal_decrypt_content(doc, second.encrypted_content())
            .await
            .is_err(),
        "bob's own keys open nothing"
    );
    Ok(())
}

#[tokio::test]
async fn published_documents_are_listed_at_the_readers_power() -> Result {
    let (alice, bob) = (replica().await?, replica().await?);
    let blog = alice.generate_group(vec![]).await?;
    let post = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    alice.add_member(blog, post, Read).await?;
    let key = alice.publish(blog).await?;

    bob.import_published_key(&handed_out(&key)?).await?;
    sync(&bob, &alice).await?;

    assert_eq!(bob.reachable_docs().await?.get(&post), Some(&Read));
    assert_eq!(
        bob.core().reachable_docs().await?.get(&post),
        Some(&Relay),
        "bob's own power"
    );
    Ok(())
}

#[tokio::test]
async fn a_follower_reads_again_after_a_restore_once_it_imports_its_key_again() -> Result {
    let alice = replica().await?;
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let ct = alice
        .try_encrypt_content(doc, &[1; 32], &[], b"kept")
        .await?;
    let key = alice.publish(doc).await?;

    let signer = MemorySigner::generate(&mut UnwrapErr(SysRng));
    let bob = replica_of(signer.clone(), Store::new()).await?;
    bob.import_published_key(&handed_out(&key)?).await?;
    sync(&bob, &alice).await?;

    let archive = bob.into_archive().await?.encode_zeroizing();
    let restored = restore(&Archive::decode(&archive)?, signer).await?;
    assert_eq!(
        read(&restored, doc, &ct).await,
        None,
        "the archive holds no reader's secrets"
    );
    assert_eq!(
        restored.import_published_key(&handed_out(&key)?).await?,
        Relay,
        "importing again signs the delegation the archive already holds"
    );
    assert_eq!(read(&restored, doc, &ct).await, Some(b"kept".to_vec()));
    Ok(())
}

#[tokio::test]
async fn a_withdrawn_key_is_refused_and_reads_nothing() -> Result {
    let alice = replica().await?;
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let ct = alice
        .try_encrypt_content(doc, &[1; 32], &[], b"before withdrawing")
        .await?;
    let key = alice.publish(doc).await?;

    let signer = MemorySigner::generate(&mut UnwrapErr(SysRng));
    let bob = replica_of(signer.clone(), Store::new()).await?;
    bob.import_published_key(&handed_out(&key)?).await?;
    sync(&bob, &alice).await?;
    alice.unpublish(doc, key.id()).await?;
    sync(&bob, &alice).await?;

    let archive = bob.into_archive().await?.encode_zeroizing();
    let restored = restore(&Archive::decode(&archive)?, signer).await?;
    assert!(matches!(
        restored.import_published_key(&handed_out(&key)?).await,
        Err(PublishedError::Withdrawn)
    ));
    assert_eq!(
        read(&restored, doc, &ct).await,
        None,
        "a refused import holds no reader's secrets"
    );
    assert_eq!(restored.access_for_doc(restored.id(), doc).await?, None);
    Ok(())
}

#[tokio::test]
async fn a_revoked_follower_regains_access_by_importing_again() -> Result {
    let (alice, bob) = (replica().await?, replica().await?);
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let key = alice.publish(doc).await?;
    bob.import_published_key(&handed_out(&key)?).await?;
    sync(&bob, &alice).await?;

    alice.revoke_member(bob.id(), false, doc).await?;
    sync(&bob, &alice).await?;
    assert_eq!(bob.access_for_doc(bob.id(), doc).await?, None);

    assert_eq!(
        bob.import_published_key(&handed_out(&key)?).await?,
        Relay,
        "the link is public: revoking one follower does not stick"
    );
    sync(&bob, &alice).await?;
    assert_eq!(bob.access_for_doc(bob.id(), doc).await?, Some(Relay));
    assert_eq!(alice.access_for_doc(bob.id(), doc).await?, Some(Relay));
    Ok(())
}

#[tokio::test]
async fn access_through_a_key_outlives_another_route_to_the_same_power() -> Result {
    let (alice, bob) = (replica().await?, replica().await?);
    let team = alice.generate_group(vec![]).await?;
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    alice.add_member(team, doc, Read).await?;
    alice
        .receive_contact_card(&bob.get_existing_contact_card().await)
        .await?;
    alice.add_member(bob.id(), team, Read).await?;
    sync(&bob, &alice).await?;
    assert_eq!(bob.access_for_doc(bob.id(), doc).await?, Some(Read));

    let key = alice.issue_published_key(doc, NonAdmin::Read).await?;
    assert_eq!(bob.import_published_key(&handed_out(&key)?).await?, Read);
    sync(&bob, &alice).await?;

    alice.revoke_member(bob.id(), false, team).await?;
    sync(&bob, &alice).await?;
    assert_eq!(alice.access_for_doc(bob.id(), doc).await?, Some(Read));
    assert_eq!(bob.access_for_doc(bob.id(), doc).await?, Some(Read));
    Ok(())
}

#[tokio::test]
async fn an_editor_can_cite_content_it_read_as_the_reader() -> Result {
    let (alice, erin) = (replica().await?, replica().await?);
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let earlier = alice
        .try_encrypt_content(doc, &[1; 32], &[], b"before erin joined")
        .await?;
    let key = alice.issue_published_key(doc, NonAdmin::Edit).await?;
    erin.import_published_key(&handed_out(&key)?).await?;
    sync(&erin, &alice).await?;
    assert!(erin.add_self_to(doc).await?);
    sync(&erin, &alice).await?;

    assert!(!erin.has_key_for(doc, &[1; 32]).await);
    assert_eq!(
        read(&erin, doc, &earlier).await,
        Some(b"before erin joined".to_vec()),
        "read as the key's reader: erin's own leaf is newer"
    );
    assert!(
        erin.has_key_for(doc, &[1; 32]).await,
        "the key that opened it is erin's now"
    );

    let reply = erin
        .try_encrypt_content(doc, &[2; 32], &[[1; 32]], b"erin, citing it")
        .await?;
    sync(&erin, &alice).await?;
    assert_eq!(
        read(&alice, doc, &reply).await,
        Some(b"erin, citing it".to_vec())
    );
    Ok(())
}

#[tokio::test]
async fn a_holder_can_read_what_the_reader_reads_and_nothing_else() -> Result {
    let (alice, bob) = (replica().await?, replica().await?);
    let published = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let private = alice.generate_doc(vec![], nonempty![[1; 32]]).await?;
    let key = alice.publish(published).await?;
    bob.import_published_key(&handed_out(&key)?).await?;
    sync(&bob, &alice).await?;

    assert_eq!(bob.access_for_doc(bob.id(), published).await?, Some(Relay));
    assert!(bob.can_read(published).await?, "as the key's reader");
    assert!(!bob.can_read(private).await?);
    assert!(alice.can_read(published).await?, "as itself");
    Ok(())
}

#[tokio::test]
async fn a_member_with_read_can_read_without_a_key() -> Result {
    let (alice, bob) = (replica().await?, replica().await?);
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    alice
        .receive_contact_card(&bob.get_existing_contact_card().await)
        .await?;
    alice.add_member(bob.id(), doc, Read).await?;
    sync(&bob, &alice).await?;

    assert!(bob.can_read(doc).await?);
    Ok(())
}

#[tokio::test]
async fn relay_alone_cannot_read() -> Result {
    let (alice, bob) = (replica().await?, replica().await?);
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    alice
        .receive_contact_card(&bob.get_existing_contact_card().await)
        .await?;
    alice.add_member(bob.id(), doc, Relay).await?;
    sync(&bob, &alice).await?;

    assert_eq!(bob.access_for_doc(bob.id(), doc).await?, Some(Relay));
    assert!(!bob.can_read(doc).await?);
    Ok(())
}

#[tokio::test]
async fn a_holder_cannot_read_once_the_key_is_withdrawn() -> Result {
    let (alice, bob) = (replica().await?, replica().await?);
    let doc = alice.generate_doc(vec![], nonempty![[0; 32]]).await?;
    let key = alice.publish(doc).await?;
    bob.import_published_key(&handed_out(&key)?).await?;
    sync(&bob, &alice).await?;
    assert!(bob.can_read(doc).await?);

    alice.unpublish(doc, key.id()).await?;
    sync(&bob, &alice).await?;

    assert!(!bob.can_read(doc).await?);
    Ok(())
}

#[tokio::test]
async fn a_holder_who_did_not_publish_can_share_with_the_group() -> Result {
    // The key is all anyone gets from its maker, who is never heard from again.
    let key = {
        let maker = replica().await?;
        let group = maker.generate_group(vec![]).await?;
        (group, handed_out(&maker.publish(group).await?)?)
    };
    let (group, key) = key;

    let (carol, dave) = (replica().await?, replica().await?);
    carol.import_published_key(&key).await?;
    dave.import_published_key(&key).await?;

    let doc = carol.generate_doc(vec![], nonempty![[0; 32]]).await?;
    carol.add_member(group, doc, Read).await?;
    let written = carol
        .try_encrypt_content(doc, &[1; 32], &[], b"shared by a holder")
        .await?;

    // Dave hands Carol his own delegation, then pulls the document.
    send(&dave, &carol, dave.id()).await?;
    send(&carol, &dave, dave.id()).await?;

    assert!(dave.can_read(doc).await?);
    assert_eq!(
        read(&dave, doc, &written).await.as_deref(),
        Some(&b"shared by a holder"[..])
    );
    Ok(())
}
