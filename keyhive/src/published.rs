//! Published keys: access to a document or group, handed out as a key.
//!
//! A [`PublishedKey`] is a capability you can put in a link. It carries the
//! signing key of an identity that holds some power over a resource, and
//! sometimes a reader's prekey secrets. Whoever imports it with
//! [`Keyhive::import_published_key`] has that identity delegate its power to
//! their own identity, so they sync as themselves.
//!
//! # Publishing
//!
//! [`Keyhive::publish`] makes a resource readable by whoever has the key.
//! The usual resource is _Anyone_: a group you make with
//! [`generate_group`](Keyhive::generate_group) and
//! publish once, then share documents with. Every edge is a delegation over
//! Anyone:
//!
//! ```text
//! Anyone ─[Admin]─► you ─[Read]─► reader ─[Relay]─► fetcher ─[Relay]─► holder
//! ```
//!
//! - _You_ are the user who made Anyone and published it. Keep that
//!   identity: its `Admin` over Anyone is what lets you
//!   [withdraw](Keyhive::unpublish) the key.
//! - _The reader_ is a fresh identity with `Read` and a single prekey. The
//!   prekey's secret and signed prekey op go in the key. Its signing key is
//!   dropped once it has signed the one `Relay` edge, so nobody can act as
//!   it or rotate its leaf.
//! - _The fetcher_'s signing key goes in the key. Importing has it delegate
//!   `Relay` to the importer.
//! - _Holders_, everyone who imports the key, get `Relay` as themselves:
//!   peers serve them the documents shared with Anyone, and they store and
//!   forward them. They read as the reader.
//!
//! To make a document readable to holders, add Anyone to it at `Read` with
//! [`Keyhive::add_member`]. That gives the reader a leaf in the document's
//! CGKA group, and holders decrypt from that leaf with
//! [`Keyhive::try_decrypt_content`]. Whoever can share the document can add
//! Anyone, holders included: the leaf takes the reader's signed prekey op,
//! which the key carries. Documents shared later are readable with the same
//! key. Holders add no leaves: one reader serves them all.
//!
//! Publishing a document directly works the same way, with the document in
//! place of Anyone.
//!
//! An app that decides what to show should ask [`Keyhive::can_read`], not
//! for the replica's own access: a holder has only `Relay` as itself. A
//! replica that cannot read still relays: it stores and forwards what it
//! cannot decrypt.
//!
//! # Issuing
//!
//! [`Keyhive::issue_published_key`] hands out any power below `Admin`
//! ([`NonAdmin`]). The key's identity is granted that power. At `Read` or
//! above it is a member of the CGKA group and its prekey secrets go in the
//! key, so holders can read everything it can. Every holder has its signing
//! key, so any holder can act as it: rotate its leaf, or revoke what it
//! delegated to the others. Holders with `Edit` who want to write join the
//! CGKA group with [`add_self_to`](Keyhive::add_self_to).
//!
//! # Withdrawing
//!
//! [`Keyhive::unpublish`] revokes the key's [`id`](PublishedKey::id): the
//! reader for a published key, the key's identity for an issued one. Every
//! holder's access hangs off that identity, so it ends with it, and the
//! reader is removed from each document's CGKA group: holders cannot read
//! what is written after. They keep what they already read.
//!
//! Every holder of a published key can also revoke the `reader → fetcher`
//! edge, since it names the fetcher. That ends fetching for every holder, but
//! grants nothing.
//!
//! # Keeping the key
//!
//! The archive does not hold the reader's secrets: keep the key, and import
//! it again after restoring the replica. Importing again signs the same
//! delegation, which the replica already holds, and lets it read as the
//! reader again.
//!
//! ```
//! # tokio_test::block_on(async {
//! # use keyhive::{
//! #     keyhive_content::store::memory::MemoryCiphertextStore,
//! #     keyhive_crypto::signer::memory::MemorySigner,
//! #     keyline_memory::MemoryKeyline,
//! #     listener::no_listener::NoListener,
//! #     MemoryKeyhive,
//! # };
//! # use rand::{rand_core::UnwrapErr, rngs::SysRng};
//! # let replica = || MemoryKeyhive::generate(
//! #     MemorySigner::generate(&mut UnwrapErr(SysRng)),
//! #     MemoryCiphertextStore::new(),
//! #     NoListener,
//! #     MemoryKeyline::new(),
//! #     UnwrapErr(SysRng),
//! # );
//! # let send = |from: &MemoryKeyhive, to: &MemoryKeyhive| {
//! #     let (from, to) = (from.clone(), to.clone());
//! #     async move {
//! #         let events = from.static_events_for_agent(to.id()).await.unwrap();
//! #         to.ingest_unsorted_static_events(events.into_values().collect()).await;
//! #     }
//! # };
//! use keyhive::{
//!     keyhive_codec::traits::Decode, keyline::power::Power, published::PublishedKey,
//! };
//!
//! let (alice, bob) = (replica().await?, replica().await?);
//! let anyone = alice.generate_group(vec![]).await?;
//! let link = alice.publish(anyone).await?.encode_zeroizing();
//!
//! let doc = alice.generate_doc(vec![], nonempty::nonempty![[0; 32]]).await?;
//! alice.add_member(anyone, doc, Power::Read).await?; // the reader gets a leaf
//! let written = alice.try_encrypt_content(doc, &[1; 32], &[], b"hello").await?;
//!
//! bob.import_published_key(&PublishedKey::<[u8; 32]>::decode(&link)?).await?;
//! send(&bob, &alice).await; // bob's sync session pushes his Relay
//! send(&alice, &bob).await; // and pulls the document as himself
//! assert_eq!(bob.access_for_doc(bob.id(), doc).await?, Some(Power::Relay));
//! assert!(bob.can_read(doc).await?);
//! let read = bob.try_decrypt_content(doc, written.encrypted_content()).await?;
//! assert_eq!(read.plaintext, b"hello");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! # }).unwrap();
//! ```

use crate::Keyhive;
use core::future::Future;
use dupe::Dupe;
use future_form::FutureForm;
use keyhive_codec::{
    error::DecodeError,
    prefixed::{decode_list, encode_list},
    traits::{decode_exact, Decode, Encode, StreamDecode},
};
use keyhive_content::{
    encrypted::EncryptedContent,
    envelope::Envelope,
    reference::ContentRef,
    store::{CausalDecryptionState, CiphertextStore, CiphertextStoreExt},
};
use keyhive_core::{
    certificate::KeylineStorageError,
    content::heads::ContentHeads,
    event::{static_event::StaticEvent, Event},
    keyhive::{CausalDecryptError, InsertDelegationsError, ReceiveCertificateError},
    listener::membership::MembershipListener,
    principal::{
        active::{archive::encode_key_pairs, decode_prekey_secrets, DEFAULT_PREKEYS},
        document::{
            id::DocumentId, AddMemberError, DecryptError, DocCausalDecryptionError, Document,
        },
        group::{id::GroupId, RevokeMemberError},
        individual::id::IndividualId,
        membered::id::MemberedId,
    },
};
use keyhive_crypto::{
    identifier::{Identifier, InvalidIdentifier},
    secret::{write_secret, Sink},
    share_key::{ShareKey, ShareSecretKey},
    signer::{async_signer::AsyncSigner, memory::MemorySigner},
    symmetric_key::SymmetricKey,
    verifiable::Verifiable,
    verified::{SignError, Verified},
};
use keyline::{
    certificate::{Certificate, VerifiedCertificate},
    contract::Keyline,
    delegation::Delegation,
    power::{NonAdmin, Power},
};
use keyline_memory::MemoryKeyline;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::{collections::BTreeMap, fmt, num::NonZeroUsize, sync::Arc};
use thiserror::Error;
use zeroize::Zeroizing;

/// Access to a document or group, as handed out: the signing key of an
/// identity that holds some power over it, optionally a reader's prekey
/// secrets, and the certificates that ground that power. Anyone who has it
/// can act as that identity.
///
/// Hand it out as [`Self::encode_zeroizing`], and read it back with
/// [`Decode`].
pub struct PublishedKey<T: ContentRef> {
    /// The document or group the key gives access to.
    resource: Identifier,
    delegator: MemorySigner,
    delegator_id: IndividualId,
    reader: Option<Reader>,

    /// Each certificate, and the reader's prekey op, once, in ascending
    /// order of digest.
    events: Vec<StaticEvent<T>>,
}

impl<T: ContentRef> PublishedKey<T> {
    /// Keyhive's tag and this type's kind, which every published key starts
    /// with.
    pub const MAGIC: [u8; 3] = *b"KHU";

    /// The version of the encoding this build reads and writes.
    pub const VERSION: u8 = 0;

    /// The document or group the key gives access to.
    pub fn resource(&self) -> Identifier {
        self.resource
    }

    /// The identity to revoke to withdraw the key: the reader if it has one,
    /// otherwise the identity that delegates. See [`Keyhive::unpublish`].
    pub fn id(&self) -> IndividualId {
        self.reader
            .as_ref()
            .map_or(self.delegator_id, |reader| reader.id)
    }

    /// The identity whose power importing delegates.
    pub fn delegator(&self) -> IndividualId {
        self.delegator_id
    }

    /// The CGKA member holders can read as, if the key carries one.
    pub fn reader(&self) -> Option<IndividualId> {
        self.reader.as_ref().map(|reader| reader.id)
    }

    /// The key's encoding, the same bytes as [`Encode`] gives, in a buffer
    /// that is wiped when dropped: it holds secret keys.
    ///
    /// The buffer never grows, so it leaves no copy of a key behind. Use this,
    /// not [`Encode::encode`], to hand a key out.
    pub fn encode_zeroizing(&self) -> Zeroizing<Vec<u8>> {
        let resource = self.resource.as_bytes();
        let mut reader_id = Vec::new();
        if let Some(reader) = &self.reader {
            Identifier::from(reader.id).encode_into(&mut reader_id);
        }
        let reader_secrets = self
            .reader
            .as_ref()
            .map(|reader| encode_key_pairs(&reader.secrets))
            .unwrap_or_default();
        let mut events = Vec::new();
        encode_list(&self.events, &mut events);
        let delegator = self.delegator.to_bytes();
        let len = Self::MAGIC.len()
            + 1
            + resource.len()
            + delegator.len()
            + 1
            + reader_id.len()
            + reader_secrets.len()
            + events.len();
        write_secret(len, |out| {
            out.put(&Self::MAGIC);
            out.put(&[Self::VERSION]);
            out.put(resource);
            out.put(delegator.as_slice());
            out.put(&[u8::from(self.reader.is_some())]);
            out.put(&reader_id);
            out.put(&reader_secrets);
            out.put(&events);
        })
    }

    fn new(
        resource: Identifier,
        delegator: MemorySigner,
        reader: Option<Reader>,
        events: impl IntoIterator<Item = StaticEvent<T>>,
    ) -> Result<Self, InvalidIdentifier> {
        let events: BTreeMap<_, _> = events
            .into_iter()
            .filter(|event| belongs_in_key(event, reader.as_ref()))
            .map(|event| (event.digest(), event))
            .collect();
        Ok(Self {
            resource,
            delegator_id: IndividualId::try_from(delegator.verifying_key())?,
            delegator,
            reader,
            events: events.into_values().collect(),
        })
    }
}

impl<T: ContentRef> fmt::Debug for PublishedKey<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishedKey")
            .field("resource", &self.resource)
            .field("delegator", &self.delegator_id)
            .field("reader", &self.reader())
            .field("events", &self.events.len())
            .finish_non_exhaustive()
    }
}

/// `"KHU" ‖ version ‖ resource ‖ delegator_key ‖ has_reader ‖ [reader ‖
/// reader_secrets] ‖ events`. The resource is the document's or group's
/// identifier, as Keyline names it; `has_reader` is 0 or 1; the reader's secrets are as
/// [`export_prekey_secrets`] writes them; the events are a count and then
/// each certificate and the reader's prekey op once, in ascending order of
/// digest, so each key has one encoding.
///
/// `out` is not wiped and may reallocate, so this leaves copies of the secret
/// keys. To hand a key out, use [`PublishedKey::encode_zeroizing`].
///
/// [`export_prekey_secrets`]: Keyhive::export_prekey_secrets
impl<T: ContentRef> Encode for PublishedKey<T> {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&Self::MAGIC);
        out.push(Self::VERSION);
        self.resource.encode_into(out);
        out.extend_from_slice(self.delegator.to_bytes().as_slice());
        out.push(u8::from(self.reader.is_some()));
        if let Some(reader) = &self.reader {
            Identifier::from(reader.id).encode_into(out);
            reader.secrets.encode_into(out);
        }
        encode_list(&self.events, out);
    }
}

impl<T: ContentRef> Decode for PublishedKey<T> {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_exact(bytes)
    }
}

/// The certificates' signatures are checked when they are imported, as for
/// any received event.
impl<T: ContentRef> StreamDecode for PublishedKey<T> {
    fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        let (magic, rest) = bytes
            .split_first_chunk::<3>()
            .ok_or(DecodeError::UnexpectedEnd)?;
        if magic[..2] != Self::MAGIC[..2] {
            return Err(DecodeError::NotKeyhive);
        }
        if magic[2] != Self::MAGIC[2] {
            return Err(DecodeError::UnexpectedKind(magic[2]));
        }
        let (&version, rest) = rest.split_first().ok_or(DecodeError::UnexpectedEnd)?;
        if version != Self::VERSION {
            return Err(DecodeError::UnsupportedVersion {
                kind: Self::MAGIC[2],
                version,
            });
        }
        let (resource, rest) = Identifier::decode_next(rest)?;
        let (delegator, rest) = rest
            .split_first_chunk::<32>()
            .ok_or(DecodeError::UnexpectedEnd)?;
        let delegator = MemorySigner::from_bytes(delegator);
        let delegator_id = IndividualId::try_from(delegator.verifying_key())
            .map_err(|_| DecodeError::InvalidField("signing key"))?;
        let (&has_reader, rest) = rest.split_first().ok_or(DecodeError::UnexpectedEnd)?;
        let (reader, rest) = match has_reader {
            0 => (None, rest),
            1 => {
                let (id, rest) = Identifier::decode_next(rest)?;
                let (secrets, rest) = prekey_secrets_next(rest)?;
                let reader = Reader {
                    id: IndividualId::from(id),
                    secrets,
                };
                (Some(reader), rest)
            }
            other => return Err(DecodeError::InvalidTag(other)),
        };
        let (events, rest) = decode_list::<StaticEvent<T>>(rest)?;
        if !events.windows(2).all(|w| w[0].digest() < w[1].digest()) {
            return Err(DecodeError::UnsortedKeys);
        }
        if !events
            .iter()
            .all(|event| belongs_in_key(event, reader.as_ref()))
        {
            return Err(DecodeError::InvalidField("event"));
        }
        let key = Self {
            resource,
            delegator,
            delegator_id,
            reader,
            events,
        };
        Ok((key, rest))
    }
}

impl<
        F: FutureForm,
        S: AsyncSigner<F> + Clone + From<MemorySigner>,
        T: ContentRef,
        P: Decode,
        C: CiphertextStore<F, T, P> + CiphertextStoreExt<F, T, P> + Clone,
        L: MembershipListener<F, T>,
        R: rand::CryptoRng,
        K: Keyline<F, RetentionWatermark = ContentHeads<T>>,
    > Keyhive<F, S, T, P, C, L, R, K>
where
    K::Error: Send + Sync + 'static,
    MemoryKeyline<ContentHeads<T>>:
        Keyline<F, RetentionWatermark = ContentHeads<T>, Error = core::convert::Infallible>,
{
    /// A key that gives `power` over `resource` to whoever imports it.
    ///
    /// The key's identity is granted `power`. At `Read` or above it joins the
    /// CGKA group and its prekey secrets go in the key, so holders read
    /// everything it can. Every holder has its signing key and can act as it.
    /// The power is never `Admin`; see [`NonAdmin`] for why.
    ///
    /// The grant is signed and the key built before anything is written, and
    /// the write is one insert. If the store refuses it, nothing is left
    /// behind; if it reports a failure after writing, the key's identity is
    /// revoked.
    pub async fn issue_published_key(
        &self,
        resource: impl Into<MemberedId>,
        power: NonAdmin,
    ) -> Result<PublishedKey<T>, PublishedError<K::Error>> {
        let resource = resource.into();
        let power = Power::from(power);
        let signer = MemorySigner::generate(&mut UnwrapErr(SysRng));
        // Holders can rotate this identity's prekeys, so it gets the usual
        // number.
        let delegator = self.throwaway(signer.clone(), DEFAULT_PREKEYS).await?;
        let delegations = [self
            .core
            .sign_delegation(delegator.id().into(), resource, power)
            .await?];
        let reader = power.is_reader().then_some(&delegator);
        let key = self
            .key_over(resource, signer, reader, &delegations)
            .await?;
        self.grant(&delegator, resource, &delegations).await?;
        Ok(key)
    }

    /// Make `resource` readable by whoever has the returned key.
    ///
    /// Adds one member, the reader, however many people read. The reader's
    /// signing key is dropped once it has delegated `Relay` to the fetcher,
    /// whose signing key the key carries.
    ///
    /// Both delegations are signed and the key built before anything is
    /// written, and the write is one insert. If the store refuses it, nothing
    /// is left behind; if it reports a failure after writing, the reader is
    /// revoked.
    pub async fn publish(
        &self,
        resource: impl Into<MemberedId>,
    ) -> Result<PublishedKey<T>, PublishedError<K::Error>> {
        let resource = resource.into();
        let reader_signer = MemorySigner::generate(&mut UnwrapErr(SysRng));
        let fetcher = MemorySigner::generate(&mut UnwrapErr(SysRng));
        let fetcher_id = IndividualId::try_from(fetcher.verifying_key())?;
        // Every holder has all of the reader's prekey secrets, and nobody can
        // rotate them, so more than one would protect nothing.
        let reader = self.throwaway(reader_signer.clone(), ONE_PREKEY).await?;
        let delegations = [
            self.core
                .sign_delegation(reader.id().into(), resource, Power::Read)
                .await?,
            self.sign(&reader_signer, fetcher_id, resource.into(), Power::Relay)
                .await?,
        ];
        let key = self
            .key_over(resource, fetcher, Some(&reader), &delegations)
            .await?;
        self.grant(&reader, resource, &delegations).await?;
        Ok(key)
    }

    /// The key over `resource` that `delegations` ground once they are
    /// inserted: the certificates `resource` is sent, and `delegations`. Every
    /// route to the key's identity runs through `resource`, so it stands over
    /// what `resource` stands over.
    ///
    /// If the key reads as `reader`, it also carries the reader's prekey
    /// secrets and contact card. The card lets any holder give the reader a
    /// leaf in a document, whoever made the key: adding a member to a CGKA
    /// group takes a prekey it signed.
    async fn key_over(
        &self,
        resource: MemberedId,
        signer: MemorySigner,
        reader: Option<&Throwaway<F, S, T, P, C, L>>,
        delegations: &[Arc<Verified<Delegation>>],
    ) -> Result<PublishedKey<T>, PublishedError<K::Error>> {
        let standing = self.core.certificates_for_agent(resource.into()).await?;
        let granted = delegations
            .iter()
            .map(|d| VerifiedCertificate::Delegation(Arc::clone(d)));
        let mut events: Vec<StaticEvent<T>> = standing
            .into_iter()
            .chain(granted)
            .map(|cert| StaticEvent::from(Event::from(cert)))
            .collect();
        let reader = match reader {
            Some(reader) => {
                let card = reader.get_existing_contact_card().await;
                events.push(StaticEvent::from(Event::from(card.op().dupe())));
                Some(Reader {
                    id: reader.id(),
                    secrets: own_secrets(&reader.export_prekey_secrets().await),
                })
            }
            None => None,
        };
        Ok(PublishedKey::new(resource.into(), signer, reader, events)?)
    }

    /// Insert `delegations` as one batch, with `member`'s contact card so that
    /// it can join the CGKA group. If the insert fails, `member` is revoked:
    /// see [`Self::guard_with_revocation`].
    async fn grant(
        &self,
        member: &Throwaway<F, S, T, P, C, L>,
        resource: MemberedId,
        delegations: &[Arc<Verified<Delegation>>],
    ) -> Result<(), PublishedError<K::Error>> {
        let card = member.get_existing_contact_card().await;
        self.guard_with_revocation(member.id(), resource, async {
            self.core.insert_delegations(&[card], delegations).await?;
            Ok(())
        })
        .await
    }

    /// Run `write`, and if it fails, revoke `member` from `resource`. A store
    /// may report a failed insert that it wrote, and nobody could revoke an
    /// identity whose key was never handed out. If `write` granted `member`
    /// nothing, there is nothing to revoke and nothing is signed.
    ///
    /// The revocation is best effort. It goes through the same store that
    /// just failed, so it may fail too, and its error is dropped in favour of
    /// `write`'s. A `write` that is dropped or cancelled before it finishes
    /// is not revoked: revoking is async, so no destructor can do it.
    async fn guard_with_revocation<X, W: Future<Output = Result<X, PublishedError<K::Error>>>>(
        &self,
        member: IndividualId,
        resource: MemberedId,
        write: W,
    ) -> Result<X, PublishedError<K::Error>> {
        let written = write.await;
        if written.is_err() {
            let _revoked = self.core.revoke_member(member, false, resource).await;
        }
        written
    }

    /// Import a published key: its identity delegates its power over the
    /// resource to this replica's identity, and the reader's secrets, if any,
    /// are held for [`Self::try_decrypt_content`]. Returns the power
    /// delegated. Fails with [`PublishedError::Withdrawn`] if this replica
    /// knows the key was withdrawn, delegating nothing and holding none of its
    /// reader's secrets. Either way, the certificates the key carries are
    /// ingested, as from any sync.
    ///
    /// The delegation is signed even if this identity already has that power
    /// through another route, so that access through the key outlives that
    /// route. Signing is deterministic, so importing again signs the same
    /// certificate, which the store already holds. A holder whose delegation
    /// was revoked gets a new one by importing again: to cut holders off,
    /// withdraw the key with [`Self::unpublish`].
    ///
    /// The delegation conveys the power the key's identity holds when it is
    /// signed. If that identity is granted more later, this identity catches
    /// up the next time it imports the key, which an app does on each load.
    ///
    /// Sync as usual afterwards: the sync pushes the delegation, then
    /// receives the resource as this identity. The reader's secrets are not
    /// in the archive: keep the key, and import it again after restoring.
    pub async fn import_published_key(
        &self,
        key: &PublishedKey<T>,
    ) -> Result<Power, PublishedError<K::Error>> {
        self.core
            .ingest_unsorted_static_events(key.events.clone())
            .await;
        let Some(granted) = self.power_over(key.delegator_id, key.resource).await? else {
            return Err(PublishedError::Withdrawn);
        };
        let delegation = self
            .sign(&key.delegator, self.core.id(), key.resource, granted)
            .await?;
        self.core
            .receive_certificate(Certificate::Delegation(Arc::clone(delegation.signed())))
            .await?;
        if let Some(reader) = &key.reader {
            self.readers
                .lock()
                .await
                .insert(reader.id, reader.secrets.clone());
        }
        Ok(granted)
    }

    /// `who`'s power over `resource`, as this replica sees it.
    async fn power_over(
        &self,
        who: IndividualId,
        resource: Identifier,
    ) -> Result<Option<Power>, KeylineStorageError<K::Error>> {
        // A members query reads the resource by its identifier, so the kind
        // of `MemberedId` does not matter.
        Ok(self
            .core
            .reachable_members(GroupId::from(resource))
            .await?
            .get(&who.into())
            .copied())
    }

    /// Sign `issuer`'s delegation of `power` over `resource` to `audience`,
    /// re-issued if this replica holds a revocation of it, and insert nothing.
    async fn sign(
        &self,
        issuer: &MemorySigner,
        audience: IndividualId,
        resource: Identifier,
        power: Power,
    ) -> Result<Arc<Verified<Delegation>>, PublishedError<K::Error>> {
        let issuer_id = IndividualId::try_from(issuer.verifying_key())?;
        let delegation = self
            .core
            .unrevoked(
                issuer_id.into(),
                Delegation::new(audience.into(), resource, power),
            )
            .await?;
        let signed = Verified::sign::<F, S>(&delegation, &S::from(issuer.clone())).await?;
        Ok(Arc::new(signed))
    }

    /// A replica of a new identity with no one else in it, for its `prekeys`
    /// prekeys, which it draws from the operating system's CSPRNG.
    async fn throwaway(
        &self,
        signer: MemorySigner,
        prekeys: NonZeroUsize,
    ) -> Result<Throwaway<F, S, T, P, C, L>, SignError> {
        keyhive_core::keyhive::Keyhive::generate_with_prekeys(
            S::from(signer),
            self.core.ciphertext_store().clone(),
            self.core.event_listener().clone(),
            MemoryKeyline::new(),
            UnwrapErr(SysRng),
            prekeys,
        )
        .await
    }
}

impl<
        F: FutureForm,
        S: AsyncSigner<F> + Clone,
        T: ContentRef,
        P: Decode,
        C: CiphertextStore<F, T, P> + CiphertextStoreExt<F, T, P> + Clone,
        L: MembershipListener<F, T>,
        R: rand::CryptoRng,
        K: Keyline<F, RetentionWatermark = ContentHeads<T>>,
    > Keyhive<F, S, T, P, C, L, R, K>
where
    K::Error: Send + Sync + 'static,
{
    /// Withdraw a published key by revoking its [`id`](PublishedKey::id) on
    /// `resource`. Every holder's access hangs off that identity, so it ends
    /// with it. Holders keep what they already read.
    pub async fn unpublish(
        &self,
        resource: impl Into<MemberedId>,
        id: IndividualId,
    ) -> Result<(), PublishedError<K::Error>> {
        self.core.revoke_member(id, false, resource).await?;
        Ok(())
    }

    /// Whether this replica can read `doc`: its own identity has `Read` on
    /// it, or the reader of a published key it has imported does.
    ///
    /// Gate what an app shows on this, not on the replica's own access. A
    /// holder of a key from [`Self::publish`] has only `Relay` as itself, and
    /// reads as the key's reader. The answer comes from the authority graph,
    /// not from the CGKA state, so it holds before the document's CGKA
    /// operations arrive. A replica that cannot read still relays: it stores
    /// and forwards what it cannot decrypt.
    pub async fn can_read(&self, doc: DocumentId) -> Result<bool, KeylineStorageError<K::Error>> {
        let members = self.core.reachable_members(doc).await?;
        let reads = |who: Identifier| members.get(&who).is_some_and(|power| *power >= Power::Read);
        if reads(self.core.id().into()) {
            return Ok(true);
        }
        Ok(self
            .readers
            .lock()
            .await
            .readers()
            .any(|reader| reads(reader.into())))
    }

    /// Decrypt `encrypted` out of `doc`: with this replica's own keys, or
    /// failing that, as the reader of each published key it has imported.
    pub async fn try_decrypt_content(
        &self,
        doc: DocumentId,
        encrypted: &EncryptedContent<P, T>,
    ) -> Result<Envelope<T, Vec<u8>>, DecryptError> {
        Ok(self.try_decrypt_content_keyed(doc, encrypted).await?.0)
    }

    /// [`Self::try_decrypt_content`], also returning the application secret
    /// the content was encrypted under, as causal decryption starts from.
    pub async fn try_decrypt_content_keyed(
        &self,
        doc: DocumentId,
        encrypted: &EncryptedContent<P, T>,
    ) -> Result<(Envelope<T, Vec<u8>>, SymmetricKey), DecryptError> {
        let own = self.core.try_decrypt_content_keyed(doc, encrypted).await;
        if own.is_ok() {
            return own;
        }
        for (reader, secrets) in self.readers_of(doc).await {
            if let Ok(read) = self
                .core
                .try_decrypt_content_keyed_as(doc, encrypted, reader, &secrets)
                .await
            {
                return Ok(read);
            }
        }
        own
    }

    /// Decrypt `encrypted` out of `doc`, then walk back through the ancestors
    /// it lists, and theirs in turn: with this replica's own keys, or if it
    /// cannot open `encrypted` with them, as the reader of each published key
    /// it has imported.
    ///
    /// See [`keyhive_core::keyhive::Keyhive::try_causal_decrypt_content`].
    pub async fn try_causal_decrypt_content(
        &self,
        doc: DocumentId,
        encrypted: &EncryptedContent<P, T>,
    ) -> Result<CausalDecryptionState<T, P>, CausalDecryptError<F, T, P, C>>
    where
        P: Encode + Clone,
    {
        let own = self.core.try_causal_decrypt_content(doc, encrypted).await;
        let entrypoint_failed = match &own {
            Err(CausalDecryptError::NotFound(_)) => true,
            Err(CausalDecryptError::Document(e)) => {
                matches!(**e, DocCausalDecryptionError::EntrypointDecryptError(_))
            }
            Ok(_) => false,
        };
        if !entrypoint_failed {
            return own;
        }
        for (reader, secrets) in self.readers_of(doc).await {
            let Ok((envelope, _)) = self
                .core
                .try_decrypt_content_keyed_as(doc, encrypted, reader, &secrets)
                .await
            else {
                continue;
            };
            let start: Vec<_> = envelope.ancestors.into_iter().collect();
            return self
                .core
                .try_causal_decrypt_from_keys(doc, &start, self.core.ciphertext_store())
                .await
                .map_err(|e| DocCausalDecryptionError::from(e).into());
        }
        own
    }

    /// The readers this replica holds secrets for that can read `doc`, with
    /// copies of their secrets, so a fallback decrypt skips the rest. If
    /// membership cannot be read, every reader.
    async fn readers_of(
        &self,
        doc: DocumentId,
    ) -> Vec<(IndividualId, BTreeMap<ShareKey, ShareSecretKey>)> {
        let members = self.core.reachable_members(doc).await.ok();
        self.readers
            .lock()
            .await
            .to_vec()
            .into_iter()
            .filter(|(reader, _)| {
                members.as_ref().is_none_or(|members| {
                    members
                        .get(&Identifier::from(*reader))
                        .is_some_and(|power| *power >= Power::Read)
                })
            })
            .collect()
    }

    /// Every document this replica's identity reaches, and the best access
    /// it has to each: its own, or that of the reader of a published key it
    /// follows, which it reads as.
    pub async fn reachable_docs(
        &self,
    ) -> Result<BTreeMap<DocumentId, Power>, KeylineStorageError<K::Error>> {
        Ok(self
            .reachable_doc_handles()
            .await?
            .into_iter()
            .map(|(doc, (_, power))| (doc, power))
            .collect())
    }

    /// [`Self::reachable_docs`], with each document's handle.
    #[allow(clippy::type_complexity)]
    pub async fn reachable_doc_handles(
        &self,
    ) -> Result<
        BTreeMap<
            DocumentId,
            (
                Document<keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K>>,
                Power,
            ),
        >,
        KeylineStorageError<K::Error>,
    > {
        let mut docs = self.core.reachable_doc_handles().await?;
        let readers: Vec<IndividualId> = self.readers.lock().await.readers().collect();
        for reader in readers {
            for (doc, power) in self.core.docs_reachable_by_agent(reader).await? {
                if let Some((_, held)) = docs.get_mut(&doc) {
                    *held = (*held).max(power);
                }
            }
        }
        Ok(docs)
    }
}

/// A CGKA member whose prekey secrets a key carries.
struct Reader {
    id: IndividualId,

    /// Each secret checked against its public key.
    secrets: BTreeMap<ShareKey, ShareSecretKey>,
}

/// The number of prekeys a published key's reader gets.
const ONE_PREKEY: NonZeroUsize = NonZeroUsize::MIN;

/// A replica made only to mint a key identity and its prekeys.
type Throwaway<F, S, T, P, C, L> = keyhive_core::keyhive::Keyhive<
    F,
    S,
    T,
    P,
    C,
    L,
    UnwrapErr<SysRng>,
    MemoryKeyline<ContentHeads<T>>,
>;

/// Why issuing, publishing, importing or unpublishing a key failed.
#[derive(Debug, Error)]
pub enum PublishedError<E: core::error::Error + 'static> {
    /// Signing a new identity's prekeys or a delegation failed.
    #[error(transparent)]
    Sign(#[from] SignError),

    /// A new signing key is not a valid identifier.
    #[error(transparent)]
    InvalidIdentifier(#[from] InvalidIdentifier),

    /// Keyline could not answer.
    #[error(transparent)]
    KeylineStorage(#[from] KeylineStorageError<E>),

    /// Inserting the grant failed.
    #[error(transparent)]
    InsertDelegations(#[from] InsertDelegationsError<E>),

    /// Signing the key's identity's grant failed: the resource is unknown,
    /// or this replica cannot grant that power over it.
    #[error(transparent)]
    SignDelegation(#[from] AddMemberError<E>),

    /// The delegation was refused.
    #[error(transparent)]
    ReceiveCertificate(#[from] ReceiveCertificateError<E>),

    /// Revoking the key's identity failed.
    #[error(transparent)]
    RevokeMember(#[from] RevokeMemberError<E>),

    /// The key's identity holds no power over its resource: the key was
    /// withdrawn. Importing it delegates nothing and reads nothing.
    #[error("the key has been withdrawn")]
    Withdrawn,
}

/// Whether a key may carry `event`: a certificate, or `reader`'s own prekey
/// op for a prekey whose secret the key carries.
fn belongs_in_key<T: ContentRef>(event: &StaticEvent<T>, reader: Option<&Reader>) -> bool {
    match event {
        StaticEvent::Delegated(_) | StaticEvent::Revoked(_) => true,
        StaticEvent::PrekeysExpanded(op) => reader.is_some_and(|reader| {
            op.issuer() == Identifier::from(reader.id)
                && op
                    .encoded()
                    .decode()
                    .is_ok_and(|add| reader.secrets.contains_key(&add.share_key))
        }),
        StaticEvent::PrekeyRotated(_) | StaticEvent::CgkaOperation(_) => false,
    }
}

/// Prekey secrets from the front of `bytes`, each checked against its public
/// key, and the bytes after them.
fn prekey_secrets_next(
    bytes: &[u8],
) -> Result<(BTreeMap<ShareKey, ShareSecretKey>, &[u8]), DecodeError> {
    let (secrets, rest) = BTreeMap::<ShareKey, ShareSecretKey>::decode_next(bytes)?;
    if secrets.iter().any(|(pk, sk)| sk.share_key() != *pk) {
        return Err(DecodeError::InvalidField("prekey secret"));
    }
    Ok((secrets, rest))
}

/// The prekey secrets a replica of ours exported.
fn own_secrets(export: &[u8]) -> BTreeMap<ShareKey, ShareSecretKey> {
    decode_prekey_secrets(export).expect("a replica's own prekey export decodes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryKeyhive;
    use keyhive_content::store::memory::MemoryCiphertextStore;
    use keyhive_core::listener::no_listener::NoListener;

    async fn replica() -> MemoryKeyhive {
        MemoryKeyhive::generate(
            MemorySigner::generate(&mut UnwrapErr(SysRng)),
            MemoryCiphertextStore::new(),
            NoListener,
            MemoryKeyline::new(),
            UnwrapErr(SysRng),
        )
        .await
        .expect("a fresh replica")
    }

    fn prekey_ops<T: ContentRef>(key: &PublishedKey<T>) -> usize {
        key.events
            .iter()
            .filter(|e| matches!(e, StaticEvent::PrekeysExpanded(_)))
            .count()
    }

    #[tokio::test]
    async fn a_published_reader_has_one_prekey_and_the_key_carries_it() {
        let hive = replica().await;
        let group = hive.generate_group(vec![]).await.expect("a group");
        let key: PublishedKey<[u8; 32]> = hive.publish(group).await.expect("published");
        let reader = key.reader.as_ref().expect("a reader");
        assert_eq!(reader.secrets.len(), 1);
        assert_eq!(prekey_ops(&key), 1);
    }

    #[tokio::test]
    async fn an_issued_read_key_carries_its_identitys_contact_card() {
        let hive = replica().await;
        let group = hive.generate_group(vec![]).await.expect("a group");
        let read = NonAdmin::try_from(Power::Read).expect("Read is not Admin");
        let key: PublishedKey<[u8; 32]> =
            hive.issue_published_key(group, read).await.expect("issued");
        assert_eq!(prekey_ops(&key), 1);
    }
}
