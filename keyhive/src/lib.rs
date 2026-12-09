//! Local-first access control and end-to-end encryption.
//!
//! Keyhive lets a group of people share documents without a server deciding
//! who may see them. Every replica holds a signed graph of who may do what,
//! agrees an encryption key with each document's readers, and encrypts content
//! so that only those readers can open it. Replicas exchange signed events in
//! any order, over any transport, and converge on the same answer.
//!
//! > [!WARNING]
//! > Keyhive is pre-alpha. Its APIs will change, and it has not had a security
//! > audit. Do not use it in production.
//!
//! # Concepts
//!
//! | Concept      | What it is                                                                                                                | API                                                            |
//! |--------------|---------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------------|
//! | Replica      | One replica of one identity. Several replicas can share an identity, each with its own prekeys.                           | [`Keyhive`]                                                    |
//! | Document     | Something to protect: its content, and who may read or change it.                                                         | [`generate_doc`]                                               |
//! | Group        | A set of members, added to documents and to other groups as one.                                                          | [`generate_group`]                                             |
//! | Power        | What a member may do on a document or group. Access through a group is the lesser of the two grants.                      | [`Power`], [`add_member`], [`revoke_member`]                   |
//! | Contact card | Introduces one identity to another, so that it can be added as a member.                                                  | [`ContactCard`], [`receive_contact_card`]                      |
//! | Event        | A signed change. A replica sends a peer the events that peer may see, and the peer applies them in any order.             | [`static_events_for_agent`], [`ingest_unsorted_static_events`] |
//! | Content      | A change encrypted for a document's current readers. Revoking a reader rotates the key, so new content is closed to them. | [`try_encrypt_content`], [`try_decrypt_content`]               |
//! | Archive      | A saved replica, to restore later.                                                                                        | [`into_archive`], [`Keyhive::try_from_archive`]                |
//!
//! Powers are ordered `Relay < Read < Edit < Admin`. `Relay` may sync and
//! forward ciphertext but not decrypt; `Read` may decrypt; `Edit` may write;
//! `Admin` may manage membership.
//!
//! # Getting started
//!
//! [`MemoryKeyhive`] keeps everything in memory:
//!
//! ```
//! # tokio_test::block_on(async {
//! use keyhive::{
//!     keyhive_content::store::memory::MemoryCiphertextStore,
//!     keyhive_crypto::signer::memory::MemorySigner,
//!     keyline_memory::MemoryKeyline,
//!     listener::no_listener::NoListener,
//!     MemoryKeyhive,
//! };
//! use rand::{rand_core::UnwrapErr, rngs::SysRng};
//!
//! let hive = MemoryKeyhive::generate(
//!     MemorySigner::generate(&mut UnwrapErr(SysRng)),
//!     MemoryCiphertextStore::new(),
//!     NoListener,
//!     MemoryKeyline::new(),
//!     UnwrapErr(SysRng),
//! )
//! .await?;
//!
//! let doc = hive.generate_doc(vec![], nonempty::nonempty![[0; 32]]).await?;
//! let written = hive
//!     .try_encrypt_content(doc, &[1; 32], &[], b"hello")
//!     .await?;
//! let read = hive
//!     .try_decrypt_content(doc, written.encrypted_content())
//!     .await?;
//! assert_eq!(read.plaintext, b"hello");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! # }).unwrap();
//! ```
//!
//! # Sharing a document
//!
//! Alice introduces herself to Bob, adds him as a reader, and sends him the
//! events he may see. Bob can then decrypt what she wrote:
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
//! use keyhive::keyline::power::Power;
//!
//! let alice = replica().await?;
//! let bob = replica().await?;
//! alice
//!     .receive_contact_card(&bob.get_existing_contact_card().await)
//!     .await?;
//!
//! let doc = alice.generate_doc(vec![], nonempty::nonempty![[0; 32]]).await?;
//! alice.add_member(bob.id(), doc, Power::Read).await?;
//! let written = alice
//!     .try_encrypt_content(doc, &[1; 32], &[], b"for bob")
//!     .await?;
//!
//! let events = alice.static_events_for_agent(bob.id()).await?;
//! bob.ingest_unsorted_static_events(events.into_values().collect())
//!     .await;
//!
//! let read = bob
//!     .try_decrypt_content(doc, written.encrypted_content())
//!     .await?;
//! assert_eq!(read.plaintext, b"for bob");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! # }).unwrap();
//! ```
//!
//! # Choosing backends
//!
//! [`Keyhive`] is generic over where it keeps things and how it signs:
//!
//! | Parameter | What it is                                         | In memory               |
//! |-----------|----------------------------------------------------|-------------------------|
//! | `F`       | Whether futures are `Send` (`Sendable` or `Local`) | `Sendable`              |
//! | `S`       | The signer for this replica's identity             | `MemorySigner`          |
//! | `T`       | The application's reference to a change            | `[u8; 32]`              |
//! | `P`       | The ciphertext payload                             | `Vec<u8>`               |
//! | `C`       | Where ciphertexts wait until they can be read      | `MemoryCiphertextStore` |
//! | `L`       | What is told about each new event                  | `NoListener`            |
//! | `R`       | The random number generator                        | `UnwrapErr<SysRng>`     |
//! | `K`       | The Keyline store: the signed authority graph      | `MemoryKeyline`         |
//!
//! [`MemoryKeyhive`] fixes all of them to the in-memory column.
//!
//! # Crates
//!
//! This crate is the only dependency an application needs. Everything in
//! [`keyhive_core`] is re-exported at the root, and the crates its API is built
//! from are re-exported whole, at the versions `Keyhive` is built against:
//!
//! | Crate               | What it holds                                                    |
//! |---------------------|------------------------------------------------------------------|
//! | [`beekem`]          | BeeKEM, the group key agreement that gives readers a shared key  |
//! | [`keyhive_codec`]   | The binary encoding every other crate uses                       |
//! | [`keyhive_content`] | Encrypted content, its envelopes, and the ciphertext store       |
//! | [`keyhive_core`]    | Replicas, principals and events                                  |
//! | [`keyhive_crypto`]  | Digests, signatures, signers and key exchange                    |
//! | [`keyline`]         | The authority graph: delegations, revocations and powers         |
//! | [`keyline_memory`]  | An in-memory Keyline store                                       |
//!
//! [`generate_doc`]: Keyhive::generate_doc
//! [`generate_group`]: Keyhive::generate_group
//! [`add_member`]: Keyhive::add_member
//! [`revoke_member`]: Keyhive::revoke_member
//! [`receive_contact_card`]: Keyhive::receive_contact_card
//! [`Power`]: keyline::power::Power
//! [`ContactCard`]: keyhive_core::contact_card::ContactCard
//! [`static_events_for_agent`]: Keyhive::static_events_for_agent
//! [`ingest_unsorted_static_events`]: Keyhive::ingest_unsorted_static_events
//! [`try_encrypt_content`]: Keyhive::try_encrypt_content
//! [`try_decrypt_content`]: Keyhive::try_decrypt_content
//! [`into_archive`]: Keyhive::into_archive

#![forbid(unsafe_code)]
#![warn(missing_docs, unreachable_pub)]

mod core_api;
pub mod published;
mod readers;

pub use beekem;
pub use keyhive_codec;
pub use keyhive_content;
pub use keyhive_core::{self, *};
pub use keyhive_crypto;
pub use keyline;
pub use keyline_memory;

use dupe::Dupe;
use future_form::{FutureForm, Sendable};
use futures::lock::Mutex;
use keyhive_codec::traits::Decode;
use keyhive_content::{
    reference::ContentRef,
    store::{memory::MemoryCiphertextStore, CiphertextStore, CiphertextStoreExt},
};
use keyhive_core::{
    archive::Archive,
    content::heads::ContentHeads,
    keyhive::TryFromArchiveError,
    listener::{membership::MembershipListener, no_listener::NoListener},
};
use keyhive_crypto::{
    signer::{async_signer::AsyncSigner, memory::MemorySigner},
    verified::SignError,
};
use keyline::contract::Keyline;
use keyline_memory::MemoryKeyline;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use readers::Readers;
use std::{fmt, sync::Arc};

/// A Keyhive replica: the entry point for applications.
///
/// Cloning is cheap, and clones share state.
pub struct Keyhive<
    F: FutureForm,
    S: AsyncSigner<F> + Clone,
    T: ContentRef,
    P: Decode,
    C: CiphertextStore<F, T, P> + CiphertextStoreExt<F, T, P> + Clone,
    L: MembershipListener<F, T>,
    R: rand::CryptoRng,
    K: Keyline<F, RetentionWatermark = ContentHeads<T>>,
> {
    core: keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K>,

    /// The readers of the published keys this replica has imported, which
    /// it decrypts as. See [`published`].
    readers: Arc<Mutex<Readers>>,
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
    /// A new replica with a fresh active individual.
    ///
    /// See [`keyhive_core::keyhive::Keyhive::generate`].
    pub async fn generate(
        signer: S,
        ciphertext_store: C,
        event_listener: L,
        keyline: K,
        csprng: R,
    ) -> Result<Self, SignError> {
        keyhive_core::keyhive::Keyhive::generate(
            signer,
            ciphertext_store,
            event_listener,
            keyline,
            csprng,
        )
        .await
        .map(Self::from)
    }

    /// Rebuild a replica from its archive. Import the published keys it
    /// followed again with [`Self::import_published_key`] to read as their
    /// readers: the archive does not hold their secrets.
    ///
    /// See [`keyhive_core::keyhive::Keyhive::try_from_archive`].
    pub async fn try_from_archive(
        archive: &Archive<T>,
        signer: S,
        ciphertext_store: C,
        listener: L,
        keyline: K,
        csprng: Arc<Mutex<R>>,
    ) -> Result<Self, TryFromArchiveError<K::Error>> {
        keyhive_core::keyhive::Keyhive::try_from_archive(
            archive,
            signer,
            ciphertext_store,
            listener,
            keyline,
            csprng,
        )
        .await
        .map(Self::from)
    }

    /// The core replica this wraps, for what the façade does not offer.
    ///
    /// It knows nothing of the published keys this replica follows: reading
    /// through it does not read as their readers.
    pub fn core(&self) -> &keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K> {
        &self.core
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
    > Clone for Keyhive<F, S, T, P, C, L, R, K>
{
    fn clone(&self) -> Self {
        Self {
            core: self.core.dupe(),
            readers: self.readers.dupe(),
        }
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
    > Dupe for Keyhive<F, S, T, P, C, L, R, K>
{
}

impl<
        F: FutureForm,
        S: AsyncSigner<F> + Clone,
        T: ContentRef + fmt::Debug,
        P: Decode,
        C: CiphertextStore<F, T, P> + CiphertextStoreExt<F, T, P> + Clone,
        L: MembershipListener<F, T>,
        R: rand::CryptoRng,
        K: Keyline<F, RetentionWatermark = ContentHeads<T>>,
    > fmt::Debug for Keyhive<F, S, T, P, C, L, R, K>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.core.fmt(f)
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
    > From<keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K>>
    for Keyhive<F, S, T, P, C, L, R, K>
{
    fn from(core: keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K>) -> Self {
        Self {
            core,
            readers: Arc::default(),
        }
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
    > From<Keyhive<F, S, T, P, C, L, R, K>>
    for keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K>
{
    fn from(hive: Keyhive<F, S, T, P, C, L, R, K>) -> Self {
        hive.core
    }
}

/// A [`Keyhive`] that keeps everything in memory: an in-memory signer,
/// ciphertext store and Keyline store, no listener, and the system RNG.
/// Content refs are `T`, 32 bytes by default.
pub type MemoryKeyhive<T = [u8; 32]> = Keyhive<
    Sendable,
    MemorySigner,
    T,
    Vec<u8>,
    MemoryCiphertextStore<T, Vec<u8>>,
    NoListener,
    UnwrapErr<SysRng>,
    MemoryKeyline<ContentHeads<T>>,
>;
