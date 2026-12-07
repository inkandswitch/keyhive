//! Local-first access control and end-to-end encryption.
//!
//! [`Keyhive`] is the entry point: one replica of one identity. It manages
//! who may read, edit and administer documents and groups (through the
//! [`keyline`] authority graph), agrees a key with each document's readers
//! ([`beekem`]), and encrypts and decrypts content ([`keyhive_content`]).
//!
//! This crate is the only dependency an application needs. Everything in
//! [`keyhive_core`] is re-exported at the root, and the crates its API is
//! built from ([`keyline`], [`keyhive_crypto`], …) are re-exported whole, at
//! the versions `Keyhive` is built against.
//!
//! # Example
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

#![warn(missing_docs, unreachable_pub)]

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
use std::{fmt, ops::Deref, sync::Arc};

/// A Keyhive replica: the entry point for applications.
///
/// It dereferences to [`keyhive_core::keyhive::Keyhive`], so every method of
/// the core is a method here. Only constructors are defined again, since they
/// cannot be reached through `Deref`.
///
/// Cloning is cheap: the core is a reference-counted handle, and clones share
/// state.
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
        .map(|core| Self { core })
    }

    /// Rebuild a replica from its archive.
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
        .map(|core| Self { core })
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
    > Deref for Keyhive<F, S, T, P, C, L, R, K>
{
    type Target = keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K>;

    fn deref(&self) -> &Self::Target {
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
    > From<keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K>>
    for Keyhive<F, S, T, P, C, L, R, K>
{
    fn from(core: keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K>) -> Self {
        Self { core }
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
