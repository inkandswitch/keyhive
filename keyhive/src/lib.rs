//! Local-first access control and end-to-end encryption.
//!
//! [`Keyhive`] is the entry point: one replica of one identity. It manages
//! who may read, edit and administer documents and groups (through the
//! [`keyline`] authority graph), agrees a key with each document's readers
//! ([`beekem`]), and encrypts and decrypts content ([`keyhive_content`]).
//!
//! `Keyhive` forwards to [`KeyhiveCore`], the replica's protocol state. The
//! split leaves room for what a replica does across more than one core, such
//! as reading public contexts; [`Keyhive::core`] reaches the core directly.
//!
//! The crates in [the dependency graph](#reexports) are re-exported, so this
//! crate is the only dependency an application needs.
//!
//! # Example
//!
//! [`MemoryKeyhive`] keeps everything in memory:
//!
//! ```
//! # tokio_test::block_on(async {
//! use keyhive::{
//!     keyhive_content::store::memory::MemoryCiphertextStore,
//!     keyhive_core::listener::no_listener::NoListener,
//!     keyhive_crypto::signer::memory::MemorySigner,
//!     keyline_memory::MemoryKeyline,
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
//!     .try_encrypt_content(doc.clone(), &[1; 32], &[], b"hello")
//!     .await?;
//! let read = hive
//!     .try_decrypt_content(doc, written.encrypted_content())
//!     .await?;
//! assert_eq!(read.plaintext, b"hello");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! # }).unwrap();
//! ```

#![warn(missing_docs, unreachable_pub)]

mod keyhive;

pub use self::keyhive::Keyhive;
pub use keyhive_core::keyhive::KeyhiveCore;

pub use beekem;
pub use keyhive_codec;
pub use keyhive_content;
pub use keyhive_core;
pub use keyhive_crypto;
pub use keyline;
pub use keyline_memory;

use future_form::Sendable;
use keyhive_content::store::memory::MemoryCiphertextStore;
use keyhive_core::{content::heads::ContentHeads, listener::no_listener::NoListener};
use keyhive_crypto::signer::memory::MemorySigner;
use keyline_memory::MemoryKeyline;
use rand::{rand_core::UnwrapErr, rngs::SysRng};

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
