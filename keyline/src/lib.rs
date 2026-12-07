//! Keyline: Keyhive's convergent authority graph.
//!
//! A flat namespace of composite ML-DSA-65 / ECDSA P-384 verifying keys
//! ([`VerifyingKey`](keyhive_crypto::verifying_key::VerifyingKey)) and a set of signed
//! certificates over them: [`delegation::Delegation`]s that grant a
//! [`power::Power`] level over a subject, and [`revocation::Revocation`]s that
//! withdraw a delegation by hash. Authority is reachability over that graph,
//! attenuated to the minimum along a route and combined as the maximum over
//! routes. Evaluation is a pure function of the set, so every replica holding
//! the same certificates computes the same answer regardless of the order it
//! received them.
//!
//! The model is specified in `design/keyline/README.md`; this crate's shape in
//! `design/keyline/implementation.md`; rejected alternatives in
//! `design/keyline/alternatives.md`. The reference backend is the
//! `keyline_memory` crate.
//!
//! # Naming
//!
//! _Keyline_ is the design, `keyline` is the crate, [`contract::Keyline`] is the trait.
//!
//! # What this crate does not do
//!
//! A backend never checks signatures: [`contract::Keyline::insert`] takes a
//! [`certificate::VerifiedCertificate`], which outside the `conformance` and
//! `test_utils` features only signature verification
//! ([`Signed::verify`](keyhive_crypto::verified::Signed::verify),
//! [`certificate::Certificate::verify`]) or signing
//! ([`Verified::sign`](keyhive_crypto::verified::Verified::sign), which
//! verifies what it signs) can make. The crate knows nothing of prekeys, CGKA,
//! documents, or groups. Its trait is async, fallible and versioned so that a
//! database or an incremental engine can implement it (see [`contract`]); each
//! backend owns its concurrency control. Signing is async too, because the key
//! may sit behind WebCrypto or an HSM. A caller converts its typed handles to
//! [`VerifyingKey`](keyhive_crypto::verifying_key::VerifyingKey)s at the boundary.
//!
//! # `no_std` support
//!
//! `no_std` with `alloc`. The `std` feature (default) enables the `std` features
//! of its dependencies; `tracing` and `thiserror` are used in every
//! configuration.
//!
//! Builds for `wasm32-unknown-unknown` with `--no-default-features`, which
//! `ci-no-std` checks. Bare-metal targets without atomic compare-and-swap
//! (e.g. `thumbv6m-none-eabi`) do not build, because `tracing-core` needs it.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod certificate;
pub mod contract;
pub mod delegation;
pub mod power;
pub mod revocation;

#[cfg(any(test, feature = "conformance"))]
pub mod test_utils;
