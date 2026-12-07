//! Signing and verifying Keyline's payloads through `keyhive_crypto`'s
//! [`Signed`] and [`Verified`], and their wire frame.

use future_form::{future_form, FutureForm, Local, Sendable};
use keyhive_codec::{
    encoded::Encoded,
    error::DecodeError,
    traits::{Decode, Encode, StreamDecode},
};
use keyhive_crypto::{
    digest::Digest,
    signable::{message, Kinded, Signable, TAG},
    signature::Signature,
    signer::{
        async_signer::AsyncSigner, memory::MemorySigner, sync_signer::SyncSignerBasic,
        SigningError, SigningKey,
    },
    verifiable::Verifiable,
    verified::{SignError, Signed, Verified, VerifyError},
    verifying_key::VerifyingKey,
};
use keyline::{
    delegation::Delegation,
    power::Power,
    revocation::Revocation,
    test_utils::{id, signing_key},
};
use std::{
    future::Future,
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

/// Bytes before the issuer in a frame: the `KH` tag, the kind and the version.
const HEADER_LEN: usize = TAG.len() + 2;

fn sample() -> Delegation {
    Delegation::new(id(2), id(3), Power::Edit)
}

/// A signature over raw bytes, framed or not.
fn sign_raw(key: &SigningKey, bytes: &[u8]) -> Signature {
    key.try_sign_bytes_sync_basic(bytes).expect("a key signs")
}

fn signed_by<T: Signable>(value: &T, key: &SigningKey) -> Signed<T> {
    let (_, signed) = Verified::sign_sync(value, key)
        .expect("any valid key signs")
        .into_parts();
    Arc::unwrap_or_clone(signed)
}

/// Drive a future whose signer answers at once, as `MemorySigner` does.
fn ready<T, Fut: Future<Output = T>>(future: Fut) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("signer is synchronous"),
    }
}

/// Signs what follows the tag, kind and version, as a signer written for
/// another protocol might. Answers through both signer traits, so the async
/// path that WebCrypto, HSM and KMS signers take is checked too.
struct Untagged(SigningKey);

impl Verifiable for Untagged {
    fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from(&self.0)
    }
}

impl SyncSignerBasic for Untagged {
    fn try_sign_bytes_sync_basic(&self, bytes: &[u8]) -> Result<Signature, SigningError> {
        self.0.try_sign_bytes_sync_basic(&bytes[HEADER_LEN..])
    }
}

#[future_form(Sendable, Local)]
impl<F: FutureForm> AsyncSigner<F> for Untagged {
    type Ephemeral = SigningKey;

    fn generate_ephemeral<R: rand::CryptoRng + ?Sized>(
        &self,
        csprng: &mut R,
    ) -> F::Future<'_, Result<SigningKey, SigningError>> {
        F::ready(Ok(keyhive_crypto::signer::generate_signing_key(csprng)))
    }

    fn try_sign_bytes_async<'a>(
        &'a self,
        bytes: &'a [u8],
    ) -> F::Future<'a, Result<Signature, SigningError>> {
        F::ready(self.try_sign_bytes_sync_basic(bytes))
    }
}

/// A signer that fails, as a device that is locked or unplugged does.
struct Broken(SigningKey);

impl Verifiable for Broken {
    fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from(&self.0)
    }
}

impl SyncSignerBasic for Broken {
    fn try_sign_bytes_sync_basic(&self, _: &[u8]) -> Result<Signature, SigningError> {
        Err(SigningError::Unavailable)
    }
}

#[future_form(Sendable, Local)]
impl<F: FutureForm> AsyncSigner<F> for Broken {
    type Ephemeral = SigningKey;

    fn generate_ephemeral<R: rand::CryptoRng + ?Sized>(
        &self,
        csprng: &mut R,
    ) -> F::Future<'_, Result<SigningKey, SigningError>> {
        F::ready(Ok(keyhive_crypto::signer::generate_signing_key(csprng)))
    }

    fn try_sign_bytes_async<'a>(
        &'a self,
        bytes: &'a [u8],
    ) -> F::Future<'a, Result<Signature, SigningError>> {
        F::ready(self.try_sign_bytes_sync_basic(bytes))
    }
}

/// `value` signed by `signer` through each path: async `Local` and `Sendable`
/// (WebCrypto, an HSM, a KMS), and sync (an in-memory key).
fn sign_every_way<S>(value: &Delegation, signer: &S) -> [Result<Verified<Delegation>, SignError>; 3]
where
    S: AsyncSigner<Local> + AsyncSigner<Sendable> + SyncSignerBasic + Verifiable + Sync,
{
    [
        ready(Verified::sign::<Local, _>(value, signer)),
        ready(Verified::sign::<Sendable, _>(value, signer)),
        Verified::sign_sync(value, signer),
    ]
}

#[test]
fn async_signer_matches_sync() {
    fn assert_send<T: Send>(value: T) -> T {
        value
    }
    let signer = MemorySigner(signing_key(1));
    let expected = Verified::sign_sync(&sample(), &signing_key(1)).expect("any valid key signs");
    let local = ready(Verified::sign::<Local, _>(&sample(), &signer)).expect("any valid key signs");
    let sendable = ready(assert_send(Verified::sign::<Sendable, _>(
        &sample(),
        &signer,
    )))
    .expect("any valid key signs");
    assert_eq!(local, expected);
    assert_eq!(sendable, expected);
}

#[test]
fn signer_that_drops_the_tag_is_caught() {
    for result in sign_every_way(&sample(), &Untagged(signing_key(1))) {
        assert!(matches!(
            result,
            Err(SignError::Unverifiable(VerifyError::BadSignature))
        ));
    }
}

#[test]
fn signer_failure_is_reported() {
    for result in sign_every_way(&sample(), &Broken(signing_key(1))) {
        assert!(matches!(result, Err(SignError::Signer(_))));
    }
}

/// Whoever signs is the issuer, and the issuer is part of the identity: the
/// same payload signed by two keys is two statements.
#[test]
fn the_signer_is_the_issuer() {
    let alice = signed_by(&sample(), &signing_key(1));
    let bob = signed_by(&sample(), &signing_key(2));
    assert_eq!(alice.issuer(), id(1));
    assert_eq!(bob.issuer(), id(2));
    assert_ne!(alice.digest(), bob.digest());
}

#[test]
fn sign_then_verify() {
    let signed = signed_by(&sample(), &signing_key(1));
    let verified = signed.clone().verify().expect("verifies");
    assert_eq!(verified.payload(), &sample());
    assert_eq!(verified.issuer(), id(1));
    assert_eq!(verified.digest(), signed.digest());
    assert_eq!(**verified.signed(), signed);
}

#[test]
fn signature_and_digest_cover_the_same_bytes() {
    let signed = signed_by(&sample(), &signing_key(1));
    assert_eq!(signed.digest(), Digest::of(&id(1), &sample().encode()));
    assert_eq!(
        id(1).verify(
            &message::<Delegation>(&id(1), signed.encoded().as_bytes()),
            signed.signature()
        ),
        Ok(())
    );
}

/// A signature over the bare encoding, as another protocol sharing the
/// key might produce, is not a signature over the certificate.
#[test]
fn signature_without_the_header_fails() {
    let encoded = sample().encode();
    let bare = sign_raw(&signing_key(1), encoded.as_bytes());
    let signed = Signed::<Delegation>::new(id(1), encoded, bare);
    assert_eq!(signed.verify().unwrap_err(), VerifyError::BadSignature);
}

/// `Signed` equality is the issuer, the received bytes and the signature, so
/// the same payload under a different signature is a different value.
/// `Verified` compares as the `Signed` it was built from.
#[test]
fn identity_is_issuer_bytes_and_signature() {
    let a = signed_by(&sample(), &signing_key(1));
    let forged = Signed::new(a.issuer(), a.encoded().clone(), Signature::filled(0));
    let read = Delegation::new(id(2), id(3), Power::Read);
    let other = signed_by(&read, &signing_key(1));
    assert_ne!(a, forged);
    assert_ne!(a, other);

    let verified = a.clone().verify().expect("verifies");
    assert_eq!(verified, a.clone().verify().expect("verifies"));
    assert_ne!(verified, other.verify().expect("verifies"));
    assert_eq!(Verifiable::verifying_key(&verified), id(1));
}

#[test]
fn hash_agrees_with_eq() {
    use std::{
        collections::hash_map::DefaultHasher,
        hash::{Hash, Hasher},
    };
    fn hash<T: Hash>(value: &T) -> u64 {
        let mut state = DefaultHasher::new();
        value.hash(&mut state);
        state.finish()
    }

    // `Hash` promises only that equal values hash equal.
    let a = signed_by(&sample(), &signing_key(1));
    let b = signed_by(&sample(), &signing_key(1));
    assert_eq!(hash(&a), hash(&b));

    let va = a.verify().expect("verifies");
    let vb = b.verify().expect("verifies");
    assert_eq!(hash(&va), hash(&vb));
}

/// The forgeries `verify` must catch: Alice's signature presented as Bob's,
/// and Bob's signature over a frame that names Alice.
#[test]
fn the_issuer_must_be_the_signer() {
    let alice = signed_by(&sample(), &signing_key(1));
    let renamed =
        Signed::<Delegation>::new(id(2), alice.encoded().clone(), alice.signature().clone());
    assert_eq!(renamed.verify().unwrap_err(), VerifyError::BadSignature);

    let encoded = sample().encode();
    let signature = sign_raw(
        &signing_key(2),
        &message::<Delegation>(&id(1), encoded.as_bytes()),
    );
    let forged = Signed::<Delegation>::new(id(1), encoded, signature);
    assert_eq!(forged.verify().unwrap_err(), VerifyError::BadSignature);
}

#[test]
fn tampered_bytes_fail() {
    // Edit → Read: still a canonical delegation, so only the signature
    // check can reject it.
    let signed = signed_by(&sample(), &signing_key(1));
    let mut bytes = signed.encoded().clone().into_bytes();
    bytes[VerifyingKey::LEN * 2] = Power::Read as u8;
    assert!(Delegation::decode(&bytes).is_ok());
    let tampered = Signed::<Delegation>::new(
        id(1),
        Encoded::from_bytes_unchecked(bytes),
        signed.signature().clone(),
    );
    assert_eq!(tampered.verify().unwrap_err(), VerifyError::BadSignature);
}

#[test]
fn valid_signature_over_non_canonical_bytes_fails_to_decode() {
    // Sign bytes that carry a trailing zero: signature is fine, decode is not.
    let mut bytes = sample().encode().into_bytes();
    bytes.push(0);
    let signature = sign_raw(&signing_key(1), &message::<Delegation>(&id(1), &bytes));
    let signed = Signed::<Delegation>::new(id(1), Encoded::from_bytes_unchecked(bytes), signature);
    assert_eq!(
        signed.verify().unwrap_err(),
        VerifyError::Decode(DecodeError::TrailingBytes)
    );
}

#[test]
fn works_for_revocations() {
    let revoke = Digest::of(&id(1), &sample().encode());
    let revocation: Revocation<Vec<u8>> =
        Revocation::new(revoke).retaining([(id(3), vec![7])].into());
    let verified = Verified::sign_sync(&revocation, &signing_key(1)).expect("any valid key signs");
    assert_eq!(verified.payload(), &revocation);
    assert_eq!(verified.issuer(), id(1));
}

#[test]
fn sign_verify_round_trip_property() {
    bolero::check!()
        .with_arbitrary::<(Delegation, Revocation<Vec<u8>>, [u8; 32])>()
        .for_each(|(d, r, seed)| {
            let key = SigningKey::from_seed(seed);
            let verified = Verified::sign_sync(d, &key).expect("any valid key signs");
            assert_eq!(
                (verified.payload(), verified.issuer()),
                (d, VerifyingKey::from(&key))
            );

            let verified = Verified::sign_sync(r, &key).expect("any valid key signs");
            assert_eq!(
                (verified.payload(), verified.issuer()),
                (r, VerifyingKey::from(&key))
            );
        });
}

/// The frame is the tag, kind, version, issuer, payload length, payload and
/// signature, and decodes back to the same value.
#[test]
fn frame_round_trips() {
    let signed = signed_by(&sample(), &signing_key(1));
    let payload = signed.encoded().as_bytes();
    let bytes = signed.encode().into_bytes();
    assert_eq!(
        bytes[..HEADER_LEN],
        [b'K', b'H', Delegation::KIND.to_u8(), Delegation::VERSION]
    );
    assert_eq!(
        &bytes[HEADER_LEN..HEADER_LEN + VerifyingKey::LEN],
        id(1).as_bytes()
    );
    let at = HEADER_LEN + VerifyingKey::LEN;
    let len = (payload.len() as u64).encode();
    assert_eq!(&bytes[at..at + len.as_bytes().len()], len.as_bytes());
    let at = at + len.as_bytes().len();
    assert_eq!(&bytes[at..at + payload.len()], payload);
    assert_eq!(&bytes[at + payload.len()..], signed.signature().as_bytes());
    assert_eq!(Signed::<Delegation>::decode(&bytes), Ok(signed));
}

/// Frames are self-delimiting: a frame followed by other bytes reads back
/// with the rest untouched.
#[test]
fn a_frame_reads_off_the_front_of_longer_input() {
    let signed = signed_by(&sample(), &signing_key(1));
    let mut bytes = signed.encode().into_bytes();
    bytes.extend_from_slice(b"rest");
    assert_eq!(
        Signed::<Delegation>::decode_next(&bytes),
        Ok((signed, &b"rest"[..]))
    );
}

/// A frame that is not Keyhive's, or is for another kind or version, is
/// refused before its payload is read.
#[test]
fn frame_header_is_checked() {
    let good = signed_by(&sample(), &signing_key(1)).encode().into_bytes();

    let mut bytes = good.clone();
    bytes[0] = b'X';
    assert_eq!(
        Signed::<Delegation>::decode(&bytes),
        Err(DecodeError::NotKeyhive)
    );

    let mut bytes = good.clone();
    bytes[2] = Revocation::<()>::KIND.to_u8();
    assert_eq!(
        Signed::<Delegation>::decode(&bytes),
        Err(DecodeError::UnexpectedKind(bytes[2]))
    );

    let mut bytes = good;
    bytes[3] = Delegation::VERSION + 1;
    assert_eq!(
        Signed::<Delegation>::decode(&bytes),
        Err(DecodeError::UnsupportedVersion {
            kind: Delegation::KIND.to_u8(),
            version: Delegation::VERSION + 1
        })
    );
}

/// The signature covers the kind: one made for the same bytes as another kind
/// does not verify.
#[test]
fn signature_for_another_kind_fails() {
    let encoded = sample().encode();
    let signature = sign_raw(
        &signing_key(1),
        &message::<Revocation<()>>(&id(1), encoded.as_bytes()),
    );
    let signed = Signed::<Delegation>::new(id(1), encoded, signature);
    assert_eq!(signed.verify().unwrap_err(), VerifyError::BadSignature);
}
