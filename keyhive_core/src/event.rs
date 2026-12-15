//! Events that are emitted during operation of Keyhive.

pub mod static_event;

use self::static_event::StaticEvent;
use crate::{
    content::heads::ContentHeads,
    principal::{
        document::id::DocumentId,
        individual::op::{add_key::AddKeyOp, rotate_key::RotateKeyOp, KeyOp},
    },
};
use beekem::operation::CgkaOperation;
use dupe::Dupe;
use future_form::FutureForm;
use keyhive_content::{encrypted::EncryptedContent, reference::ContentRef, store::CiphertextStore};
use keyhive_crypto::{
    digest::Digest,
    verified::{self, Verified},
};
use keyline::{
    certificate::{Certificate, VerifiedCertificate},
    delegation::Delegation,
    revocation::Revocation,
};
use std::{collections::HashMap, sync::Arc};
use tracing::instrument;

/// Top-level event variants.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub enum Event<T: ContentRef> {
    /// Prekeys were expanded, in wire form: verified before it became an
    /// event.
    PrekeysExpanded(Arc<verified::Signed<AddKeyOp>>),

    /// A prekey was rotated, in wire form.
    PrekeyRotated(Arc<verified::Signed<RotateKeyOp>>),

    /// A CGKA operation, verified: its wire form is [`Verified::signed`].
    CgkaOperation(Arc<Verified<CgkaOperation>>),

    /// A Keyline delegation, verified: its wire form is [`Verified::signed`].
    Delegated(Arc<Verified<Delegation>>),

    /// A Keyline revocation, verified.
    Revoked(Arc<Verified<Revocation<ContentHeads<T>>>>),
}

impl<T: ContentRef> Event<T> {
    /// The event's identity: the digest of the statement it carries, as
    /// [`StaticEvent::digest`] gives for its wire form.
    pub fn digest(&self) -> Digest<Event<T>> {
        match self {
            Event::PrekeysExpanded(signed) => signed.digest().coerce(),
            Event::PrekeyRotated(signed) => signed.digest().coerce(),
            Event::CgkaOperation(op) => op.digest().coerce(),
            Event::Delegated(d) => d.digest().coerce(),
            Event::Revoked(r) => r.digest().coerce(),
        }
    }

    #[allow(clippy::type_complexity)]
    #[instrument(level = "debug", skip(ciphertext_store))]
    pub async fn now_decryptable<F: FutureForm, P, C: CiphertextStore<F, T, P>>(
        new_events: &[Event<T>],
        ciphertext_store: &C,
    ) -> Result<HashMap<DocumentId, Vec<Arc<EncryptedContent<P, T>>>>, C::GetCiphertextError> {
        let mut acc: HashMap<DocumentId, Vec<Arc<EncryptedContent<P, T>>>> = HashMap::new();

        for event in new_events {
            if let Event::CgkaOperation(op) = event {
                let op_digest = op.digest();
                let doc_id: DocumentId = (*op.payload().doc_id()).into();
                let more = ciphertext_store
                    .get_ciphertext_by_group_secret_origin(&op_digest.coerce())
                    .await?;

                acc.entry(doc_id).or_default().extend(more.into_iter());
            }
        }

        Ok(acc)
    }
}

impl<T: ContentRef> From<Arc<verified::Signed<AddKeyOp>>> for Event<T> {
    fn from(signed: Arc<verified::Signed<AddKeyOp>>) -> Self {
        Event::PrekeysExpanded(signed)
    }
}

impl<T: ContentRef> From<Arc<verified::Signed<RotateKeyOp>>> for Event<T> {
    fn from(signed: Arc<verified::Signed<RotateKeyOp>>) -> Self {
        Event::PrekeyRotated(signed)
    }
}

impl<T: ContentRef> From<Arc<Verified<CgkaOperation>>> for Event<T> {
    fn from(op: Arc<Verified<CgkaOperation>>) -> Self {
        Event::CgkaOperation(op)
    }
}

impl<T: ContentRef> From<Arc<Verified<Delegation>>> for Event<T> {
    fn from(d: Arc<Verified<Delegation>>) -> Self {
        Event::Delegated(d)
    }
}

impl<T: ContentRef> From<Arc<Verified<Revocation<ContentHeads<T>>>>> for Event<T> {
    fn from(r: Arc<Verified<Revocation<ContentHeads<T>>>>) -> Self {
        Event::Revoked(r)
    }
}

impl<T: ContentRef> From<KeyOp> for Event<T> {
    fn from(key_op: KeyOp) -> Self {
        match key_op {
            KeyOp::Add(add) => Event::PrekeysExpanded(add.signed().dupe()),
            KeyOp::Rotate(rot) => Event::PrekeyRotated(rot.signed().dupe()),
        }
    }
}

impl<T: ContentRef> From<VerifiedCertificate<ContentHeads<T>>> for Event<T> {
    fn from(cert: VerifiedCertificate<ContentHeads<T>>) -> Self {
        match cert {
            VerifiedCertificate::Delegation(d) => Event::Delegated(d),
            VerifiedCertificate::Revocation(r) => Event::Revoked(r),
        }
    }
}

impl<T: ContentRef> From<Certificate<ContentHeads<T>>> for StaticEvent<T> {
    fn from(cert: Certificate<ContentHeads<T>>) -> Self {
        match cert {
            Certificate::Delegation(d) => StaticEvent::Delegated(Arc::unwrap_or_clone(d)),
            Certificate::Revocation(r) => StaticEvent::Revoked(Arc::unwrap_or_clone(r)),
        }
    }
}

impl<T: ContentRef> From<Event<T>> for StaticEvent<T> {
    fn from(op: Event<T>) -> Self {
        match op {
            Event::Delegated(d) => StaticEvent::Delegated(d.signed().as_ref().clone()),
            Event::Revoked(r) => StaticEvent::Revoked(r.signed().as_ref().clone()),

            Event::CgkaOperation(cgka) => {
                StaticEvent::CgkaOperation(Box::new(cgka.signed().as_ref().clone()))
            }

            Event::PrekeyRotated(pkr) => StaticEvent::PrekeyRotated(Arc::unwrap_or_clone(pkr)),
            Event::PrekeysExpanded(pke) => StaticEvent::PrekeysExpanded(Arc::unwrap_or_clone(pke)),
        }
    }
}

/// An event whose payload decoded canonically and whose signature verified.
#[derive(Debug)]
pub(crate) enum VerifiedEvent<T: ContentRef> {
    Prekey(KeyOp),
    CgkaOperation(Arc<Verified<CgkaOperation>>),
    Certificate(VerifiedCertificate<ContentHeads<T>>),
}

impl<T: ContentRef> VerifiedEvent<T> {
    /// The digest from [`StaticEvent::digest`].
    pub(crate) fn digest(&self) -> Digest<StaticEvent<T>> {
        match self {
            VerifiedEvent::Prekey(op) => op.digest().coerce(),
            VerifiedEvent::CgkaOperation(op) => op.digest().coerce(),
            VerifiedEvent::Certificate(VerifiedCertificate::Delegation(d)) => d.digest().coerce(),
            VerifiedEvent::Certificate(VerifiedCertificate::Revocation(r)) => r.digest().coerce(),
        }
    }
}

impl<T: ContentRef> From<&VerifiedEvent<T>> for StaticEvent<T> {
    fn from(event: &VerifiedEvent<T>) -> Self {
        let event = match event {
            VerifiedEvent::Prekey(op) => Event::from(op.dupe()),
            VerifiedEvent::CgkaOperation(op) => Event::CgkaOperation(op.dupe()),
            VerifiedEvent::Certificate(cert) => Event::from(cert.clone()),
        };
        event.into()
    }
}

impl<T: ContentRef> Dupe for Event<T> {
    fn dupe(&self) -> Self {
        self.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principal::individual::id::IndividualId;
    use beekem::{
        id::{MemberId, TreeId},
        operation::CgkaChange,
    };
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use future_form::Sendable;
    use keyhive_content::{padding::PaddedBody, store::memory::MemoryCiphertextStore};
    use keyhive_crypto::{
        identifier::Identifier, share_key::ShareKey, signer::memory::MemorySigner,
        symmetric_key::SymmetricKey, verifiable::Verifiable, verified::Verified,
    };
    use keyline::power::Power;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use std::collections::BTreeSet;
    use test_utils::init_logging;
    use testresult::TestResult;

    #[tokio::test]
    async fn test_event_now_decryptable() -> TestResult {
        init_logging();

        let mut csprng = UnwrapErr(SysRng);
        let signer = MemorySigner::generate(&mut csprng);
        let doc_id1 = DocumentId::generate(&mut csprng);
        let doc_id2 = DocumentId::generate(&mut csprng);

        let cgka_op_1 = Verified::sign_sync(
            &CgkaOperation {
                doc_id: TreeId::from(doc_id1),
                predecessors: Default::default(),
                change: CgkaChange::Add {
                    added_id: MemberId::from(&SigningKey::generate(&mut csprng)),
                    pk: ShareKey::generate(&mut csprng),
                    invitation: None,
                    key_proof: None,
                    citations: BTreeSet::new(),
                },
            },
            &signer,
        )?;

        let cgka_op_2 = Verified::sign_sync(
            &CgkaOperation {
                doc_id: TreeId::from(doc_id2),
                predecessors: Default::default(),
                change: CgkaChange::Remove {
                    citations: BTreeSet::new(),
                    removed: BTreeSet::new(),
                },
            },
            &signer,
        )?;

        let cgka_op_3 = Verified::sign_sync(
            &CgkaOperation {
                doc_id: TreeId::from(doc_id1),
                predecessors: Default::default(),
                change: CgkaChange::Add {
                    added_id: MemberId::from(&SigningKey::generate(&mut csprng)),
                    pk: ShareKey::generate(&mut csprng),
                    invitation: None,
                    key_proof: None,
                    citations: BTreeSet::new(),
                },
            },
            &signer,
        )?;

        let hash1 = cgka_op_1.digest();
        let hash2 = cgka_op_2.digest();
        let hash3 = cgka_op_3.digest();

        let id = |key: VerifyingKey| {
            Identifier::try_from(key).expect("a generated key is a valid point")
        };
        let delegation = Verified::sign_sync(
            &Delegation::new(
                id(IndividualId::generate(&mut csprng).verifying_key()),
                id(doc_id1.verifying_key()),
                Power::Read,
            ),
            &signer,
        )?;
        let events: Vec<Event<[u8; 32]>> = vec![
            Event::CgkaOperation(Arc::new(cgka_op_1)),
            Event::CgkaOperation(Arc::new(cgka_op_2)),
            Event::PrekeysExpanded(
                Verified::sign_sync(&AddKeyOp::generate(&mut csprng), &signer)?
                    .signed()
                    .dupe(),
            ),
            Event::PrekeysExpanded(
                Verified::sign_sync(&AddKeyOp::generate(&mut csprng), &signer)?
                    .signed()
                    .dupe(),
            ),
            Event::PrekeysExpanded(
                Verified::sign_sync(&AddKeyOp::generate(&mut csprng), &signer)?
                    .signed()
                    .dupe(),
            ),
            Event::Delegated(Arc::new(delegation)),
        ];

        let ciphertext1 = Arc::new(EncryptedContent::encrypt(
            &SymmetricKey::generate(&mut csprng),
            doc_id1.into(),
            [1u8; 32],
            [1u8; 32].into(),
            [1u8; 32].into(),
            hash1.coerce(),
            &[],
            &PaddedBody::pad(&[4, 5, 6]),
        )?);

        let ciphertext2 = Arc::new(EncryptedContent::encrypt(
            &SymmetricKey::generate(&mut csprng),
            doc_id2.into(),
            [2u8; 32],
            [2u8; 32].into(),
            [2u8; 32].into(),
            hash2.coerce(),
            &[],
            &PaddedBody::pad(&[1, 2, 3]),
        )?);

        let store: MemoryCiphertextStore<[u8; 32], Vec<u8>> = MemoryCiphertextStore::new();
        store.insert(ciphertext1.dupe()).await;
        store.insert(ciphertext2.dupe()).await;

        // Should not show up in updates
        store
            .insert(Arc::new(EncryptedContent::encrypt(
                &SymmetricKey::generate(&mut csprng),
                doc_id1.into(),
                [3u8; 32],
                [3u8; 32].into(),
                [3u8; 32].into(),
                hash3.coerce(),
                &[],
                &PaddedBody::pad(&[0]),
            )?))
            .await;

        let decryptable = Event::now_decryptable::<Sendable, _, _>(&events, &store).await?;
        tracing::info!("decryptable: {:?}", decryptable);
        assert_eq!(decryptable.len(), 2);
        assert!(decryptable.contains_key(&doc_id1));
        assert!(decryptable.contains_key(&doc_id2));

        tracing::debug!("store: {:?}", store);

        let doc1_results = decryptable.get(&doc_id1).unwrap();
        tracing::info!("doc1_results: {:?}", doc1_results);
        assert_eq!(doc1_results.len(), 1);
        assert!(doc1_results.contains(&ciphertext1));

        let doc2_results = decryptable.get(&doc_id2).unwrap();
        tracing::info!("doc2_results: {:?}", doc2_results);
        assert_eq!(doc2_results.len(), 1);
        assert!(doc2_results.contains(&ciphertext2));

        Ok(())
    }
}
