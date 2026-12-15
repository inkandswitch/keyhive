//! The readers a replica decrypts as: the readers of the published keys it
//! has imported, with their prekey secrets.

use keyhive_core::principal::individual::id::IndividualId;
use keyhive_crypto::share_key::{ShareKey, ShareSecretKey};
use std::collections::BTreeMap;

/// Each reader's prekey secrets, by reader.
#[derive(Default)]
pub(crate) struct Readers(BTreeMap<IndividualId, BTreeMap<ShareKey, ShareSecretKey>>);

impl Readers {
    /// Decrypt as `reader`, adding `secrets` to any already held for it.
    pub(crate) fn insert(
        &mut self,
        reader: IndividualId,
        secrets: BTreeMap<ShareKey, ShareSecretKey>,
    ) {
        self.0.entry(reader).or_default().extend(secrets);
    }

    /// The readers held.
    pub(crate) fn readers(&self) -> impl Iterator<Item = IndividualId> + '_ {
        self.0.keys().copied()
    }

    /// Each reader with a copy of its secrets, to decrypt with outside a lock.
    pub(crate) fn to_vec(&self) -> Vec<(IndividualId, BTreeMap<ShareKey, ShareSecretKey>)> {
        self.0
            .iter()
            .map(|(reader, secrets)| (*reader, secrets.clone()))
            .collect()
    }
}
