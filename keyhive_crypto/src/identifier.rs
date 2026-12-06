//! Short names for verifying keys, and the table that resolves them.
//!
//! An [`Identifier`] is BLAKE3 over a [`VerifyingKey`]'s encoding, under
//! [`Kind::VERIFYING_KEY`](crate::signable::Kind::VERIFYING_KEY): 32 bytes
//! where the key is 2049. Signed bytes always carry the full key; an
//! `Identifier` is a convenience for the edges of the system (storage
//! indices, ids handed to applications, URLs, logs). Anyone holding one can
//! check a key against it, so it stays self-certifying.
//!
//! A [`KeyTable`] resolves identifiers to keys. Its only way in is
//! [`KeyTable::insert`], which computes the identifier itself, so every entry
//! is correct by construction and a lookup never rehashes.

use crate::{digest::Digest, verifying_key::VerifyingKey};
use alloc::collections::BTreeMap;

/// The 32-byte name of a [`VerifyingKey`]: its kinded BLAKE3 digest.
pub type Identifier = Digest<VerifyingKey>;

/// Resolves [`Identifier`]s to the [`VerifyingKey`]s they name.
///
/// There is no way to insert a pair: [`KeyTable::insert`] takes a key and
/// files it under its own identifier, so a store or peer that hands over the
/// wrong key for an identifier cannot file it there. The table is also the
/// intern table: inserting a key it already holds returns the stored copy,
/// so callers share one allocation per key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyTable {
    keys: BTreeMap<Identifier, VerifyingKey>,
}

impl KeyTable {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// File `key` under its identifier, and return the stored copy: `key`
    /// itself if it is new, or the copy already held.
    pub fn insert(&mut self, key: VerifyingKey) -> VerifyingKey {
        self.keys.entry(key.identifier()).or_insert(key).clone()
    }

    /// The key `id` names, if this table holds it.
    pub fn get(&self, id: &Identifier) -> Option<&VerifyingKey> {
        self.keys.get(id)
    }

    /// Whether this table holds the key `id` names.
    pub fn contains(&self, id: &Identifier) -> bool {
        self.keys.contains_key(id)
    }

    /// How many keys this table holds.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether this table is empty.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Every key, in identifier order.
    pub fn keys(&self) -> impl Iterator<Item = &VerifyingKey> {
        self.keys.values()
    }
}

/// Keys only: each is filed under its own identifier.
impl Extend<VerifyingKey> for KeyTable {
    fn extend<I: IntoIterator<Item = VerifyingKey>>(&mut self, keys: I) {
        keys.into_iter().for_each(|key| {
            self.insert(key);
        });
    }
}

/// Keys only: each is filed under its own identifier.
impl FromIterator<VerifyingKey> for KeyTable {
    fn from_iter<I: IntoIterator<Item = VerifyingKey>>(keys: I) -> Self {
        let mut table = Self::new();
        table.extend(keys);
        table
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::SigningKey;

    fn key(n: u8) -> VerifyingKey {
        SigningKey::from_seed(&[n; 32]).verifying_key().clone()
    }

    #[test]
    fn a_key_is_found_by_its_identifier_only() {
        let table: KeyTable = [key(1), key(2)].into_iter().collect();
        assert_eq!(table.get(&key(1).identifier()), Some(&key(1)));
        assert_eq!(table.get(&key(2).identifier()), Some(&key(2)));
        assert_eq!(table.get(&key(3).identifier()), None);
        assert!(table.contains(&key(1).identifier()));
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn inserting_a_known_key_returns_the_stored_copy() {
        let mut table = KeyTable::new();
        let first = table.insert(key(1));
        let second = table.insert(key(1));
        assert_eq!(first, second);
        assert!(first.shares_allocation_with(&second));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn an_identifier_is_the_kinded_digest_of_the_encoding() {
        assert_eq!(key(1).identifier(), key(1).identifier());
        assert_ne!(key(1).identifier(), key(2).identifier());
        assert_eq!(
            key(1).identifier(),
            Digest::of_bytes(key(1).as_bytes().as_slice())
        );
    }
}
