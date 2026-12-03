//! Transactional primitives for working with data structures.
//!
//! This is helpful if you have complex failable logic
//! that you want all-or-nothing semantics for. This keeps you from needing to do
//! any cleanup if there's an error, but does come with nontrivial overhead at the
//! start and end of the transaction.
//!
//! The guarantee is only as strong as the type's fork: a fork that copies
//! everything gives all-or-nothing semantics. A
//! [`Keyhive`](crate::keyhive::Keyhive)'s fork shares its Keyline store, so a
//! transaction on one is not isolated for membership; see its
//! [`ForkAsync`](fork::ForkAsync) implementation.

pub mod fork;
pub mod merge;

use dupe::Dupe;
use self::merge::{Merge, MergeAsync};
use tracing::{info_span, instrument};

/// A fully blocking transaction.
///
/// ```rust
/// # use std::collections::HashSet;
/// # use keyhive_core::transact::transact_blocking;
/// #
/// let mut og = HashSet::from_iter([0u8, 1, 2, 3]);
/// transact_blocking(&mut og, |set| {
///     set.insert(42);
///     set.insert(99);
///     set.remove(&1);
///     Ok::<(), String>(())
/// })
/// .unwrap();
///
/// assert!(og.contains(&0));
/// assert!(og.contains(&1)); // NOTE: it's back, because we merge the states of both HashSets
/// assert!(og.contains(&2));
/// assert!(og.contains(&3));
/// assert!(og.contains(&42));
/// assert!(og.contains(&99));
/// assert_eq!(og.len(), 6);
/// ```
#[instrument(skip_all)]
pub fn transact_blocking<T: Merge, Error, F: FnMut(&mut T::Forked) -> Result<(), Error>>(
    trunk: &mut T,
    mut tx: F,
) -> Result<(), Error> {
    let mut forked = trunk.fork();
    info_span!("blocking_transaction").in_scope(|| tx(&mut forked))?;
    trunk.merge(forked);
    Ok(())
}

/// A async variant of [`transact_blocking`].
///
/// This is meant for types that are wrapped in e.g. `Arc<RefCell<T>>` or `Arc<Mutex<T>>`.
///
/// Everything in the transaction happens on a fork of the original. When the fork is a
/// clean, disconnected copy, there is no need to worry about interleaving between other
/// transactions or trunk; a [`Keyhive`](crate::keyhive::Keyhive)'s fork is not (see
/// the module docs).
///
/// ```rust
/// # use std::{
/// #     collections::HashSet,
/// #     rc::Rc,
/// #     cell::RefCell,
/// # };
/// # use futures::lock::Mutex;
/// # use keyhive_core::transact::{
/// #     fork::{Fork, ForkAsync},
/// #     merge::{Merge, MergeAsync},
/// #     transact_async
/// # };
/// #
/// #[derive(Debug, Clone)]
/// struct RcRefCell<T>(Rc<RefCell<T>>);
///
/// impl<T: Fork> Fork for RcRefCell<T> {
///     type Forked = T::Forked;
///
///     fn fork(&self) -> Self::Forked {
///         self.0.borrow().fork()
///     }
/// }
///
/// impl<T: Merge + ForkAsync> MergeAsync for RcRefCell<T> {
///     async fn merge_async(&self, fork: T::Forked) {
///         self.0.borrow_mut().merge(fork)
///     }
/// }
///
/// # tokio_test::block_on(async {
/// let og = RcRefCell(Rc::new(RefCell::new(HashSet::from_iter([0u8, 1, 2, 3]))));
///
/// let fut1 = transact_async(&og, |mut set: HashSet<u8>| async move {
///     set.insert(42);
///     set.insert(99);
///     set.remove(&1);
///     set.remove(&2);
///     Ok::<_, String>(set)
/// });
///
/// let fut2 = transact_async(&og, |mut set: HashSet<u8>| async move {
///     set.insert(255);
///     set.insert(254);
///     set.insert(253);
///     set.remove(&254); // Remove something during the tx
///     Ok::<HashSet<u8>, String>(set)
/// });
///
/// let fut3 = transact_async(&og, |mut set: HashSet<u8>| async move {
///     set.insert(50);
///     set.insert(60);
///     Err("NOPE".to_string())
/// });
///
/// fut2.await.unwrap();
/// fut1.await.unwrap();
///
/// assert!(fut3.await.is_err());
///
/// let observed = og.0.borrow();
///
/// assert!(!observed.contains(&50));
/// assert!(!observed.contains(&60));
///
/// assert!(!observed.contains(&254)); // NOTE: removed during tx
///
/// assert!(observed.contains(&0));
/// assert!(observed.contains(&1)); // NOTE: it's back thanks to the merge
/// assert!(observed.contains(&2)); // NOTE: same here
/// assert!(observed.contains(&3));
/// assert!(observed.contains(&42));
/// assert!(observed.contains(&99));
/// assert!(observed.contains(&255));
/// assert!(observed.contains(&253));
///
/// assert_eq!(observed.len(), 8);
/// # })
/// ```
#[instrument(skip_all)]
pub async fn transact_async<
    T: MergeAsync + Clone,
    Error,
    F: AsyncFnMut(T::AsyncForked) -> Result<T::AsyncForked, Error>,
>(
    trunk: &T,
    mut tx: F,
) -> Result<(), Error> {
    let diverged = info_span!("nonblocking_transaction")
        .in_scope(|| async {
            let fork = trunk.fork_async().await;
            tx(fork).await
        })
        .await?;
    trunk.clone().merge_async(diverged).await;
    Ok(())
}
