//! The Lean model in `formal/lean` as a third oracle.
//!
//! `keyline-oracle` is the model's value form compiled to a process. This test
//! feeds it the conformance generator's sets and checks that it agrees with
//! `oracle::naive` on the live set, the caps of live delegations, and every
//! level. The two oracles already agree with each other and with every
//! backend, so agreement here ties the Lean model, and what is proven about
//! it, to the Rust.
//!
//! Ignored by default because it needs the Lean binary. `lean:check` in the
//! dev shell builds it and runs this test with `KEYLINE_LEAN_ORACLE` set.

use keyline::test_utils::conformance::{
    gen::{ids, CertSet},
    oracle::{lean, naive},
};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

#[test]
#[ignore = "needs the Lean oracle binary; run `lean:check`"]
fn lean_model_agrees_with_the_value_oracle() {
    static CASES: AtomicUsize = AtomicUsize::new(0);
    bolero::check!()
        .with_generator(keyhive_codec::laws::arbitrary::<CertSet<Vec<u8>>>())
        .for_each(|set: &CertSet<Vec<u8>>| {
            CASES.fetch_add(1, Ordering::Relaxed);
            let expected = naive::evaluate(set);
            let delegations: Vec<_> = set.delegations().copied().collect();
            let revocations: Vec<_> = set.revocations().map(|r| (r.issuer, r.revoke)).collect();
            // The pool too, so the universe is the one `naive` uses.
            let got = lean::evaluate(ids(), &delegations, &revocations);
            assert_eq!(got.live, expected.live, "live sets");
            let caps: BTreeMap<_, _> = expected
                .live
                .iter()
                .map(|h| (*h, expected.cap[h]))
                .collect();
            assert_eq!(got.caps, caps, "caps of live delegations");
            assert_eq!(got.levels, expected.levels, "levels");
        });
    let cases = CASES.load(Ordering::Relaxed);
    assert!(cases > 0, "bolero generated no sets");
    eprintln!("checked {cases} sets");
}
