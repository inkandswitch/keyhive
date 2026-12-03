//! Benchmark for repeatedly granting and revoking one member's access to a document.
//!
//! cargo bench --bench bench_toggling_delegate_revoke --features test_utils

use divan::Bencher;
use dupe::Dupe;
use future_form::Local;
use futures::lock::Mutex;
use keyhive_content::store::memory::MemoryCiphertextStore;
use keyhive_core::{
    keyhive::Keyhive, listener::no_listener::NoListener, test_utils::make_simple_keyhive,
};
use keyhive_crypto::signer::memory::MemorySigner;
use keyline::power::Power;
use keyline_memory::MemoryKeyline;
use nonempty::nonempty;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::sync::Arc;
use tokio::runtime::Runtime;

fn main() {
    divan::main();
}

#[divan::bench(
    args = [1, 3, 5, 7, 10],
    sample_count = 1,
    sample_size = 1,
)]
fn toggle_delegate_revoke(bencher: Bencher, prior_toggles: usize) {
    let rt = Runtime::new().unwrap();

    let (kh, doc, member) = rt.block_on(async {
        let mut csprng = UnwrapErr(SysRng);
        let sk = MemorySigner::generate(&mut csprng);
        let store = Arc::new(Mutex::new(MemoryCiphertextStore::<[u8; 32], Vec<u8>>::new()));

        let kh = Keyhive::<Local, _, _, _, _, _, _, _>::generate(
            sk.clone(),
            store.clone(),
            NoListener,
            MemoryKeyline::new(),
            UnwrapErr(SysRng),
        )
        .await
        .expect("keyhive generation should succeed");

        let member_card = make_simple_keyhive()
            .await
            .expect("keyhive generation should succeed")
            .get_existing_contact_card()
            .await;
        let member = kh
            .receive_contact_card(&member_card)
            .await
            .expect("a fresh contact card is valid");

        let doc = kh
            .generate_doc(vec![], nonempty![[1u8; 32]])
            .await
            .expect("doc generation should succeed");

        // Build up history of prior toggles
        for _ in 0..prior_toggles {
            kh.add_member(member.dupe(), doc.dupe(), Power::Edit)
                .await
                .expect("add_member should succeed");
            kh.revoke_member(member.dupe(), true, doc.dupe())
                .await
                .expect("revoke_member should succeed");
        }

        (kh, doc, member)
    });

    bencher.bench_local(|| {
        rt.block_on(async {
            kh.add_member(member.dupe(), doc.dupe(), Power::Edit)
                .await
                .expect("add_member should succeed");
            kh.revoke_member(member.dupe(), true, doc.dupe())
                .await
                .expect("revoke_member should succeed");
        });
    });
}
