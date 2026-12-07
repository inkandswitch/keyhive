//! Signing costs in Wasm: `keyhive_crypto`'s `costs` report, compiled to Wasm
//! (no WebCrypto), then the WebCrypto signer for contrast.
//!
//! ```sh
//! cargo test --release -p keyhive_wasm --target wasm32-unknown-unknown costs -- --include-ignored --nocapture
//! ```

mod harness;
mod suites;

use crate::js::signer::JsSigner;
use future_form::Local;
use keyhive_crypto::{bytes::Bytes, verified::Verified};
use wasm_bindgen_test::{console_log, wasm_bindgen_test};

#[cfg(feature = "browser_test")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

/// Milliseconds from `performance.now()`.
fn now_ms() -> f64 {
    let performance = js_sys::Reflect::get(&js_sys::global(), &"performance".into())
        .expect("the runtime has `performance`");
    let now: js_sys::Function = js_sys::Reflect::get(&performance, &"now".into())
        .expect("`performance.now` exists")
        .into();
    now.call0(&performance)
        .expect("`performance.now` returns")
        .as_f64()
        .expect("a number")
}

#[wasm_bindgen_test]
#[ignore = "a measurement, not a check: run with --release -- --include-ignored --nocapture"]
async fn costs() {
    console_log!(
        "wasm (no WebCrypto)\n{}",
        keyhive_crypto::costs::report(now_ms)
    );

    // The WebCrypto signer, where the runtime has ML-DSA-65: both halves
    // signed by the runtime's WebCrypto, joined and checked in
    // Wasm, as `Verified::sign` does for every statement.
    let Ok(signer) = JsSigner::generate_web_crypto().await else {
        console_log!("this runtime's WebCrypto has no ML-DSA-65");
        return;
    };
    let message = Bytes::from(&[0x42u8; 200][..]);
    let runs = 50;
    let start = now_ms();
    for _ in 0..runs {
        Verified::sign::<Local, _>(&message, &signer)
            .await
            .expect("a WebCrypto signer signs");
    }
    console_log!(
        "{:>10.1} µs  WebCrypto composite sign, then verify in Wasm",
        (now_ms() - start) * 1e3 / f64::from(runs)
    );
}
