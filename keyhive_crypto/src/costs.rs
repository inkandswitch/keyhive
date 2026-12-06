//! What signing costs: the composite `MLDSA65-ECDSA-P384-SHA512` and each of
//! its halves alone.
//!
//! Behind the `costs` feature; the caller supplies the clock, so the same
//! report runs natively and in Wasm.
//!
//! ```sh
//! cargo test --release -p keyhive_crypto --features costs costs -- --ignored --nocapture
//! cargo test --release -p keyhive_wasm --target wasm32-unknown-unknown costs -- --include-ignored --nocapture
//! ```

use crate::{
    signature::{message_representative, LABEL},
    signer::SigningKey,
};
use alloc::{format, string::String, vec::Vec};
use ml_dsa::{Keypair as _, MlDsa65};
use p384::ecdsa::signature::{Signer as _, Verifier as _};

/// Microseconds per call of `f`: calibrated to about 50 ms a run, then the
/// fastest of 7 runs.
fn per_call_us(now_ms: &impl Fn() -> f64, mut f: impl FnMut(u32)) -> f64 {
    let mut calls = 4u32;
    loop {
        let start = now_ms();
        (0..calls).for_each(&mut f);
        if now_ms() - start > 50.0 || calls > 1 << 20 {
            break;
        }
        calls *= 2;
    }

    (0..7)
        .map(|_| {
            let start = now_ms();
            (0..calls).for_each(&mut f);
            (now_ms() - start) * 1e3 / f64::from(calls)
        })
        .fold(f64::INFINITY, f64::min)
}

/// One line per operation: microseconds per call, over a 200-byte message
/// (about a delegation frame without its keys).
pub fn report(now_ms: impl Fn() -> f64) -> String {
    let message = [0x42u8; 200];
    let seed = |i: u32| {
        let mut seed = [7u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        seed
    };

    let ml_dsa = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed(0).into());
    let ml_dsa_vk = ml_dsa.verifying_key();
    let ml_dsa_sig = ml_dsa
        .expanded_key()
        .sign_deterministic(&message, &[])
        .expect("signs");

    let representative = message_representative(&message);
    let ecdsa = p384::ecdsa::SigningKey::from_slice(&[3u8; 48]).expect("a scalar");
    let ecdsa_vk = *ecdsa.verifying_key();
    let ecdsa_sig: p384::ecdsa::Signature = ecdsa.sign(&representative);

    let composite = SigningKey::from_seed(&seed(0));
    let composite_vk = composite.verifying_key().clone();
    let composite_sig = composite.sign(&message).expect("signs");

    let mut sink = 0u8;
    let mut rows: Vec<(&str, f64)> = Vec::new();
    rows.push((
        "ML-DSA-65 key from seed",
        per_call_us(&now_ms, |i| {
            let key = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed(i).into());
            sink ^= key.verifying_key().encode()[0];
        }),
    ));
    rows.push((
        "ML-DSA-65 sign (deterministic)",
        per_call_us(&now_ms, |i| {
            let m = [i as u8; 200];
            sink ^= ml_dsa
                .expanded_key()
                .sign_deterministic(&m, &[])
                .expect("signs")
                .encode()[0];
        }),
    ));
    rows.push((
        "ML-DSA-65 verify",
        per_call_us(&now_ms, |_| {
            sink ^= u8::from(ml_dsa_vk.verify_with_context(&message, &[], &ml_dsa_sig));
        }),
    ));
    rows.push((
        "ECDSA P-384 sign (RFC 6979)",
        per_call_us(&now_ms, |_| {
            let sig: p384::ecdsa::Signature = ecdsa.sign(&representative);
            sink ^= sig.to_bytes()[0];
        }),
    ));
    rows.push((
        "ECDSA P-384 verify",
        per_call_us(&now_ms, |_| {
            sink ^= u8::from(ecdsa_vk.verify(&representative, &ecdsa_sig).is_ok());
        }),
    ));
    rows.push((
        "Composite key from seed",
        per_call_us(&now_ms, |i| {
            sink ^= SigningKey::from_seed(&seed(i)).verifying_key().as_bytes()[0];
        }),
    ));
    rows.push((
        "Composite sign",
        per_call_us(&now_ms, |i| {
            let m = [i as u8; 200];
            sink ^= composite.sign(&m).expect("signs").as_bytes()[0];
        }),
    ));
    rows.push((
        "Composite verify",
        per_call_us(&now_ms, |_| {
            sink ^= u8::from(composite_vk.verify(&message, &composite_sig).is_ok());
        }),
    ));
    core::hint::black_box((sink, LABEL));

    let mut out = format!(
        "sizes: ML-DSA-65 key 1952 sig 3309; composite key {} sig {}\n",
        composite_vk.as_bytes().len(),
        composite_sig.as_bytes().len()
    );
    for (name, us) in rows {
        out.push_str(&format!("{us:>10.1} µs  {name}\n"));
    }
    out
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    #[test]
    #[ignore = "a measurement, not a check: run with --release -- --ignored --nocapture"]
    fn costs() {
        let start = std::time::Instant::now();
        std::println!(
            "native\n{}",
            super::report(|| start.elapsed().as_secs_f64() * 1e3)
        );
    }
}
