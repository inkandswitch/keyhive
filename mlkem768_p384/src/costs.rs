//! What each piece of an encapsulation costs, natively and in Wasm (no
//! WebCrypto), for
//! `MLKEM768-P384` against `MLKEM1024-P384` (the draft's other P-384 composite,
//! built here the same way for comparison only).
//!
//! Ignored by default. Run with optimizations:
//!
//! ```sh
//! cargo test --release -p mlkem768_p384 costs -- --ignored --nocapture
//! cargo test --release -p mlkem768_p384 --target wasm32-unknown-unknown costs -- --include-ignored
//! ```

extern crate alloc;

use crate::{encode_point, secret_from_wide, DecapsulationKey, EncapsulationKey};
use alloc::{format, string::String, vec::Vec};
use ml_kem::{ml_kem_1024, ml_kem_768, Decapsulate, KeyExport, Seed, B32};
use sha3::{Digest as _, Sha3_256};

/// Milliseconds since an arbitrary origin.
#[cfg(not(target_arch = "wasm32"))]
fn now_ms() -> f64 {
    use std::sync::OnceLock;
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs_f64()
        * 1e3
}

/// Milliseconds since an arbitrary origin (`performance.now()`).
#[cfg(target_arch = "wasm32")]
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

/// Microseconds per call of `f`: calibrated to about 50 ms a run, then the
/// fastest of 7 runs, which is the least disturbed by the rest of the machine.
fn per_call_us(mut f: impl FnMut(u32)) -> f64 {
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

fn coins(i: u32) -> [u8; EncapsulationKey::COINS_LEN] {
    let mut coins = [0x5a; EncapsulationKey::COINS_LEN];
    coins[..4].copy_from_slice(&i.to_le_bytes());
    coins
}

/// `MLKEM1024-P384`, built like [`DecapsulationKey`] over ML-KEM-1024.
struct Composite1024 {
    ml_kem: ml_kem_1024::DecapsulationKey,
    p384: p384::SecretKey,
    p384_public: p384::PublicKey,
    ek_point: [u8; 97],
}

impl Composite1024 {
    const LABEL: &'static [u8] = b"MLKEM1024-P384";

    fn new() -> Self {
        let ml_kem = ml_kem_1024::DecapsulationKey::from_seed(Seed::from([7u8; 64]));
        let p384 = secret_from_wide(&[9u8; 72]);
        let p384_public = p384.public_key();
        let ek_point = encode_point(&p384_public);
        Self {
            ml_kem,
            p384,
            p384_public,
            ek_point,
        }
    }

    fn encapsulate(&self, i: u32) -> (Vec<u8>, [u8; 32]) {
        let coins = coins(i);
        let m = B32::try_from(&coins[..32]).expect("32 bytes");
        let (ct, ss) = self
            .ml_kem
            .encapsulation_key()
            .encapsulate_deterministic(&m);
        let wide: &[u8; 72] = coins[32..].try_into().expect("72 bytes");
        let ephemeral = secret_from_wide(wide);
        let point = encode_point(&ephemeral.public_key());
        let ecdh = ephemeral.diffie_hellman(&self.p384_public);
        let ss = combine1024(&ss, ecdh.raw_secret_bytes(), &point, &self.ek_point);
        ([ct.as_slice(), &point].concat(), ss)
    }

    fn decapsulate(&self, ct: &[u8]) -> [u8; 32] {
        let (ml_kem_ct, point) = ct.split_at(1568);
        let ml_kem_ct = ml_kem_1024::Ciphertext::try_from(ml_kem_ct).expect("1568 bytes");
        let ss = self.ml_kem.decapsulate(&ml_kem_ct);
        let point: &[u8; 97] = point.try_into().expect("97 bytes");
        let ephemeral = crate::parse_point(point).expect("a fresh point");
        let ecdh = self.p384.diffie_hellman(&ephemeral);
        combine1024(&ss, ecdh.raw_secret_bytes(), point, &self.ek_point)
    }
}

fn combine1024(ml_kem: &[u8], ecdh: &[u8], ct: &[u8; 97], pk: &[u8; 97]) -> [u8; 32] {
    Sha3_256::new()
        .chain_update(ml_kem)
        .chain_update(ecdh)
        .chain_update(ct)
        .chain_update(pk)
        .chain_update(Composite1024::LABEL)
        .finalize()
        .into()
}

/// One line per operation: microseconds per call.
fn report() -> String {
    let key768 = DecapsulationKey::from_seeds(&[7; 64], &[9; 72]);
    let ek768 = key768.encapsulation_key().clone();
    let (ct768, _) = ek768.encapsulate_from_coins(&coins(0));
    let key1024 = Composite1024::new();
    let (ct1024, _) = key1024.encapsulate(0);

    let pure768 = ml_kem_768::DecapsulationKey::from_seed(Seed::from([7u8; 64]));
    let (pure768_ct, _) = pure768
        .encapsulation_key()
        .encapsulate_deterministic(&B32::from([1; 32]));
    let pure1024 = ml_kem_1024::DecapsulationKey::from_seed(Seed::from([7u8; 64]));
    let (pure1024_ct, _) = pure1024
        .encapsulation_key()
        .encapsulate_deterministic(&B32::from([1; 32]));
    let p384 = secret_from_wide(&[9; 72]);
    let peer = secret_from_wide(&[3; 72]).public_key();

    let mut sink = 0u8;
    let mut rows: Vec<(&str, f64)> = Vec::new();
    rows.push((
        "P-384 ECDH (one scalar multiplication)",
        per_call_us(|_| {
            sink ^= p384.diffie_hellman(&peer).raw_secret_bytes()[0];
        }),
    ));
    rows.push((
        "P-384 key from 72 bytes (one base-point multiplication)",
        per_call_us(|i| {
            sink ^= encode_point(&secret_from_wide(&[i as u8 | 1; 72]).public_key())[1];
        }),
    ));
    rows.push((
        "ML-KEM-768 encapsulate",
        per_call_us(|i| {
            let (ct, _) = pure768
                .encapsulation_key()
                .encapsulate_deterministic(&B32::from([i as u8; 32]));
            sink ^= ct[0];
        }),
    ));
    rows.push((
        "ML-KEM-768 decapsulate",
        per_call_us(|_| {
            sink ^= pure768.decapsulate(&pure768_ct)[0];
        }),
    ));
    rows.push((
        "ML-KEM-1024 encapsulate",
        per_call_us(|i| {
            let (ct, _) = pure1024
                .encapsulation_key()
                .encapsulate_deterministic(&B32::from([i as u8; 32]));
            sink ^= ct[0];
        }),
    ));
    rows.push((
        "ML-KEM-1024 decapsulate",
        per_call_us(|_| {
            sink ^= pure1024.decapsulate(&pure1024_ct)[0];
        }),
    ));
    rows.push((
        "MLKEM768-P384 encapsulate",
        per_call_us(|i| {
            sink ^= ek768.encapsulate_from_coins(&coins(i)).1.as_bytes()[0];
        }),
    ));
    rows.push((
        "MLKEM768-P384 decapsulate",
        per_call_us(|_| {
            sink ^= key768.decapsulate(&ct768).expect("well formed").as_bytes()[0];
        }),
    ));
    rows.push((
        "MLKEM768-P384 key from seeds",
        per_call_us(|i| {
            let key = DecapsulationKey::from_seeds(&[i as u8; 64], &[9; 72]);
            sink ^= key.encapsulation_key().as_bytes()[0];
        }),
    ));
    rows.push((
        "MLKEM1024-P384 encapsulate",
        per_call_us(|i| {
            sink ^= key1024.encapsulate(i).1[0];
        }),
    ));
    rows.push((
        "MLKEM1024-P384 decapsulate",
        per_call_us(|_| {
            sink ^= key1024.decapsulate(&ct1024)[0];
        }),
    ));
    rows.push((
        "MLKEM1024-P384 key from seeds",
        per_call_us(|i| {
            let ml_kem = ml_kem_1024::DecapsulationKey::from_seed(Seed::from([i as u8; 64]));
            let p384 = secret_from_wide(&[9; 72]);
            sink ^= ml_kem.encapsulation_key().to_bytes()[0] ^ encode_point(&p384.public_key())[1];
        }),
    ));
    core::hint::black_box(sink);

    let mut out = format!(
        "sizes: 768 ek {} ct {}; 1024 ek {} ct {}\n",
        EncapsulationKey::LEN,
        ct768.as_bytes().len(),
        1568 + 97,
        ct1024.len()
    );
    for (name, us) in rows {
        out.push_str(&format!("{us:>10.1} µs  {name}\n"));
    }
    out
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "a measurement, not a check: run with --release -- --ignored --nocapture"]
fn costs() {
    std::println!("native\n{}", report());
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen_test::wasm_bindgen_test]
#[ignore = "a measurement, not a check: run with --release -- --include-ignored"]
fn costs() {
    wasm_bindgen_test::console_log!("wasm\n{}", report());
}

/// The comparison composite is a working KEM, so its numbers are a fair
/// comparison.
#[test]
fn the_comparison_composite_agrees_with_itself() {
    let key = Composite1024::new();
    let (ct, ss) = key.encapsulate(1);
    assert_eq!(key.decapsulate(&ct), ss);
    assert_ne!(key.encapsulate(2).1, ss);
}
