//! Each suite's operations end to end, in Rust compiled to Wasm and in the
//! runtime's WebCrypto, in one run: the classical suite (Ed25519, X25519; in
//! WebCrypto only, since no Keyhive crate depends on them), the pure
//! post-quantum suite (ML-DSA-65, ML-KEM-768) and the composites
//! (`MLDSA65-ECDSA-P384-SHA512`, `MLKEM768-ECDH-P384`).
//!
//! Every operation starts from bytes, as Keyhive meets it: verification from
//! the verifying key's and the signature's bytes, encapsulation from the
//! recipient's key bytes. Key generation includes exporting the public key.
//! Decapsulation runs two ways: with a private key already held, and from
//! the secret Keyhive derives in Wasm (imported into WebCrypto, or expanded
//! in Rust).
//!
//! The composites in WebCrypto run both halves there, with the halves'
//! independent calls started together. Wasm still builds the message
//! representative, parses the DER signature and combines the KEM secrets.
//! WebCrypto cannot generate a P-384 key from Keyhive's hedged coins, so its
//! encapsulation draws the ephemeral key from WebCrypto's own randomness.
//!
//! ```sh
//! wasm-pack test --release --headless --chrome ./keyhive_wasm --features browser_test -- suites --include-ignored --nocapture
//! ```

use super::harness::{all, await_js, bytes, per_call_async_us, per_call_us, promise, run, u8s};
use crate::js::{
    signer::webcrypto::WebCryptoSigner,
    webcrypto::{algorithm, get, subtle, usages},
};
use js_sys::Array;
use keyhive_crypto::{
    signature::{message_representative, Signature, LABEL},
    signer::SigningKey,
    verifiable::Verifiable as _,
    verifying_key::VerifyingKey,
};
use ml_dsa::{Keypair as _, MlDsa65};
use ml_kem::{ml_kem_768, Decapsulate as _, KeyExport as _, Seed, B32};
use mlkem768_p384::{
    webcrypto::WebCryptoDecapsulationKey, Ciphertext, DecapsulationKey, EncapsulationKey,
};
use sha3::{Digest as _, Sha3_256};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::{console_log, wasm_bindgen_test};

/// About a delegation frame without its keys.
const STATEMENT: [u8; 200] = [0x42; 200];

const ML_DSA_SIG_LEN: usize = 3309;
const ML_DSA_VK_LEN: usize = 1952;
const ML_KEM_EK_LEN: usize = 1184;
const ML_KEM_CT_LEN: usize = 1088;

/// PKCS #8 for a P-384 private key without its public key, up to the scalar.
const P384_PKCS8_PREFIX: [u8; 32] = [
    0x30, 0x4e, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x04, 0x37, 0x30, 0x35, 0x02, 0x01, 0x01, 0x04, 0x30,
];

/// PKCS #8 for an X25519 private key, up to the key.
const X25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
];

struct Row {
    suite: &'static str,
    op: &'static str,
    backend: &'static str,
    us: f64,
}

#[wasm_bindgen_test]
#[ignore = "a measurement, not a check: run with --release -- --include-ignored --nocapture"]
async fn suites() {
    let subtle = subtle().expect("the runtime has WebCrypto");
    let mut rows = Vec::new();
    rows.push(Row {
        suite: "-",
        op: "round trip (SHA-384 digest)",
        backend: "WebCrypto",
        us: per_call_async_us(|_| async {
            run(&subtle, "digest", &["SHA-384".into(), u8s(&STATEMENT)]).await;
        })
        .await,
    });
    classical(&subtle, &mut rows).await;
    pure_pq(&subtle, &mut rows).await;
    composite_signatures(&subtle, &mut rows).await;
    composite_kem(&subtle, &mut rows).await;

    let report: String = rows
        .iter()
        .map(|r| format!("{:>9.1} µs  {} | {} | {}\n", r.us, r.suite, r.op, r.backend))
        .collect();
    console_log!("suites\n{report}");
}

async fn classical(subtle: &JsValue, rows: &mut Vec<Row>) {
    const SUITE: &str = "classical";
    const W: &str = "WebCrypto";
    let ed = || algorithm("Ed25519", &[]);
    let x = || algorithm("X25519", &[]);

    let ed_pair = run(
        subtle,
        "generateKey",
        &[ed(), false.into(), usages(&["sign", "verify"])],
    )
    .await;
    let ed_private = get(&ed_pair, "privateKey").expect("a key pair");
    let ed_vk = bytes(
        &run(
            subtle,
            "exportKey",
            &[
                "raw".into(),
                get(&ed_pair, "publicKey").expect("a key pair"),
            ],
        )
        .await,
    );
    let ed_sig = bytes(&run(subtle, "sign", &[ed(), ed_private.clone(), u8s(&STATEMENT)]).await);
    let ed_verify = || async {
        let key = await_js(promise(
            subtle,
            "importKey",
            &[
                "raw".into(),
                u8s(&ed_vk),
                ed(),
                true.into(),
                usages(&["verify"]),
            ],
        ))
        .await;
        run(
            subtle,
            "verify",
            &[ed(), key, u8s(&ed_sig), u8s(&STATEMENT)],
        )
        .await
        .as_bool()
            == Some(true)
    };
    assert!(
        ed_verify().await,
        "WebCrypto verifies its own Ed25519 signature"
    );

    let x_pair = run(
        subtle,
        "generateKey",
        &[x(), false.into(), usages(&["deriveBits"])],
    )
    .await;
    let x_private = get(&x_pair, "privateKey").expect("a key pair");
    let x_point = bytes(
        &run(
            subtle,
            "exportKey",
            &["raw".into(), get(&x_pair, "publicKey").expect("a key pair")],
        )
        .await,
    );
    let x_secret = [9u8; 32];
    let x_pkcs8 = [&X25519_PKCS8_PREFIX[..], &x_secret].concat();
    let x_encapsulate = || async {
        let keys: Array = all([
            promise(
                subtle,
                "generateKey",
                &[x(), false.into(), usages(&["deriveBits"])],
            ),
            promise(
                subtle,
                "importKey",
                &["raw".into(), u8s(&x_point), x(), true.into(), usages(&[])],
            ),
        ]
        .into_iter())
        .await
        .unchecked_into();
        let ephemeral = keys.get(0);
        let out: Array = all([
            promise(
                subtle,
                "exportKey",
                &[
                    "raw".into(),
                    get(&ephemeral, "publicKey").expect("a key pair"),
                ],
            ),
            promise(
                subtle,
                "deriveBits",
                &[
                    algorithm("X25519", &[("public", keys.get(1))]),
                    get(&ephemeral, "privateKey").expect("a key pair"),
                    256.into(),
                ],
            ),
        ]
        .into_iter())
        .await
        .unchecked_into();
        (bytes(&out.get(0)), bytes(&out.get(1)))
    };
    let (sender_point, sender_secret) = x_encapsulate().await;
    let x_decapsulate = |private: JsValue| {
        let sender_point = sender_point.clone();
        async move {
            let public = await_js(promise(
                subtle,
                "importKey",
                &[
                    "raw".into(),
                    u8s(&sender_point),
                    x(),
                    true.into(),
                    usages(&[]),
                ],
            ))
            .await;
            bytes(
                &run(
                    subtle,
                    "deriveBits",
                    &[
                        algorithm("X25519", &[("public", public)]),
                        private,
                        256.into(),
                    ],
                )
                .await,
            )
        }
    };
    assert_eq!(
        x_decapsulate(x_private.clone()).await,
        sender_secret,
        "X25519 agrees"
    );
    let x_import = || {
        promise(
            subtle,
            "importKey",
            &[
                "pkcs8".into(),
                u8s(&x_pkcs8),
                x(),
                false.into(),
                usages(&["deriveBits"]),
            ],
        )
    };
    await_js(x_import()).await;

    let mut push = |op, us| {
        rows.push(Row {
            suite: SUITE,
            op,
            backend: W,
            us,
        })
    };
    push(
        "sign keygen",
        per_call_async_us(|_| async {
            let pair = run(
                subtle,
                "generateKey",
                &[ed(), false.into(), usages(&["sign", "verify"])],
            )
            .await;
            run(
                subtle,
                "exportKey",
                &["raw".into(), get(&pair, "publicKey").expect("a key pair")],
            )
            .await;
        })
        .await,
    );
    push(
        "sign",
        per_call_async_us(|_| async {
            run(subtle, "sign", &[ed(), ed_private.clone(), u8s(&STATEMENT)]).await;
        })
        .await,
    );
    push(
        "verify",
        per_call_async_us(|_| async { assert!(ed_verify().await) }).await,
    );
    push(
        "KEM keygen",
        per_call_async_us(|_| async {
            let pair = run(
                subtle,
                "generateKey",
                &[x(), false.into(), usages(&["deriveBits"])],
            )
            .await;
            run(
                subtle,
                "exportKey",
                &["raw".into(), get(&pair, "publicKey").expect("a key pair")],
            )
            .await;
        })
        .await,
    );
    push(
        "encapsulate",
        per_call_async_us(|_| async {
            x_encapsulate().await;
        })
        .await,
    );
    push(
        "decapsulate, key held",
        per_call_async_us(|_| async {
            x_decapsulate(x_private.clone()).await;
        })
        .await,
    );
    push(
        "decapsulate from secret",
        per_call_async_us(|_| async {
            let private = await_js(x_import()).await;
            x_decapsulate(private).await;
        })
        .await,
    );
}

async fn pure_pq(subtle: &JsValue, rows: &mut Vec<Row>) {
    const SUITE: &str = "pure PQ";
    let dsa = || algorithm("ML-DSA-65", &[]);
    let kem = || algorithm("ML-KEM-768", &[]);

    // Rust in Wasm.
    let signing = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[7u8; 32].into());
    let vk = signing.verifying_key().encode();
    let sig = signing
        .expanded_key()
        .sign_deterministic(&STATEMENT, &[])
        .expect("signs")
        .encode();
    let seed = [7u8; 64];
    let dk = ml_kem_768::DecapsulationKey::from_seed(Seed::from(seed));
    let ek: [u8; ML_KEM_EK_LEN] = dk
        .encapsulation_key()
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("1184 bytes");
    let (ct, ss) = dk
        .encapsulation_key()
        .encapsulate_deterministic(&B32::from([1; 32]));
    let ct: [u8; ML_KEM_CT_LEN] = ct.as_slice().try_into().expect("1088 bytes");

    let mut sink = 0u8;
    let wasm = [
        (
            "sign keygen",
            per_call_us(|i| {
                let key = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[i as u8; 32].into());
                sink ^= key.verifying_key().encode()[0];
            }),
        ),
        (
            "sign",
            per_call_us(|i| {
                let m = [i as u8; STATEMENT.len()];
                sink ^= signing
                    .expanded_key()
                    .sign_deterministic(&m, &[])
                    .expect("signs")
                    .encode()[0];
            }),
        ),
        (
            "verify",
            per_call_us(|_| {
                let key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&vk);
                let sig = ml_dsa::Signature::<MlDsa65>::decode(&sig).expect("a signature");
                sink ^= u8::from(key.verify_with_context(&STATEMENT, &[], &sig));
            }),
        ),
        (
            "KEM keygen",
            per_call_us(|i| {
                let dk = ml_kem_768::DecapsulationKey::from_seed(Seed::from([i as u8; 64]));
                sink ^= dk.encapsulation_key().to_bytes()[0];
            }),
        ),
        (
            "encapsulate",
            per_call_us(|i| {
                let ek = ml_kem_768::EncapsulationKey::new((&ek).into()).expect("a key");
                sink ^= ek.encapsulate_deterministic(&B32::from([i as u8; 32])).0[0];
            }),
        ),
        (
            "decapsulate, key held",
            per_call_us(|_| {
                sink ^= dk.decapsulate(&ct.into())[0];
            }),
        ),
        (
            "decapsulate from secret",
            per_call_us(|_| {
                let dk = ml_kem_768::DecapsulationKey::from_seed(Seed::from(seed));
                sink ^= dk.decapsulate(&ct.into())[0];
            }),
        ),
    ];
    core::hint::black_box(sink);
    rows.extend(wasm.into_iter().map(|(op, us)| Row {
        suite: SUITE,
        op,
        backend: "Wasm",
        us,
    }));

    // WebCrypto.
    let dsa_pair = run(
        subtle,
        "generateKey",
        &[dsa(), false.into(), usages(&["sign", "verify"])],
    )
    .await;
    let dsa_private = get(&dsa_pair, "privateKey").expect("a key pair");
    let dsa_verify = || async {
        let key = await_js(promise(
            subtle,
            "importKey",
            &[
                "raw-public".into(),
                u8s(&vk),
                dsa(),
                true.into(),
                usages(&["verify"]),
            ],
        ))
        .await;
        run(subtle, "verify", &[dsa(), key, u8s(&sig), u8s(&STATEMENT)])
            .await
            .as_bool()
            == Some(true)
    };
    assert!(
        dsa_verify().await,
        "WebCrypto accepts Rust's ML-DSA-65 signature"
    );

    let kem_pair = run(
        subtle,
        "generateKey",
        &[
            kem(),
            false.into(),
            usages(&["encapsulateBits", "decapsulateBits"]),
        ],
    )
    .await;
    let kem_private = get(&kem_pair, "privateKey").expect("a key pair");
    let encapsulate = || async {
        let key = await_js(promise(
            subtle,
            "importKey",
            &[
                "raw-public".into(),
                u8s(&ek),
                kem(),
                true.into(),
                usages(&["encapsulateBits"]),
            ],
        ))
        .await;
        run(subtle, "encapsulateBits", &[kem(), key]).await
    };
    let theirs = encapsulate().await;
    let theirs_ct: [u8; ML_KEM_CT_LEN] = bytes(&get(&theirs, "ciphertext").expect("a ciphertext"))
        .try_into()
        .expect("1088 bytes");
    assert_eq!(
        dk.decapsulate(&theirs_ct.into()).as_slice(),
        bytes(&get(&theirs, "sharedKey").expect("a shared key")).as_slice(),
        "Rust opens WebCrypto's ML-KEM-768 ciphertext"
    );
    let held_ct = bytes(
        &get(
            &run(
                subtle,
                "encapsulateBits",
                &[kem(), get(&kem_pair, "publicKey").expect("a key pair")],
            )
            .await,
            "ciphertext",
        )
        .expect("a ciphertext"),
    );
    let import_seed = || {
        promise(
            subtle,
            "importKey",
            &[
                "raw-seed".into(),
                u8s(&seed),
                kem(),
                false.into(),
                usages(&["decapsulateBits"]),
            ],
        )
    };
    assert_eq!(
        bytes(
            &run(
                subtle,
                "decapsulateBits",
                &[kem(), await_js(import_seed()).await, u8s(&ct)]
            )
            .await
        ),
        ss.as_slice(),
        "WebCrypto's key from the seed opens Rust's ciphertext"
    );

    let mut push = |op, us| {
        rows.push(Row {
            suite: SUITE,
            op,
            backend: "WebCrypto",
            us,
        })
    };
    push(
        "sign keygen",
        per_call_async_us(|_| async {
            let pair = run(
                subtle,
                "generateKey",
                &[dsa(), false.into(), usages(&["sign", "verify"])],
            )
            .await;
            run(
                subtle,
                "exportKey",
                &[
                    "raw-public".into(),
                    get(&pair, "publicKey").expect("a key pair"),
                ],
            )
            .await;
        })
        .await,
    );
    push(
        "sign",
        per_call_async_us(|_| async {
            run(
                subtle,
                "sign",
                &[dsa(), dsa_private.clone(), u8s(&STATEMENT)],
            )
            .await;
        })
        .await,
    );
    push(
        "verify",
        per_call_async_us(|_| async { assert!(dsa_verify().await) }).await,
    );
    push(
        "KEM keygen",
        per_call_async_us(|_| async {
            let pair = run(
                subtle,
                "generateKey",
                &[
                    kem(),
                    false.into(),
                    usages(&["encapsulateBits", "decapsulateBits"]),
                ],
            )
            .await;
            run(
                subtle,
                "exportKey",
                &[
                    "raw-public".into(),
                    get(&pair, "publicKey").expect("a key pair"),
                ],
            )
            .await;
        })
        .await,
    );
    push(
        "encapsulate",
        per_call_async_us(|_| async {
            encapsulate().await;
        })
        .await,
    );
    push(
        "decapsulate, key held",
        per_call_async_us(|_| async {
            run(
                subtle,
                "decapsulateBits",
                &[kem(), kem_private.clone(), u8s(&held_ct)],
            )
            .await;
        })
        .await,
    );
    push(
        "decapsulate from secret",
        per_call_async_us(|_| async {
            let key = await_js(import_seed()).await;
            run(subtle, "decapsulateBits", &[kem(), key, u8s(&ct)]).await;
        })
        .await,
    );
}

async fn composite_signatures(subtle: &JsValue, rows: &mut Vec<Row>) {
    const SUITE: &str = "composite";
    let signing = SigningKey::from_seed(&[7; 32]);
    let vk = signing.verifying_key().to_bytes();
    let sig = signing.sign_hedged(&STATEMENT, &[1; 32]).expect("signs");
    let sig_bytes = sig.as_bytes().to_vec();

    let mut sink = 0u8;
    let wasm = [
        (
            "sign keygen",
            per_call_us(|i| {
                sink ^= SigningKey::from_seed(&[i as u8; 32])
                    .verifying_key()
                    .as_bytes()[0];
            }),
        ),
        (
            "sign",
            per_call_us(|i| {
                sink ^= signing
                    .sign_hedged(&STATEMENT, &[i as u8; 32])
                    .expect("signs")
                    .as_bytes()[0];
            }),
        ),
        (
            "verify",
            per_call_us(|_| {
                let key = VerifyingKey::try_from_ref(&vk).expect("a key");
                let sig = Signature::try_from_bytes(&sig_bytes).expect("a signature");
                sink ^= u8::from(key.verify(&STATEMENT, &sig).is_ok());
            }),
        ),
    ];
    core::hint::black_box(sink);
    rows.extend(wasm.into_iter().map(|(op, us)| Row {
        suite: SUITE,
        op,
        backend: "Wasm",
        us,
    }));

    let signer = WebCryptoSigner::generate()
        .await
        .expect("WebCrypto has ML-DSA-65");
    let web_sig = signer.sign(&STATEMENT).await.expect("WebCrypto signs");
    signer
        .verifying_key()
        .verify(&STATEMENT, &web_sig)
        .expect("Rust accepts WebCrypto's composite signature");
    assert!(
        web_composite_verify(subtle, &vk, &sig_bytes, &STATEMENT).await,
        "WebCrypto accepts Rust's composite signature"
    );
    assert!(
        !web_composite_verify(subtle, &vk, web_sig.as_bytes(), &STATEMENT).await,
        "and rejects a signature by another key"
    );

    let mut push = |op, us| {
        rows.push(Row {
            suite: SUITE,
            op,
            backend: "WebCrypto",
            us,
        })
    };
    push(
        "sign keygen",
        per_call_async_us(|_| async {
            WebCryptoSigner::generate()
                .await
                .expect("WebCrypto has ML-DSA-65");
        })
        .await,
    );
    push(
        "sign",
        per_call_async_us(|_| async {
            signer.sign(&STATEMENT).await.expect("WebCrypto signs");
        })
        .await,
    );
    push(
        "verify",
        per_call_async_us(|_| async {
            assert!(web_composite_verify(subtle, &vk, &sig_bytes, &STATEMENT).await);
        })
        .await,
    );
}

async fn composite_kem(subtle: &JsValue, rows: &mut Vec<Row>) {
    const SUITE: &str = "composite";
    let seed = [7u8; 64];
    let scalar = [3u8; 48];
    let wide = [9u8; 72];
    let dk = DecapsulationKey::from_parts(&seed, &scalar).expect("a scalar");
    let ek = dk.encapsulation_key().clone();
    let ek_bytes = *ek.as_bytes();
    let coins = |i: u32| {
        let mut coins = [0x5a; EncapsulationKey::COINS_LEN];
        coins[..4].copy_from_slice(&i.to_le_bytes());
        coins
    };
    let (ct, ss) = ek.encapsulate_from_coins(&coins(0));
    let ct_bytes = *ct.as_bytes();

    let mut sink = 0u8;
    let wasm = [
        (
            "KEM keygen",
            per_call_us(|i| {
                sink ^= DecapsulationKey::from_seeds(&[i as u8; 64], &wide)
                    .encapsulation_key()
                    .as_bytes()[0];
            }),
        ),
        (
            "encapsulate",
            per_call_us(|i| {
                let ek = EncapsulationKey::from_bytes(&ek_bytes).expect("a key");
                sink ^= ek.encapsulate_from_coins(&coins(i)).1.as_bytes()[0];
            }),
        ),
        (
            "decapsulate, key held",
            per_call_us(|_| {
                let ct = Ciphertext::try_from_bytes(ct_bytes).expect("a ciphertext");
                sink ^= dk.decapsulate(&ct).expect("well formed").as_bytes()[0];
            }),
        ),
        (
            "decapsulate from secret",
            per_call_us(|_| {
                let dk = DecapsulationKey::from_seeds(&seed, &wide);
                let ct = Ciphertext::try_from_bytes(ct_bytes).expect("a ciphertext");
                sink ^= dk.decapsulate(&ct).expect("well formed").as_bytes()[0];
            }),
        ),
    ];
    core::hint::black_box(sink);
    rows.extend(wasm.into_iter().map(|(op, us)| Row {
        suite: SUITE,
        op,
        backend: "Wasm",
        us,
    }));

    // Each side opens the other's ciphertexts.
    let (web_ct, web_ss) = web_composite_encapsulate(subtle, &ek_bytes).await;
    let web_ct =
        Ciphertext::try_from_bytes(web_ct.try_into().expect("1185 bytes")).expect("a ciphertext");
    assert_eq!(
        dk.decapsulate(&web_ct).expect("well formed").as_bytes(),
        &web_ss,
        "Rust opens the WebCrypto composite encapsulation"
    );
    let import = || async {
        let p384_pkcs8 = [&P384_PKCS8_PREFIX[..], &scalar].concat();
        let ecdh = algorithm("ECDH", &[("namedCurve", "P-384".into())]);
        let keys: Array = all([
            promise(
                subtle,
                "importKey",
                &[
                    "raw-seed".into(),
                    u8s(&seed),
                    algorithm("ML-KEM-768", &[]),
                    false.into(),
                    usages(&["decapsulateBits"]),
                ],
            ),
            promise(
                subtle,
                "importKey",
                &[
                    "pkcs8".into(),
                    u8s(&p384_pkcs8),
                    ecdh,
                    false.into(),
                    usages(&["deriveBits"]),
                ],
            ),
        ]
        .into_iter())
        .await
        .unchecked_into();
        WebCryptoDecapsulationKey::from_crypto_keys(keys.get(0), keys.get(1), ek.clone())
            .expect("non-extractable private keys")
    };
    assert_eq!(
        import().await.decapsulate(&ct).await.expect("a ciphertext"),
        ss,
        "WebCrypto's keys from the secrets open Rust's ciphertext"
    );
    let held = WebCryptoDecapsulationKey::generate()
        .await
        .expect("WebCrypto has ML-KEM-768");
    let (held_ct, held_ss) = held.encapsulation_key().encapsulate_from_coins(&coins(1));
    assert_eq!(
        held.decapsulate(&held_ct).await.expect("a ciphertext"),
        held_ss
    );

    let mut push = |op, us| {
        rows.push(Row {
            suite: SUITE,
            op,
            backend: "WebCrypto",
            us,
        })
    };
    push(
        "KEM keygen",
        per_call_async_us(|_| async {
            WebCryptoDecapsulationKey::generate()
                .await
                .expect("WebCrypto has ML-KEM-768");
        })
        .await,
    );
    push(
        "encapsulate",
        per_call_async_us(|_| async {
            web_composite_encapsulate(subtle, &ek_bytes).await;
        })
        .await,
    );
    push(
        "decapsulate, key held",
        per_call_async_us(|_| async {
            held.decapsulate(&held_ct).await.expect("a ciphertext");
        })
        .await,
    );
    push(
        "decapsulate from secret",
        per_call_async_us(|_| async {
            import().await.decapsulate(&ct).await.expect("a ciphertext");
        })
        .await,
    );
}

/// RFC 10073 verification with both halves in WebCrypto: Wasm checks the
/// layout, parses the DER and builds the message representative.
async fn web_composite_verify(
    subtle: &JsValue,
    vk: &[u8; VerifyingKey::LEN],
    sig: &[u8],
    message: &[u8],
) -> bool {
    let Ok(sig) = Signature::try_from_bytes(sig) else {
        return false;
    };
    let (ml_dsa_sig, der) = sig.as_bytes().split_at(ML_DSA_SIG_LEN);
    let Ok(ecdsa) = p384::ecdsa::Signature::from_der(der) else {
        return false;
    };
    let representative = message_representative(message);
    let (ml_dsa_vk, point) = vk.split_at(ML_DSA_VK_LEN);
    let ecdsa_alg = || algorithm("ECDSA", &[("namedCurve", "P-384".into())]);

    let keys: Array = all([
        promise(
            subtle,
            "importKey",
            &[
                "raw-public".into(),
                u8s(ml_dsa_vk),
                algorithm("ML-DSA-65", &[]),
                true.into(),
                usages(&["verify"]),
            ],
        ),
        promise(
            subtle,
            "importKey",
            &[
                "raw".into(),
                u8s(point),
                ecdsa_alg(),
                true.into(),
                usages(&["verify"]),
            ],
        ),
    ]
    .into_iter())
    .await
    .unchecked_into();
    let verdicts: Array = all([
        promise(
            subtle,
            "verify",
            &[
                algorithm("ML-DSA-65", &[("context", u8s(LABEL))]),
                keys.get(0),
                u8s(ml_dsa_sig),
                u8s(&representative),
            ],
        ),
        promise(
            subtle,
            "verify",
            &[
                algorithm("ECDSA", &[("hash", "SHA-384".into())]),
                keys.get(1),
                u8s(&ecdsa.to_bytes()),
                u8s(&representative),
            ],
        ),
    ]
    .into_iter())
    .await
    .unchecked_into();
    verdicts.get(0).as_bool() == Some(true) && verdicts.get(1).as_bool() == Some(true)
}

/// `MLKEM768-ECDH-P384` encapsulation with both halves in WebCrypto and the
/// draft's combiner in Wasm. Returns the ciphertext and the shared secret.
async fn web_composite_encapsulate(
    subtle: &JsValue,
    ek: &[u8; EncapsulationKey::LEN],
) -> (Vec<u8>, [u8; 32]) {
    let (ml_kem_ek, point) = ek.split_at(ML_KEM_EK_LEN);
    let ecdh = || algorithm("ECDH", &[("namedCurve", "P-384".into())]);
    let kem = || algorithm("ML-KEM-768", &[]);

    let keys: Array = all([
        promise(
            subtle,
            "importKey",
            &[
                "raw-public".into(),
                u8s(ml_kem_ek),
                kem(),
                true.into(),
                usages(&["encapsulateBits"]),
            ],
        ),
        promise(
            subtle,
            "generateKey",
            &[ecdh(), false.into(), usages(&["deriveBits"])],
        ),
        promise(
            subtle,
            "importKey",
            &["raw".into(), u8s(point), ecdh(), true.into(), usages(&[])],
        ),
    ]
    .into_iter())
    .await
    .unchecked_into();
    let ephemeral = keys.get(1);
    let out: Array = all([
        promise(subtle, "encapsulateBits", &[kem(), keys.get(0)]),
        promise(
            subtle,
            "exportKey",
            &[
                "raw".into(),
                get(&ephemeral, "publicKey").expect("a key pair"),
            ],
        ),
        promise(
            subtle,
            "deriveBits",
            &[
                algorithm("ECDH", &[("public", keys.get(2))]),
                get(&ephemeral, "privateKey").expect("a key pair"),
                384.into(),
            ],
        ),
    ]
    .into_iter())
    .await
    .unchecked_into();
    let encapsulated = out.get(0);
    let ml_kem_ct = bytes(&get(&encapsulated, "ciphertext").expect("a ciphertext"));
    let ml_kem_ss = bytes(&get(&encapsulated, "sharedKey").expect("a shared key"));
    let ephemeral_point = bytes(&out.get(1));
    let ecdh_ss = bytes(&out.get(2));
    let ss = Sha3_256::new()
        .chain_update(&ml_kem_ss)
        .chain_update(&ecdh_ss)
        .chain_update(&ephemeral_point)
        .chain_update(point)
        .chain_update(b"MLKEM768-P384")
        .finalize();
    ([ml_kem_ct, ephemeral_point].concat(), ss.into())
}
