//! Timing and WebCrypto plumbing for [`super::suites`].
//!
//! The WebCrypto rows include the round trip through a promise, as Keyhive
//! would pay it.

use super::now_ms;
use crate::js::webcrypto::get;
use core::future::Future;
use js_sys::{Array, Function, Promise, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

/// Microseconds per call of `f`: calibrated to about 50 ms a run, then the
/// fastest of 7 runs.
pub(super) fn per_call_us(mut f: impl FnMut(u32)) -> f64 {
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

/// [`per_call_us`] for an operation that returns a future, awaited before
/// the next call starts.
pub(super) async fn per_call_async_us<F: FnMut(u32) -> Fut, Fut: Future<Output = ()>>(
    mut f: F,
) -> f64 {
    let mut calls = 4u32;
    loop {
        let start = now_ms();
        for i in 0..calls {
            f(i).await;
        }
        if now_ms() - start > 50.0 || calls > 1 << 20 {
            break;
        }
        calls *= 2;
    }

    let mut best = f64::INFINITY;
    for _ in 0..7 {
        let start = now_ms();
        for i in 0..calls {
            f(i).await;
        }
        best = best.min((now_ms() - start) * 1e3 / f64::from(calls));
    }
    best
}

/// Start `subtle[method](...args)` without awaiting it.
pub(super) fn promise(subtle: &JsValue, method: &str, args: &[JsValue]) -> Promise {
    get(subtle, method)
        .expect("a method of `crypto.subtle`")
        .dyn_into::<Function>()
        .expect("a function")
        .apply(subtle, &args.iter().collect::<Array>())
        .expect("WebCrypto starts the operation")
        .dyn_into()
        .expect("WebCrypto returns a promise")
}

pub(super) async fn await_js(promise: Promise) -> JsValue {
    JsFuture::from(promise)
        .await
        .expect("WebCrypto completes the operation")
}

pub(super) async fn run(subtle: &JsValue, method: &str, args: &[JsValue]) -> JsValue {
    await_js(promise(subtle, method, args)).await
}

pub(super) async fn all<I: Iterator<Item = Promise>>(promises: I) -> JsValue {
    await_js(Promise::all(&promises.collect::<Array>())).await
}

pub(super) fn u8s(bytes: &[u8]) -> JsValue {
    Uint8Array::from(bytes).into()
}

pub(super) fn bytes(buffer: &JsValue) -> Vec<u8> {
    Uint8Array::new(buffer).to_vec()
}
