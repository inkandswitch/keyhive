use super::{change_id::JsChangeId, event::JsEvent};
use ::keyhive::{
    beekem::operation::CgkaOperation,
    keyhive_core::{
        content::heads::ContentHeads,
        event::Event,
        listener::{cgka::CgkaListener, membership::MembershipListener, prekey::PrekeyListener},
        principal::individual::op::{add_key::AddKeyOp, rotate_key::RotateKeyOp},
    },
    keyhive_crypto::verified::{self, Verified},
    keyline::{delegation::Delegation, revocation::Revocation},
};
use dupe::Dupe;
use future_form::Local;
use futures::future::LocalBoxFuture;
use std::sync::Arc;
use wasm_bindgen::prelude::*;

#[derive(Debug, Clone)]
pub struct JsEventHandler(pub(crate) js_sys::Function);

impl JsEventHandler {
    pub fn call(&self, event: JsEvent) {
        // A listener is application code and may throw. The event is dispatched
        // while a lock is held, so unwrapping the error unwinds without dropping
        // the guard, and every later locking call then blocks forever.
        if let Err(err) = self.0.call1(&JsValue::NULL, &event.into()) {
            tracing::warn!(?err, "event listener threw");
        }
    }
}

impl Dupe for JsEventHandler {
    fn dupe(&self) -> Self {
        self.clone()
    }
}

impl PrekeyListener<Local> for JsEventHandler {
    fn on_prekeys_expanded<'a>(
        &'a self,
        e: &'a Arc<verified::Signed<AddKeyOp>>,
    ) -> LocalBoxFuture<'a, ()> {
        Box::pin(async move { self.call(Event::PrekeysExpanded(e.dupe()).into()) })
    }

    fn on_prekey_rotated<'a>(
        &'a self,
        e: &'a Arc<verified::Signed<RotateKeyOp>>,
    ) -> LocalBoxFuture<'a, ()> {
        Box::pin(async move { self.call(Event::PrekeyRotated(e.dupe()).into()) })
    }
}

impl MembershipListener<Local, JsChangeId> for JsEventHandler {
    fn on_delegation<'a>(&'a self, data: &'a Arc<Verified<Delegation>>) -> LocalBoxFuture<'a, ()> {
        Box::pin(async move { self.call(Event::Delegated(data.signed().dupe()).into()) })
    }

    fn on_revocation<'a>(
        &'a self,
        data: &'a Arc<Verified<Revocation<ContentHeads<JsChangeId>>>>,
    ) -> LocalBoxFuture<'a, ()> {
        Box::pin(async move { self.call(Event::Revoked(data.signed().dupe()).into()) })
    }
}

impl CgkaListener<Local> for JsEventHandler {
    fn on_cgka_op<'a>(&'a self, data: &'a Arc<Verified<CgkaOperation>>) -> LocalBoxFuture<'a, ()> {
        Box::pin(async move { self.call(Event::CgkaOperation(data.dupe()).into()) })
    }
}

impl From<js_sys::Function> for JsEventHandler {
    fn from(inner: js_sys::Function) -> Self {
        JsEventHandler(inner)
    }
}
