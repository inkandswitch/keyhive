use super::{
    change_id::JsChangeId, signed_delegation::JsSignedDelegation,
    signed_revocation::JsSignedRevocation,
};
use dupe::Dupe;
use keyhive::{
    event::{static_event::StaticEvent, Event},
    keyhive_codec::traits::Encode,
};
use std::fmt;
use wasm_bindgen::prelude::*;

#[derive(Debug, Clone, Hash)]
#[wasm_bindgen(js_name = Event)]
pub struct JsEvent(pub(crate) Event<JsChangeId>);

#[wasm_bindgen(js_class = Event)]
impl JsEvent {
    #[wasm_bindgen(getter)]
    pub fn variant(&self) -> String {
        JsEventVariant::from(self).to_string()
    }

    #[wasm_bindgen(getter, js_name = isDelegated)]
    pub fn is_delegated(&self) -> bool {
        matches!(self.0, Event::Delegated(_))
    }

    #[wasm_bindgen(getter, js_name = isRevoked)]
    pub fn is_revoked(&self) -> bool {
        matches!(self.0, Event::Revoked(_))
    }

    /// The delegation a `DELEGATED` event carries.
    #[wasm_bindgen(js_name = asSignedDelegation)]
    pub fn as_signed_delegation(&self) -> Option<JsSignedDelegation> {
        match &self.0 {
            Event::Delegated(d) => Some(JsSignedDelegation(d.signed().dupe())),
            _ => None,
        }
    }

    /// The revocation a `REVOKED` event carries.
    #[wasm_bindgen(js_name = asSignedRevocation)]
    pub fn as_signed_revocation(&self) -> Option<JsSignedRevocation> {
        match &self.0 {
            Event::Revoked(r) => Some(JsSignedRevocation(r.signed().dupe())),
            _ => None,
        }
    }

    /// The event as it travels: its signed statement's `KH` frame.
    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> Box<[u8]> {
        StaticEvent::from(self.0.clone())
            .encode()
            .into_bytes()
            .into_boxed_slice()
    }
}

impl Dupe for JsEvent {
    fn dupe(&self) -> Self {
        self.clone()
    }
}

#[derive(Debug, Clone, Copy)]
pub enum JsEventVariant {
    Delegated,
    Revoked,

    CgkaOperation,

    PrekeyRotated,
    PrekeysExpanded,
}

impl From<&JsEvent> for JsEventVariant {
    fn from(event: &JsEvent) -> Self {
        match event.0 {
            Event::Delegated(_) => JsEventVariant::Delegated,
            Event::Revoked(_) => JsEventVariant::Revoked,

            Event::CgkaOperation { .. } => JsEventVariant::CgkaOperation,

            Event::PrekeyRotated { .. } => JsEventVariant::PrekeyRotated,
            Event::PrekeysExpanded { .. } => JsEventVariant::PrekeysExpanded,
        }
    }
}

impl fmt::Display for JsEventVariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self {
            JsEventVariant::Delegated => "DELEGATED",
            JsEventVariant::Revoked => "REVOKED",

            JsEventVariant::CgkaOperation => "CGKA_OPERATION",

            JsEventVariant::PrekeyRotated => "PREKEY_ROTATED",
            JsEventVariant::PrekeysExpanded => "PREKEYS_EXPANDED",
        }
        .fmt(f)
    }
}

impl From<Event<JsChangeId>> for JsEvent {
    fn from(inner: Event<JsChangeId>) -> Self {
        JsEvent(inner)
    }
}
