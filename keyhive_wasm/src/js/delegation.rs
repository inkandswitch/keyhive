use super::{identifier::JsIdentifier, power::JsPower};
use dupe::Dupe;
use keyhive_crypto::verifying_key::VerifyingKey;
use keyline::delegation::Delegation;
use wasm_bindgen::prelude::*;

/// A Keyline delegation: `issuer` asserts that `delegate` may exercise `can`
/// over `subject`, attenuated to the issuer's own power over it.
#[wasm_bindgen(js_name = Delegation)]
#[derive(Debug, Clone)]
pub struct JsDelegation {
    pub(crate) issuer: VerifyingKey,
    pub(crate) delegation: Delegation,
}

#[wasm_bindgen(js_class = Delegation)]
impl JsDelegation {
    #[wasm_bindgen(getter)]
    pub fn issuer(&self) -> JsIdentifier {
        JsIdentifier(self.issuer.dupe())
    }

    /// Who receives the power: the delegation's audience.
    #[wasm_bindgen(getter)]
    pub fn delegate(&self) -> JsIdentifier {
        JsIdentifier(self.delegation.audience.dupe())
    }

    #[wasm_bindgen(getter)]
    pub fn subject(&self) -> JsIdentifier {
        JsIdentifier(self.delegation.subject.dupe())
    }

    #[wasm_bindgen(getter)]
    pub fn can(&self) -> JsPower {
        JsPower(self.delegation.power)
    }

    /// Whether this re-issues a delegation identical to a revoked one.
    #[wasm_bindgen(getter, js_name = isReissue)]
    pub fn is_reissue(&self) -> bool {
        self.delegation.citation.is_some()
    }
}
