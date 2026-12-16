#![cfg(not(feature = "model-presence"))]

use shikumi::{AxisLayer, ProviderChain, compose_discovery};

#[test]
fn feature_off_emits_no_model_presence_key() {
    let platform = AxisLayer::new("platform").set("window.width", 1200);
    let dict = compose_discovery(&[&platform]);
    assert!(!dict.contains_key("model_presence"));
    let figment = ProviderChain::new().with_discovered(dict).build();
    let seen: figment::value::Dict = figment.extract().expect("extract");
    assert!(!seen.contains_key("model_presence"));
}
