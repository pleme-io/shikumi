#![cfg(feature = "model-presence")]

use shikumi::DiscoveryLayer;
use shikumi::model_presence::{HostPresenceProbe, ModelHost, ModelPresenceLayer, PresenceConfig, observe};

const CANARY: &str = "planted-canary-not-a-key";

#[test]
fn planted_api_key_never_reaches_any_output() {
    unsafe { std::env::set_var("ANTHROPIC_API_KEY", CANARY) };
    let configs = [
        serde_json::json!({}),
        serde_json::json!({"claude": {"keyFile": "/nonexistent/anthropic/api-key"}}),
        serde_json::json!({"claude": {"keyFile": "/nonexistent/k", "keyRef": "anthropic/api-key"}, "probes": {"passive": true, "active": true}}),
        serde_json::json!({"enabled": false}),
    ];
    for raw in configs {
        let config: PresenceConfig = serde_json::from_value(raw).expect("config");
        let presence = observe(&config, &HostPresenceProbe);
        let layer = ModelPresenceLayer::new(config.clone());
        let dict = layer.discover();
        let outputs = [
            serde_json::to_string(&presence).expect("json"),
            format!("{presence:?}"),
            format!("{config:?}"),
            format!("{dict:?}"),
            serde_json::to_string(&dict).expect("json"),
        ];
        for out in outputs {
            assert!(!out.contains(CANARY), "canary leaked: {out}");
        }
        if presence.enabled {
            assert!(presence.hosts.iter().any(|h| h.host == ModelHost::Claude));
        }
    }
}
