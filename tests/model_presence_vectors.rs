#![cfg(feature = "model-presence")]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value as Json;
use shikumi::model_presence::{
    FeatureGate, FileState, ModelPresence, ModelPresenceLayer, PresenceConfig, PresenceProbe, gate,
    observe,
};
use shikumi::{DiscoveryLayer, LayerAttribution, compose_with_provenance};

const PRESENCE: &str = include_str!("../contract/model-socket/vectors/presence.json");
const GATE: &str = include_str!("../contract/model-socket/vectors/gate.json");
const CONTRACT: &str = include_str!("../contract/model-socket/CONTRACT.b3");
const SCHEMA: &str = include_str!("../contract/model-socket/model-socket.schema.yaml");

struct VectorProbe {
    env: BTreeMap<String, String>,
    files: BTreeMap<PathBuf, Json>,
    reads: RefCell<Vec<PathBuf>>,
}

impl VectorProbe {
    fn from_case(case: &Json) -> Self {
        let env = case["env"]
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                    .collect()
            })
            .unwrap_or_default();
        let files = case["files"]
            .as_object()
            .map(|m| m.iter().map(|(k, v)| (PathBuf::from(k), v.clone())).collect())
            .unwrap_or_default();
        Self {
            env,
            files,
            reads: RefCell::new(Vec::new()),
        }
    }
}

impl PresenceProbe for VectorProbe {
    fn env_present(&self, name: &str) -> bool {
        self.env.get(name).is_some_and(|v| !v.is_empty())
    }

    fn env_equals(&self, name: &str, expected: &str) -> bool {
        self.env.get(name).is_some_and(|v| v == expected)
    }

    fn file_state(&self, path: &Path) -> FileState {
        match self.files.get(path) {
            None => FileState::Absent,
            Some(Json::String(s)) if s == "unreadable" => FileState::Unreadable,
            Some(_) => FileState::Readable,
        }
    }

    fn read_routes(&self, path: &Path) -> Option<Vec<u8>> {
        self.reads.borrow_mut().push(path.to_path_buf());
        match self.files.get(path) {
            None | Some(Json::String(_)) => None,
            Some(v) => serde_json::to_vec(v).ok(),
        }
    }
}

fn cases(doc: &str) -> Vec<Json> {
    let v: Json = serde_json::from_str(doc).expect("vector file parses");
    v["cases"].as_array().expect("cases array").clone()
}

fn contract_entry(name: &str) -> String {
    CONTRACT
        .lines()
        .find_map(|l| {
            let (hash, file) = l.split_once("  ")?;
            (file == name).then(|| hash.to_owned())
        })
        .expect("CONTRACT.b3 names the file")
}

#[test]
fn vendored_vectors_match_the_contract_hashes() {
    assert_eq!(
        blake3::hash(PRESENCE.as_bytes()).to_hex().to_string(),
        contract_entry("vectors/presence.json")
    );
    assert_eq!(
        blake3::hash(GATE.as_bytes()).to_hex().to_string(),
        contract_entry("vectors/gate.json")
    );
    assert_eq!(
        blake3::hash(SCHEMA.as_bytes()).to_hex().to_string(),
        contract_entry("model-socket.schema.yaml")
    );
}

#[test]
fn every_presence_vector_passes() {
    let all = cases(PRESENCE);
    assert_eq!(all.len(), 14);
    let mut passed = 0;
    for case in &all {
        let id = case["id"].as_str().expect("id");
        let config: PresenceConfig =
            serde_json::from_value(case["config"].clone()).unwrap_or_else(|e| panic!("{id}: {e}"));
        let probe = VectorProbe::from_case(case);
        let got = serde_json::to_value(observe(&config, &probe)).expect("serialize");
        assert_eq!(got, case["expect"], "{id}");
        if let Some(key_file) = case["config"]["claude"]["keyFile"].as_str() {
            assert!(
                !probe.reads.borrow().iter().any(|p| p == Path::new(key_file)),
                "{id}: key file bytes were read"
            );
        }
        passed += 1;
    }
    assert_eq!(passed, all.len());
}

#[test]
fn every_gate_vector_passes() {
    let all = cases(GATE);
    assert_eq!(all.len(), 14);
    for case in &all {
        let id = case["id"].as_str().expect("id");
        let presence: ModelPresence = serde_json::from_value(case["presence"].clone())
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        let feature: FeatureGate =
            serde_json::from_value(case["feature"].clone()).unwrap_or_else(|e| panic!("{id}: {e}"));
        let got = serde_json::to_value(gate(&feature, &presence)).expect("serialize");
        assert_eq!(got, case["expect"], "{id}");
    }
}

#[test]
fn active_probes_change_no_state() {
    for case in cases(PRESENCE) {
        let mut raw = case["config"].clone();
        if raw["enabled"] == Json::Bool(false) {
            continue;
        }
        raw["probes"] = serde_json::json!({"passive": true, "active": true});
        let config: PresenceConfig = serde_json::from_value(raw).expect("config");
        let probe = VectorProbe::from_case(&case);
        let mut got = serde_json::to_value(observe(&config, &probe)).expect("serialize");
        assert_eq!(got["probes"]["active"], Json::Bool(true));
        got["probes"]["active"] = Json::Bool(false);
        assert_eq!(got, case["expect"], "{}", case["id"]);
    }
}

#[test]
fn layer_emits_one_key_in_the_discovered_tier() {
    let case = cases(PRESENCE)
        .into_iter()
        .find(|c| c["id"] == "presence-socket-env-declares")
        .expect("case");
    let config: PresenceConfig = serde_json::from_value(case["config"].clone()).expect("config");
    let probe = VectorProbe::from_case(&case);
    let layer = ModelPresenceLayer::with_probe(config, &probe);
    assert_eq!(layer.name(), "model-presence");
    let dict = layer.discover();
    assert_eq!(dict.keys().collect::<Vec<_>>(), ["model_presence"]);
    let composed = compose_with_provenance(&[&layer]);
    let attribution: &LayerAttribution = &composed.attribution;
    assert!(attribution.iter().all(|(_, l)| l == "model-presence"));
    assert!(!attribution.is_empty());
    let back: Json = composed.dict["model_presence"]
        .deserialize()
        .expect("dict value deserializes");
    assert_eq!(back, case["expect"]);
}
