mod zz_generated;

use std::collections::BTreeSet;
use std::path::Path;

use figment::value::{Dict, Value};
pub use kanchi::axes::FileState;

use crate::discovered::DiscoveryLayer;

pub use zz_generated::*;

pub const CONFIG_KEY: &str = "model_presence";

const DEFAULT_CLAUDE_MODEL: &str = "claude-opus-5-5";
const SESSION_ENV: &str = "CLAUDECODE";

#[derive(Debug, thiserror::Error)]
#[error("model presence could not be rendered into the discovered tier: {0}")]
pub struct ModelPresenceError(#[from] figment::Error);

pub trait PresenceProbe {
    fn env_present(&self, name: &str) -> bool;
    fn env_equals(&self, name: &str, expected: &str) -> bool;
    fn file_state(&self, path: &Path) -> FileState;
    fn read_routes(&self, path: &Path) -> Option<Vec<u8>>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct HostPresenceProbe;

impl PresenceProbe for HostPresenceProbe {
    fn env_present(&self, name: &str) -> bool {
        kanchi::probe::env_present(name)
    }

    fn env_equals(&self, name: &str, expected: &str) -> bool {
        kanchi::probe::env_equals(name, expected)
    }

    fn file_state(&self, path: &Path) -> FileState {
        kanchi::probe::file_state(path)
    }

    fn read_routes(&self, path: &Path) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }
}

#[must_use]
pub fn observe(config: &PresenceConfig, probe: &dyn PresenceProbe) -> ModelPresence {
    let probes = config.probes.clone().unwrap_or(ProbeSettings {
        passive: true,
        active: false,
    });
    let features = config.features.clone();
    if !config.enabled.unwrap_or(true) {
        return ModelPresence {
            enabled: false,
            probes,
            hosts: Vec::new(),
            features,
        };
    }
    let socket = config.socket.clone().unwrap_or(SocketProbeConfig {
        enabled: None,
        endpoint_env: None,
        routes_file: None,
    });
    let claude = config.claude.clone().unwrap_or(ClaudeProbeConfig {
        enabled: None,
        key_file: None,
        key_ref: None,
        via: None,
        models: None,
    });
    let session = config
        .claude_code_session
        .clone()
        .unwrap_or(SessionProbeConfig { enabled: None });
    let mut hosts = Vec::new();
    if socket.enabled.unwrap_or(true) {
        hosts.push(if probes.passive {
            observe_socket(&socket, probe)
        } else {
            host(ModelHost::Socket, PresenceState::Off)
        });
    }
    if claude.enabled.unwrap_or(true) {
        let mut found = if probes.passive {
            observe_claude(&claude, probe)
        } else {
            host(ModelHost::Claude, PresenceState::Off)
        };
        found.via = Some(claude_via(&claude));
        hosts.push(found);
    }
    if session.enabled.unwrap_or(true) {
        hosts.push(if probes.passive {
            observe_session(probe)
        } else {
            host(ModelHost::ClaudeCodeSession, PresenceState::Off)
        });
    }
    ModelPresence {
        enabled: true,
        probes,
        hosts,
        features,
    }
}

fn host(name: ModelHost, state: PresenceState) -> HostPresence {
    HostPresence {
        host: name,
        state,
        via: None,
        grades: None,
        models: None,
        source: None,
        budget: None,
        reason: None,
    }
}

fn source(kind: PresenceSourceKind, reference: &str) -> Option<PresenceSource> {
    Some(PresenceSource {
        kind,
        r#ref: reference.to_owned(),
    })
}

fn blind(name: ModelHost, path: &str, reason: &str) -> HostPresence {
    HostPresence {
        source: source(PresenceSourceKind::File, path),
        reason: Some(reason.to_owned()),
        ..host(name, PresenceState::Blind)
    }
}

fn observe_socket(cfg: &SocketProbeConfig, probe: &dyn PresenceProbe) -> HostPresence {
    if let Some(path) = cfg.routes_file.as_deref() {
        match probe.file_state(Path::new(path)) {
            FileState::Absent => {}
            FileState::Unreadable => {
                return blind(ModelHost::Socket, path, "routes file unreadable");
            }
            FileState::Readable => {
                let Some(bytes) = probe.read_routes(Path::new(path)) else {
                    return blind(ModelHost::Socket, path, "routes file unreadable");
                };
                let Ok(routes) = serde_json::from_slice::<RoutesFile>(&bytes) else {
                    return blind(ModelHost::Socket, path, "routes file invalid");
                };
                return HostPresence {
                    grades: Some(route_grades(&routes)),
                    source: source(PresenceSourceKind::File, path),
                    ..host(ModelHost::Socket, PresenceState::Declared)
                };
            }
        }
    }
    match cfg.endpoint_env.as_deref() {
        Some(name) if probe.env_present(name) => HostPresence {
            grades: Some(Vec::new()),
            source: source(PresenceSourceKind::Env, name),
            ..host(ModelHost::Socket, PresenceState::Declared)
        },
        _ => host(ModelHost::Socket, PresenceState::Absent),
    }
}

fn route_grades(routes: &RoutesFile) -> Vec<String> {
    match &routes.routes {
        RoutesFileRoutes::List(rows) => rows
            .iter()
            .flat_map(|row| row.grades.iter().flatten().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        RoutesFileRoutes::Map(_) => Vec::new(),
    }
}

fn claude_via(cfg: &ClaudeProbeConfig) -> HostPresenceVia {
    match cfg.via {
        Some(ClaudeProbeConfigVia::Direct) => HostPresenceVia::Direct,
        Some(ClaudeProbeConfigVia::Socket) | None => HostPresenceVia::Socket,
    }
}

fn observe_claude(cfg: &ClaudeProbeConfig, probe: &dyn PresenceProbe) -> HostPresence {
    let Some(key_file) = cfg.key_file.as_deref() else {
        return host(ModelHost::Claude, PresenceState::Absent);
    };
    match probe.file_state(Path::new(key_file)) {
        FileState::Absent => host(ModelHost::Claude, PresenceState::Absent),
        FileState::Unreadable => blind(ModelHost::Claude, key_file, "key file unreadable"),
        FileState::Readable => HostPresence {
            models: Some(
                cfg.models
                    .clone()
                    .unwrap_or_else(|| vec![DEFAULT_CLAUDE_MODEL.to_owned()]),
            ),
            source: match cfg.key_ref.as_deref() {
                Some(reference) => source(PresenceSourceKind::Sops, reference),
                None => source(PresenceSourceKind::File, key_file),
            },
            ..host(ModelHost::Claude, PresenceState::Declared)
        },
    }
}

fn observe_session(probe: &dyn PresenceProbe) -> HostPresence {
    if probe.env_equals(SESSION_ENV, "1") {
        HostPresence {
            source: source(PresenceSourceKind::Env, SESSION_ENV),
            ..host(ModelHost::ClaudeCodeSession, PresenceState::Declared)
        }
    } else {
        host(ModelHost::ClaudeCodeSession, PresenceState::Absent)
    }
}

enum Requirement<'a> {
    AnyHost,
    Named(&'a str),
}

impl Requirement<'_> {
    fn admits(&self, host: &HostPresence) -> bool {
        match self {
            Self::AnyHost => host.host != ModelHost::ClaudeCodeSession,
            Self::Named(name) => {
                host.host.as_str() == *name
                    || host.grades.iter().flatten().any(|g| g == name)
                    || host.models.iter().flatten().any(|m| m == name)
            }
        }
    }
}

fn meets(state: PresenceState, trust: FeatureGateTrust) -> bool {
    match trust {
        FeatureGateTrust::Reachable => state == PresenceState::Reachable,
        FeatureGateTrust::Declared => {
            matches!(state, PresenceState::Declared | PresenceState::Reachable)
        }
    }
}

#[must_use]
pub fn gate(feature: &FeatureGate, presence: &ModelPresence) -> GateValue {
    if !presence.enabled {
        return feature.when_off.unwrap_or(GateValue::Closed);
    }
    let live = |h: &HostPresence| matches!(h.state, PresenceState::Declared | PresenceState::Reachable);
    let closing = feature
        .close_when
        .iter()
        .flatten()
        .any(|name| presence.hosts.iter().any(|h| h.host == *name && live(h)));
    if closing {
        return GateValue::Closed;
    }
    let requirements: Vec<Requirement<'_>> = match &feature.needs {
        FeatureGateNeeds::Word(FeatureGateNeedsWord::None) => return GateValue::Open,
        FeatureGateNeeds::Word(FeatureGateNeedsWord::Any) => vec![Requirement::AnyHost],
        FeatureGateNeeds::List(names) => names.iter().map(|n| Requirement::Named(n)).collect(),
    };
    let trust = feature.trust.unwrap_or(FeatureGateTrust::Reachable);
    let satisfied = |r: &Requirement<'_>| {
        presence
            .hosts
            .iter()
            .any(|h| r.admits(h) && meets(h.state, trust))
    };
    let open = match feature.r#match.unwrap_or(FeatureGateMatch::All) {
        FeatureGateMatch::All => requirements.iter().all(satisfied),
        FeatureGateMatch::Any => requirements.iter().any(satisfied),
    };
    if open {
        return GateValue::Open;
    }
    let blind_could_satisfy = requirements.iter().filter(|r| !satisfied(r)).any(|r| {
        presence
            .hosts
            .iter()
            .any(|h| h.state == PresenceState::Blind && r.admits(h))
    });
    if blind_could_satisfy {
        feature.when_blind.unwrap_or(GateValue::Closed)
    } else {
        GateValue::Closed
    }
}

pub struct ModelPresenceLayer<'a> {
    config: PresenceConfig,
    probe: &'a dyn PresenceProbe,
}

impl ModelPresenceLayer<'static> {
    #[must_use]
    pub fn new(config: PresenceConfig) -> Self {
        Self {
            config,
            probe: &HostPresenceProbe,
        }
    }
}

impl<'a> ModelPresenceLayer<'a> {
    #[must_use]
    pub fn with_probe(config: PresenceConfig, probe: &'a dyn PresenceProbe) -> Self {
        Self { config, probe }
    }

    #[must_use]
    pub fn presence(&self) -> ModelPresence {
        observe(&self.config, self.probe)
    }

    pub fn try_discover(&self) -> Result<Dict, ModelPresenceError> {
        let value = Value::serialize(self.presence())?;
        let mut dict = Dict::new();
        dict.insert(CONFIG_KEY.to_owned(), value);
        Ok(dict)
    }
}

impl DiscoveryLayer for ModelPresenceLayer<'_> {
    fn name(&self) -> &'static str {
        "model-presence"
    }

    fn discover(&self) -> Dict {
        self.try_discover().unwrap_or_default()
    }
}
