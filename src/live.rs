use std::path::Path;
use std::sync::Arc;

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::info;

pub use pleme_hotswap::live::*;

use crate::ShikumiError;
use crate::store::ConfigStore;
use crate::watcher::ConfigWatcher;

#[derive(Debug, Clone, PartialEq)]
pub struct Config<T>(pub T);

impl<T: Serialize + Send + Sync + 'static> Snapshot for Config<T> {
    fn fields(&self) -> Fields {
        let mut out = Fields::new();
        flatten_into(
            "",
            &serde_json::to_value(&self.0).unwrap_or(Value::Null),
            &mut out,
        );
        out
    }
}

#[must_use]
pub fn flatten(value: &Value) -> Fields {
    let mut out = Fields::new();
    flatten_into("", value, &mut out);
    out
}

fn join(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_owned()
    } else {
        format!("{prefix}.{key}")
    }
}

fn flatten_into(prefix: &str, value: &Value, out: &mut Fields) {
    match value {
        Value::Object(m) if !m.is_empty() => {
            for (k, v) in m {
                flatten_into(&join(prefix, k), v, out);
            }
        }
        Value::Array(a) if !a.is_empty() => {
            for (i, v) in a.iter().enumerate() {
                flatten_into(&join(prefix, &i.to_string()), v, out);
            }
        }
        Value::String(s) => {
            out.insert(prefix.to_owned(), s.clone());
        }
        other => {
            out.insert(prefix.to_owned(), other.to_string());
        }
    }
}

#[must_use]
pub fn enabled_from_env(env_prefix: &str) -> bool {
    std::env::var(format!("{env_prefix}LIVE")).map_or(true, |v| {
        !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "off" | "0" | "false" | "no"
        )
    })
}

pub struct LiveStore<T: Serialize + Send + Sync + 'static> {
    pub store: ConfigStore<T>,
    pub machine: Arc<Machine<Config<T>>>,
}

impl<T> LiveStore<T>
where
    T: for<'de> Deserialize<'de> + Serialize + Clone + Send + Sync + 'static,
{
    pub fn load(
        path: &Path,
        env_prefix: &str,
        builder: Builder<Config<T>>,
    ) -> Result<Self, ShikumiError> {
        let store = ConfigStore::<T>::load(path, env_prefix)?;
        let initial = T::clone(&store.get());
        let machine = Arc::new(
            builder
                .enabled(enabled_from_env(env_prefix))
                .build(Config(initial), "initial")
                .map_err(|e| ShikumiError::Parse(format!("live: {e}")))?,
        );
        Ok(Self { store, machine })
    }

    pub fn load_and_watch(
        path: &Path,
        env_prefix: &str,
        builder: Builder<Config<T>>,
    ) -> Result<Self, ShikumiError> {
        let mut live = Self::load(path, env_prefix, builder)?;
        let machine = live.machine.clone();
        let shared: Arc<ArcSwap<T>> = live.store.shared();
        let path_owned = path.to_owned();
        let prefix = env_prefix.to_owned();
        let watcher = ConfigWatcher::watch(path, move |event| {
            if !crate::watcher::should_reload_on_event(&event) {
                return;
            }
            match ConfigStore::<T>::load(&path_owned, &prefix) {
                Ok(fresh) => {
                    let value = T::clone(&fresh.get());
                    let outcome = machine.submit(Config(value.clone()), "file");
                    if let Outcome::Committed(plan) = &outcome {
                        shared.store(Arc::new(value));
                        info!("live config generation {} committed", plan.generation);
                    } else if let Outcome::Refused {
                        stage,
                        subscriber,
                        reason,
                        ..
                    } = &outcome
                    {
                        tracing::warn!(
                            "live config refused at {}{}: {reason}",
                            stage.as_str(),
                            subscriber
                                .as_deref()
                                .map(|s| format!(" by {s}"))
                                .unwrap_or_default()
                        );
                    }
                }
                Err(err) => tracing::warn!("live config reload failed: {err}"),
            }
        })?;
        live.store.attach_watcher(watcher);
        Ok(live)
    }

    pub fn submit(&self, value: T, cause: &str) -> Outcome {
        let outcome = self.machine.submit(Config(value.clone()), cause);
        if matches!(outcome, Outcome::Committed(_)) {
            self.store.shared().store(Arc::new(value));
        }
        outcome
    }

    #[must_use]
    pub fn current(&self) -> Arc<Generation<Config<T>>> {
        self.machine.current()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn flatten_names_every_leaf_by_dotted_path() {
        let f =
            flatten(&json!({"net": {"port": 80, "hosts": ["a", "b"]}, "name": "x", "on": true}));
        let got: Vec<(String, String)> = f.into_iter().collect();
        assert_eq!(
            got,
            vec![
                ("name".to_owned(), "x".to_owned()),
                ("net.hosts.0".to_owned(), "a".to_owned()),
                ("net.hosts.1".to_owned(), "b".to_owned()),
                ("net.port".to_owned(), "80".to_owned()),
                ("on".to_owned(), "true".to_owned()),
            ]
        );
    }

    #[test]
    fn live_is_on_unless_the_program_turns_it_off() {
        assert!(enabled_from_env("SHIKUMI_LIVE_TEST_UNSET_"));
    }

    #[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
    struct App {
        port: u16,
        theme: String,
    }

    #[test]
    fn a_store_with_no_reducers_reads_as_it_did_before() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("app.yaml");
        std::fs::write(&p, "port: 80\ntheme: dark\n").unwrap();
        let plain = ConfigStore::<App>::load(&p, "SHIKUMI_LIVE_T1_").unwrap();
        let live =
            LiveStore::<App>::load(&p, "SHIKUMI_LIVE_T1_", Builder::new(Schema::new())).unwrap();
        assert_eq!(*plain.get(), *live.store.get());
        assert_eq!(plain.generation(), live.store.generation());
        let out = live.submit(
            App {
                port: 81,
                theme: "dark".into(),
            },
            "test",
        );
        assert_eq!(out.kind(), "committed");
        assert_eq!(live.store.get().port, 81);
        assert_eq!(live.current().snapshot.0.port, 81);
    }

    #[test]
    fn a_reducer_sees_the_new_generation_and_a_refusal_keeps_the_old() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("app.yaml");
        std::fs::write(&p, "port: 80\ntheme: dark\n").unwrap();
        let b = Builder::new(
            Schema::new().rule(FieldRule::new("port", ReloadClass::Rebind).component("listener")),
        )
        .reducer(
            Reducer::new("view", |i: &Input<'_, Config<App>>| {
                if i.snapshot.0.theme == "bad" {
                    return Err("unknown theme".into());
                }
                let s: State = Arc::new(i.snapshot.0.theme.clone());
                Ok((s, vec![]))
            })
            .reads(&["theme"]),
        );
        let live = LiveStore::<App>::load(&p, "SHIKUMI_LIVE_T2_", b).unwrap();
        assert_eq!(
            live.submit(
                App {
                    port: 80,
                    theme: "bad".into()
                },
                "t"
            )
            .kind(),
            "refused"
        );
        assert_eq!(live.store.get().theme, "dark");
        let out = live.submit(
            App {
                port: 81,
                theme: "light".into(),
            },
            "t",
        );
        let plan = out.plan().unwrap();
        assert_eq!(plan.ran, vec!["view".to_owned()]);
        assert_eq!(plan.class, ReloadClass::Rebind);
        assert_eq!(
            live.current()
                .state_as::<String>("view")
                .map(String::as_str),
            Some("light")
        );
    }

    #[test]
    fn a_file_edit_becomes_a_generation_with_no_restart() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("app.yaml");
        std::fs::write(&p, "port: 80\ntheme: dark\n").unwrap();
        let b = Builder::new(Schema::new()).reducer(
            Reducer::new("view", |i: &Input<'_, Config<App>>| {
                let s: State = Arc::new(i.snapshot.0.theme.clone());
                Ok((s, vec![]))
            })
            .reads(&["theme"]),
        );
        let live = LiveStore::<App>::load_and_watch(&p, "SHIKUMI_LIVE_T3_", b).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        std::fs::write(&p, "port: 80\ntheme: light\n").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while live.machine.generation() == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(live.machine.generation(), 1);
        assert_eq!(
            live.current()
                .state_as::<String>("view")
                .map(String::as_str),
            Some("light")
        );
        assert_eq!(live.store.get().theme, "light");
    }
}
