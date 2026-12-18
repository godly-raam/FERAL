use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use harness_core::HarnessError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Workflow {
    Recon,
    Matrix,
    DeepChain,
    #[default]
    Full,
}

impl Workflow {
    pub fn parse(value: &str) -> Result<Self, HarnessError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "recon" => Ok(Workflow::Recon),
            "matrix" => Ok(Workflow::Matrix),
            "deep-chain" | "deep_chain" => Ok(Workflow::DeepChain),
            "full" => Ok(Workflow::Full),
            other => Err(HarnessError::Config(format!(
                "unknown workflow '{other}' (recon, matrix, deep-chain, full)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Workflow::Recon => "recon",
            Workflow::Matrix => "matrix",
            Workflow::DeepChain => "deep-chain",
            Workflow::Full => "full",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectEntry {
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    #[serde(default = "default_workflow")]
    pub default_workflow: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Registry {
    #[serde(default)]
    pub active: Option<String>,
    #[serde(default)]
    pub projects: BTreeMap<String, ProjectEntry>,
}

#[derive(Debug, Clone)]
pub struct Resolved {
    pub config: PathBuf,
    pub state: Option<PathBuf>,
    pub workflow: Workflow,
}

fn default_workflow() -> String {
    "full".to_string()
}

pub fn registry_path() -> PathBuf {
    if let Some(home) = std::env::var_os("FERAL_HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join("projects.toml");
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".config").join("feral").join("projects.toml")
}

pub fn load_registry() -> Result<Registry, HarnessError> {
    let path = registry_path();
    if !path.exists() {
        return Ok(Registry::default());
    }
    let raw = std::fs::read_to_string(&path)
        .map_err(|err| HarnessError::Config(format!("cannot read {}: {err}", path.display())))?;
    toml::from_str(&raw)
        .map_err(|err| HarnessError::Config(format!("invalid {}: {err}", path.display())))
}

pub fn save_registry(registry: &Registry) -> Result<(), HarnessError> {
    let path = registry_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let rendered = toml::to_string_pretty(registry)
        .map_err(|err| HarnessError::Config(format!("projects registry: {err}")))?;
    std::fs::write(&path, rendered)?;
    Ok(())
}

fn absolute(path: &Path) -> Result<PathBuf, HarnessError> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    Ok(std::env::current_dir()?.join(path))
}

pub fn add(
    name: &str,
    config: &Path,
    state: &Path,
    workflow: Option<&str>,
) -> Result<ProjectEntry, HarnessError> {
    if name.trim().is_empty() {
        return Err(HarnessError::Config("project name is empty".to_string()));
    }
    let workflow = match workflow {
        Some(value) => Workflow::parse(value)?.as_str().to_string(),
        None => default_workflow(),
    };
    let entry = ProjectEntry {
        config_path: absolute(config)?,
        state_dir: absolute(state)?,
        default_workflow: workflow,
    };
    let mut registry = load_registry()?;
    registry.projects.insert(name.to_string(), entry.clone());
    save_registry(&registry)?;
    Ok(entry)
}

pub fn set_active(name: &str) -> Result<(), HarnessError> {
    let mut registry = load_registry()?;
    if !registry.projects.contains_key(name) {
        return Err(HarnessError::Config(format!(
            "unknown project '{name}'; add it with `feral project add`"
        )));
    }
    registry.active = Some(name.to_string());
    save_registry(&registry)
}

pub fn list() -> Result<Registry, HarnessError> {
    load_registry()
}

pub fn resolve(
    explicit_config: Option<PathBuf>,
    explicit_state: Option<PathBuf>,
) -> Result<Resolved, HarnessError> {
    let registry = load_registry()?;
    let active = match &registry.active {
        Some(name) => {
            let entry = registry.projects.get(name).ok_or_else(|| {
                HarnessError::Config(format!(
                    "active project '{name}' is missing from {}",
                    registry_path().display()
                ))
            })?;
            Some(entry)
        }
        None => None,
    };
    let config = match explicit_config.or_else(|| active.map(|entry| entry.config_path.clone())) {
        Some(path) => path,
        None => {
            return Err(HarnessError::Config(
                "no config selected: pass --config <path> or run `feral use <project>`".to_string(),
            ))
        }
    };
    let state = explicit_state.or_else(|| active.map(|entry| entry.state_dir.clone()));
    let workflow = match active {
        Some(entry) => Workflow::parse(&entry.default_workflow)?,
        None => Workflow::Full,
    };
    Ok(Resolved {
        config,
        state,
        workflow,
    })
}

pub fn resolve_state(explicit_state: Option<PathBuf>) -> Result<PathBuf, HarnessError> {
    if let Some(state) = explicit_state {
        return Ok(state);
    }
    let registry = load_registry()?;
    let name = registry.active.ok_or_else(|| {
        HarnessError::Config(
            "no state selected: pass --state <path> or run `feral use <project>`".to_string(),
        )
    })?;
    let entry = registry.projects.get(&name).ok_or_else(|| {
        HarnessError::Config(format!(
            "active project '{name}' is missing from {}",
            registry_path().display()
        ))
    })?;
    Ok(entry.state_dir.clone())
}

pub fn apply_state(config: &mut harness_core::config::EngagementConfig, state: Option<&Path>) {
    if let Some(state) = state {
        config.ledger.path = state.join("ledger.sqlite");
    }
}
