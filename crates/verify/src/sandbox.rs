use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bollard::config::ContainerCreateBody;
use bollard::models::{HostConfig, PortBinding};
use bollard::query_parameters::{
    CreateContainerOptions, CreateImageOptions, RemoveContainerOptions, StartContainerOptions,
};
use bollard::Docker;
use futures_util::StreamExt;
use harness_core::config::SandboxConfig;

use crate::engine::TargetContext;
use crate::error::VerifyError;

static CONTAINER_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Default)]
pub struct SandboxGuard {
    container_id: Option<String>,
    dir: Option<PathBuf>,
}

impl SandboxGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn container(id: impl Into<String>) -> Self {
        Self {
            container_id: Some(id.into()),
            dir: None,
        }
    }

    pub fn dir(path: impl Into<PathBuf>) -> Self {
        Self {
            container_id: None,
            dir: Some(path.into()),
        }
    }

    pub fn container_id(&self) -> Option<&str> {
        self.container_id.as_deref()
    }

    pub fn dir_path(&self) -> Option<&std::path::Path> {
        self.dir.as_deref()
    }

    pub fn disarm_container(&mut self) {
        self.container_id = None;
    }

    pub fn disarm_dir(&mut self) {
        self.dir = None;
    }
}

impl Drop for SandboxGuard {
    fn drop(&mut self) {
        if let Some(id) = self.container_id.take() {
            let _ = Command::new("docker")
                .arg("rm")
                .arg("-f")
                .arg(&id)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        if let Some(dir) = self.dir.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

pub struct Sandbox {
    docker: Docker,
    image: String,
    port: u16,
    startup_timeout: Duration,
    hardening: SandboxConfig,
}

impl Sandbox {
    pub async fn connect(
        image: impl Into<String>,
        port: u16,
        startup_timeout: Duration,
    ) -> Result<Self, VerifyError> {
        let docker = Docker::connect_with_defaults()?;
        Ok(Self {
            docker,
            image: image.into(),
            port: port.max(1),
            startup_timeout,
            hardening: SandboxConfig::default(),
        })
    }

    pub fn with_hardening(mut self, hardening: SandboxConfig) -> Self {
        self.hardening = hardening;
        self
    }

    pub async fn spawn(&self) -> Result<SandboxedTarget, VerifyError> {
        let name = format!(
            "harness-verify-{}-{}",
            std::process::id(),
            CONTAINER_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let container_port = format!("{}/tcp", self.port);

        let mut bindings = HashMap::new();
        bindings.insert(
            container_port.clone(),
            Some(vec![PortBinding {
                host_ip: Some("127.0.0.1".to_string()),
                host_port: Some(String::new()),
            }]),
        );

        let mut tmpfs = HashMap::new();
        if self.hardening.readonly_rootfs && self.hardening.tmpfs_mb > 0 {
            tmpfs.insert(
                "/tmp".to_string(),
                format!("rw,noexec,nosuid,size={}m", self.hardening.tmpfs_mb),
            );
        }

        let config = ContainerCreateBody {
            image: Some(self.image.clone()),
            env: (!self.hardening.env.is_empty()).then(|| self.hardening.env.clone()),
            host_config: Some(HostConfig {
                port_bindings: Some(bindings),
                auto_remove: Some(true),
                memory: Some((self.hardening.memory_mb as i64).saturating_mul(1024 * 1024)),
                pids_limit: Some(self.hardening.pids_limit),
                cap_drop: self.hardening.cap_drop_all.then(|| vec!["ALL".to_string()]),
                security_opt: self
                    .hardening
                    .no_new_privileges
                    .then(|| vec!["no-new-privileges:true".to_string()]),
                readonly_rootfs: self.hardening.readonly_rootfs.then_some(true),
                tmpfs: (!tmpfs.is_empty()).then_some(tmpfs),
                network_mode: self.hardening.network.clone(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let options = CreateContainerOptions {
            name: Some(name),
            platform: String::new(),
        };

        let mut created = self
            .docker
            .create_container(Some(options.clone()), config.clone())
            .await;
        if let Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) = &created
        {
            tracing::info!(image = %self.image, "image not present locally, pulling");
            self.pull_image().await?;
            created = self.docker.create_container(Some(options), config).await;
        }
        let created = created?;
        let id = created.id;
        if id.is_empty() {
            return Err(VerifyError::Response(
                "docker create returned no container id".to_string(),
            ));
        }
        let guard = SandboxGuard::container(id.clone());

        self.docker
            .start_container(&id, None::<StartContainerOptions>)
            .await?;

        let inspect = self.docker.inspect_container(&id, None).await?;
        let gateway = inspect
            .network_settings
            .as_ref()
            .and_then(|settings| settings.networks.as_ref())
            .and_then(|networks| {
                networks
                    .values()
                    .find_map(|network| network.gateway.clone())
            });
        let host_port = inspect
            .network_settings
            .and_then(|settings| settings.ports)
            .and_then(|ports| ports.get(&container_port).cloned())
            .flatten()
            .and_then(|bindings| bindings.into_iter().find_map(|binding| binding.host_port))
            .ok_or_else(|| {
                VerifyError::Response(format!(
                    "container {id} has no published host port for {container_port}"
                ))
            })?;

        let base_url = format!("http://127.0.0.1:{host_port}");
        wait_until_ready(&base_url, self.startup_timeout).await?;

        Ok(SandboxedTarget {
            docker: self.docker.clone(),
            id,
            base_url,
            gateway,
            guard,
        })
    }

    async fn pull_image(&self) -> Result<(), VerifyError> {
        let options = CreateImageOptions {
            from_image: Some(self.image.clone()),
            ..Default::default()
        };
        let mut stream = self.docker.create_image(Some(options), None, None);
        while let Some(progress) = stream.next().await {
            let info = progress?;
            if let Some(detail) = info.error_detail {
                return Err(VerifyError::Response(format!(
                    "docker pull {} failed: {}",
                    self.image,
                    detail.message.unwrap_or_default()
                )));
            }
        }
        Ok(())
    }
}

pub struct SandboxedTarget {
    docker: Docker,
    id: String,
    base_url: String,
    gateway: Option<String>,
    guard: SandboxGuard,
}

impl SandboxedTarget {
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn gateway(&self) -> Option<&str> {
        self.gateway.as_deref()
    }

    pub fn context(&self) -> TargetContext {
        TargetContext::new(self.base_url.clone(), self.gateway.clone())
    }

    pub fn container_id(&self) -> &str {
        &self.id
    }

    pub async fn stop(mut self) -> Result<(), VerifyError> {
        match self
            .docker
            .remove_container(
                &self.id,
                Some(RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await
        {
            Ok(()) => self.guard.disarm_container(),
            Err(err) => {
                tracing::warn!(container = %self.id, %err, "failed to remove verification container");
            }
        }
        Ok(())
    }
}

async fn wait_until_ready(base_url: &str, timeout: Duration) -> Result<(), VerifyError> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let deadline = Instant::now() + timeout;

    loop {
        let probe = client
            .get(format!("{base_url}/"))
            .timeout(Duration::from_secs(5))
            .send()
            .await;
        if let Ok(response) = probe {
            if response.status().is_success() {
                return Ok(());
            }
        }

        if Instant::now() >= deadline {
            return Err(VerifyError::NotReady(
                timeout.as_secs(),
                base_url.to_string(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_guard_removes_temp_dir_when_dropped_during_unwind() {
        let root = std::env::temp_dir().join(format!("feral-guard-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("nested")).expect("temp dir");
        std::fs::write(root.join("nested/file.txt"), b"proof").expect("file");
        let tracked = root.clone();
        let outcome = std::panic::catch_unwind(move || {
            let _guard = SandboxGuard::dir(tracked);
            panic!("simulated verify panic");
        });
        assert!(outcome.is_err());
        assert!(!root.exists(), "guard must remove the temp dir on unwind");
    }
}
