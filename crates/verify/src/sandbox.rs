//! Docker sandbox: every verification gets a fresh target container, published
//! only on loopback with a random host port, removed when verification ends.

use std::collections::HashMap;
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

    /// Apply resource, capability and filesystem limits to every ephemeral
    /// verification container.
    pub fn with_hardening(mut self, hardening: SandboxConfig) -> Self {
        self.hardening = hardening;
        self
    }

    /// Start one disposable target and wait until it answers HTTP.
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
                // Empty host port lets Docker pick a free loopback port.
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
            host_config: Some(HostConfig {
                port_bindings: Some(bindings),
                auto_remove: Some(true),
                // Ephemeral, resource-capped and unprivileged: verification
                // probes are untrusted by definition.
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

        // A fresh clone has no local lab images yet: pull on demand instead of
        // panicking with a 404 from the daemon.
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

        if let Err(err) = self
            .docker
            .start_container(&id, None::<StartContainerOptions>)
            .await
        {
            let _ = self
                .docker
                .remove_container(
                    &id,
                    Some(RemoveContainerOptions {
                        force: true,
                        ..Default::default()
                    }),
                )
                .await;
            return Err(err.into());
        }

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
        if let Err(err) = wait_until_ready(&base_url, self.startup_timeout).await {
            // The target never became usable: remove it here, because no
            // SandboxedTarget exists yet to own the cleanup.
            let _ = self
                .docker
                .remove_container(
                    &id,
                    Some(RemoveContainerOptions {
                        force: true,
                        ..Default::default()
                    }),
                )
                .await;
            return Err(err);
        }

        Ok(SandboxedTarget {
            docker: self.docker.clone(),
            id,
            base_url,
            gateway,
            stopped: false,
        })
    }

    /// Pull `self.image`, draining the progress stream so the pull completes
    /// before the caller retries `create_container`.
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
    stopped: bool,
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

    /// Force-remove the container. Cleanup failures are logged, not fatal.
    pub async fn stop(mut self) -> Result<(), VerifyError> {
        self.stopped = true;
        if let Err(err) = self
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
            tracing::warn!(container = %self.id, %err, "failed to remove verification container");
        }
        Ok(())
    }
}

impl Drop for SandboxedTarget {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let docker = self.docker.clone();
            let id = self.id.clone();
            handle.spawn(async move {
                let _ = docker
                    .remove_container(
                        &id,
                        Some(RemoveContainerOptions {
                            force: true,
                            ..Default::default()
                        }),
                    )
                    .await;
            });
        }
    }
}

async fn wait_until_ready(base_url: &str, timeout: Duration) -> Result<(), VerifyError> {
    let client = reqwest::Client::new();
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
