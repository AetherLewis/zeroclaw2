//! Example: Secure Docker Runtime Implementation
//!
//! This demonstrates a hardened Docker runtime that enforces comprehensive
//! security controls including read-only rootfs, capability dropping,
//! non-root execution, and network isolation.

use super::traits::RuntimeAdapter;
use crate::config::DockerRuntimeConfig;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Hardened Docker runtime with comprehensive security controls
#[derive(Debug, Clone)]
pub struct SecureDockerRuntime {
    config: DockerRuntimeConfig,
}

impl SecureDockerRuntime {
    pub fn new(config: DockerRuntimeConfig) -> Self {
        Self { config }
    }

    fn workspace_mount_path(&self, workspace_dir: &Path) -> Result<PathBuf> {
        let resolved = workspace_dir
            .canonicalize()
            .unwrap_or_else(|_| workspace_dir.to_path_buf());

        if !resolved.is_absolute() {
            anyhow::bail!(
                "Docker runtime requires an absolute workspace path, got: {}",
                resolved.display()
            );
        }

        if resolved == Path::new("/") {
            anyhow::bail!("Refusing to mount filesystem root (/) into docker runtime");
        }

        if self.config.allowed_workspace_roots.is_empty() {
            return Ok(resolved);
        }

        let allowed = self.config.allowed_workspace_roots.iter().any(|root| {
            let root_path = Path::new(root)
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(root));
            resolved.starts_with(root_path)
        });

        if !allowed {
            anyhow::bail!(
                "Workspace path {} is not in runtime.docker.allowed_workspace_roots",
                resolved.display()
            );
        }

        Ok(resolved)
    }
}

impl RuntimeAdapter for SecureDockerRuntime {
    fn name(&self) -> &str {
        "secure_docker"
    }

    fn has_shell_access(&self) -> bool {
        true
    }

    fn has_filesystem_access(&self) -> bool {
        // Only allow filesystem access if workspace mounting is explicitly enabled
        // and properly validated
        self.config.mount_workspace
    }

    fn storage_path(&self) -> PathBuf {
        if self.config.mount_workspace {
            PathBuf::from("/workspace/.zeroclaw")
        } else {
            PathBuf::from("/tmp/.zeroclaw")
        }
    }

    fn supports_long_running(&self) -> bool {
        false  // Docker containers should not run long-term processes
    }

    fn memory_budget(&self) -> u64 {
        self.config
            .memory_limit_mb
            .map_or(0, |mb| mb.saturating_mul(1024 * 1024))
    }

    fn wrap_command(&self, cmd: &mut Command) -> anyhow::Result<()> {
        // SECURITY: Apply comprehensive Docker security flags

        // Base Docker run command
        cmd.arg("run")
            .arg("--rm")
            .arg("--init")
            .arg("--interactive");

        // SECURITY: Read-only root filesystem (prevents filesystem modifications)
        cmd.arg("--read-only");

        // SECURITY: Drop all capabilities (no privilege escalation)
        cmd.arg("--cap-drop=ALL");

        // SECURITY: No new privileges
        cmd.arg("--security-opt=no-new-privileges");

        // SECURITY: Limit PIDs to prevent fork bombs
        cmd.arg("--pids-limit=1024");

        // SECURITY: Memory limit
        cmd.arg("--memory=256m");

        // SECURITY: Non-root UID (1000:1000 is typical non-root user)
        cmd.arg("--user=1000:1000");

        // Network isolation - none by default unless explicitly allowed
        let network = self.config.network.trim();
        if !network.is_empty() {
            cmd.arg("--network").arg(network);
        } else {
            cmd.arg("--network").arg("none");
        }

        // Additional memory/cpu limits if configured
        if let Some(memory_limit_mb) = self.config.memory_limit_mb.filter(|mb| *mb > 0) {
            cmd.arg("--memory").arg(format!("{memory_limit_mb}m"));
        }

        if let Some(cpu_limit) = self.config.cpu_limit.filter(|cpus| *cpus > 0.0) {
            cmd.arg("--cpus").arg(cpu_limit.to_string());
        }

        // SECURITY: No host mounts allowed - workspace mounting is forbidden
        // for maximum security. Use tmpfs or named volumes instead.
        if self.config.mount_workspace {
            return Err(anyhow::anyhow!(
                "Host mounts not allowed in secure Docker runtime - use tmpfs or named volumes"
            ));
        }

        // Use hardened base image (Alpine Linux with minimal attack surface)
        cmd.arg("alpine:3.20");

        Ok(())
    }

    fn build_shell_command(
        &self,
        _command: &str,
        _workspace_dir: &Path,
    ) -> anyhow::Result<tokio::process::Command> {
        // SECURITY: Structured execution only - no string interpolation
        Err(anyhow::anyhow!(
            "Use wrap_command for secure structured execution - string commands not allowed"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_docker_runtime_name() {
        let runtime = SecureDockerRuntime::new(DockerRuntimeConfig::default());
        assert_eq!(runtime.name(), "secure_docker");
    }

    #[test]
    fn secure_docker_runtime_enforces_security_flags() {
        let cfg = DockerRuntimeConfig {
            image: "alpine:3.20".into(),
            network: String::new(),  // Empty = none
            memory_limit_mb: Some(128),
            cpu_limit: Some(1.5),
            read_only_rootfs: true,
            mount_workspace: false,  // Must be false for security
            allowed_workspace_roots: Vec::new(),
        };
        let runtime = SecureDockerRuntime::new(cfg);

        let mut cmd = tokio::process::Command::new("docker");
        let result = runtime.wrap_command(&mut cmd);

        assert!(result.is_ok());

        let debug = format!("{cmd:?}");

        // Verify security flags are present
        assert!(debug.contains("--read-only"));
        assert!(debug.contains("--cap-drop=ALL"));
        assert!(debug.contains("--security-opt=no-new-privileges"));
        assert!(debug.contains("--pids-limit=1024"));
        assert!(debug.contains("--memory=256m"));
        assert!(debug.contains("--user=1000:1000"));
        assert!(debug.contains("--network"));
        assert!(debug.contains("none"));  // Network none when not configured
        assert!(debug.contains("alpine:3.20"));
    }

    #[test]
    fn secure_docker_runtime_blocks_workspace_mounting() {
        let cfg = DockerRuntimeConfig {
            mount_workspace: true,  // This should be blocked
            ..DockerRuntimeConfig::default()
        };
        let runtime = SecureDockerRuntime::new(cfg);

        let mut cmd = tokio::process::Command::new("docker");
        let result = runtime.wrap_command(&mut cmd);

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Host mounts not allowed"));
    }

    #[test]
    fn secure_docker_runtime_blocks_string_commands() {
        let runtime = SecureDockerRuntime::new(DockerRuntimeConfig::default());

        let result = runtime.build_shell_command("echo hello", Path::new("/tmp"));
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("string commands not allowed"));
    }

    #[test]
    fn secure_docker_runtime_memory_budget() {
        let mut cfg = DockerRuntimeConfig::default();
        cfg.memory_limit_mb = Some(256);
        let runtime = SecureDockerRuntime::new(cfg);
        assert_eq!(runtime.memory_budget(), 256 * 1024 * 1024);
    }
}