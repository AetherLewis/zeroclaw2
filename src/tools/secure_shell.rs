//! Example: Secure Shell Tool Implementation
//!
//! This demonstrates a hardened shell tool that eliminates string interpolation
//! and enforces structured command execution with comprehensive security controls.

use super::traits::{Tool, ToolOperation, ToolResult};
use crate::runtime::RuntimeAdapter;
use crate::security::SecurityPolicy;
use async_trait::async_trait;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

/// Maximum shell command execution time before kill.
const SHELL_TIMEOUT_SECS: u64 = 60;
/// Maximum output size in bytes (1MB).
const MAX_OUTPUT_BYTES: usize = 1_048_576;
/// Maximum command length to prevent DoS
const MAX_COMMAND_LENGTH: usize = 4096;
/// Environment variables safe to pass to shell commands.
/// Only functional variables are included — never API keys or secrets.
const SAFE_ENV_VARS: &[&str] = &[
    "PATH", "HOME", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "USER", "SHELL", "TMPDIR",
];

/// Secure shell command execution tool with comprehensive hardening
pub struct SecureShellTool {
    security: Arc<SecurityPolicy>,
    runtime: Arc<dyn RuntimeAdapter>,
}

impl SecureShellTool {
    pub fn new(security: Arc<SecurityPolicy>, runtime: Arc<dyn RuntimeAdapter>) -> Self {
        Self { security, runtime }
    }

    /// Parse command string into program and arguments.
    /// CRITICAL: Eliminates shell string interpolation by rejecting metacharacters.
    fn parse_command(&self, command: &str) -> anyhow::Result<(String, Vec<String>)> {
        // Length limit to prevent DoS
        if command.len() > MAX_COMMAND_LENGTH {
            anyhow::bail!("Command too long (max {} chars)", MAX_COMMAND_LENGTH);
        }

        // SECURITY: Reject commands with shell metacharacters that could cause interpolation
        if command.contains('`')
            || command.contains("$(")
            || command.contains("${")
            || command.contains("<(")
            || command.contains(">(")
            || command.contains('|')
            || command.contains('&')
            || command.contains(';')
            || command.contains('\n')
            || command.contains('>')
            || command.contains('<')
            || command.contains('?')
            || command.contains('*')
            || command.contains('[')
            || command.contains(']')
            || command.contains('{')
            || command.contains('}')
            || command.contains('(')
            || command.contains(')')
            || command.contains('\'')
            || command.contains('"')
        {
            anyhow::bail!("Command contains shell metacharacters - use structured arguments instead");
        }

        let parts: Vec<String> = command
            .split_whitespace()
            .map(|s| s.to_string())
            .collect();

        if parts.is_empty() {
            anyhow::bail!("Empty command");
        }

        let program = parts[0].clone();
        let args = parts[1..].to_vec();

        Ok((program, args))
    }
}

#[async_trait]
impl Tool for SecureShellTool {
    fn name(&self) -> &str {
        "secure_shell"
    }

    fn description(&self) -> &str {
        "Execute shell commands with structured arguments (no string interpolation)"
    }

    fn operation(&self) -> ToolOperation {
        ToolOperation::Act
    }

    fn parameters_schema(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "The shell command to execute (no shell metacharacters allowed)",
                    "maxLength": MAX_COMMAND_LENGTH
                },
                "approved": {
                    "type": "boolean",
                    "description": "Set true to explicitly approve medium/high-risk commands in supervised mode",
                    "default": false
                }
            },
            "required": ["command"]
        })
    }

    async fn execute(&self, args: serde_json::Value) -> anyhow::Result<ToolResult> {
        let command = args
            .get("command")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing 'command' parameter"))?;
        let approved = args
            .get("approved")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        // SECURITY: Parse command into structured program + args (no shell interpolation)
        let (program, args_vec) = self.parse_command(command)?;

        // SECURITY: Validate the parsed command against security policy
        let full_command = format!("{} {}", program, args_vec.join(" "));
        match self.security.validate_command_execution(&full_command, approved) {
            Ok(_) => {}
            Err(reason) => {
                return Ok(ToolResult {
                    success: false,
                    output: String::new(),
                    error: Some(reason),
                });
            }
        }

        // SECURITY: Build structured command (no sh -c string interpolation)
        let mut cmd = tokio::process::Command::new(&program);
        cmd.args(&args_vec)
            .current_dir(&self.security.workspace_dir)
            .env_clear();

        // SECURITY: Add only safe environment variables
        for var in SAFE_ENV_VARS {
            if let Ok(val) = std::env::var(var) {
                cmd.env(var, val);
            }
        }

        // SECURITY: Apply runtime sandboxing (Docker, etc.)
        self.runtime.wrap_command(&mut cmd)?;

        // SECURITY: Execute with timeout
        let result =
            tokio::time::timeout(Duration::from_secs(SHELL_TIMEOUT_SECS), cmd.output()).await;

        match result {
            Ok(Ok(output)) => {
                let mut stdout = String::from_utf8_lossy(&output.stdout).to_string();
                let mut stderr = String::from_utf8_lossy(&output.stderr).to_string();

                // SECURITY: Truncate output to prevent OOM
                if stdout.len() > MAX_OUTPUT_BYTES {
                    stdout.truncate(stdout.floor_char_boundary(MAX_OUTPUT_BYTES));
                    stdout.push_str("\n... [output truncated at 1MB]");
                }
                if stderr.len() > MAX_OUTPUT_BYTES {
                    stderr.truncate(stderr.floor_char_boundary(MAX_OUTPUT_BYTES));
                    stderr.push_str("\n... [stderr truncated at 1MB]");
                }

                Ok(ToolResult {
                    success: output.status.success(),
                    output: stdout,
                    error: if stderr.is_empty() {
                        None
                    } else {
                        Some(stderr)
                    },
                })
            }
            Ok(Err(e)) => Ok(ToolResult {
                success: false,
                output: String::new(),
                error: Some(format!("Failed to execute command: {e}")),
            }),
            Err(_) => Ok(ToolResult {
                success: false,
                output: String::new(),
                error: Some(format!(
                    "Command timed out after {SHELL_TIMEOUT_SECS}s and was killed"
                )),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{NativeRuntime, RuntimeAdapter};
    use crate::security::{AutonomyLevel, SecurityPolicy};

    fn test_security(autonomy: AutonomyLevel) -> Arc<SecurityPolicy> {
        Arc::new(SecurityPolicy {
            autonomy,
            workspace_dir: std::env::temp_dir(),
            ..SecurityPolicy::default()
        })
    }

    fn test_runtime() -> Arc<dyn RuntimeAdapter> {
        Arc::new(NativeRuntime::new())
    }

    #[test]
    fn secure_shell_tool_name() {
        let tool = SecureShellTool::new(test_security(AutonomyLevel::Supervised), test_runtime());
        assert_eq!(tool.name(), "secure_shell");
    }

    #[test]
    fn parse_command_rejects_shell_metacharacters() {
        let tool = SecureShellTool::new(test_security(AutonomyLevel::Supervised), test_runtime());

        // These should all fail
        assert!(tool.parse_command("echo hello | cat").is_err());
        assert!(tool.parse_command("echo $(whoami)").is_err());
        assert!(tool.parse_command("echo 'hello world'").is_err());
        assert!(tool.parse_command("echo \"hello world\"").is_err());
        assert!(tool.parse_command("rm -rf /").is_err());
    }

    #[test]
    fn parse_command_accepts_safe_commands() {
        let tool = SecureShellTool::new(test_security(AutonomyLevel::Supervised), test_runtime());

        // These should work
        assert!(tool.parse_command("ls -la").is_ok());
        assert!(tool.parse_command("git status").is_ok());
        assert!(tool.parse_command("cargo build --release").is_ok());
    }

    #[test]
    fn parse_command_enforces_length_limit() {
        let tool = SecureShellTool::new(test_security(AutonomyLevel::Supervised), test_runtime());
        let long_cmd = "echo ".repeat(1000);
        assert!(tool.parse_command(&long_cmd).is_err());
    }
}