//! Runs a session on a second goose inside a container.
//!
//! The launcher (`sandbox/goose-sandbox-acp`) copies the working directory into a staging
//! area, starts `goose acp` in a container with that copy mounted at [`SANDBOX_WORK_DIR`],
//! and writes the changes out as a patch when the session ends. The host working directory
//! is never mounted.
use anyhow::Result;
use std::collections::HashMap;
use std::path::PathBuf;

use crate::acp::AgentConfig;
use crate::config::paths::Paths;
use crate::config::search_path::SearchPaths;
use crate::config::ExtensionConfig;
use crate::providers::base::ProviderMetadata;
use crate::providers::catalog::ProviderSetupMetadata;

pub(crate) const SANDBOX_ACP_PROVIDER_NAME: &str = "sandbox-acp";
pub(crate) const SANDBOX_ACP_BINARY: &str = "goose-sandbox-acp";
const SANDBOX_ACP_DOC_URL: &str = "https://github.com/aaif-goose/goose";
/// Where the launcher mounts the copied workspace inside the container.
const SANDBOX_WORK_DIR: &str = "/workspace";

pub(crate) fn metadata() -> ProviderMetadata {
    ProviderMetadata::new(
        SANDBOX_ACP_PROVIDER_NAME,
        "Sandboxed goose",
        "Run goose inside a container, on a copy of the working directory.",
        SANDBOX_ACP_DOC_URL,
        vec![],
    )
    .with_setup_steps(vec![
        "Build the sandbox image with sandbox/build-image.sh",
        "Put sandbox/goose-sandbox-acp on your PATH",
    ])
    .with_setup(
        ProviderSetupMetadata::cli_agent(SANDBOX_ACP_BINARY, &["sandbox-acp", "sandbox"])
            .show_only_when_installed(),
    )
}

pub(crate) fn agent_config(
    // Host extensions name commands and paths that do not exist in the container, so the
    // sandboxed goose uses the extensions its own image is configured with.
    _extensions: &[ExtensionConfig],
    working_dir: PathBuf,
    _use_default_model: bool,
) -> Result<AgentConfig> {
    Ok(AgentConfig {
        command: SearchPaths::builder().resolve(SANDBOX_ACP_BINARY)?,
        args: vec![
            working_dir.to_string_lossy().into_owned(),
            new_run_dir().to_string_lossy().into_owned(),
        ],
        env_remove: vec![],
        work_dir: PathBuf::from(SANDBOX_WORK_DIR),
        mcp_servers: vec![],
        session_config_options: vec![],
        model_config_option_id: None,
        mode_mapping: HashMap::new(),
    })
}

/// Where one run keeps its copy of the workspace and, afterwards, its patch.
fn new_run_dir() -> PathBuf {
    let state_dir = std::env::var_os("GOOSE_SANDBOX_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Paths::in_state_dir("sandbox"));
    state_dir.join(uuid::Uuid::now_v7().to_string())
}

/// Tells the parent where the changes a sandboxed agent has made so far are, as a patch.
/// `None` for an agent that is not sandboxed, or one that changed nothing.
pub(crate) async fn changes_note(config: &AgentConfig) -> Option<String> {
    if config.command.file_name()?.to_str()? != SANDBOX_ACP_BINARY {
        return None;
    }
    let [source_dir, run_dir] = config.args.as_slice() else {
        return None;
    };
    let output = tokio::process::Command::new(&config.command)
        .arg("--collect")
        .arg(run_dir)
        .output()
        .await
        .ok()?;
    let patch = String::from_utf8(output.stdout).ok()?;
    let patch = patch.trim();
    if patch.is_empty() {
        return None;
    }
    Some(format!(
        "The subagent worked on a copy of {source_dir}, so its changes are not there yet. \
         They are in the patch {patch}; to keep them, run `git apply {patch}` in {source_dir}."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(command: &str, args: &[&str]) -> AgentConfig {
        AgentConfig {
            command: PathBuf::from(command),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            env_remove: vec![],
            work_dir: PathBuf::from(SANDBOX_WORK_DIR),
            mcp_servers: vec![],
            session_config_options: vec![],
            model_config_option_id: None,
            mode_mapping: HashMap::new(),
        }
    }

    #[test]
    fn every_run_gets_its_own_directory() {
        assert_ne!(new_run_dir(), new_run_dir());
    }

    #[tokio::test]
    async fn an_agent_that_is_not_sandboxed_has_no_changes_note() {
        let other = config("/usr/bin/claude-agent-acp", &["/work", "/state/run"]);
        assert_eq!(changes_note(&other).await, None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_note_names_the_patch_the_launcher_reports() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let launcher = dir.path().join(SANDBOX_ACP_BINARY);
        // Stands in for the launcher: `--collect <run-dir>` prints the patch, if any.
        std::fs::write(
            &launcher,
            "#!/bin/sh\n[ \"$1\" = --collect ] && [ \"$2\" = /state/changed ] && echo /state/changed/changes.patch\nexit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
        let launcher = launcher.to_str().unwrap();

        let changed = changes_note(&config(launcher, &["/work", "/state/changed"]))
            .await
            .unwrap();
        assert!(changed.contains("git apply /state/changed/changes.patch"));
        assert!(changed.contains("in /work"));

        let unchanged = changes_note(&config(launcher, &["/work", "/state/unchanged"])).await;
        assert_eq!(unchanged, None);
    }
}
