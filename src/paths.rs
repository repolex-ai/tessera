//! Shared configuration, identity, secrets, and state path resolution across the
//! Subtexture stack and standalone engines.
//!
//! Tools that also run standalone outside Subtexture (`git-lex`, `ravel`, `pan`)
//! resolve their configuration under `~/.config/subtexture/<app>/config.toml`
//! whenever a Subtexture installation is present (or `SUBTEXTURE_CONFIG_DIR` is
//! set), and fall back cleanly to `~/.config/<app>/config.toml` on standalone
//! machines. Subtexture-native services (`syrinx`, `horae`, `punctum`, `copia`,
//! `subtexture-ui`) resolve directly under `~/.config/subtexture/` and keep
//! mutable runtime state under `~/.local/state/subtexture/<app>/`, secrets under
//! `~/.config/subtexture/secrets/` (`0700` / `0600`), and identity records under
//! `~/.config/subtexture/identity/` (falling back to `~/.lex/identity/` while
//! existing installations migrate).

use crate::{Error, Result};
use std::path::{Path, PathBuf};

fn non_empty_env(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Deterministic resolver for Subtexture configuration, identity, secrets, and
/// state directories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubtexturePaths {
    home: PathBuf,
    xdg_config_base: PathBuf,
    xdg_state_base: PathBuf,
    subtexture_config_override: Option<PathBuf>,
    subtexture_state_override: Option<PathBuf>,
    subtexture_identity_override: Option<PathBuf>,
}

impl SubtexturePaths {
    /// Resolve paths from process environment variables:
    /// - `SUBTEXTURE_CONFIG_DIR` -> `XDG_CONFIG_HOME/subtexture` -> `$HOME/.config/subtexture`
    /// - `SUBTEXTURE_STATE_DIR`  -> `XDG_STATE_HOME/subtexture`  -> `$HOME/.local/state/subtexture`
    /// - `SUBTEXTURE_IDENTITY_DIR` -> `<config>/identity` (with `~/.lex/identity` migration fallback)
    pub fn from_env() -> Result<Self> {
        let home = non_empty_env("HOME")
            .or_else(|| non_empty_env("USERPROFILE"))
            .ok_or_else(|| Error("neither HOME nor USERPROFILE is set".into()))?;
        let xdg_config_base =
            non_empty_env("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
        let xdg_state_base =
            non_empty_env("XDG_STATE_HOME").unwrap_or_else(|| home.join(".local/state"));
        Ok(Self {
            home,
            xdg_config_base,
            xdg_state_base,
            subtexture_config_override: non_empty_env("SUBTEXTURE_CONFIG_DIR"),
            subtexture_state_override: non_empty_env("SUBTEXTURE_STATE_DIR"),
            subtexture_identity_override: non_empty_env("SUBTEXTURE_IDENTITY_DIR"),
        })
    }

    /// Construct default paths rooted at an explicit `home` directory without
    /// reading environment variables (ideal for tests and callers that already
    /// resolved `home`).
    pub fn for_home(home: impl Into<PathBuf>) -> Self {
        let home = home.into();
        let xdg_config_base = home.join(".config");
        let xdg_state_base = home.join(".local/state");
        Self {
            home,
            xdg_config_base,
            xdg_state_base,
            subtexture_config_override: None,
            subtexture_state_override: None,
            subtexture_identity_override: None,
        }
    }

    /// Override `XDG_CONFIG_HOME` base directory.
    pub fn with_xdg_config(mut self, dir: impl Into<PathBuf>) -> Self {
        self.xdg_config_base = dir.into();
        self
    }

    /// Override `XDG_STATE_HOME` base directory.
    pub fn with_xdg_state(mut self, dir: impl Into<PathBuf>) -> Self {
        self.xdg_state_base = dir.into();
        self
    }

    /// Override `SUBTEXTURE_CONFIG_DIR`.
    pub fn with_subtexture_config(mut self, dir: impl Into<PathBuf>) -> Self {
        self.subtexture_config_override = Some(dir.into());
        self
    }

    /// Override `SUBTEXTURE_STATE_DIR`.
    pub fn with_subtexture_state(mut self, dir: impl Into<PathBuf>) -> Self {
        self.subtexture_state_override = Some(dir.into());
        self
    }

    /// Override `SUBTEXTURE_IDENTITY_DIR`.
    pub fn with_subtexture_identity(mut self, dir: impl Into<PathBuf>) -> Self {
        self.subtexture_identity_override = Some(dir.into());
        self
    }

    /// Home directory anchoring fallback paths.
    pub fn home_dir(&self) -> &Path {
        &self.home
    }

    /// Root Subtexture configuration folder (`~/.config/subtexture`).
    pub fn subtexture_config_dir(&self) -> PathBuf {
        self.subtexture_config_override
            .clone()
            .unwrap_or_else(|| self.xdg_config_base.join("subtexture"))
    }

    /// Root Subtexture mutable state folder (`~/.local/state/subtexture`).
    pub fn subtexture_state_dir(&self) -> PathBuf {
        self.subtexture_state_override
            .clone()
            .unwrap_or_else(|| self.xdg_state_base.join("subtexture"))
    }

    /// Whether a Subtexture umbrella configuration root is active on this host.
    pub fn is_subtexture_installed(&self) -> bool {
        if self.subtexture_config_override.is_some() {
            return true;
        }
        let root = self.subtexture_config_dir();
        root.join("config.toml").exists()
            || root.join("stores.toml").exists()
            || root.join("identity").exists()
    }

    /// Global Subtexture configuration file (`~/.config/subtexture/config.toml`),
    /// holding shared defaults such as `[ports]`, `agents_root`, and `auth_mode`.
    pub fn global_config_file(&self) -> PathBuf {
        self.subtexture_config_dir().join("config.toml")
    }

    /// Shared store registry (`~/.config/subtexture/stores.toml`) listing the
    /// folder paths of registered familiar and project repositories.
    pub fn stores_registry_file(&self) -> PathBuf {
        self.subtexture_config_dir().join("stores.toml")
    }

    /// Pre-migration `git-lex` repository list (`~/.lex/repos.json`), kept for
    /// transitional fallback reads.
    pub fn legacy_repos_json(&self) -> PathBuf {
        self.home.join(".lex/repos.json")
    }

    /// Configuration directory for a standalone-capable engine (`git-lex`,
    /// `ravel`, `pan`): resolves to `~/.config/subtexture/<app>` when Subtexture
    /// is active or `<subtexture>/<app>` exists, otherwise `~/.config/<app>`.
    pub fn app_config_dir(&self, app: &str) -> PathBuf {
        let sub_app = self.subtexture_config_dir().join(app);
        if self.is_subtexture_installed() || sub_app.exists() {
            sub_app
        } else {
            self.xdg_config_base.join(app)
        }
    }

    /// Primary TOML configuration file for a standalone-capable engine.
    pub fn app_config_file(&self, app: &str) -> PathBuf {
        self.app_config_dir(app).join("config.toml")
    }

    /// Configuration directory for a Subtexture-only service (`syrinx`, `horae`,
    /// `punctum`, `copia`, `iris`, `arke`), always under `subtexture_config_dir()`.
    pub fn subtexture_app_config_dir(&self, app: &str) -> PathBuf {
        self.subtexture_config_dir().join(app)
    }

    /// Primary TOML configuration file for a Subtexture-only service.
    pub fn subtexture_app_config_file(&self, app: &str) -> PathBuf {
        self.subtexture_app_config_dir(app).join("config.toml")
    }

    /// Host keyring directory holding `jwks.json`, `grants.json`, `owner.json`,
    /// and `policy.json`. Prefers `SUBTEXTURE_IDENTITY_DIR`, then
    /// `~/.config/subtexture/identity` when present, falling back to existing
    /// `~/.lex/identity` during migration, and defaulting to
    /// `~/.config/subtexture/identity` on a brand-new host.
    pub fn identity_dir(&self) -> PathBuf {
        if let Some(ref dir) = self.subtexture_identity_override {
            return dir.clone();
        }
        let sub_id = self.subtexture_config_dir().join("identity");
        if sub_id.exists() {
            return sub_id;
        }
        let legacy_id = self.home.join(".lex/identity");
        if legacy_id.exists() {
            return legacy_id;
        }
        sub_id
    }

    /// Path to `jwks.json` inside [`Self::identity_dir`].
    pub fn jwks_file(&self) -> PathBuf {
        self.identity_dir().join("jwks.json")
    }

    /// Restricted (`0700`) secrets directory (`~/.config/subtexture/secrets`)
    /// holding `0600` credential and cookie-signing secret files referenced by path.
    pub fn secrets_dir(&self) -> PathBuf {
        self.subtexture_config_dir().join("secrets")
    }

    /// Path to a named secret file inside [`Self::secrets_dir`].
    pub fn secret_file(&self, name: &str) -> PathBuf {
        self.secrets_dir().join(name)
    }

    /// Runtime directory (`~/.local/state/subtexture/run`) for daemon PID files
    /// and optional local Unix domain sockets.
    pub fn run_dir(&self) -> PathBuf {
        self.subtexture_state_dir().join("run")
    }

    /// PID file path for `daemon` (`~/.local/state/subtexture/run/<daemon>.pid`).
    pub fn pid_file(&self, daemon: &str) -> PathBuf {
        self.run_dir().join(format!("{daemon}.pid"))
    }

    /// Unix domain socket path for `daemon` (`~/.local/state/subtexture/run/<daemon>.sock`).
    pub fn socket_file(&self, daemon: &str) -> PathBuf {
        self.run_dir().join(format!("{daemon}.sock"))
    }

    /// Log directory (`~/.local/state/subtexture/logs`) for bounded daemon logs.
    pub fn logs_dir(&self) -> PathBuf {
        self.subtexture_state_dir().join("logs")
    }

    /// Log file path for `daemon` (`~/.local/state/subtexture/logs/<daemon>.log`).
    pub fn log_file(&self, daemon: &str) -> PathBuf {
        self.logs_dir().join(format!("{daemon}.log"))
    }

    /// Mutable per-application state directory (`~/.local/state/subtexture/<app>`
    /// when Subtexture is installed, or `~/.local/state/<app>` standalone) for
    /// runtime state such as saved UI screen layouts and caches.
    pub fn app_state_dir(&self, app: &str) -> PathBuf {
        let sub_state_app = self.subtexture_state_dir().join(app);
        if self.subtexture_state_override.is_some()
            || self.is_subtexture_installed()
            || sub_state_app.exists()
        {
            sub_state_app
        } else {
            self.xdg_state_base.join(app)
        }
    }
}
