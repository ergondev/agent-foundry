use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Declarative, versioned per-agent quirk profile.
///
/// Harnesses declare their protocol capabilities and known quirks here rather
/// than scattering provider name checks across normalisation logic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentQuirkProfile {
    pub harness_name: String,
    pub profile_version: String,
    /// Whether this harness can initiate autonomous/background turns without
    /// a user prompt (for example, background monitor or self-continuation turns).
    pub can_start_own_turns: bool,
    /// Whether this harness may emit a false `end_turn` while hiding an HTTP
    /// 400/429/5xx error in its local log stream.
    pub false_end_turn_requires_log_check: bool,
    /// Whether this harness can surface mid-stream transient `INVALID_ARGUMENT`
    /// 400 errors that are recoverable via a `continue` retry after real output.
    pub supports_mid_stream_invalid_argument_continue: bool,
    /// Default timeout in seconds for `session/load` or `session/resume`.
    pub session_resume_timeout_secs: u64,
    /// Default keepalive interval in seconds for active turns.
    pub keepalive_interval_secs: u64,
    /// Maximum bounded retries for transient `turn.agent_busy` before
    /// escalating to cancel-then-terminate.
    pub max_agent_busy_retries: u32,
    /// Known `_vendor_*` frame prefixes recognised for this harness.
    pub known_vendor_prefixes: Vec<String>,
}

impl AgentQuirkProfile {
    /// Built-in versioned profile for `codex`.
    pub fn codex() -> Self {
        Self {
            harness_name: "codex".to_string(),
            profile_version: "1.0.0".to_string(),
            can_start_own_turns: false,
            false_end_turn_requires_log_check: true,
            supports_mid_stream_invalid_argument_continue: false,
            session_resume_timeout_secs: 45,
            keepalive_interval_secs: 30,
            max_agent_busy_retries: 3,
            known_vendor_prefixes: vec!["_vendor_codex".to_string()],
        }
    }

    /// Built-in versioned profile for `claude`.
    pub fn claude() -> Self {
        Self {
            harness_name: "claude".to_string(),
            profile_version: "1.0.0".to_string(),
            can_start_own_turns: false,
            false_end_turn_requires_log_check: true,
            supports_mid_stream_invalid_argument_continue: false,
            session_resume_timeout_secs: 45,
            keepalive_interval_secs: 30,
            max_agent_busy_retries: 3,
            known_vendor_prefixes: vec!["_vendor_claude".to_string()],
        }
    }

    /// Built-in versioned profile for `antigravity`.
    pub fn antigravity() -> Self {
        Self {
            harness_name: "antigravity".to_string(),
            profile_version: "1.0.0".to_string(),
            can_start_own_turns: true,
            false_end_turn_requires_log_check: true,
            supports_mid_stream_invalid_argument_continue: true,
            session_resume_timeout_secs: 45,
            keepalive_interval_secs: 30,
            max_agent_busy_retries: 3,
            known_vendor_prefixes: vec!["_vendor_antigravity".to_string()],
        }
    }

    /// Built-in versioned profile for `kimi`.
    pub fn kimi() -> Self {
        Self {
            harness_name: "kimi".to_string(),
            profile_version: "1.0.0".to_string(),
            can_start_own_turns: false,
            false_end_turn_requires_log_check: true,
            supports_mid_stream_invalid_argument_continue: false,
            session_resume_timeout_secs: 45,
            keepalive_interval_secs: 30,
            max_agent_busy_retries: 3,
            known_vendor_prefixes: vec!["_vendor_kimi".to_string()],
        }
    }

    /// Built-in versioned profile for `grok`.
    pub fn grok() -> Self {
        Self {
            harness_name: "grok".to_string(),
            profile_version: "1.0.0".to_string(),
            can_start_own_turns: false,
            false_end_turn_requires_log_check: true,
            supports_mid_stream_invalid_argument_continue: false,
            session_resume_timeout_secs: 45,
            keepalive_interval_secs: 30,
            max_agent_busy_retries: 3,
            known_vendor_prefixes: vec!["_vendor_grok".to_string(), "_x.ai/".to_string()],
        }
    }

    /// Built-in versioned profile for `glm`.
    pub fn glm() -> Self {
        Self {
            harness_name: "glm".to_string(),
            profile_version: "1.0.0".to_string(),
            can_start_own_turns: false,
            false_end_turn_requires_log_check: true,
            supports_mid_stream_invalid_argument_continue: false,
            session_resume_timeout_secs: 45,
            keepalive_interval_secs: 30,
            max_agent_busy_retries: 3,
            known_vendor_prefixes: vec!["_vendor_glm".to_string()],
        }
    }

    /// Built-in versioned fallback profile for any `generic` ACP harness.
    pub fn generic() -> Self {
        Self {
            harness_name: "generic".to_string(),
            profile_version: "1.0.0".to_string(),
            can_start_own_turns: false,
            false_end_turn_requires_log_check: false,
            supports_mid_stream_invalid_argument_continue: false,
            session_resume_timeout_secs: 45,
            keepalive_interval_secs: 30,
            max_agent_busy_retries: 3,
            known_vendor_prefixes: Vec::new(),
        }
    }
}

/// Registry of versioned [`AgentQuirkProfile`] definitions.
#[derive(Debug, Clone)]
pub struct QuirkProfileRegistry {
    profiles: BTreeMap<String, AgentQuirkProfile>,
}

impl Default for QuirkProfileRegistry {
    fn default() -> Self {
        Self::with_builtins()
    }
}

impl QuirkProfileRegistry {
    /// Creates a registry populated with all built-in harness profiles.
    pub fn with_builtins() -> Self {
        let mut profiles = BTreeMap::new();
        for profile in [
            AgentQuirkProfile::codex(),
            AgentQuirkProfile::claude(),
            AgentQuirkProfile::antigravity(),
            AgentQuirkProfile::kimi(),
            AgentQuirkProfile::grok(),
            AgentQuirkProfile::glm(),
            AgentQuirkProfile::generic(),
        ] {
            profiles.insert(profile.harness_name.clone(), profile);
        }
        Self { profiles }
    }

    /// Registers or replaces a quirk profile by `harness_name`.
    pub fn register(&mut self, profile: AgentQuirkProfile) {
        self.profiles.insert(profile.harness_name.clone(), profile);
    }

    /// Resolves a profile by harness name, falling back to `generic` if unknown.
    pub fn resolve(&self, harness_name: &str) -> AgentQuirkProfile {
        self.profiles
            .get(harness_name)
            .cloned()
            .unwrap_or_else(AgentQuirkProfile::generic)
    }
}
