use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::Duration;

use serde::Deserialize;
use serde::de::{self, Deserializer};
use serde_json::Value;

use crate::engine::Evaluator;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Read(String),
    #[error("failed to parse config file: {0}")]
    Parse(String),
    #[error("invalid config: {0}")]
    Validate(String),
    #[error("failed to initialize runtime: {0}")]
    Runtime(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    pub openfga: OpenFgaConfig,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerConfig {
    pub bind: String,
    pub path: String,
    #[serde(deserialize_with = "deserialize_duration")]
    pub request_timeout: Duration,
    pub body_limit_bytes: usize,
    pub auth: Option<AuthConfig>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0:8080".to_string(),
            path: "/token-hook".to_string(),
            request_timeout: Duration::from_secs(5),
            body_limit_bytes: 1_048_576,
            auth: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    pub header: String,
    #[serde(default)]
    pub scheme: Option<String>,
    pub token_file: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenFgaConfig {
    pub api_url: String,
    pub store_id_file: PathBuf,
    #[serde(default)]
    pub authorization_model_id_file: Option<PathBuf>,
    #[serde(
        default = "default_openfga_timeout",
        deserialize_with = "deserialize_duration"
    )]
    pub timeout: Duration,
    #[serde(default)]
    pub api_token_file: Option<PathBuf>,
}

fn default_openfga_timeout() -> Duration {
    Duration::from_secs(2)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub name: String,
    #[serde(default)]
    pub r#match: MatchConfig,
    #[serde(default)]
    pub queries: BTreeMap<String, QueryConfig>,
    #[serde(default)]
    pub claims: ClaimsConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchConfig {
    #[serde(default)]
    pub client_ids: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default = "default_true")]
    pub require_subject: bool,
}

impl Default for MatchConfig {
    fn default() -> Self {
        Self {
            client_ids: Vec::new(),
            grant_types: Vec::new(),
            require_subject: true,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum QueryConfig {
    Check {
        user: String,
        relation: String,
        object: String,
    },
    ListObjects {
        user: String,
        relation: String,
        object_type: String,
    },
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimsConfig {
    #[serde(default)]
    pub id_token: BTreeMap<String, ClaimValue>,
    #[serde(default)]
    pub access_token: BTreeMap<String, ClaimValue>,
}

/// A claim assignment. Bare JSON/YAML values are literals; mappings containing
/// `kind` are expressions.
#[derive(Debug, Clone)]
pub enum ClaimValue {
    Expr(ClaimExpr),
    Literal(Value),
}

impl<'de> Deserialize<'de> for ClaimValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;

        match &value {
            Value::Object(map) if map.contains_key("kind") => {
                let expr = serde_json::from_value(value).map_err(de::Error::custom)?;

                Ok(Self::Expr(expr))
            }
            _ => Ok(Self::Literal(value)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClaimExpr {
    Literal {
        value: Value,
    },
    Query {
        name: String,
        #[serde(default)]
        transform: Option<Transform>,
    },
    If {
        query: String,
        then: Box<ClaimValue>,
        #[serde(rename = "else")]
        else_value: Box<ClaimValue>,
    },
    Concat {
        values: Vec<ClaimValue>,
    },
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transform {
    StripType,
}

fn deserialize_duration<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    parse_duration(&value).map_err(de::Error::custom)
}

pub fn parse_duration(value: &str) -> Result<Duration, String> {
    let value = value.trim();

    let (number, multiplier) = if let Some(number) = value.strip_suffix("ms") {
        (number, Duration::from_millis(1))
    } else if let Some(number) = value.strip_suffix('s') {
        (number, Duration::from_secs(1))
    } else if let Some(number) = value.strip_suffix('m') {
        (number, Duration::from_secs(60))
    } else {
        return Err(format!(
            "invalid duration '{value}': expected a suffix of ms, s, or m"
        ));
    };

    let amount: u64 = number
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration '{value}': '{number}' is not a positive integer"))?;

    if amount == 0 {
        return Err(format!(
            "invalid duration '{value}': must be greater than zero"
        ));
    }

    multiplier
        .checked_mul(amount as u32)
        .ok_or_else(|| format!("invalid duration '{value}': value is too large"))
}

pub fn validate_template(template: &str) -> Result<(), String> {
    let env = minijinja::Environment::new();
    env.template_from_str(template)
        .map(|_| ())
        .map_err(|err| format!("invalid template: {err}"))
}

pub fn parse_config_str(content: &str) -> Result<Config, ConfigError> {
    let config: Config =
        serde_yaml_ng::from_str(content).map_err(|err| ConfigError::Parse(err.to_string()))?;

    config.validate()?;

    Ok(config)
}

impl Config {
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_server()?;
        self.validate_openfga()?;

        let mut names = BTreeSet::new();

        for rule in &self.rules {
            if rule.name.trim().is_empty() {
                return Err(ConfigError::Validate(
                    "rule name must not be empty".to_string(),
                ));
            }

            if !names.insert(rule.name.as_str()) {
                return Err(ConfigError::Validate(format!(
                    "duplicate rule name '{}'",
                    rule.name
                )));
            }

            for (name, query) in &rule.queries {
                if name.trim().is_empty() {
                    return Err(ConfigError::Validate(format!(
                        "rule '{}': query name must not be empty",
                        rule.name
                    )));
                }

                validate_query(name, query)
                    .map_err(|err| ConfigError::Validate(format!("rule '{}': {err}", rule.name)))?;
            }

            for (key, value) in &rule.claims.id_token {
                validate_claim(key, value, rule).map_err(|err| {
                    ConfigError::Validate(format!("rule '{}': id_token claim: {err}", rule.name))
                })?;
            }

            for (key, value) in &rule.claims.access_token {
                validate_claim(key, value, rule).map_err(|err| {
                    ConfigError::Validate(format!(
                        "rule '{}': access_token claim: {err}",
                        rule.name
                    ))
                })?;
            }
        }

        Ok(())
    }

    fn validate_server(&self) -> Result<(), ConfigError> {
        let server = &self.server;

        server.bind.parse::<SocketAddr>().map_err(|err| {
            ConfigError::Validate(format!("server.bind '{}' is invalid: {err}", server.bind))
        })?;

        if !server.path.starts_with('/') {
            return Err(ConfigError::Validate(format!(
                "server.path '{}' must start with '/'",
                server.path
            )));
        }

        if matches!(server.path.as_str(), "/healthz" | "/readyz") {
            return Err(ConfigError::Validate(format!(
                "server.path '{}' collides with a reserved endpoint",
                server.path
            )));
        }

        if server.body_limit_bytes == 0 {
            return Err(ConfigError::Validate(
                "server.body_limit_bytes must be greater than zero".to_string(),
            ));
        }

        if let Some(auth) = &server.auth {
            if auth.header.trim().is_empty() {
                return Err(ConfigError::Validate(
                    "server.auth.header must not be empty".to_string(),
                ));
            }

            if axum::http::HeaderName::from_bytes(auth.header.as_bytes()).is_err() {
                return Err(ConfigError::Validate(format!(
                    "server.auth.header '{}' is not a valid HTTP header name",
                    auth.header
                )));
            }

            if let Some(scheme) = &auth.scheme
                && (scheme.trim().is_empty() || scheme.bytes().any(|byte| !byte.is_ascii_graphic()))
            {
                return Err(ConfigError::Validate(format!(
                    "server.auth.scheme '{scheme}' is invalid"
                )));
            }

            if auth.token_file.as_os_str().is_empty() {
                return Err(ConfigError::Validate(
                    "server.auth.token_file must not be empty".to_string(),
                ));
            }
        }

        Ok(())
    }

    fn validate_openfga(&self) -> Result<(), ConfigError> {
        let openfga = &self.openfga;

        let url = reqwest::Url::parse(&openfga.api_url).map_err(|err| {
            ConfigError::Validate(format!(
                "openfga.api_url '{}' is invalid: {err}",
                openfga.api_url
            ))
        })?;

        if !matches!(url.scheme(), "http" | "https") {
            return Err(ConfigError::Validate(format!(
                "openfga.api_url '{}' must use http or https",
                openfga.api_url
            )));
        }

        if openfga.store_id_file.as_os_str().is_empty() {
            return Err(ConfigError::Validate(
                "openfga.store_id_file must not be empty".to_string(),
            ));
        }

        if let Some(path) = &openfga.authorization_model_id_file
            && path.as_os_str().is_empty()
        {
            return Err(ConfigError::Validate(
                "openfga.authorization_model_id_file must not be empty".to_string(),
            ));
        }

        if let Some(path) = &openfga.api_token_file
            && path.as_os_str().is_empty()
        {
            return Err(ConfigError::Validate(
                "openfga.api_token_file must not be empty".to_string(),
            ));
        }

        Ok(())
    }
}

fn validate_query(name: &str, query: &QueryConfig) -> Result<(), String> {
    let (fields, kind): (Vec<(&str, &str)>, &str) = match query {
        QueryConfig::Check {
            user,
            relation,
            object,
        } => (
            vec![("user", user), ("relation", relation), ("object", object)],
            "check",
        ),
        QueryConfig::ListObjects {
            user,
            relation,
            object_type,
        } => (
            vec![
                ("user", user),
                ("relation", relation),
                ("object_type", object_type),
            ],
            "list_objects",
        ),
    };

    for (field, template) in fields {
        if template.trim().is_empty() {
            return Err(format!(
                "query '{name}' ({kind}): field '{field}' must not be empty"
            ));
        }

        validate_template(template)
            .map_err(|err| format!("query '{name}' ({kind}): field '{field}': {err}"))?;
    }

    Ok(())
}

fn validate_claim(key: &str, value: &ClaimValue, rule: &RuleConfig) -> Result<(), String> {
    if key.trim().is_empty() {
        return Err("claim name must not be empty".to_string());
    }

    validate_claim_value(value, rule).map_err(|err| format!("claim '{key}': {err}"))
}

fn validate_claim_value(value: &ClaimValue, rule: &RuleConfig) -> Result<(), String> {
    match value {
        ClaimValue::Literal(_) => Ok(()),
        ClaimValue::Expr(expr) => match expr {
            ClaimExpr::Literal { .. } | ClaimExpr::Remove => Ok(()),
            ClaimExpr::Query { name, transform } => {
                let Some(query) = rule.queries.get(name) else {
                    return Err(format!("query '{name}' is not defined"));
                };

                match (transform, query) {
                    (Some(Transform::StripType), QueryConfig::ListObjects { .. }) => Ok(()),
                    (Some(Transform::StripType), QueryConfig::Check { .. }) => Err(format!(
                        "transform strip_type requires a list_objects query, but '{name}' is a check query"
                    )),
                    (None, _) => Ok(()),
                }
            }
            ClaimExpr::If {
                query,
                then,
                else_value,
            } => {
                let Some(config) = rule.queries.get(query) else {
                    return Err(format!("query '{query}' is not defined"));
                };

                if !matches!(config, QueryConfig::Check { .. }) {
                    return Err(format!(
                        "if expression requires a check query, but '{query}' is not a check query"
                    ));
                }

                validate_claim_value(then, rule)?;
                validate_claim_value(else_value, rule)
            }
            ClaimExpr::Concat { values } => {
                for value in values {
                    validate_claim_value(value, rule)?;
                }

                Ok(())
            }
        },
    }
}

/// Runtime configuration that is reconstructed when the config file changes.
pub struct Runtime {
    pub config: Config,
    pub evaluator: Evaluator,
}

impl fmt::Debug for Runtime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Runtime")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Runtime {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path)
            .map_err(|err| ConfigError::Read(format!("{}: {err}", path.display())))?;
        let config = parse_config_str(&content)?;
        let evaluator =
            Evaluator::new(&config).map_err(|err| ConfigError::Runtime(err.to_string()))?;

        Ok(Self { config, evaluator })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Signature {
    Present {
        modified_secs: Option<u128>,
        len: u64,
    },
    Unavailable,
}

fn signature_of(path: &Path) -> Signature {
    match std::fs::metadata(path) {
        Ok(meta) => Signature::Present {
            modified_secs: meta.modified().ok().and_then(|time| {
                time.duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|dur| dur.as_nanos())
            }),
            len: meta.len(),
        },
        Err(_) => Signature::Unavailable,
    }
}

/// Holds the active runtime and reloads the YAML config when the file changes.
/// If a reload fails, the last valid runtime stays active.
pub struct ConfigManager {
    path: PathBuf,
    inner: RwLock<LoadedConfig>,
}

struct LoadedConfig {
    signature: Signature,
    runtime: std::sync::Arc<Runtime>,
}

impl ConfigManager {
    pub fn load(path: PathBuf) -> Result<Self, ConfigError> {
        let runtime = Runtime::load(&path)?;
        let signature = signature_of(&path);

        Ok(Self {
            path,
            inner: RwLock::new(LoadedConfig {
                signature,
                runtime: std::sync::Arc::new(runtime),
            }),
        })
    }

    pub fn current(&self) -> std::sync::Arc<Runtime> {
        let signature = signature_of(&self.path);

        {
            let guard = self.inner.read().unwrap_or_else(|err| err.into_inner());

            if guard.signature == signature {
                return std::sync::Arc::clone(&guard.runtime);
            }
        }

        let previous = {
            let guard = self.inner.read().unwrap_or_else(|err| err.into_inner());

            std::sync::Arc::clone(&guard.runtime)
        };

        let runtime = Runtime::load(&self.path).and_then(|runtime| {
            if runtime.config.server.bind != previous.config.server.bind {
                return Err(ConfigError::Validate(
                    "server.bind cannot be changed without restarting the process".to_string(),
                ));
            }

            if runtime.config.server.path != previous.config.server.path {
                return Err(ConfigError::Validate(
                    "server.path cannot be changed without restarting the process".to_string(),
                ));
            }

            Ok(std::sync::Arc::new(runtime))
        });

        match runtime {
            Ok(runtime) => {
                let mut guard = self.inner.write().unwrap_or_else(|err| err.into_inner());
                guard.signature = signature;
                guard.runtime = runtime;

                tracing::info!("reloaded configuration from {}", self.path.display());
            }
            Err(err) => {
                tracing::error!(%err, "failed to reload configuration; keeping last valid configuration");

                let mut guard = self.inner.write().unwrap_or_else(|err| err.into_inner());
                guard.signature = signature;
            }
        }

        let guard = self.inner.read().unwrap_or_else(|err| err.into_inner());

        std::sync::Arc::clone(&guard.runtime)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_config() {
        let config = parse_config_str(include_str!("../config.example.yaml")).unwrap();

        assert_eq!(config.server.bind, "0.0.0.0:8080");
        assert_eq!(config.server.path, "/token-hook");
        assert_eq!(config.server.request_timeout, Duration::from_secs(5));
        assert_eq!(config.openfga.timeout, Duration::from_secs(2));
        assert_eq!(config.rules.len(), 1);
        assert_eq!(config.rules[0].name, "platform-admin-groups");
    }

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("five").is_err());
    }

    #[test]
    fn rejects_unknown_claim_kind() {
        let config = r#"
openfga:
  api_url: "http://openfga:8080"
  store_id_file: /tmp/store_id
rules:
  - name: test
    claims:
      id_token:
        groups:
          kind: unknown
"#;
        assert!(parse_config_str(config).is_err());
    }

    #[test]
    fn rejects_missing_query_reference() {
        let config = r#"
openfga:
  api_url: "http://openfga:8080"
  store_id_file: /tmp/store_id
rules:
  - name: test
    claims:
      id_token:
        groups:
          kind: if
          query: missing
          then: ["a"]
          else: []
"#;
        let err = parse_config_str(config).unwrap_err().to_string();
        assert!(err.contains("not defined"), "{err}");
    }

    #[test]
    fn rejects_if_on_list_objects_query() {
        let config = r#"
openfga:
  api_url: "http://openfga:8080"
  store_id_file: /tmp/store_id
rules:
  - name: test
    queries:
      docs:
        type: list_objects
        user: "user:{{ subject }}"
        relation: "can_view"
        object_type: "document"
    claims:
      id_token:
        groups:
          kind: if
          query: docs
          then: ["a"]
          else: []
"#;
        let err = parse_config_str(config).unwrap_err().to_string();
        assert!(err.contains("requires a check query"), "{err}");
    }

    #[test]
    fn rejects_strip_type_on_check_query() {
        let config = r#"
openfga:
  api_url: "http://openfga:8080"
  store_id_file: /tmp/store_id
rules:
  - name: test
    queries:
      admin:
        type: check
        user: "user:{{ subject }}"
        relation: "admin"
        object: "platform:home"
    claims:
      id_token:
        groups:
          kind: query
          name: admin
          transform: strip_type
"#;
        assert!(parse_config_str(config).is_err());
    }

    #[test]
    fn rejects_invalid_template() {
        let config = r#"
openfga:
  api_url: "http://openfga:8080"
  store_id_file: /tmp/store_id
rules:
  - name: test
    queries:
      admin:
        type: check
        user: "user:{{ subject"
        relation: "admin"
        object: "platform:home"
"#;
        let err = parse_config_str(config).unwrap_err().to_string();
        assert!(err.contains("template"), "{err}");
    }

    #[test]
    fn rejects_unknown_fields() {
        let config = r#"
openfga:
  api_url: "http://openfga:8080"
  store_id_file: /tmp/store_id
  unexpected: true
"#;
        assert!(parse_config_str(config).is_err());
    }

    #[test]
    fn accepts_plain_literal_and_explicit_literal_claims() {
        let config = r#"
openfga:
  api_url: "http://openfga:8080"
  store_id_file: /tmp/store_id
rules:
  - name: test
    claims:
      id_token:
        plain: ["a"]
        explicit:
          kind: literal
          value:
            nested: true
        removed:
          kind: remove
"#;
        parse_config_str(config).unwrap();
    }
}
