//! Runtime configuration loading.
// Configuration is read once at startup from defaults, .env.yaml (or the
// `NAZOAUTH_SERVER_CONFIG_FILE` override), and whitelisted environment variables.

use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::Write,
    path::{Component, Path, PathBuf},
    sync::OnceLock,
};

use anyhow::{Context, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::Rng as _;
use yaml_serde::Value as YamlValue;

const CONFIG_FILE: &str = ".env.yaml";
/// Optional override of the `.env.yaml` location for managed deployments that
/// mount the configuration outside the working directory (for example
/// `/app/.env.yaml` in a container). Absolute values are used as-is; relative
/// values resolve against the configuration directory. The key is already
/// whitelisted as a non-config NazoAuth environment variable.
const CONFIG_FILE_OVERRIDE_ENV: &str = "NAZOAUTH_SERVER_CONFIG_FILE";
const UNSUPPORTED_DOTENV_FILE: &str = ".env";
const INITIAL_CONFIG_PREFIX: &str = r#"# Generated local NazoAuth configuration.
BIND: "0.0.0.0:8000"
PUBLIC_BASE_URL: "http://127.0.0.1:8000"
TRANSPORT_MODE: "loopback-http"
"#;
const INITIAL_CONFIG_SUFFIX: &str = r#"
DATABASE_MAX_CONNECTIONS: auto
DATA_DIR: "runtime"
RUST_LOG: "info"
"#;

/// Configuration schema contributed by the statically selected state backend.
///
/// The generic server validates and loads these keys without knowing their
/// concrete names or transport meaning.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerConfigExtension {
    initial_config_fragment: String,
    config_keys: Vec<&'static str>,
    state_epoch_key: Option<&'static str>,
}

impl ServerConfigExtension {
    pub fn merge(self, other: Self) -> anyhow::Result<Self> {
        if self.state_epoch_key.is_some() && other.state_epoch_key.is_some() {
            anyhow::bail!("only one server configuration extension may define a state epoch");
        }
        let mut config_keys = self.config_keys;
        for key in other.config_keys {
            if config_keys.contains(&key) {
                anyhow::bail!("server configuration extension duplicates {key}");
            }
            config_keys.push(key);
        }
        Ok(Self {
            initial_config_fragment: format!(
                "{}{}",
                self.initial_config_fragment, other.initial_config_fragment
            ),
            config_keys,
            state_epoch_key: self.state_epoch_key.or(other.state_epoch_key),
        })
    }

    #[must_use]
    pub fn new(
        initial_config_fragment: String,
        config_keys: Vec<&'static str>,
        state_epoch_key: &'static str,
    ) -> Self {
        Self {
            initial_config_fragment,
            config_keys,
            state_epoch_key: Some(state_epoch_key),
        }
    }

    #[must_use]
    pub fn empty() -> Self {
        Self {
            initial_config_fragment: String::new(),
            config_keys: Vec::new(),
            state_epoch_key: None,
        }
    }

    /// Adds concrete-adapter configuration without participating in the
    /// transient-state epoch mechanism.
    #[must_use]
    pub fn configuration_only(
        initial_config_fragment: String,
        config_keys: Vec<&'static str>,
    ) -> Self {
        Self {
            initial_config_fragment,
            config_keys,
            state_epoch_key: None,
        }
    }
}

static SERVER_CONFIG_EXTENSION: OnceLock<ServerConfigExtension> = OnceLock::new();

pub fn install_server_config_extension(extension: ServerConfigExtension) -> anyhow::Result<()> {
    match SERVER_CONFIG_EXTENSION.set(extension) {
        Ok(()) => Ok(()),
        Err(extension) if SERVER_CONFIG_EXTENSION.get() == Some(&extension) => Ok(()),
        Err(_) => anyhow::bail!("server configuration extension is already installed"),
    }
}

fn server_config_extension() -> Option<&'static ServerConfigExtension> {
    SERVER_CONFIG_EXTENSION.get()
}

fn fresh_initial_config(default_database_url: &str) -> anyhow::Result<String> {
    if default_database_url.is_empty()
        || default_database_url
            .chars()
            .any(|character| matches!(character, '\r' | '\n' | '"'))
    {
        anyhow::bail!("launcher default database URL is not safe for generated YAML");
    }
    let extension = server_config_extension()
        .map(|extension| extension.initial_config_fragment.as_str())
        .unwrap_or_default();
    let state_epoch = server_config_extension()
        .and_then(|extension| extension.state_epoch_key)
        .map(|key| format!("{key}: \"{}\"\n", uuid::Uuid::now_v7()))
        .unwrap_or_default();
    Ok(format!(
        "{INITIAL_CONFIG_PREFIX}DATABASE_URL: \"{default_database_url}\"{INITIAL_CONFIG_SUFFIX}{extension}{state_epoch}"
    ))
}
const GENERATED_SECRET_BYTES: usize = 48;
const GENERATED_SECRETS_DIR: &str = "secrets";
pub(crate) const DEFAULT_DATA_DIR: &str = "runtime";
const PERSISTENT_PATH_CONFIG_KEYS: &[&str] = &[
    "AVATAR_STORAGE_DIR",
    "DATA_DIR",
    "INSTANCE_IDENTITY_DIR",
    "TLS_CERTIFICATE_FILE",
    "TLS_CLIENT_CA_FILE",
    "TLS_PRIVATE_KEY_FILE",
    "UI_STATIC_DIR",
];
const NON_CONFIG_NAZOAUTH_ENV_PREFIXES: &[&str] = &[
    "NAZOAUTH_OPERATOR_",
    "NAZOAUTHCTL_",
    "NAZOAUTH_ADMIN_PROVISION_",
];
const NON_CONFIG_NAZOAUTH_ENV_KEYS: &[&str] = &[
    "NAZOAUTH_MIGRATION_RUNTIME_ROLE",
    "NAZOAUTH_SERVER_CONFIG_FILE",
];
// File aliases are reserved for secret material that benefits from mounted-secret
// rotation and access controls. Ordinary scalar configuration (including URLs,
// endpoints, identifiers, flags, and limits) must be supplied directly.
const SECRET_FILE_INPUTS: &[(&str, &str)] = &[
    ("CLIENT_SECRET_PEPPER", "CLIENT_SECRET_PEPPER_FILE"),
    (
        "DYNAMIC_CLIENT_REGISTRATION_INITIAL_ACCESS_TOKEN",
        "DYNAMIC_CLIENT_REGISTRATION_INITIAL_ACCESS_TOKEN_FILE",
    ),
    (
        "OPENID4VC_DATA_ENCRYPTION_KEY",
        "OPENID4VC_DATA_ENCRYPTION_KEY_FILE",
    ),
    ("MFA_TOTP_ENCRYPTION_KEY", "MFA_TOTP_ENCRYPTION_KEY_FILE"),
    (
        "MFA_TOTP_PREVIOUS_ENCRYPTION_KEY",
        "MFA_TOTP_PREVIOUS_ENCRYPTION_KEY_FILE",
    ),
    (
        "SIGNING_KEY_ENCRYPTION_KEY",
        "SIGNING_KEY_ENCRYPTION_KEY_FILE",
    ),
    (
        "SIGNING_KEY_PREVIOUS_ENCRYPTION_KEY",
        "SIGNING_KEY_PREVIOUS_ENCRYPTION_KEY_FILE",
    ),
    (
        "OPENID4VCI_ISSUER_MANAGEMENT_TOKEN",
        "OPENID4VCI_ISSUER_MANAGEMENT_TOKEN_FILE",
    ),
    (
        "OPENID4VP_VERIFIER_MANAGEMENT_TOKEN",
        "OPENID4VP_VERIFIER_MANAGEMENT_TOKEN_FILE",
    ),
    ("PAIRWISE_SUBJECT_SECRET", "PAIRWISE_SUBJECT_SECRET_FILE"),
];
const ENV_CONFIG_KEYS: &[&str] = &[
    "MFA_FAILURE_WINDOW_SECONDS",
    "MFA_FAILURE_MAX_ATTEMPTS",
    "PENDING_MFA_SESSION_TTL_SECONDS",
    "ACCESS_TOKEN_TTL_SECONDS",
    "ADDITIONAL_SCOPES_SUPPORTED",
    "AUTH_CODE_TTL_SECONDS",
    "AUTH_RATE_LIMIT_MAX_REQUESTS",
    "AUTHORIZATION_SERVER_PROFILE",
    "AUDIT_ANCHOR_BATCH_SIZE",
    "AUDIT_ANCHOR_CA_BUNDLE",
    "AUDIT_ANCHOR_DATABASE_MAX_CONNECTIONS",
    "AUDIT_ANCHOR_DATABASE_URL",
    "AUDIT_ANCHOR_FRESHNESS_SECONDS",
    "AUDIT_ANCHOR_LOCK_TIMEOUT_SECONDS",
    "AUDIT_ANCHOR_MAX_ENVELOPE_BYTES",
    "AUDIT_ANCHOR_MAX_LAG_SECONDS",
    "AUDIT_ANCHOR_MODE",
    "AUDIT_ANCHOR_POLL_INTERVAL_SECONDS",
    "AUDIT_ANCHOR_RECEIPT_VERIFY_KEY",
    "AUDIT_ANCHOR_REQUEST_TIMEOUT_SECONDS",
    "AUDIT_ANCHOR_TOKEN",
    "AUDIT_ANCHOR_TOKEN_FILE",
    "AUDIT_ANCHOR_URL",
    "AUDIT_CLIENT_CREDENTIALS_ISSUANCE",
    "AVATAR_MAX_BYTES",
    "AVATAR_STORAGE_DIR",
    "BACKCHANNEL_LOGOUT_PRIVATE_ORIGINS",
    "BIND",
    "CLIENT_DELIVERY_TTL_SECONDS",
    "CLIENT_IP_HEADER_MODE",
    "CLIENT_SECRET_PEPPER",
    "CLIENT_SECRET_PEPPER_FILE",
    "CIBA_AUTH_REQ_ID_TTL_SECONDS",
    "CIBA_NOTIFICATION_PRIVATE_ORIGINS",
    "CIBA_PING_TLS_TRUST_BUNDLE",
    "CIBA_POLL_INTERVAL_SECONDS",
    "CIBA_SECURITY_PROFILE",
    "COOKIE_SECURE",
    "CORS_ALLOWED_ORIGINS",
    "CSRF_COOKIE_NAME",
    "FEDERATION_BINDING_COOKIE_NAME",
    "REMEMBERED_MFA_COOKIE_NAME",
    "DATABASE_URL",
    "DATABASE_MAX_CONNECTIONS",
    "DATA_DIR",
    "DEFAULT_AUDIENCE",
    "DEPLOYMENT_ID",
    "DEVICE_AUTHORIZATION_POLL_INTERVAL_SECONDS",
    "DEVICE_AUTHORIZATION_TTL_SECONDS",
    "DPOP_NONCE_POLICY",
    "DYNAMIC_CLIENT_REGISTRATION_INITIAL_ACCESS_TOKEN",
    "DYNAMIC_CLIENT_REGISTRATION_INITIAL_ACCESS_TOKEN_FILE",
    "ENABLE_OPENID4VCI_ISSUER",
    "ENABLE_OPENID4VP_VERIFIER",
    "ENABLE_DIRECTORY_OPENID4VCI_ISSUER",
    "ENABLE_DIRECTORY_OPENID4VP_VERIFIER",
    "EMAIL_CODE_DEV_RESPONSE_ENABLED",
    "EMAIL_CODE_PEER_COOLDOWN_SECONDS",
    "EMAIL_CODE_SEND_COOLDOWN_SECONDS",
    "EMAIL_CODE_TTL_SECONDS",
    "EMAIL_DELIVERY",
    "EMAIL_FROM",
    "EMAIL_SMTP_HOST",
    "EMAIL_SMTP_PASSWORD",
    "EMAIL_SMTP_PORT",
    "EMAIL_SMTP_TLS",
    "EMAIL_SMTP_USERNAME",
    "FRONTEND_BASE_URL",
    "FEDERATION_PROVIDER_CONFIGS",
    "FEDERATION_SAML_GATEWAY_AUDIENCE",
    "FEDERATION_SAML_GATEWAY_ENABLED",
    "FEDERATION_SAML_GATEWAY_ISSUER",
    "FEDERATION_SAML_GATEWAY_SECRET",
    "FAPI_HTTP_SIGNATURE_MAX_AGE_SECONDS",
    "FAPI_RESOURCE_DPOP_NONCE_POLICY",
    "ID_TOKEN_TTL_SECONDS",
    "INSTANCE_IDENTITY_DIR",
    "ISSUER",
    "LOGIN_FAILURE_IP_EMAIL_MAX_ATTEMPTS",
    "LOGIN_FAILURE_WINDOW_SECONDS",
    "MTLS_ENDPOINT_BASE_URL",
    "MTLS_CERTIFICATE_SOURCE",
    "MFA_TOTP_ENCRYPTION_KEY",
    "MFA_TOTP_ENCRYPTION_KEY_FILE",
    "MFA_TOTP_ENCRYPTION_KEY_ID",
    "MFA_TOTP_PREVIOUS_ENCRYPTION_KEY",
    "MFA_TOTP_PREVIOUS_ENCRYPTION_KEY_FILE",
    "MFA_TOTP_PREVIOUS_ENCRYPTION_KEY_ID",
    "OPENID4VC_DATA_ENCRYPTION_KEY",
    "OPENID4VC_DATA_ENCRYPTION_KEY_FILE",
    "OPENID4VC_CLIENT_ATTESTATION_JWKS_JSON",
    "OPENID4VC_CLIENT_ATTESTATION_ISSUER",
    "OPENID4VC_KEY_ATTESTATION_JWKS_JSON",
    "OPENID4VC_MDOC_ISSUING_COUNTRY",
    "OPENID4VC_REVOCATION_POLICY",
    "OPENID4VC_TRANSACTION_TTL_SECONDS",
    "OPENID4VCI_CREDENTIAL_CONFIGURATIONS_JSON",
    "OPENID4VCI_DEFERRED_CREDENTIAL_CONFIGURATIONS",
    "OPENID4VCI_ISSUER_MANAGEMENT_TOKEN",
    "OPENID4VCI_ISSUER_MANAGEMENT_TOKEN_FILE",
    "OPENID4VP_VERIFIER_MANAGEMENT_TOKEN",
    "OPENID4VP_VERIFIER_MANAGEMENT_TOKEN_FILE",
    "OPENID4VP_WALLET_AUTHORIZATION_ORIGINS",
    "SIGNING_EXTERNAL_COMMAND",
    "SIGNING_EXTERNAL_TIMEOUT_MS",
    "SIGNING_KEY_ENCRYPTION_KEY",
    "SIGNING_KEY_ENCRYPTION_KEY_FILE",
    "SIGNING_KEY_ENCRYPTION_KEY_ID",
    "SIGNING_KEY_PREVIOUS_ENCRYPTION_KEY",
    "SIGNING_KEY_PREVIOUS_ENCRYPTION_KEY_FILE",
    "SIGNING_KEY_PREVIOUS_ENCRYPTION_KEY_ID",
    "OTEL_ENABLED",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_PROTOCOL",
    "OTEL_EXPORTER_OTLP_TIMEOUT",
    "PAIRWISE_SUBJECT_SECRET",
    "PAIRWISE_SUBJECT_SECRET_FILE",
    "PAR_TTL_SECONDS",
    "PASSKEY_RP_ID",
    "PASSKEY_RP_NAME",
    "PASSKEY_ORIGIN",
    "PASSKEY_REQUIRE_USER_VERIFICATION",
    "PASSKEY_REQUIRE_USER_HANDLE",
    "PASSWORD_HASH_MAX_CONCURRENCY",
    "PASSWORD_HASH_QUEUE_TIMEOUT_MS",
    "PUBLIC_BASE_URL",
    "PROTECTED_RESOURCE_IDENTIFIER",
    "RATE_LIMIT_WINDOW_SECONDS",
    "REFRESH_TOKEN_TTL_SECONDS",
    "REQUEST_OBJECT_JTI_POLICY",
    "REMOTE_CLIENT_DOCUMENT_PRIVATE_ORIGINS",
    "REQUIRE_PUSHED_AUTHORIZATION_REQUESTS",
    "RUST_LOG",
    "RUNTIME_INSTANCE_ID",
    "SCIM_EVENT_RETENTION_SECONDS",
    "SECURITY_AUDIT_REQUIRE_LEAST_PRIVILEGE",
    "SESSION_COOKIE_NAME",
    "SESSION_TTL_SECONDS",
    "SIGNING_KEY_PREPUBLISH_SECONDS",
    "SIGNING_KEY_ROTATION_INTERVAL_SECONDS",
    "SUBJECT_TYPE",
    "TOKEN_MANAGEMENT_RATE_LIMIT_MAX_REQUESTS",
    "SCIM_DENIAL_RATE_LIMIT_MAX_REQUESTS",
    "TOKEN_RATE_LIMIT_MAX_REQUESTS",
    "TLS_BIND",
    "TLS_CERTIFICATE_FILE",
    "TLS_CLIENT_CA_FILE",
    "TLS_PRIVATE_KEY_FILE",
    "TLS_RELOAD_INTERVAL_SECONDS",
    "TRANSPORT_MODE",
    "TRUSTED_PROXY_CIDRS",
    "UI_ENABLED",
    "UI_STATIC_DIR",
];

fn is_known_config_key(key: &str) -> bool {
    ENV_CONFIG_KEYS.contains(&key)
        || server_config_extension().is_some_and(|extension| extension.config_keys.contains(&key))
}
// The server may share one allowlisted `.env.yaml` with the sidecar, but it
// must not materialize the sidecar's database URL, endpoint, or HMAC secret.
// `ConfigSource::load_for_audit_anchor_worker` deliberately opts into these
// keys; the server loader filters them before secret-file resolution.
const AUDIT_ANCHOR_WORKER_CONFIG_KEYS: &[&str] = &[
    "AUDIT_ANCHOR_BATCH_SIZE",
    "AUDIT_ANCHOR_CA_BUNDLE",
    "AUDIT_ANCHOR_DATABASE_MAX_CONNECTIONS",
    "AUDIT_ANCHOR_DATABASE_URL",
    "AUDIT_ANCHOR_LOCK_TIMEOUT_SECONDS",
    "AUDIT_ANCHOR_MAX_ENVELOPE_BYTES",
    "AUDIT_ANCHOR_POLL_INTERVAL_SECONDS",
    "AUDIT_ANCHOR_RECEIPT_VERIFY_KEY",
    "AUDIT_ANCHOR_REQUEST_TIMEOUT_SECONDS",
    "AUDIT_ANCHOR_TOKEN",
    "AUDIT_ANCHOR_TOKEN_FILE",
    "AUDIT_ANCHOR_URL",
];

#[derive(Clone, Debug)]
pub struct ConfigSource {
    file_values: HashMap<String, String>,
    env_values: HashMap<String, String>,
    generated_values: HashMap<String, String>,
    config_dir: PathBuf,
}

impl Default for ConfigSource {
    fn default() -> Self {
        Self {
            file_values: HashMap::new(),
            env_values: HashMap::new(),
            generated_values: HashMap::new(),
            config_dir: PathBuf::from("."),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ServerConfigPreparation {
    Ready,
    Created(PathBuf),
}

pub fn prepare_server_config(
    default_database_url: &str,
) -> anyhow::Result<ServerConfigPreparation> {
    prepare_server_config_in(".", default_database_url)
}

fn prepare_server_config_in(
    path: impl AsRef<Path>,
    default_database_url: &str,
) -> anyhow::Result<ServerConfigPreparation> {
    prepare_server_config_at(
        path,
        config_file_override_from_env().as_deref(),
        default_database_url,
    )
}

fn prepare_server_config_at(
    path: impl AsRef<Path>,
    config_file_override: Option<&str>,
    default_database_url: &str,
) -> anyhow::Result<ServerConfigPreparation> {
    let config_path = resolve_config_file(path.as_ref(), config_file_override);
    if config_path.exists() {
        return Ok(ServerConfigPreparation::Ready);
    }

    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&config_path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Ok(ServerConfigPreparation::Ready);
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to create initial {}", config_path.display()));
        }
    };
    let initial_config = fresh_initial_config(default_database_url)?;
    file.write_all(initial_config.as_bytes())
        .with_context(|| format!("failed to write initial {}", config_path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to persist initial {}", config_path.display()))?;

    Ok(ServerConfigPreparation::Created(config_path))
}

impl ConfigSource {
    pub fn load() -> anyhow::Result<Self> {
        Self::load_from_dir_with_env_filtered(".", std::env::vars(), true, true, false)
    }

    pub(crate) fn load_for_migrations() -> anyhow::Result<Self> {
        Self::load_for_migrations_from_dir_with_env(".", std::env::vars())
    }

    pub(crate) fn load_for_audit_anchor_worker() -> anyhow::Result<Self> {
        let mut source = Self::load_from_dir_with_env_mode(".", std::env::vars(), false, false)?;
        let config_dir = source.config_dir.clone();
        source.merge_secret_file_inputs(
            &config_dir,
            &[("AUDIT_ANCHOR_TOKEN", "AUDIT_ANCHOR_TOKEN_FILE")],
        )?;
        Ok(source)
    }

    pub(crate) fn load_without_secret_values() -> anyhow::Result<Self> {
        Self::load_from_dir_with_env_filtered(".", std::env::vars(), false, false, false)
    }

    fn load_for_migrations_from_dir_with_env(
        path: impl AsRef<Path>,
        env: impl IntoIterator<Item = (String, String)>,
    ) -> anyhow::Result<Self> {
        Self::load_from_dir_with_env_mode(path, env, false, false)
    }

    fn load_from_dir_with_env_mode(
        path: impl AsRef<Path>,
        env: impl IntoIterator<Item = (String, String)>,
        materialize_generated_secrets: bool,
        resolve_secret_files: bool,
    ) -> anyhow::Result<Self> {
        Self::load_from_dir_with_env_filtered(
            path,
            env,
            materialize_generated_secrets,
            resolve_secret_files,
            true,
        )
    }

    fn load_from_dir_with_env_filtered(
        path: impl AsRef<Path>,
        env: impl IntoIterator<Item = (String, String)>,
        materialize_generated_secrets: bool,
        resolve_secret_files: bool,
        include_worker_config: bool,
    ) -> anyhow::Result<Self> {
        Self::load_from_dir_with_config_file_override(
            path,
            config_file_override_from_env().as_deref(),
            env,
            materialize_generated_secrets,
            resolve_secret_files,
            include_worker_config,
        )
    }

    fn load_from_dir_with_config_file_override(
        path: impl AsRef<Path>,
        config_file_override: Option<&str>,
        env: impl IntoIterator<Item = (String, String)>,
        materialize_generated_secrets: bool,
        resolve_secret_files: bool,
        include_worker_config: bool,
    ) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let config_dir = std::fs::canonicalize(path).with_context(|| {
            format!(
                "failed to resolve configuration directory {}",
                path.display()
            )
        })?;
        let path = config_dir.as_path();
        let dotenv_path = path.join(UNSUPPORTED_DOTENV_FILE);
        if dotenv_path.exists() {
            bail!(".env is not supported; use .env.yaml");
        }

        let mut source = Self {
            config_dir: config_dir.clone(),
            ..Self::default()
        };
        let config_path = resolve_config_file(path, config_file_override);
        if config_path.exists() {
            source.merge_yaml_file_with_worker_policy(config_path, include_worker_config)?;
        }
        source.merge_env_with_worker_policy(env, include_worker_config)?;
        source.normalize_persistent_paths()?;
        if resolve_secret_files {
            source.merge_secret_file_inputs(path, SECRET_FILE_INPUTS)?;
        }
        if materialize_generated_secrets {
            source.merge_generated_secrets(path)?;
        }
        Ok(source)
    }

    pub fn required_string(&self, key: &str) -> anyhow::Result<String> {
        let Some(value) = self.optional_string(key) else {
            bail!("{key} is required");
        };
        Ok(value)
    }

    /// Recovery boundary selected by the statically installed state backend.
    pub fn transient_state_epoch(&self) -> anyhow::Result<uuid::Uuid> {
        let key = server_config_extension()
            .and_then(|extension| extension.state_epoch_key)
            .ok_or_else(|| anyhow::anyhow!("transient-state epoch configuration is unavailable"))?;
        let epoch = uuid::Uuid::parse_str(&self.required_string(key)?)
            .map_err(|_| anyhow::anyhow!("transient-state epoch must be a UUID"))?;
        if epoch.get_version_num() != 7 {
            anyhow::bail!("transient-state epoch must be a UUIDv7");
        }
        Ok(epoch)
    }

    pub fn optional_string(&self, key: &str) -> Option<String> {
        self.get(key)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.env_values
            .get(key)
            .or_else(|| self.file_values.get(key))
            .or_else(|| self.generated_values.get(key))
            .map(String::as_str)
    }

    pub fn string(&self, key: &str, default: &str) -> String {
        self.get(key).unwrap_or(default).to_owned()
    }

    pub fn parse<T>(&self, key: &str, default: T) -> anyhow::Result<T>
    where
        T: std::str::FromStr,
    {
        let Some(value) = self.get(key) else {
            return Ok(default);
        };
        let Ok(parsed) = value.parse() else {
            bail!("{key} must be a valid {}", std::any::type_name::<T>());
        };
        Ok(parsed)
    }

    pub fn bool(&self, key: &str, default: bool) -> anyhow::Result<bool> {
        let Some(value) = self.get(key) else {
            return Ok(default);
        };
        let Some(parsed) = parse_bool(value) else {
            bail!("{key} must be a boolean value");
        };
        Ok(parsed)
    }

    pub(crate) fn persistent_path(
        &self,
        key: &str,
        default: Option<&str>,
    ) -> anyhow::Result<PathBuf> {
        let value = self
            .optional_string(key)
            .or_else(|| default.map(ToOwned::to_owned))
            .ok_or_else(|| anyhow::anyhow!("{key} is required"))?;
        resolve_persistent_path(&self.config_dir, key, &value)
    }

    fn normalize_persistent_paths(&mut self) -> anyhow::Result<()> {
        let config_dir = &self.config_dir;
        for key in PERSISTENT_PATH_CONFIG_KEYS {
            if let Some(value) = self.file_values.get_mut(*key) {
                *value = resolve_persistent_path(config_dir, key, value)?
                    .display()
                    .to_string();
            }
            if let Some(value) = self.env_values.get_mut(*key) {
                *value = resolve_persistent_path(config_dir, key, value)?
                    .display()
                    .to_string();
            }
        }
        Ok(())
    }

    fn merge_yaml_file_with_worker_policy(
        &mut self,
        path: impl AsRef<Path>,
        include_worker_config: bool,
    ) -> anyhow::Result<()> {
        let path = path.as_ref();
        let file = File::open(path)
            .with_context(|| format!("failed to read required {}", path.display()))?;
        let value = yaml_serde::from_reader::<_, YamlValue>(file)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        let YamlValue::Mapping(values) = value else {
            bail!("{} must be a top-level key/value mapping", path.display());
        };
        for (key, value) in values {
            let Some(key) = key.as_str().map(str::trim).filter(|key| !key.is_empty()) else {
                bail!("{} contains a non-string or empty key", path.display());
            };
            if !is_known_config_key(key) {
                bail!("{} contains unknown config key {key}", path.display());
            }
            if !include_worker_config && AUDIT_ANCHOR_WORKER_CONFIG_KEYS.contains(&key) {
                continue;
            }
            let value = yaml_value_to_string(key, value)?;
            self.file_values.insert(key.to_owned(), value);
        }
        Ok(())
    }

    fn merge_env_with_worker_policy(
        &mut self,
        env: impl IntoIterator<Item = (String, String)>,
        include_worker_config: bool,
    ) -> anyhow::Result<()> {
        for (key, value) in env {
            if !is_known_config_key(&key) {
                if is_unknown_nazoauth_environment_key(&key) {
                    bail!("unknown NazoAuth environment config key {key}");
                }
                continue;
            }
            if !include_worker_config && AUDIT_ANCHOR_WORKER_CONFIG_KEYS.contains(&key.as_str()) {
                continue;
            }
            if key.trim().is_empty() {
                bail!("environment config key must not be empty");
            }
            self.env_values.insert(key, value);
        }
        Ok(())
    }

    fn merge_secret_file_inputs(
        &mut self,
        config_dir: &Path,
        inputs: &[(&str, &str)],
    ) -> anyhow::Result<()> {
        for (target_key, file_key) in inputs {
            if self.env_values.contains_key(*target_key) {
                continue;
            }
            if self.file_values.contains_key(*target_key) {
                continue;
            }
            if let Some(path) = self.env_values.get(*file_key) {
                let value = read_secret_input(config_dir, file_key, path)?;
                self.env_values.insert((*target_key).to_owned(), value);
                continue;
            }
            if let Some(path) = self.file_values.get(*file_key) {
                let value = read_secret_input(config_dir, file_key, path)?;
                self.file_values.insert((*target_key).to_owned(), value);
            }
        }
        Ok(())
    }

    fn merge_generated_secrets(&mut self, config_dir: &Path) -> anyhow::Result<()> {
        let data_dir = resolve_persistent_path(
            config_dir,
            "DATA_DIR",
            &self.string("DATA_DIR", DEFAULT_DATA_DIR),
        )?;
        let secrets_dir = data_dir.join(GENERATED_SECRETS_DIR);
        let mut required = vec![
            ("CLIENT_SECRET_PEPPER", "client-secret-pepper"),
            (
                "DYNAMIC_CLIENT_REGISTRATION_INITIAL_ACCESS_TOKEN",
                "dynamic-client-registration-initial-access-token",
            ),
        ];
        if self
            .get("SUBJECT_TYPE")
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("pairwise"))
        {
            required.push(("PAIRWISE_SUBJECT_SECRET", "pairwise-subject-secret"));
        }

        for (key, file_name) in required {
            if self.env_values.contains_key(key) || self.file_values.contains_key(key) {
                continue;
            }
            let value = read_or_create_generated_secret(&secrets_dir.join(file_name))?;
            self.generated_values.insert(key.to_owned(), value);
        }

        // These values are service-owned key material. Generate them once in
        // the persistent data directory when the corresponding capability is
        // configured, while preserving an explicitly supplied value/file.
        self.generate_secret_if_absent(
            "MFA_TOTP_ENCRYPTION_KEY",
            "mfa-totp-encryption-key",
            32,
            &secrets_dir,
        )?;
        let enable_issuer = self.bool("ENABLE_OPENID4VCI_ISSUER", false)?;
        let enable_verifier = self.bool("ENABLE_OPENID4VP_VERIFIER", false)?;
        if enable_issuer || enable_verifier {
            self.generate_secret_if_absent(
                "OPENID4VC_DATA_ENCRYPTION_KEY",
                "openid4vc-data-encryption-key",
                32,
                &secrets_dir,
            )?;
        }
        if enable_issuer {
            self.generate_secret_if_absent(
                "OPENID4VCI_ISSUER_MANAGEMENT_TOKEN",
                "openid4vci-issuer-management-token",
                GENERATED_SECRET_BYTES,
                &secrets_dir,
            )?;
        }
        if enable_verifier {
            self.generate_secret_if_absent(
                "OPENID4VP_VERIFIER_MANAGEMENT_TOKEN",
                "openid4vp-verifier-management-token",
                GENERATED_SECRET_BYTES,
                &secrets_dir,
            )?;
        }

        self.derive_key_id_if_absent("MFA_TOTP_ENCRYPTION_KEY", "MFA_TOTP_ENCRYPTION_KEY_ID");
        self.derive_key_id_if_absent(
            "MFA_TOTP_PREVIOUS_ENCRYPTION_KEY",
            "MFA_TOTP_PREVIOUS_ENCRYPTION_KEY_ID",
        );
        Ok(())
    }

    fn generate_secret_if_absent(
        &mut self,
        key: &str,
        file_name: &str,
        bytes: usize,
        secrets_dir: &Path,
    ) -> anyhow::Result<()> {
        if self.env_values.contains_key(key) || self.file_values.contains_key(key) {
            return Ok(());
        }
        let value = read_or_create_generated_secret_with_size(&secrets_dir.join(file_name), bytes)?;
        self.generated_values.insert(key.to_owned(), value);
        Ok(())
    }

    fn derive_key_id_if_absent(&mut self, key: &str, id_key: &str) {
        if self.get(id_key).is_some() {
            return;
        }
        let Some(value) = self.get(key) else {
            return;
        };
        let digest = blake3::hash(value.as_bytes()).to_hex();
        self.generated_values
            .insert(id_key.to_owned(), format!("generated-{}", &digest[..16]));
    }
}

fn read_secret_input(
    config_dir: &Path,
    key: &str,
    configured_path: &str,
) -> anyhow::Result<String> {
    let configured_path = configured_path.trim();
    if configured_path.is_empty() {
        bail!("{key} must not be empty");
    }
    let path = resolve_from_config_dir(config_dir, Path::new(configured_path));
    let value = std::fs::read_to_string(&path)
        .with_context(|| format!("failed to read {key} from {}", path.display()))?;
    let value = value.trim().to_owned();
    if value.is_empty() {
        bail!("{key} points to an empty secret file {}", path.display());
    }
    Ok(value)
}

fn resolve_from_config_dir(config_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        config_dir.join(path)
    }
}

fn is_unknown_nazoauth_environment_key(key: &str) -> bool {
    key.starts_with("NAZOAUTH_")
        && !NON_CONFIG_NAZOAUTH_ENV_KEYS.contains(&key)
        && !NON_CONFIG_NAZOAUTH_ENV_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix))
}

fn config_file_override_from_env() -> Option<String> {
    let value = std::env::var(CONFIG_FILE_OVERRIDE_ENV).ok()?;
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Resolve the effective configuration file: the `NAZOAUTH_SERVER_CONFIG_FILE`
/// override when set (absolute as-is, relative against the configuration
/// directory), `.env.yaml` in the configuration directory otherwise.
fn resolve_config_file(config_dir: &Path, override_value: Option<&str>) -> PathBuf {
    match override_value
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(configured) => {
            let configured = Path::new(configured);
            if configured.is_absolute() {
                configured.to_owned()
            } else {
                config_dir.join(configured)
            }
        }
        None => config_dir.join(CONFIG_FILE),
    }
}

fn resolve_persistent_path(
    config_dir: &Path,
    key: &str,
    configured: &str,
) -> anyhow::Result<PathBuf> {
    let configured = configured.trim();
    if configured.is_empty() {
        bail!("{key} must not be empty");
    }
    let configured_path = Path::new(configured);
    let relative = !configured_path.is_absolute();
    let canonical_config_dir = std::fs::canonicalize(config_dir).with_context(|| {
        format!(
            "failed to resolve configuration directory {}",
            config_dir.display()
        )
    })?;
    let candidate = if relative {
        canonical_config_dir.join(configured_path)
    } else {
        configured_path.to_owned()
    };
    let candidate = normalize_path_lexically(&candidate);
    let resolved = canonicalize_existing_prefix(&candidate)?;
    if relative && !resolved.starts_with(&canonical_config_dir) {
        bail!(
            "{key} relative path escapes configuration directory: {}",
            configured
        );
    }
    // Server identity reloads follow the operator's atomic activation link.
    // Keep its pathname after checking relative-path containment, rather than
    // pinning the certificate and key to the generation present at startup.
    if matches!(key, "TLS_CERTIFICATE_FILE" | "TLS_PRIVATE_KEY_FILE") {
        Ok(candidate)
    } else {
        Ok(resolved)
    }
}

fn normalize_path_lexically(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match normalized.components().next_back() {
                Some(Component::Normal(_)) => {
                    normalized.pop();
                }
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                _ => normalized.push(".."),
            },
            component => normalized.push(component.as_os_str()),
        }
    }
    normalized
}

fn canonicalize_existing_prefix(path: &Path) -> anyhow::Result<PathBuf> {
    let mut missing = Vec::new();
    let mut existing = path.to_owned();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            bail!("path has no existing ancestor: {}", path.display());
        };
        missing.push(name.to_owned());
        if !existing.pop() {
            bail!("path has no existing ancestor: {}", path.display());
        }
    }
    let mut resolved = std::fs::canonicalize(&existing)
        .with_context(|| format!("failed to resolve path {}", path.display()))?;
    for component in missing.iter().rev() {
        resolved.push(component);
    }
    Ok(resolved)
}

fn read_or_create_generated_secret(path: &Path) -> anyhow::Result<String> {
    read_or_create_generated_secret_with_size(path, GENERATED_SECRET_BYTES)
}

fn read_or_create_generated_secret_with_size(
    path: &Path,
    generated_bytes: usize,
) -> anyhow::Result<String> {
    if path.exists() {
        return read_generated_secret(path);
    }
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("generated secret path has no parent"))?;
    std::fs::create_dir_all(parent).with_context(|| {
        format!(
            "failed to create generated secret directory {}",
            parent.display()
        )
    })?;

    #[cfg(windows)]
    restrict_secret_directory_permissions(parent)?;

    let mut generated = vec![0_u8; generated_bytes];
    rand::rng().fill_bytes(&mut generated);
    let value = URL_SAFE_NO_PAD.encode(generated);
    let temporary_path = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("secret"),
        URL_SAFE_NO_PAD.encode(rand::random::<[u8; 12]>())
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut temporary = options.open(&temporary_path).with_context(|| {
        format!(
            "failed to create generated secret temporary file {}",
            temporary_path.display()
        )
    })?;
    temporary.write_all(value.as_bytes()).with_context(|| {
        format!(
            "failed to write generated secret {}",
            temporary_path.display()
        )
    })?;
    temporary.sync_all().with_context(|| {
        format!(
            "failed to persist generated secret {}",
            temporary_path.display()
        )
    })?;
    drop(temporary);

    match std::fs::hard_link(&temporary_path, path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            let _ = std::fs::remove_file(&temporary_path);
            return Err(error)
                .with_context(|| format!("failed to publish generated secret {}", path.display()));
        }
    }
    let _ = std::fs::remove_file(&temporary_path);
    #[cfg(unix)]
    File::open(parent)?.sync_all().with_context(|| {
        format!(
            "failed to persist generated secret directory {}",
            parent.display()
        )
    })?;
    read_generated_secret(path)
}

pub(crate) fn read_or_create_instance_identity_key(
    identity_dir: &Path,
    relative_path: impl AsRef<Path>,
) -> anyhow::Result<(PathBuf, String)> {
    let path = identity_dir.join(relative_path);
    let value = read_or_create_generated_secret_with_size(&path, 32)?;
    Ok((path, value))
}

fn read_generated_secret(path: &Path) -> anyhow::Result<String> {
    let value = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read generated secret {}", path.display()))?;
    let value = value.trim().to_owned();
    if value.len() < 32 {
        bail!(
            "generated secret {} is missing or malformed; restore it from backup instead of regenerating it",
            path.display()
        );
    }
    Ok(value)
}

#[cfg(windows)]
fn restrict_secret_directory_permissions(path: &Path) -> anyhow::Result<()> {
    // Restrict the secret directory before creating the file, so even its
    // initial inherited ACL is private. No readable temporary file is exposed.
    // Native ACL utilities are invoked directly, without a command shell.
    let identity = std::process::Command::new("whoami.exe")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .context("failed to read the Windows secret owner")?;
    anyhow::ensure!(
        identity.status.success(),
        "failed to read the Windows secret owner"
    );
    let identity = String::from_utf8_lossy(&identity.stdout);
    let sid = identity
        .trim()
        .rsplit(',')
        .next()
        .unwrap_or("")
        .trim_matches('"');
    anyhow::ensure!(
        sid.starts_with("S-1-")
            && sid
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'S' || byte == b'-'),
        "Windows secret owner SID is malformed"
    );
    let result = std::process::Command::new("icacls.exe")
        .arg(path)
        .args(["/inheritance:r", "/grant:r"])
        .arg(format!("*{sid}:(OI)(CI)(F)"))
        .arg("*S-1-5-18:(OI)(CI)(F)")
        .output()
        .context("failed to restrict the Windows secret ACL")?;
    anyhow::ensure!(
        result.status.success(),
        "failed to restrict generated secret {}",
        path.display()
    );
    Ok(())
}

fn yaml_value_to_string(key: &str, value: YamlValue) -> anyhow::Result<String> {
    match value {
        YamlValue::String(value) => Ok(value),
        YamlValue::Bool(value) => Ok(value.to_string()),
        YamlValue::Number(value) => Ok(value.to_string()),
        YamlValue::Sequence(values) => {
            let values = values
                .into_iter()
                .map(|value| yaml_value_to_string(key, value))
                .collect::<anyhow::Result<Vec<_>>>()?;
            Ok(values.join(","))
        }
        _ => bail!("{key} must be a scalar or a sequence of scalars"),
    }
}

fn parse_bool(value: &str) -> Option<bool> {
    let value = value.trim();
    if ["1", "true", "yes", "on"]
        .iter()
        .any(|candidate| value.eq_ignore_ascii_case(candidate))
    {
        Some(true)
    } else if ["0", "false", "no", "off"]
        .iter()
        .any(|candidate| value.eq_ignore_ascii_case(candidate))
    {
        Some(false)
    } else {
        None
    }
}

pub fn database_url(source: &ConfigSource) -> anyhow::Result<&str> {
    source
        .get("DATABASE_URL")
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .context("DATABASE_URL is required")
}

pub fn database_max_connections(source: &ConfigSource) -> anyhow::Result<usize> {
    let value = match source.get("DATABASE_MAX_CONNECTIONS") {
        None | Some("auto") => {
            let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
            cpus.saturating_mul(2)
        }
        Some(raw) => raw
            .parse::<usize>()
            .context("DATABASE_MAX_CONNECTIONS must be auto or a positive integer")?,
    };
    if value == 0 {
        bail!("DATABASE_MAX_CONNECTIONS must be greater than zero");
    }
    Ok(value)
}

#[cfg(test)]
#[path = "../tests/unit/config.rs"]
mod tests;
