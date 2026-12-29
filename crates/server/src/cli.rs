//! Unified NazoAuth command-line entry point.

use std::{future::Future, path::PathBuf, pin::Pin, sync::Arc};

use anyhow::bail;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Read,
    path::Path,
};

use crate::{
    adapters::security::{
        configure_password_hash_limits, default_password_hash_max_concurrency,
        default_password_hash_queue_timeout_ms,
    },
    bootstrap::RegistrationSecretHasher,
    config::{ConfigSource, ServerConfigPreparation},
    settings::Settings,
};
use zeroize::Zeroizing;

const USAGE: &str = "usage: nazoauth <server|operator-task|audit-anchor-worker|release-identity|migrate|tenant-bootstrap|mdoc-import|mdoc-rotate|mdoc-revoke|admin-provision>";
const ADMIN_PROVISION_CREDENTIAL_FILE_ENV: &str = "NAZOAUTH_ADMIN_PROVISION_FILE";
const ADMIN_PROVISION_OPERATION_ID_ENV: &str = "NAZOAUTH_ADMIN_PROVISION_OPERATION_ID";
const ADMIN_PROVISION_DEPLOYMENT_ID_ENV: &str = "NAZOAUTH_ADMIN_PROVISION_DEPLOYMENT_ID";
const ADMIN_PROVISION_REJECTION_PREFIX: &str = "nazoauth-admin-provision-rejection=";
const MAX_ADMIN_PROVISION_CREDENTIAL_FILE_BYTES: u64 = 16 * 1024;

pub type LauncherFuture<'a, T> = Pin<Box<dyn Future<Output = anyhow::Result<T>> + Send + 'a>>;

pub type PersistenceSelector = fn(&str) -> anyhow::Result<&'static dyn PersistenceLauncher>;

/// Database-specific lifecycle supplied by a statically linked launcher.
/// Application commands only receive semantic capability bundles.
pub trait PersistenceLauncher: Send + Sync {
    fn server_bindings<'a>(
        &'a self,
        config: &'a ConfigSource,
    ) -> LauncherFuture<'a, crate::bootstrap::ServerPersistence>;

    fn operator_persistence<'a>(
        &'a self,
        config: &'a ConfigSource,
    ) -> LauncherFuture<'a, Arc<dyn crate::operator_task::OperatorPersistence>>;

    fn audit_exporter<'a>(
        &'a self,
        database_url: &'a str,
        database_max_connections: usize,
    ) -> LauncherFuture<'a, Arc<dyn nazo_persistence::SecurityAuditExporter>>;

    fn admin_provisioner<'a>(
        &'a self,
        config: &'a ConfigSource,
    ) -> LauncherFuture<'a, Arc<dyn nazo_persistence::AdminProvisionStore>>;
}

/// KV/transient-state lifecycle supplied independently from persistence.
///
/// Implementations own backend configuration, connection topology,
/// namespace/epoch policy, and tenant binding. They return semantic state
/// capabilities rather than a generic key/value client.
pub trait TransientStateLauncher: Send + Sync {
    fn server_config_extension(&self) -> crate::config::ServerConfigExtension;

    fn server_bindings<'a>(
        &'a self,
        config: &'a ConfigSource,
        deployment_id: &'a str,
    ) -> LauncherFuture<'a, nazo_oauth_server::ports::transient_state::ServerStateBackendBindings>;
}

/// Concrete object-store lifecycle. The generic server sees only the
/// tenant-bound avatar capability and a generic configuration extension.
pub trait AvatarObjectStoreLauncher: Send + Sync {
    fn server_config_extension(&self) -> crate::config::ServerConfigExtension;

    fn server_bindings<'a>(
        &'a self,
        config: &'a ConfigSource,
        deployment_id: &'a str,
    ) -> LauncherFuture<'a, crate::bootstrap::ServerAvatarObjectStoreBindings>;
}

pub async fn run(
    args: impl IntoIterator<Item = String>,
    default_database_url: &'static str,
    persistence: PersistenceSelector,
    transient_state: Arc<dyn TransientStateLauncher>,
    avatar_object_store: Arc<dyn AvatarObjectStoreLauncher>,
) -> anyhow::Result<()> {
    crate::config::install_server_config_extension(
        transient_state
            .server_config_extension()
            .merge(avatar_object_store.server_config_extension())?,
    )?;
    let args = args.into_iter().collect::<Vec<_>>();
    let usage = usage_for_args(&args);
    match Command::parse(args)? {
        Command::Help => {
            println!("{usage}");
            Ok(())
        }
        Command::Server => {
            run_server(
                default_database_url,
                persistence,
                transient_state.as_ref(),
                avatar_object_store.as_ref(),
            )
            .await
        }
        Command::OperatorTask => {
            let config = ConfigSource::load_for_migrations()?;
            let operator_persistence = open_operator(persistence, &config).await?;
            crate::operator_task::run(operator_persistence).await
        }
        Command::AuditAnchorWorker => run_audit_anchor_worker(persistence).await,
        Command::ReleaseIdentity => {
            println!(
                "{}",
                serde_json::to_string(&crate::operator_task::release_identity())?
            );
            Ok(())
        }
        Command::Migrate => {
            let config = ConfigSource::load_for_migrations()?;
            let operator_persistence = open_operator(persistence, &config).await?;
            crate::operator_task::migrate_and_initialize_tenant_directory(
                operator_persistence.as_ref(),
            )
            .await?;
            let runtime_config = ConfigSource::load()?;
            ensure_system_tenant_material(&runtime_config, operator_persistence.as_ref()).await?;
            Ok(())
        }
        Command::TenantBootstrap => {
            let config = ConfigSource::load_for_migrations()?;
            let initial_binding = Settings::initial_tenant_directory_binding(&config)?;
            let operator_persistence = open_operator(persistence, &config).await?;
            operator_persistence
                .initialize_tenant_directory(initial_binding)
                .await?;
            let runtime_config = ConfigSource::load()?;
            ensure_system_tenant_material(&runtime_config, operator_persistence.as_ref()).await?;
            Ok(())
        }
        Command::MdocManage { tenant_id, action } => {
            let migration_config = ConfigSource::load_for_migrations()?;
            let operator_persistence = open_operator(persistence, &migration_config).await?;
            let config = ConfigSource::load()?;
            let binding = operator_persistence
                .tenant_directory()
                .find_active_binding(nazo_identity::TenantId::new(tenant_id)?)
                .await?
                .ok_or_else(|| {
                    anyhow::anyhow!("mdoc management requires an active tenant binding")
                })?;
            crate::keyctl::operator_manage_mdoc(
                &config,
                &binding,
                operator_persistence.as_ref(),
                action,
            )
            .await?;
            Ok(())
        }
        Command::AdminProvision => run_admin_provision(persistence).await,
    }
}

async fn open_operator(
    persistence: PersistenceSelector,
    config: &ConfigSource,
) -> anyhow::Result<Arc<dyn crate::operator_task::OperatorPersistence>> {
    persistence(crate::config::database_url(config)?)?
        .operator_persistence(config)
        .await
}

async fn ensure_system_tenant_material(
    config: &ConfigSource,
    persistence: &dyn crate::operator_task::OperatorPersistence,
) -> anyhow::Result<()> {
    let system_tenant = nazo_identity::TenantContext::default_system().tenant_id;
    let binding = persistence
        .tenant_directory()
        .find_active_binding(system_tenant)
        .await?
        .ok_or_else(|| anyhow::anyhow!("tenant directory has no active system tenant"))?;
    let settings = Settings::from_directory_binding(config, &binding)?;
    if settings.modules.enable_openid4vci_issuer || settings.modules.enable_openid4vp_verifier {
        crate::keyctl::operator_generate_local_database_for_tenant(
            config,
            &binding,
            persistence,
            "ES256",
            &["credential".to_owned(), "presentation_request".to_owned()],
        )
        .await?;
    }
    Ok(())
}

async fn run_admin_provision(persistence: PersistenceSelector) -> anyhow::Result<()> {
    let config = ConfigSource::load().map_err(|_| admin_provision_input_error())?;
    let configured_deployment_id = config
        .required_string("DEPLOYMENT_ID")
        .map_err(|_| admin_provision_input_error())?;
    let operation_id = required_admin_provision_input(ADMIN_PROVISION_OPERATION_ID_ENV)?;
    let deployment_id = required_admin_provision_input(ADMIN_PROVISION_DEPLOYMENT_ID_ENV)?;
    validate_admin_provision_operation_id(&operation_id)?;
    validate_admin_provision_deployment_id(&deployment_id)?;
    if deployment_id != configured_deployment_id {
        return Err(admin_provision_input_error());
    }

    let credentials = read_admin_provision_credentials()?;
    let email = nazo_identity::email::normalize_email_address(&credentials.email)
        .map_err(|_| admin_provision_input_error())?;
    if !nazo_identity::registration::valid_new_password_length(&credentials.password) {
        return Err(admin_provision_input_error());
    }

    configure_password_hash_limits(
        config
            .parse(
                "PASSWORD_HASH_MAX_CONCURRENCY",
                default_password_hash_max_concurrency(),
            )
            .map_err(|_| admin_provision_error())?,
        config
            .parse(
                "PASSWORD_HASH_QUEUE_TIMEOUT_MS",
                default_password_hash_queue_timeout_ms(),
            )
            .map_err(|_| admin_provision_error())?,
    )
    .map_err(|_| admin_provision_error())?;
    let password_hash = nazo_identity::ports::SecretHashPort::hash_secret(
        &RegistrationSecretHasher,
        credentials.password,
    )
    .await
    .map_err(|_| admin_provision_error())?;

    let receipt = crate::config::database_url(&config)
        .and_then(persistence)
        .map_err(|_| admin_provision_error())?
        .admin_provisioner(&config)
        .await
        .map_err(|_| admin_provision_error())?
        .provision(nazo_persistence::AdminProvisionRequest {
            tenant: nazo_identity::TenantContext::default_system(),
            operation_id,
            deployment_id,
            email,
            password_hash,
        })
        .await
        .map_err(admin_provision_repository_error)?;
    let output = AdminProvisionOutput {
        schema: 1,
        operation_id: receipt.operation_id,
        deployment_id: receipt.deployment_id,
        user_id: receipt.user_id,
        email: receipt.email,
    };
    println!(
        "{}",
        serde_json::to_string(&output).map_err(|_| admin_provision_error())?
    );
    Ok(())
}

fn required_admin_provision_input(name: &str) -> anyhow::Result<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .ok_or_else(admin_provision_input_error)
}

fn validate_admin_provision_operation_id(value: &str) -> anyhow::Result<()> {
    nazo_operator_protocol::validate_file_identifier_value(value)
        .map_err(|_| admin_provision_input_error())
}

fn validate_admin_provision_deployment_id(value: &str) -> anyhow::Result<()> {
    nazo_operator_protocol::validate_file_identifier_value(value)
        .map_err(|_| admin_provision_input_error())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminProvisionCredentials {
    schema: u8,
    email: String,
    password: String,
}

#[derive(Serialize)]
struct AdminProvisionOutput {
    schema: u8,
    operation_id: String,
    deployment_id: String,
    user_id: uuid::Uuid,
    email: String,
}

fn read_admin_provision_credentials() -> anyhow::Result<AdminProvisionCredentials> {
    let path = required_admin_provision_input(ADMIN_PROVISION_CREDENTIAL_FILE_ENV)?;
    read_admin_provision_credentials_at(Path::new(&path))
}

fn read_admin_provision_credentials_at(path: &Path) -> anyhow::Result<AdminProvisionCredentials> {
    let metadata = fs::symlink_metadata(path).map_err(|_| admin_provision_input_error())?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_ADMIN_PROVISION_CREDENTIAL_FILE_BYTES
    {
        return Err(admin_provision_input_error());
    }
    let mut file = File::open(path).map_err(|_| admin_provision_input_error())?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    file.by_ref()
        .take(MAX_ADMIN_PROVISION_CREDENTIAL_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| admin_provision_input_error())?;
    if bytes.len() as u64 > MAX_ADMIN_PROVISION_CREDENTIAL_FILE_BYTES {
        return Err(admin_provision_input_error());
    }
    let credentials: AdminProvisionCredentials =
        serde_json::from_slice(&bytes).map_err(|_| admin_provision_input_error())?;
    if credentials.schema != 1 {
        return Err(admin_provision_input_error());
    }
    Ok(credentials)
}

fn admin_provision_error() -> anyhow::Error {
    anyhow::anyhow!("administrator provisioning failed")
}

fn admin_provision_input_error() -> anyhow::Error {
    eprintln!("{ADMIN_PROVISION_REJECTION_PREFIX}input");
    admin_provision_error()
}

fn admin_provision_repository_error(error: nazo_persistence::AdminProvisionError) -> anyhow::Error {
    let rejection = admin_provision_rejection_for_error(&error);
    if let Some(rejection) = rejection {
        eprintln!("{ADMIN_PROVISION_REJECTION_PREFIX}{rejection}");
    }
    admin_provision_error()
}

fn admin_provision_rejection_for_error(
    error: &nazo_persistence::AdminProvisionError,
) -> Option<&'static str> {
    match error {
        nazo_persistence::AdminProvisionError::InvalidInput => Some("input"),
        nazo_persistence::AdminProvisionError::EmailConflict => Some("email-conflict"),
        nazo_persistence::AdminProvisionError::OperationConflict => Some("operation-conflict"),
        nazo_persistence::AdminProvisionError::Unavailable
        | nazo_persistence::AdminProvisionError::Storage => None,
    }
}

async fn run_audit_anchor_worker(persistence: PersistenceSelector) -> anyhow::Result<()> {
    let config = ConfigSource::load_for_audit_anchor_worker()?;
    let _observability = crate::bootstrap::observability::init(&config)?;
    let (database_url, database_max_connections, worker_config) =
        crate::adapters::audit_anchor::worker_config_from_source(&config)?;
    let repository = persistence(&database_url)?
        .audit_exporter(&database_url, database_max_connections)
        .await?;
    tokio::select! {
        result = crate::adapters::audit_anchor::run_worker(repository, worker_config) => result,
        signal = tokio::signal::ctrl_c() => {
            signal?;
            Ok(())
        }
    }
}

async fn run_server(
    default_database_url: &'static str,
    persistence: PersistenceSelector,
    transient_state: &dyn TransientStateLauncher,
    avatar_object_store: &dyn AvatarObjectStoreLauncher,
) -> anyhow::Result<()> {
    match crate::config::prepare_server_config(default_database_url)? {
        ServerConfigPreparation::Ready => {}
        ServerConfigPreparation::Created(path) => {
            eprintln!(
                "Created initial configuration at {}. Continuing with secure generated defaults.",
                path.display()
            );
        }
    }
    let config = ConfigSource::load()?;
    let bindings = persistence(crate::config::database_url(&config)?)?
        .server_bindings(&config)
        .await?;
    let data_directory =
        config.persistent_path("DATA_DIR", Some(crate::config::DEFAULT_DATA_DIR))?;
    let operator_states = crate::operator_task::retention_state_directories(
        &data_directory,
        std::env::var_os("NAZOAUTH_OPERATOR_STATE_DIRECTORY").map(PathBuf::from),
    );
    let _retention_worker = crate::operator_task::start_retention_worker(operator_states);
    crate::bootstrap::run(config, bindings, transient_state, avatar_object_store).await
}

#[derive(Debug, Eq, PartialEq)]
enum Command {
    Help,
    Server,
    OperatorTask,
    AuditAnchorWorker,
    ReleaseIdentity,
    Migrate,
    TenantBootstrap,
    MdocManage {
        tenant_id: uuid::Uuid,
        action: crate::keyctl::MdocManagementAction,
    },
    AdminProvision,
}

impl Command {
    fn parse(args: impl IntoIterator<Item = String>) -> anyhow::Result<Self> {
        let args = args.into_iter().collect::<Vec<_>>();
        let usage = usage_for_args(&args);
        let mut args = args.into_iter();
        let _program = args.next();
        let Some(command) = args.next() else {
            bail!(usage);
        };
        match command.as_str() {
            "-h" | "--help" | "help" => {
                ensure_no_extra_args(args, command.as_str())?;
                Ok(Self::Help)
            }
            "server" => {
                ensure_no_extra_args(args, "server")?;
                Ok(Self::Server)
            }
            "operator-task" => {
                ensure_no_extra_args(args, "operator-task")?;
                Ok(Self::OperatorTask)
            }
            "audit-anchor-worker" => {
                ensure_no_extra_args(args, "audit-anchor-worker")?;
                Ok(Self::AuditAnchorWorker)
            }
            "release-identity" => {
                ensure_no_extra_args(args, "release-identity")?;
                Ok(Self::ReleaseIdentity)
            }
            "migrate" => {
                ensure_no_extra_args(args, "migrate")?;
                Ok(Self::Migrate)
            }
            "tenant-bootstrap" => {
                ensure_no_extra_args(args, "tenant-bootstrap")?;
                Ok(Self::TenantBootstrap)
            }
            "mdoc-import" | "mdoc-rotate" | "mdoc-revoke" => {
                let mut tenant_id = None;
                let mut source = None;
                let mut issuer_id = None;
                while let Some(argument) = args.next() {
                    let value = args.next().ok_or_else(|| {
                        anyhow::anyhow!("{command} requires a value for {argument}")
                    })?;
                    match argument.as_str() {
                        "--tenant" if tenant_id.is_none() => {
                            tenant_id = Some(
                                value
                                    .parse()
                                    .map_err(|_| anyhow::anyhow!("--tenant must be a UUID"))?,
                            )
                        }
                        "--from" if command == "mdoc-import" && source.is_none() => {
                            source = Some(PathBuf::from(value))
                        }
                        "--issuer-id" if command == "mdoc-revoke" && issuer_id.is_none() => {
                            issuer_id = Some(value)
                        }
                        _ => bail!(
                            "{command} does not accept duplicate or unknown argument {argument}"
                        ),
                    }
                }
                let tenant_id = tenant_id
                    .ok_or_else(|| anyhow::anyhow!("{command} requires --tenant <uuid>"))?;
                let action = match command.as_str() {
                    "mdoc-import" => {
                        crate::keyctl::MdocManagementAction::Import(source.ok_or_else(|| {
                            anyhow::anyhow!("mdoc-import requires --from <directory>")
                        })?)
                    }
                    "mdoc-rotate" => crate::keyctl::MdocManagementAction::Rotate,
                    _ => crate::keyctl::MdocManagementAction::Revoke {
                        issuer_id: issuer_id.ok_or_else(|| {
                            anyhow::anyhow!("mdoc-revoke requires --issuer-id <CRL-publication-id>")
                        })?,
                    },
                };
                Ok(Self::MdocManage { tenant_id, action })
            }
            "admin-provision" => {
                ensure_no_extra_args(args, "admin-provision")?;
                Ok(Self::AdminProvision)
            }
            _ => bail!("unknown command {command}\n{usage}"),
        }
    }
}

fn usage_for_args(args: &[String]) -> String {
    let program = args
        .first()
        .and_then(|value| std::path::Path::new(value).file_name())
        .and_then(std::ffi::OsStr::to_str)
        .filter(|value| !value.is_empty())
        .unwrap_or("nazoauth");
    if program == "nazoauth" {
        return USAGE.to_owned();
    }
    format!(
        "usage: {program} <server|operator-task|audit-anchor-worker|release-identity|migrate|tenant-bootstrap|mdoc-import|mdoc-rotate|mdoc-revoke|admin-provision>"
    )
}

fn ensure_no_extra_args(
    mut args: impl Iterator<Item = String>,
    command: &str,
) -> anyhow::Result<()> {
    if let Some(argument) = args.next() {
        bail!("{command} does not accept argument {argument}");
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/cli.rs"]
mod tests;
