//! Native environment capabilities for the shared tenant runtime.
use std::sync::Arc;

use nazo_identity::TenantDirectoryBinding;
use nazoauth::runtime::{TenantRuntime, TenantRuntimeBuildFuture, TenantRuntimeBuildPort};

use super::*;

pub(super) struct ProcessRuntime {
    pub(super) config: ConfigSource,
    pub(super) signing_key_wrapping_keys: nazo_key_management::SigningKeyWrappingKeyRing,
    pub(super) persistence: nazo_oauth_server::ports::persistence::ServerPersistenceBindings,
    pub(super) state_backend: nazo_oauth_server::ports::transient_state::ServerStateBackendBindings,
    pub(super) avatar_object_store: super::super::ServerAvatarObjectStoreBindings,
    pub(super) deployment: Arc<nazoauth::capabilities::DeploymentCapabilities>,
    pub(super) direct_tls: Option<crate::bootstrap::transport::DirectTlsListeners>,
    pub(super) client_verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
}

impl TenantRuntimeBuildPort for ProcessRuntime {
    fn build(&self, binding: &TenantDirectoryBinding) -> TenantRuntimeBuildFuture<'_> {
        let binding = binding.clone();
        Box::pin(async move {
            let settings = Settings::from_directory_binding(&self.config, &binding)?;
            let tenant_id = settings.tenant.context.tenant_id;
            let transient_state = self.state_backend.for_tenant(tenant_id).map_err(|error| {
                anyhow::anyhow!("tenant transient state binding failed: {error}")
            })?;
            let key_settings = settings.key_settings();
            let prepublish_window = key_settings.prepublish_window;
            let keys = nazo_key_management::KeyManager::load_or_create_database(
                key_settings,
                settings.external_key_signer(),
                tenant_id.as_uuid(),
                self.persistence
                    .provider()
                    .signing_key_repository(tenant_id.as_uuid()),
                self.signing_key_wrapping_keys.clone(),
            )
            .await?;
            let ciba = background::ciba_ping_worker(
                transient_state.provider().ciba_ping_deliveries(),
                &settings,
            )?;
            let application =
                services::build(self, &settings, &transient_state, keys.clone()).await?;
            let tasks = Arc::new(nazo_runtime_tokio::TenantTasks::new(
                application.clone(),
                keys,
                prepublish_window,
                ciba,
            ));
            Ok(Arc::new(TenantRuntime::new(binding, application, tasks)?))
        })
    }
}
