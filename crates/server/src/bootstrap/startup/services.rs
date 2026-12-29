use super::tenant_runtime::ProcessRuntime;
use super::*;

mod capabilities;
pub(super) mod factory;

pub(crate) use capabilities::application_capabilities;

pub(super) async fn build(
    process: &ProcessRuntime,
    settings: &Settings,
    transient_state: &nazo_oauth_server::ports::transient_state::ServerTransientStateBindings,
    keyset: nazo_key_management::KeyManager,
) -> anyhow::Result<Arc<nazoauth::NazoAuth>> {
    let mut capabilities = application_capabilities(
        settings,
        &process.persistence,
        transient_state,
        keyset.clone(),
    )?;
    capabilities.certificate_verifier = process.client_verifier.clone().map(|verifier| {
        Arc::new(crate::adapters::transport_facts::RustlsCertificateVerifier(
            verifier,
        )) as Arc<dyn nazoauth::capabilities::CertificateChainVerifier>
    });
    let mut builder = nazoauth::NazoAuthBuilder::new(
        settings.application_configuration(),
        capabilities,
        process.deployment.identity.runtime_instance_id(),
    )
    .with_deployment(process.deployment.clone());
    if let Some(source) = crate::keyctl::MdocCrlSource::from_settings(settings, keyset) {
        builder = builder.with_mdoc_crls(Arc::new(source));
    }
    let avatars = process
        .avatar_object_store
        .provider()
        .for_tenant(settings.tenant.context.tenant_id);
    builder = match avatars {
        ServerAvatarStorageCapability::Disabled => builder,
        ServerAvatarStorageCapability::Local { directory } => {
            let directory =
                directory.unwrap_or_else(|| settings.storage.avatar_storage_dir.clone());
            tokio::fs::create_dir_all(&directory).await?;
            builder.with_avatar_storage(crate::adapters::avatar_files::LocalAvatarStorage::new(
                directory,
            ))
        }
        ServerAvatarStorageCapability::Direct(storage) => {
            builder.with_direct_avatar_storage(storage)
        }
    };
    Ok(Arc::new(builder.build().await?))
}
