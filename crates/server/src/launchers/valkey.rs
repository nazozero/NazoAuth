use crate::{
    cli::{LauncherFuture, TransientStateLauncher},
    config::{ConfigSource, ServerConfigExtension},
};
use nazo_oauth_server::ports::transient_state::ServerStateBackendBindings;
use nazo_valkey::RespClient;
use std::time::Duration;

/// Binds transient state once per server, before constructing tenant stores.
#[derive(Clone, Copy, Debug, Default)]
pub struct RespTransientStateLauncher;

pub use RespTransientStateLauncher as ValkeyTransientStateLauncher;

impl TransientStateLauncher for RespTransientStateLauncher {
    fn server_config_extension(&self) -> ServerConfigExtension {
        ServerConfigExtension::new(
            String::new(),
            vec![
                "VALKEY_COMMAND_TIMEOUT_MS",
                "VALKEY_STATE_EPOCH",
                "VALKEY_URL",
            ],
            "VALKEY_STATE_EPOCH",
        )
    }

    fn server_bindings<'a>(
        &'a self,
        source: &'a ConfigSource,
        deployment_id: &'a str,
    ) -> LauncherFuture<'a, ServerStateBackendBindings> {
        Box::pin(async move {
            let state_epoch = source.transient_state_epoch()?;
            let timeout = Duration::from_millis(source.parse("VALKEY_COMMAND_TIMEOUT_MS", 1_000)?);
            anyhow::ensure!(
                !timeout.is_zero(),
                "VALKEY_COMMAND_TIMEOUT_MS must be greater than zero"
            );
            let client = open_state(source, deployment_id, state_epoch, timeout).await?;
            Ok(nazo_oauth_server_valkey::server_state_bindings(client))
        })
    }
}

async fn open_state(
    source: &ConfigSource,
    deployment_id: &str,
    epoch: uuid::Uuid,
    timeout: Duration,
) -> anyhow::Result<RespClient> {
    let url = source.get("VALKEY_URL");
    #[cfg(feature = "embedded-state")]
    {
        let path = match url {
            None => source
                .persistent_path("DATA_DIR", Some(crate::config::DEFAULT_DATA_DIR))?
                .join("state"),
            Some(url) if url.starts_with("file:") => state_directory(url)?,
            Some(url) => return Ok(RespClient::connect(url, timeout, deployment_id, epoch).await?),
        };
        Ok(RespClient::open_embedded(path, timeout, deployment_id, epoch).await?)
    }
    #[cfg(not(feature = "embedded-state"))]
    {
        let url = url.unwrap_or("redis://127.0.0.1:6379/0");
        anyhow::ensure!(
            !url.starts_with("file:"),
            "file: VALKEY_URL requires the embedded-state feature"
        );
        Ok(RespClient::connect(url, timeout, deployment_id, epoch).await?)
    }
}

#[cfg(feature = "embedded-state")]
fn state_directory(url: &str) -> anyhow::Result<std::path::PathBuf> {
    let uri = url::Url::parse(url)?;
    anyhow::ensure!(
        url.starts_with("file:/")
            && uri.host().is_none()
            && uri.query().is_none()
            && uri.fragment().is_none(),
        "VALKEY_URL must name an absolute local file URL without query or fragment"
    );
    let path = uri
        .to_file_path()
        .map_err(|_| anyhow::anyhow!("invalid state directory"))?;
    anyhow::ensure!(
        path.parent().is_some(),
        "state directory cannot be the filesystem root"
    );
    Ok(path)
}

#[cfg(test)]
#[path = "../../tests/unit/launchers/valkey.rs"]
mod tests;
