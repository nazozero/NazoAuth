use crate::{
    cli::{LauncherFuture, TransientStateLauncher},
    config::{ConfigSource, ServerConfigExtension},
};
use nazo_oauth_server::ports::transient_state::ServerStateBackendBindings;

/// Binds the standalone RESP endpoint or an embedded Nazo-State directory.
#[derive(Clone, Copy, Debug, Default)]
pub struct RespTransientStateLauncher;

pub use RespTransientStateLauncher as ValkeyTransientStateLauncher;

impl TransientStateLauncher for RespTransientStateLauncher {
    fn server_config_extension(&self) -> ServerConfigExtension {
        ServerConfigExtension::new(
            "VALKEY_URL: \"redis://127.0.0.1:6379/0\"\n".to_owned(),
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
            let url = source.string("VALKEY_URL", "redis://127.0.0.1:6379/0");
            let command_timeout_ms = source.parse::<u64>("VALKEY_COMMAND_TIMEOUT_MS", 1_000)?;
            if command_timeout_ms == 0 {
                anyhow::bail!("VALKEY_COMMAND_TIMEOUT_MS must be greater than zero");
            }
            let timeout = std::time::Duration::from_millis(command_timeout_ms);
            let client = if url.starts_with("file:") {
                #[cfg(not(feature = "embedded-state"))]
                anyhow::bail!("file: VALKEY_URL requires the embedded-state feature");
                #[cfg(feature = "embedded-state")]
                {
                    let uri = url::Url::parse(&url)?;
                    anyhow::ensure!(
                        uri.query().is_none() && uri.fragment().is_none() && uri.host().is_none(),
                        "expected a local file URL without query or fragment"
                    );
                    let path = uri
                        .to_file_path()
                        .map_err(|_| anyhow::anyhow!("invalid state directory"))?;
                    nazo_valkey::RespClient::open_embedded(
                        path,
                        timeout,
                        deployment_id,
                        state_epoch,
                    )
                    .await?
                }
            } else {
                nazo_valkey::RespClient::connect(&url, timeout, deployment_id, state_epoch).await?
            };
            Ok(nazo_oauth_server_valkey::server_state_bindings(client))
        })
    }
}
