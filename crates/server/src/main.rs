#![forbid(unsafe_code)]

use std::sync::Arc;

use nazo_server::launchers::object_store::AvatarObjectStoreLauncher;
use nazo_server::launchers::valkey::RespTransientStateLauncher;
use nazo_server::launchers::{persistence, postgres::DEFAULT_DATABASE_URL};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    nazo_server::cli::run(
        std::env::args(),
        DEFAULT_DATABASE_URL,
        persistence,
        Arc::new(RespTransientStateLauncher),
        Arc::new(AvatarObjectStoreLauncher),
    )
    .await
}
