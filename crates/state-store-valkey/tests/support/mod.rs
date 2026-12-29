use nazo_identity::TenantId;
use nazo_valkey::{RespClient, RespConnection};
use std::time::Duration;
use uuid::Uuid;

pub async fn embedded() -> (tempfile::TempDir, RespConnection) {
    let dir = tempfile::tempdir().unwrap();
    let client =
        RespClient::open_embedded(dir.path(), Duration::from_secs(5), "test", Uuid::now_v7())
            .await
            .unwrap();
    (
        dir,
        client.for_tenant(TenantId::new(Uuid::now_v7()).unwrap()),
    )
}
