#![cfg(feature = "embedded")]
use nazo_identity::TenantId;
use nazo_valkey::{ReplayStore, RespClient};
use std::time::Duration;
use uuid::Uuid;

#[tokio::test]
async fn replay_is_atomic_scoped_and_durable() {
    let path = std::env::temp_dir().join(format!("nazo-{}", Uuid::now_v7()));
    let epoch = Uuid::now_v7();
    let tenant = TenantId::new(Uuid::now_v7()).unwrap();
    let open = || RespClient::open_embedded(&path, Duration::from_secs(5), "test", epoch);
    let client = open().await.unwrap();
    client.health_check().await.unwrap();
    let store = ReplayStore::new(&client.for_tenant(tenant));
    let deadline = jiff::Timestamp::now().as_second() + 120;
    let results = futures_util::future::join_all(
        (0..16).map(|_| store.consume_jar("client", "proof", deadline)),
    )
    .await;
    assert_eq!(
        results.into_iter().filter(|r| *r.as_ref().unwrap()).count(),
        1
    );
    assert!(!store.consume_jar("client", "expired", 1).await.unwrap());
    assert!(store.consume_dpop("key", "id", 120).await.unwrap());
    assert!(!store.consume_dpop("key", "id", 120).await.unwrap());
    store.issue_dpop_nonce("nonce", 120).await.unwrap();
    assert!(store.validate_dpop_nonce("nonce").await.unwrap());
    let other = TenantId::new(Uuid::now_v7()).unwrap();
    assert!(
        ReplayStore::new(&client.for_tenant(other))
            .consume_jar("client", "proof", deadline)
            .await
            .unwrap()
    );
    drop(store);
    drop(client);
    let client = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(client) = open().await {
                break client;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        !ReplayStore::new(&client.for_tenant(tenant))
            .consume_jar("client", "proof", deadline)
            .await
            .unwrap()
    );
    drop(client);
    std::fs::remove_dir_all(path).unwrap();
}
