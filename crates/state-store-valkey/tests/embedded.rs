#![cfg(feature = "embedded")]
use nazo_identity::TenantId;
use nazo_valkey::{RateDimension, RateLimitStore, ReplayStore, RespClient};
use std::time::Duration;
use uuid::Uuid;

#[tokio::test]
async fn embedded_replay_is_atomic_scoped_and_durable() {
    let path = tempfile::tempdir().unwrap();
    let epoch = Uuid::now_v7();
    let tenant = TenantId::new(Uuid::now_v7()).unwrap();
    let state = path.path().join("state");
    let open = || RespClient::open_embedded(&state, Duration::from_secs(5), "test", epoch);
    let client = open().await.unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(state.metadata().unwrap().permissions().mode() & 0o077, 0);
    }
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
    let nonce = Uuid::now_v7().to_string();
    store.issue_dpop_nonce(&nonce, 120).await.unwrap();
    assert!(store.validate_dpop_nonce(&nonce).await.unwrap());
    assert_eq!(
        RateLimitStore::new(&client.for_tenant(tenant))
            .increment(RateDimension::Token, "subject", 120)
            .await
            .unwrap(),
        1
    );
    let other = TenantId::new(Uuid::now_v7()).unwrap();
    assert!(
        ReplayStore::new(&client.for_tenant(other))
            .consume_jar("client", "proof", deadline)
            .await
            .unwrap()
    );
    drop(store);
    drop(client);
    let client = open().await.unwrap();
    let connection = client.for_tenant(tenant);
    let store = ReplayStore::new(&connection);
    assert!(
        !store
            .consume_jar("client", "proof", deadline)
            .await
            .unwrap()
    );
    assert!(!store.consume_dpop("key", "id", 120).await.unwrap());
    assert!(store.validate_dpop_nonce(&nonce).await.unwrap());
    assert_eq!(
        RateLimitStore::new(&connection)
            .increment(RateDimension::Token, "subject", 120)
            .await
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn embedded_expiry_epoch_and_open_exclusivity() {
    let path = tempfile::tempdir().unwrap();
    let epoch = Uuid::now_v7();
    let tenant = TenantId::new(Uuid::now_v7()).unwrap();
    let open = |id| RespClient::open_embedded(&path, Duration::from_secs(5), "test", id);
    let client = open(epoch).await.unwrap();
    assert!(open(epoch).await.is_err());
    let replay = ReplayStore::new(&client.for_tenant(tenant));
    assert!(replay.consume_dpop("key", "id", 1).await.unwrap());
    assert!(!replay.consume_dpop("key", "id", 60).await.unwrap());
    tokio::time::sleep(Duration::from_millis(1050)).await;
    assert!(replay.consume_dpop("key", "id", 60).await.unwrap());
    drop(replay);
    drop(client);
    let new_epoch = open(Uuid::now_v7()).await.unwrap();
    assert!(
        ReplayStore::new(&new_epoch.for_tenant(tenant))
            .consume_dpop("key", "id", 60)
            .await
            .unwrap()
    );
}
