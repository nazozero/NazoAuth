use super::*;
use uuid::Uuid;

#[cfg(feature = "embedded-state")]
#[tokio::test]
async fn omitted_url_reopens_the_same_store_as_an_explicit_data_directory_url() {
    use nazo_identity::TenantId;
    use nazo_valkey::ReplayStore;

    let dir = std::env::temp_dir().join(Uuid::now_v7().to_string());
    let epoch = Uuid::now_v7();
    let tenant = TenantId::new(Uuid::now_v7()).unwrap();
    let timeout = Duration::from_secs(5);
    let config =
        ConfigSource::from_owned_pairs_for_test([("DATA_DIR".into(), dir.display().to_string())]);
    let client = open_state(&config, "test", epoch, timeout).await.unwrap();
    assert!(
        ReplayStore::new(&client.for_tenant(tenant))
            .consume_dpop("test", "proof", 120)
            .await
            .unwrap()
    );
    drop(client);
    let url = url::Url::from_directory_path(dir.join("state")).unwrap();
    let config = ConfigSource::from_owned_pairs_for_test([("VALKEY_URL".into(), url.to_string())]);
    let client = open_state(&config, "test", epoch, timeout).await.unwrap();
    assert!(
        !ReplayStore::new(&client.for_tenant(tenant))
            .consume_dpop("test", "proof", 120)
            .await
            .unwrap()
    );
    drop(client);
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(feature = "embedded-state")]
#[test]
fn embedded_state_requires_a_local_absolute_directory() {
    for value in [
        "file:",
        "file:relative",
        "file:///",
        "file://remote/state",
        "file:///state?q",
        "file:///state#fragment",
    ] {
        assert!(
            crate::launchers::local_directory("VALKEY_URL", value).is_err(),
            "{value}"
        );
    }
}

#[tokio::test]
async fn explicit_invalid_endpoint_never_falls_back_to_local_state() {
    let config = ConfigSource::from_pairs_for_test([("VALKEY_URL", "")]);
    assert!(
        open_state(&config, "test", Uuid::now_v7(), Duration::from_secs(1))
            .await
            .is_err()
    );
}
