use super::*;

#[tokio::test]
async fn server_rejects_unavailable_audit_postures_before_opening_database() {
    let source = ConfigSource::from_pairs_for_test([("DATABASE_URL", "unused-database")]);
    let error = RocksDbLauncher
        .server_bindings(&source)
        .await
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .contains("SECURITY_AUDIT_REQUIRE_LEAST_PRIVILEGE=false")
    );
    let source = ConfigSource::from_pairs_for_test([
        ("DATABASE_URL", "unused-database"),
        ("SECURITY_AUDIT_REQUIRE_LEAST_PRIVILEGE", "false"),
        ("AUDIT_ANCHOR_MODE", "required"),
    ]);
    let error = RocksDbLauncher
        .server_bindings(&source)
        .await
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .contains("AUDIT_ANCHOR_MODE must be disabled")
    );
}

#[tokio::test]
async fn offline_operator_does_not_load_or_activate_server_totp_keys() {
    let path = std::env::temp_dir().join(format!("nazo-rocksdb-launcher-{}", uuid::Uuid::now_v7()));
    let source = ConfigSource::from_owned_pairs_for_test([
        (
            "DATABASE_URL".into(),
            url::Url::from_directory_path(&path).unwrap().to_string(),
        ),
        ("MFA_TOTP_ENCRYPTION_KEY_ID".into(), "existing-key".into()),
        (
            "MFA_TOTP_ENCRYPTION_KEY_FILE".into(),
            "unresolved-server-secret".into(),
        ),
    ]);
    let launcher =
        crate::launchers::persistence(crate::config::database_url(&source).unwrap()).unwrap();
    let operator = launcher.operator_persistence(&source).await.unwrap();
    assert_eq!(operator.schema_revision().await.unwrap(), "rocksdb:1");
    drop(operator);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn invalid_local_url_never_selects_a_different_database() {
    for url in [
        "file:relative",
        "file://remote/db",
        "file:///",
        "file:///db?mode=test",
        "file:///db#foo",
    ] {
        let source = ConfigSource::from_pairs_for_test([("DATABASE_URL", url)]);
        let launcher = crate::launchers::persistence(url).unwrap();
        assert!(
            launcher.operator_persistence(&source).await.is_err(),
            "{url}"
        );
    }
}
