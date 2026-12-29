#![cfg(feature = "rocksdb")]

use std::{fs, process::Command};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nazo_persistence::TenantDirectoryStore;
use uuid::Uuid;

#[tokio::test]
async fn native_commands_reopen_the_same_local_directory() {
    let root = std::env::temp_dir().join(format!("nazo-db-{}", Uuid::now_v7()));
    fs::create_dir(&root).unwrap();
    let path = root.join("durable data");
    let database = url::Url::from_directory_path(&path).unwrap();
    let wrapping_key = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    let epoch = Uuid::now_v7().to_string();
    for command in ["migrate", "tenant-bootstrap"] {
        let status = Command::new(std::env::var_os("CARGO_BIN_EXE_nazoauth").unwrap())
            .current_dir(&root)
            .env_clear()
            .env("DATABASE_URL", database.as_str())
            .env("PUBLIC_BASE_URL", "http://127.0.0.1:8000")
            .env("SIGNING_KEY_ENCRYPTION_KEY_ID", "test")
            .env("SIGNING_KEY_ENCRYPTION_KEY", &wrapping_key)
            .env("VALKEY_STATE_EPOCH", &epoch)
            .env("SECURITY_AUDIT_REQUIRE_LEAST_PRIVILEGE", "false")
            .arg(command)
            .status()
            .unwrap();
        assert!(status.success(), "{command} failed");
    }
    let store = nazo_rocksdb::RocksDb::open(path).unwrap();
    let snapshot = store.load_active().await.unwrap();
    assert_eq!(snapshot.revision, 1);
    assert_eq!(snapshot.tenants.len(), 1);
    assert_eq!(
        snapshot.tenants[0].tenant,
        nazo_identity::TenantContext::default_system()
    );
    drop(store);
    fs::remove_dir_all(root).unwrap();
}
