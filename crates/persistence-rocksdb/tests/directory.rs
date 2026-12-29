use nazo_persistence::{
    TenantDirectoryStore,
    directory_control::{
        DirectoryControlAction, DirectoryControlFrame, TenantDirectoryControlError,
        TenantDirectoryControlPort,
    },
};
use nazo_rocksdb::RocksDb;
use uuid::Uuid;

#[path = "support/tenancy.rs"]
mod tenancy;
use tenancy::provisioning;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_receipts_survive_reopen_and_checkpoint_preserves_the_prior_revision() {
    let path = std::env::temp_dir().join(format!("nazo-rocksdb-directory-{}", Uuid::new_v4()));
    let store = RocksDb::open(&path).unwrap();
    let actor = serde_json::json!({"controller":"test"});
    let request_hash = "a".repeat(64);
    let first = provisioning("first.example.test");
    let second = provisioning("second.example.test");
    let first_id = Uuid::now_v7().to_string();
    let second_id = Uuid::now_v7().to_string();
    let left = DirectoryControlFrame {
        deployment_id: "directory-test",
        jti: &first_id,
        request_sha256: &request_hash,
        actor: &actor,
        action: DirectoryControlAction::Create {
            expected_revision: 0,
            provisioning: Box::new(first.clone()),
        },
    };
    let right = DirectoryControlFrame {
        deployment_id: "directory-test",
        jti: &second_id,
        request_sha256: &request_hash,
        actor: &actor,
        action: DirectoryControlAction::Create {
            expected_revision: 0,
            provisioning: Box::new(second.clone()),
        },
    };
    let (a, b) = tokio::join!(
        store.execute_control_operation(left),
        store.execute_control_operation(right)
    );
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    let (chosen, jti, outcome) = if let Ok(outcome) = a {
        assert_eq!(b.unwrap_err(), TenantDirectoryControlError::Conflict);
        (first, first_id, outcome)
    } else {
        (second, second_id, b.unwrap())
    };
    assert_eq!(store.current_revision().await.unwrap(), 1);
    drop(store);
    let store = RocksDb::open(&path).unwrap();
    let replay = store
        .execute_control_operation(DirectoryControlFrame {
            deployment_id: "directory-test",
            jti: &jti,
            request_sha256: &request_hash,
            actor: &actor,
            action: DirectoryControlAction::Create {
                expected_revision: 0,
                provisioning: Box::new(chosen.clone()),
            },
        })
        .await
        .unwrap();
    assert_eq!(replay, outcome);
    assert_eq!(
        store.load_active().await.unwrap().tenants,
        vec![chosen.binding.clone()]
    );
    let mut collision = provisioning(&chosen.binding.external_host);
    let collision_id = Uuid::now_v7().to_string();
    assert!(
        store
            .execute_control_operation(DirectoryControlFrame {
                deployment_id: "directory-test",
                jti: &collision_id,
                request_sha256: &request_hash,
                actor: &actor,
                action: DirectoryControlAction::Create {
                    expected_revision: 1,
                    provisioning: Box::new(collision.clone())
                }
            })
            .await
            .is_err()
    );
    assert_eq!(store.current_revision().await.unwrap(), 1);
    assert!(
        store
            .find_active_binding(collision.binding.tenant.tenant_id)
            .await
            .unwrap()
            .is_none()
    );
    collision.binding.external_host = "recovered.example.test".into();
    collision.binding.issuer = "https://recovered.example.test".into();
    store
        .execute_control_operation(DirectoryControlFrame {
            deployment_id: "directory-test",
            jti: &collision_id,
            request_sha256: &"b".repeat(64),
            actor: &actor,
            action: DirectoryControlAction::Create {
                expected_revision: 1,
                provisioning: Box::new(collision),
            },
        })
        .await
        .unwrap();
    let before_disable = store.load_active().await.unwrap();
    assert_eq!(before_disable.revision, 2);
    assert_eq!(before_disable.tenants.len(), 2);
    let checkpoint = path.with_extension("checkpoint");
    store.checkpoint(&checkpoint).unwrap();
    let disable_id = Uuid::now_v7().to_string();
    store
        .execute_control_operation(DirectoryControlFrame {
            deployment_id: "directory-test",
            jti: &disable_id,
            request_sha256: &request_hash,
            actor: &actor,
            action: DirectoryControlAction::Disable {
                expected_revision: 2,
                tenant_id: chosen.binding.tenant.tenant_id,
            },
        })
        .await
        .unwrap();
    assert!(
        store
            .find_active_binding(chosen.binding.tenant.tenant_id)
            .await
            .unwrap()
            .is_none()
    );
    let current = store.load_active().await.unwrap();
    assert_eq!(current.revision, 3);
    assert_eq!(current.tenants.len(), 1);
    drop(store);

    let restored = RocksDb::open(&checkpoint).unwrap();
    assert_eq!(restored.load_active().await.unwrap(), before_disable);
    drop(restored);
    std::fs::remove_dir_all(checkpoint).unwrap();
    std::fs::remove_dir_all(path).unwrap();
}
