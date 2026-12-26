use super::*;
use crate::ErrorKind;
use std::time::Duration;

fn authorization() -> AvatarUploadAuthorization {
    AvatarUploadAuthorization {
        upload_id: Uuid::now_v7().to_string(),
        tenant_id: TenantId::new(Uuid::from_u128(1)).unwrap(),
        user_id: UserId::new(Uuid::now_v7()).unwrap(),
        expected_avatar_url: None,
        expected_avatar_revision: 0,
        staging_object_id: Uuid::now_v7().to_string(),
        expires_at: Timestamp::now() + jiff::SignedDuration::from_mins(1),
    }
}

#[test]
fn persisted_authorization_rejects_invalid_identity_and_expiry() {
    let original = serde_json::to_value(AvatarUploadWireState::from(&authorization())).unwrap();
    for (field, value) in [
        ("tenant_id", serde_json::json!(Uuid::nil())),
        ("user_id", serde_json::json!(Uuid::nil())),
        ("expires_at", serde_json::json!(i64::MAX)),
    ] {
        let mut malformed = original.clone();
        malformed[field] = value;
        let wire: AvatarUploadAuthorizationWire = serde_json::from_value(malformed).unwrap();
        assert_eq!(
            AvatarUploadAuthorization::try_from(wire)
                .unwrap_err()
                .kind(),
            ErrorKind::CorruptData
        );
    }
}

#[tokio::test]
async fn malformed_upload_state_cannot_be_claimed_or_published() {
    let Ok(url) = std::env::var("VALKEY_URL") else {
        return;
    };
    let connection = crate::test_support::scoped_connect(&url, Duration::from_secs(5))
        .await
        .expect("configured Valkey must be available");
    let store = AvatarUploadStateStore::new(&connection);
    let authorization = authorization();
    let key = AvatarUploadStateStore::key(&authorization.upload_id);
    command::set_ex(&connection, key.clone(), "not-json".to_owned(), 60)
        .await
        .unwrap();
    let lease = Timestamp::now() + jiff::SignedDuration::from_secs(30);
    assert_eq!(
        store
            .claim(authorization.user_id, &authorization.upload_id, lease)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::CorruptData
    );
    assert_eq!(
        store
            .transition(
                authorization.user_id,
                &authorization.upload_id,
                "1",
                AvatarEdit::Record {
                    version: "etag".into(),
                    id: "final".into()
                }
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::CorruptData
    );
    assert_eq!(
        store
            .transition(
                authorization.user_id,
                &authorization.upload_id,
                "1",
                AvatarEdit::Complete("final".into())
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::CorruptData
    );
    let mut malformed = serde_json::to_value(AvatarUploadWireState::from(&authorization)).unwrap();
    malformed["tenant_id"] = serde_json::json!(Uuid::nil());
    command::set_ex(&connection, key, malformed.to_string(), 60)
        .await
        .unwrap();
    assert_eq!(
        store
            .claim(authorization.user_id, &authorization.upload_id, lease)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::CorruptData
    );
}

#[tokio::test]
async fn upload_authorization_is_create_once_and_expiry_is_authoritative() {
    let Ok(url) = std::env::var("VALKEY_URL") else {
        return;
    };
    let connection = crate::test_support::scoped_connect(&url, Duration::from_secs(5))
        .await
        .expect("configured Valkey must be available");
    let store = AvatarUploadStateStore::new(&connection);
    let mut authorization = authorization();
    authorization.expires_at = Timestamp::now() - jiff::SignedDuration::from_secs(1);
    AvatarUploadStatePort::create(&store, &authorization, 60)
        .await
        .unwrap();
    assert!(matches!(
        AvatarUploadStatePort::create(&store, &authorization, 60).await,
        Err(RepositoryError::Conflict)
    ));
    assert_eq!(
        store
            .claim(
                authorization.user_id,
                &authorization.upload_id,
                Timestamp::now()
            )
            .await
            .unwrap(),
        AvatarUploadClaim::Missing
    );
    assert!(
        !AvatarUploadStatePort::complete(
            &store,
            authorization.user_id,
            &authorization.upload_id,
            "1",
            "final"
        )
        .await
        .unwrap()
    );
}

#[test]
fn initial_upload_state_contains_no_lease_or_future_stage_placeholders() {
    let value = serde_json::to_value(AvatarUploadWireState::from(&authorization())).unwrap();
    assert_eq!(value.as_object().unwrap().len(), 9);
    for field in [
        "ownership_token",
        "lease_until",
        "staged_version",
        "final_object_id",
    ] {
        assert!(
            value.get(field).is_none(),
            "unexpected initial field {field}"
        );
    }
}

#[tokio::test]
async fn generation_is_the_only_owner_state_and_completion_discards_preparation() {
    let Ok(url) = std::env::var("VALKEY_URL") else {
        return;
    };
    let connection = crate::test_support::scoped_connect(&url, Duration::from_secs(5))
        .await
        .expect("configured Valkey must be available");
    let store = AvatarUploadStateStore::new(&connection);
    let authorization = authorization();
    let key = AvatarUploadStateStore::key(&authorization.upload_id);
    AvatarUploadStatePort::create(&store, &authorization, 60)
        .await
        .unwrap();
    let deadline = deadline_ms(&connection, &key).await;
    let lease = Timestamp::now() + jiff::SignedDuration::from_secs(30);
    let AvatarUploadClaim::Pending {
        ownership_token: first,
        ..
    } = store
        .claim(authorization.user_id, &authorization.upload_id, lease)
        .await
        .unwrap()
    else {
        panic!("pending authorization expected");
    };
    let raw = command::get(&connection, key.clone())
        .await
        .unwrap()
        .unwrap();
    let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(value.get("ownership_token").is_none());
    assert_eq!(value["claim_generation"].to_string(), first);
    assert!(
        AvatarUploadStatePort::release(
            &store,
            authorization.user_id,
            &authorization.upload_id,
            &first,
        )
        .await
        .unwrap()
    );
    assert!(
        !store
            .record_candidate(
                authorization.user_id,
                &authorization.upload_id,
                &first,
                "etag",
                "final",
            )
            .await
            .unwrap(),
        "the unchanged generation without a live lease grants no authority"
    );
    let AvatarUploadClaim::Pending {
        ownership_token: second,
        ..
    } = store
        .claim(authorization.user_id, &authorization.upload_id, lease)
        .await
        .unwrap()
    else {
        panic!("released authorization must be reclaimable");
    };
    assert_ne!(first, second);
    assert!(
        !store
            .record_candidate(
                authorization.user_id,
                &authorization.upload_id,
                &first,
                "etag",
                "final",
            )
            .await
            .unwrap()
    );
    assert!(
        store
            .record_candidate(
                authorization.user_id,
                &authorization.upload_id,
                &second,
                "etag",
                "final",
            )
            .await
            .unwrap()
    );
    assert!(
        AvatarUploadStatePort::complete(
            &store,
            authorization.user_id,
            &authorization.upload_id,
            &second,
            "final",
        )
        .await
        .unwrap()
    );
    let raw = command::get(&connection, key.clone())
        .await
        .unwrap()
        .unwrap();
    let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "status": "completed",
            "user_id": authorization.user_id.as_uuid(),
            "expires_at": authorization.expires_at.as_second(),
            "final_object_id": "final",
        })
    );
    let after = deadline_ms(&connection, &key).await;
    assert_eq!(
        after, deadline,
        "no transition may renew the storage deadline"
    );
    assert_eq!(
        store
            .claim(authorization.user_id, &authorization.upload_id, lease)
            .await
            .unwrap(),
        AvatarUploadClaim::Completed {
            final_object_id: "final".to_owned(),
        }
    );
}

async fn deadline_ms(connection: &RespConnection, key: &str) -> i64 {
    use fred::prelude::LuaInterface;
    let key = connection.state_key(key.to_owned());
    match &connection.client {
        Transport::Remote(client) => client
            .eval(
                "return redis.call('PEXPIRETIME', KEYS[1])",
                vec![key],
                Vec::<String>::new(),
            )
            .await
            .unwrap(),
        #[cfg(feature = "embedded")]
        Transport::Embedded(db) => db.snapshot(&key).unwrap().unwrap().1,
    }
}
