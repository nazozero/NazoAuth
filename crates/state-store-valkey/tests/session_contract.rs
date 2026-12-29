use std::time::Duration;

use fred::interfaces::{ClientLike, KeysInterface};
use fred::prelude::{Builder, Config};
use nazo_identity::{
    SessionId, SessionRotationOutcome, SessionUpdateOutcome, SessionVersion, UserId,
    ports::SessionStorePort, session::SessionRecord,
};
use nazo_valkey::SessionStore;

async fn setup() -> Option<(SessionStore, fred::prelude::Client)> {
    let url = std::env::var("VALKEY_URL").ok();
    assert!(
        url.is_some() || std::env::var_os("CI").is_none(),
        "CI requires VALKEY_URL"
    );
    let url = url?;
    let connection = nazo_valkey::test_support::scoped_connect(&url, Duration::from_secs(1))
        .await
        .expect("an explicitly configured Valkey must be available");
    let inspector = Builder::from_config(Config::from_url(&url).unwrap())
        .build()
        .unwrap();
    inspector
        .init()
        .await
        .expect("an explicitly configured Valkey must be available");
    Some((SessionStore::new(&connection), inspector))
}

fn payload() -> SessionRecord {
    SessionRecord::new(
        UserId::new(uuid::Uuid::from_u128(1)).unwrap(),
        0,
        1_000,
        vec!["password".to_owned()],
        true,
        Some("oidc-sid".to_owned()),
    )
}

#[tokio::test]
async fn session_store_preserves_exact_key_payload_and_ttl() {
    let Some((store, inspector)) = setup().await else {
        return;
    };
    let sid = uuid::Uuid::now_v7().to_string();
    let key = nazo_valkey::test_support::state_storage_key(format!("oauth:session:v2:{sid}"));
    let value = payload();

    store.store(&sid, &value, 30).await.unwrap();

    assert_eq!(
        inspector.get::<String, _>(&key).await.unwrap(),
        r#"{"user_id":"00000000-0000-0000-0000-000000000001","authorization_epoch":0,"auth_time":1000,"amr":["password"],"pending_mfa":true,"oidc_sid":"oidc-sid"}"#
    );
    assert!((1..=30).contains(&inspector.ttl::<i64, _>(&key).await.unwrap()));
    assert_eq!(store.load(&sid).await.unwrap().unwrap().value(), &value);
}

#[tokio::test]
async fn session_load_rejects_a_record_without_current_mfa_state() {
    let Some((store, inspector)) = setup().await else {
        return;
    };
    let session_id = SessionId::new(format!("missing-mfa-state-{}", uuid::Uuid::now_v7()));
    let key = nazo_valkey::test_support::state_storage_key(format!(
        "oauth:session:v2:{}",
        session_id.as_str()
    ));
    inspector
        .set::<(), _, _>(
            &key,
            r#"{"user_id":"00000000-0000-0000-0000-000000000001","authorization_epoch":0,"auth_time":1000,"amr":["password"]}"#,
            None,
            None,
            false,
        )
        .await
        .unwrap();

    assert!(SessionStorePort::load(&store, &session_id).await.is_err());
}

#[tokio::test]
async fn session_compare_and_set_preserves_ttl_and_logged_in_rps() {
    let Some((store, inspector)) = setup().await else {
        return;
    };
    let sid = format!("bind-{}", uuid::Uuid::now_v7());
    let session_id = SessionId::new(sid.clone());
    let key = nazo_valkey::test_support::state_storage_key(format!("oauth:session:v2:{sid}"));
    store.store(&sid, &payload(), 30).await.unwrap();
    let before_ttl = inspector.ttl::<i64, _>(&key).await.unwrap();
    let snapshot = SessionStorePort::load(&store, &session_id)
        .await
        .unwrap()
        .unwrap();
    let mut replacement = snapshot.record().clone();
    replacement.add_logged_in_client("rp-a");
    replacement.add_logged_in_client("rp-a");
    replacement.add_logged_in_client("rp-b");

    assert_eq!(
        SessionStorePort::compare_and_set(&store, &session_id, snapshot.version(), &replacement)
            .await
            .unwrap(),
        SessionUpdateOutcome::Applied
    );
    let after = SessionStorePort::load(&store, &session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after.record().logged_in_client_ids(),
        &["rp-a".to_owned(), "rp-b".to_owned()]
    );
    let after_ttl = inspector.ttl::<i64, _>(&key).await.unwrap();
    assert!(after_ttl > 0 && after_ttl <= before_ttl);

    // The version is opaque bytes. A mismatch is a CAS conflict, not a decoding error.
    let wrong_version = SessionVersion::from_storage(vec![0xff]);
    assert_eq!(
        SessionStorePort::compare_and_set(&store, &session_id, &wrong_version, &payload())
            .await
            .unwrap(),
        SessionUpdateOutcome::Conflict
    );
    assert_eq!(
        SessionStorePort::rotate(
            &store,
            &session_id,
            &wrong_version,
            &SessionId::new(format!("mismatch-{}", uuid::Uuid::now_v7())),
            &payload(),
            30,
        )
        .await
        .unwrap(),
        SessionRotationOutcome::Conflict
    );
    assert_eq!(
        SessionStorePort::load(&store, &session_id)
            .await
            .unwrap()
            .unwrap()
            .record(),
        &replacement
    );
}

#[tokio::test]
async fn concurrent_session_rotation_has_exactly_one_winner_and_no_partial_state() {
    let Some((store, inspector)) = setup().await else {
        return;
    };
    let old_sid = format!("old-{}", uuid::Uuid::now_v7());
    let first_sid = format!("first-{}", uuid::Uuid::now_v7());
    let second_sid = format!("second-{}", uuid::Uuid::now_v7());
    let old_session_id = SessionId::new(old_sid.clone());
    let first_session_id = SessionId::new(first_sid.clone());
    let second_session_id = SessionId::new(second_sid.clone());
    let old = payload();
    let mut replacement = old.clone();
    replacement.set_pending_mfa(false);
    replacement.add_amr("mfa");
    store.store(&old_sid, &old, 30).await.unwrap();
    let stored = SessionStorePort::load(&store, &old_session_id)
        .await
        .unwrap()
        .unwrap();

    let (first, second) = tokio::join!(
        SessionStorePort::rotate(
            &store,
            &old_session_id,
            stored.version(),
            &first_session_id,
            &replacement,
            30
        ),
        SessionStorePort::rotate(
            &store,
            &old_session_id,
            stored.version(),
            &second_session_id,
            &replacement,
            30
        )
    );
    let results = [first.unwrap(), second.unwrap()];
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == SessionRotationOutcome::Applied)
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == SessionRotationOutcome::Conflict)
            .count(),
        1
    );
    assert!(
        SessionStorePort::load(&store, &old_session_id)
            .await
            .unwrap()
            .is_none()
    );
    let first_key =
        nazo_valkey::test_support::state_storage_key(format!("oauth:session:v2:{first_sid}"));
    let second_key =
        nazo_valkey::test_support::state_storage_key(format!("oauth:session:v2:{second_sid}"));
    let first_exists = inspector.exists::<i64, _>(first_key).await.unwrap();
    let second_exists = inspector.exists::<i64, _>(second_key).await.unwrap();
    assert_eq!(first_exists + second_exists, 1);
}

#[tokio::test]
async fn session_authentication_precision_roundtrips_and_malformed_precision_is_rejected() {
    let Some((store, inspector)) = setup().await else {
        return;
    };
    let sid = uuid::Uuid::now_v7().to_string();
    let key = nazo_valkey::test_support::state_storage_key(format!("oauth:session:v2:{sid}"));
    let mut value = payload();
    value.record_authentication_at(jiff::Timestamp::from_microsecond(1_000_500_001).unwrap());
    store.store(&sid, &value, 30).await.unwrap();
    let loaded = store.load(&sid).await.unwrap().unwrap();
    assert_eq!(loaded.value(), &value);
    assert_eq!(loaded.value().auth_time_micros(), Some(1_000_500_001));
    assert!((1..=30).contains(&inspector.ttl::<i64, _>(&key).await.unwrap()));
    let raw = inspector.get::<String, _>(&key).await.unwrap();
    let mut malformed: serde_json::Value = serde_json::from_str(&raw).unwrap();
    malformed["auth_time_micros"] = serde_json::json!(1_001_500_001_i64);
    inspector
        .set::<(), _, _>(&key, malformed.to_string(), None, None, false)
        .await
        .unwrap();
    assert!(store.load(&sid).await.is_err());
}

#[tokio::test]
async fn unversioned_sessions_require_fresh_login() {
    let Some((store, inspector)) = setup().await else {
        return;
    };
    let sid = uuid::Uuid::now_v7().to_string();
    let key = nazo_valkey::test_support::state_storage_key(format!("oauth:session:{sid}"));
    inspector
        .set::<(), _, _>(
            &key,
            "historical session",
            Some(fred::types::Expiration::EX(30)),
            None,
            false,
        )
        .await
        .unwrap();
    assert!(store.load(&sid).await.unwrap().is_none());
    inspector.del::<(), _>(&key).await.unwrap();
}

#[tokio::test]
async fn oidc_logout_preserves_ceremony_binding_across_mfa_rotation() {
    let Some((store, _)) = setup().await else {
        return;
    };
    logout_rotation(store).await;
}

async fn logout_rotation(store: SessionStore) {
    use nazo_identity::{ports::LoginSessionPort, session::UpstreamSession};
    let now = jiff::Timestamp::now().as_second();
    let mut federated = payload();
    federated.set_upstream(Some(UpstreamSession {
        subject_key: uuid::Uuid::now_v7().to_string(),
        sid_key: Some(uuid::Uuid::now_v7().to_string()),
        started_at: now - 1,
        expires_at: now + 80,
        encrypted_logout: Some("encrypted-logout-hint".into()),
    }));
    let old = SessionId::generate();
    let rotated = SessionId::generate();
    let independent = SessionId::generate();
    store.create(old.as_str(), &federated, 60).await.unwrap();
    store
        .create(independent.as_str(), &payload(), 60)
        .await
        .unwrap();
    let snapshot = SessionStorePort::load(&store, &old).await.unwrap().unwrap();
    assert_eq!(snapshot.record().upstream(), federated.upstream());
    let mut replacement = snapshot.record().clone();
    replacement.set_pending_mfa(false);
    replacement.record_authentication_at(jiff::Timestamp::from_second(now + 10).unwrap());
    replacement.add_amr("mfa");
    assert_eq!(
        store
            .rotate(&old, snapshot.version(), &rotated, &replacement, 60)
            .await
            .unwrap(),
        SessionRotationOutcome::Applied
    );
    assert_eq!(
        SessionStorePort::load(&store, &rotated)
            .await
            .unwrap()
            .unwrap()
            .record()
            .upstream(),
        federated.upstream(),
    );
    let scope = federated.upstream().unwrap().sid_key.as_deref().unwrap();
    store
        .revoke_upstream(scope, i64::MAX, now + 30)
        .await
        .unwrap();
    store
        .revoke_upstream(scope, now - 2, now + 30)
        .await
        .unwrap();
    assert!(
        SessionStorePort::load(&store, &rotated)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        SessionStorePort::load(&store, &independent)
            .await
            .unwrap()
            .is_some()
    );
    let stale = SessionId::generate();
    store.create(stale.as_str(), &federated, 60).await.unwrap();
    assert!(
        SessionStorePort::load(&store, &stale)
            .await
            .unwrap()
            .is_none()
    );

    let mut renewed = federated.upstream().unwrap().clone();
    renewed.started_at = now + 1;
    federated.set_upstream(Some(renewed.clone()));
    let later_token = SessionId::generate();
    store
        .create(later_token.as_str(), &federated, 60)
        .await
        .unwrap();
    assert!(
        SessionStorePort::load(&store, &later_token)
            .await
            .unwrap()
            .is_none()
    );
    renewed.sid_key = Some(uuid::Uuid::now_v7().to_string());
    let new = SessionId::generate();
    federated.set_upstream(Some(renewed));
    store.create(new.as_str(), &federated, 60).await.unwrap();
    assert!(
        SessionStorePort::load(&store, &new)
            .await
            .unwrap()
            .is_some()
    );
    let subject = federated.upstream().unwrap().subject_key.clone();
    store
        .revoke_upstream(&subject, now + 1, now + 30)
        .await
        .unwrap();
    assert!(
        SessionStorePort::load(&store, &new)
            .await
            .unwrap()
            .is_none()
    );

    let mut next = federated.upstream().unwrap().clone();
    next.sid_key = None;
    federated.set_upstream(Some(next.clone()));
    let same_second = SessionId::generate();
    store
        .create(same_second.as_str(), &federated, 60)
        .await
        .unwrap();
    assert!(
        SessionStorePort::load(&store, &same_second)
            .await
            .unwrap()
            .is_none()
    );

    next.started_at = now + 2;
    federated.set_upstream(Some(next));
    let later_ceremony = SessionId::generate();
    store
        .create(later_ceremony.as_str(), &federated, 60)
        .await
        .unwrap();
    assert!(
        SessionStorePort::load(&store, &later_ceremony)
            .await
            .unwrap()
            .is_some()
    );
    store
        .revoke_upstream(&subject, now + 3, now + 30)
        .await
        .unwrap();
    assert!(
        SessionStorePort::load(&store, &later_ceremony)
            .await
            .unwrap()
            .is_none()
    );
}

#[cfg(feature = "embedded")]
mod support;

#[cfg(feature = "embedded")]
#[tokio::test]
async fn embedded_session_contract() {
    let (_dir, conn) = support::embedded().await;
    logout_rotation(SessionStore::new(&conn)).await;
}
