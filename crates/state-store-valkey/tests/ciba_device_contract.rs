use std::time::Duration;

use fred::interfaces::{ClientLike, KeysInterface};
use fred::prelude::{Builder, Config, Expiration};
use jiff::Timestamp;
use nazo_auth::{
    CibaAtomicResult, CibaAuthenticationContext, CibaDecision, CibaPingFinishOutcome,
    CibaPingFinishResult, CibaPingNotification, CibaPingNotificationStatus, CibaPollCommit,
    CibaRequestState, CibaService, CibaStatus, DeviceAuthorizationApproval,
    DeviceAuthorizationPayload, DeviceAuthorizationState, DeviceCreateResult,
    DeviceDecisionFailure, DeviceGrantService, DevicePollCommit, DevicePollFailure,
};
use nazo_valkey::{CibaStore, DeviceStore, ValkeyConnection};
use serde_json::json;

static CIBA_PING_DELIVERY_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn ciba_approval_context(auth_time: i64) -> CibaAuthenticationContext {
    CibaAuthenticationContext {
        auth_time,
        amr: vec!["pwd".to_owned()],
        oidc_sid: Some("ciba-contract-session".to_owned()),
    }
}

async fn setup() -> Option<(ValkeyConnection, fred::prelude::Client)> {
    let url = std::env::var("VALKEY_URL").ok()?;
    let connection = nazo_valkey::test_support::scoped_connect(&url, Duration::from_secs(1))
        .await
        .unwrap();
    let inspector = Builder::from_config(Config::from_url(&url).unwrap())
        .build()
        .unwrap();
    inspector
        .init()
        .await
        .expect("explicit Valkey must be available");
    Some((connection, inspector))
}

async fn server_time(client: &fred::prelude::Client) -> i64 {
    use fred::interfaces::LuaInterface;
    client
        .eval::<String, _, _, _>(
            "return tostring(redis.call('TIME')[1])",
            Vec::<String>::new(),
            Vec::<String>::new(),
        )
        .await
        .unwrap()
        .parse()
        .unwrap()
}

#[tokio::test]
async fn ciba_cas_preserves_exact_key_payload_deadline_and_single_winner() {
    let Some((connection, inspector)) = setup().await else {
        return;
    };
    let store = CibaStore::new(&connection);
    let auth_req_id = format!("ciba-{}", uuid::Uuid::now_v7());
    let key = nazo_valkey::test_support::state_storage_key(format!(
        "oauth:ciba:{}",
        blake3::hash(auth_req_id.as_bytes()).to_hex()
    ));
    let now = server_time(&inspector).await;
    let mut state = CibaRequestState {
        client_id: "client-a".to_owned(),
        user_id: uuid::Uuid::from_u128(1),
        scopes: vec!["openid".to_owned()],
        audiences: vec!["resource".to_owned()],
        acr: None,
        authentication_context: None,
        binding_message: Some("确认 \"device\"\nrequest".to_owned()),
        issued_at: now,
        status: CibaStatus::Pending,
        interval_seconds: 5,
        expires_at: now + 60,
        retention_expires_at: now + 180,
        last_poll_at: None,
        ping_notification: None,
    };
    assert!(store.load(&auth_req_id).await.unwrap().is_none());
    assert_eq!(
        store.create(&auth_req_id, &state).await.unwrap(),
        CibaAtomicResult::Applied
    );
    assert_eq!(
        inspector.expire_time::<i64, _>(&key).await.unwrap(),
        state.retention_expires_at
    );
    let raw = serde_json::to_string_pretty(&state).unwrap();
    inspector
        .set::<(), _, _>(&key, &raw, Some(Expiration::KEEPTTL), None, false)
        .await
        .unwrap();
    let stored = store.load(&auth_req_id).await.unwrap().unwrap();
    assert_eq!(stored.version().comparison_token(), raw);
    assert_eq!(
        stored.version().retention_expires_at(),
        state.retention_expires_at
    );
    assert_eq!(stored.state(), &state);
    state.last_poll_at = Some(now + 1);
    let mut other = state.clone();
    other.interval_seconds = 10;
    let (first, second) = tokio::join!(
        store.replace(&auth_req_id, stored.version(), &state),
        store.replace(&auth_req_id, stored.version(), &other)
    );
    assert_eq!(
        [first.unwrap(), second.unwrap()]
            .iter()
            .filter(|r| **r == CibaAtomicResult::Applied)
            .count(),
        1
    );
    assert!(inspector.persist::<bool, _>(&key).await.unwrap());
    assert_eq!(
        store.load(&auth_req_id).await.unwrap_err().kind(),
        nazo_valkey::ErrorKind::Protocol
    );
    inspector
        .set::<(), _, _>(&key, "not-json", Some(Expiration::EX(60)), None, false)
        .await
        .unwrap();
    assert_eq!(
        store.load(&auth_req_id).await.unwrap_err().kind(),
        nazo_valkey::ErrorKind::Protocol
    );
    inspector.del::<i64, _>(&key).await.unwrap();
    assert!(store.load(&auth_req_id).await.unwrap().is_none());
}

#[tokio::test]
async fn ciba_cas_rejects_an_expired_authorization_without_mutating_state() {
    let Some((connection, inspector)) = setup().await else {
        return;
    };
    let store = CibaStore::new(&connection);
    let auth_req_id = format!("ciba-authorization-expired-{}", uuid::Uuid::now_v7());
    let now = server_time(&inspector).await;
    let state = CibaRequestState {
        client_id: "deadline-client".to_owned(),
        user_id: uuid::Uuid::from_u128(2),
        scopes: vec!["openid".to_owned()],
        audiences: vec!["resource".to_owned()],
        acr: None,
        authentication_context: None,
        binding_message: None,
        issued_at: now,
        status: CibaStatus::Pending,
        interval_seconds: 5,
        expires_at: now + 60,
        retention_expires_at: now + 180,
        last_poll_at: None,
        ping_notification: None,
    };
    assert_eq!(
        store.create(&auth_req_id, &state).await.unwrap(),
        CibaAtomicResult::Applied
    );
    let stored = store.load(&auth_req_id).await.unwrap().unwrap();
    let mut replacement = state.clone();
    replacement.status = CibaStatus::Approved;
    replacement.authentication_context = Some(ciba_approval_context(now));
    assert_eq!(
        store
            .replace_with_authorization_deadline(
                &auth_req_id,
                stored.version(),
                &replacement,
                Some(now),
            )
            .await
            .unwrap(),
        CibaAtomicResult::DeadlineElapsed
    );
    assert_eq!(
        store
            .delete_with_authorization_deadline(&auth_req_id, stored.version(), Some(now))
            .await
            .unwrap(),
        CibaAtomicResult::DeadlineElapsed
    );
    assert_eq!(
        store.load(&auth_req_id).await.unwrap().unwrap().state(),
        &state
    );
    let expired_id = format!("ciba-create-auth-expired-{}", uuid::Uuid::now_v7());
    let mut expired_state = state.clone();
    expired_state.expires_at = now;
    assert!(expired_state.retention_expires_at > server_time(&inspector).await);
    assert_eq!(
        store
            .create_with_authorization_deadline(&expired_id, &expired_state, Some(now))
            .await
            .unwrap(),
        CibaAtomicResult::DeadlineElapsed
    );
    assert!(
        store.load(&expired_id).await.unwrap().is_none(),
        "Lua create must not write expired authority despite live retention"
    );
    assert_eq!(
        store.create(&expired_id, &expired_state).await.unwrap(),
        CibaAtomicResult::Applied
    );
    let expired = store.load(&expired_id).await.unwrap().unwrap();
    assert_eq!(
        store
            .replace_with_authorization_deadline(
                &expired_id,
                expired.version(),
                &replacement,
                Some(now)
            )
            .await
            .unwrap(),
        CibaAtomicResult::DeadlineElapsed
    );
    assert_eq!(
        store.load(&expired_id).await.unwrap().unwrap().state(),
        &expired_state
    );
    assert_eq!(
        store
            .delete_with_authorization_deadline(&expired_id, expired.version(), None)
            .await
            .unwrap(),
        CibaAtomicResult::Applied,
        "ordinary expired cleanup must remain available"
    );
    assert!(store.load(&expired_id).await.unwrap().is_none());
    store.delete(&auth_req_id, stored.version()).await.unwrap();
}

#[tokio::test]
async fn concurrent_approved_ciba_polls_preserve_retryable_state_until_durable_commit() {
    let Some((connection, inspector)) = setup().await else {
        return;
    };
    let auth_req_id = format!("ciba-approved-{}", uuid::Uuid::now_v7());
    let now = server_time(&inspector).await;
    let state = CibaRequestState {
        client_id: "client-a".to_owned(),
        user_id: uuid::Uuid::from_u128(1),
        scopes: vec!["openid".to_owned()],
        audiences: vec!["resource".to_owned()],
        acr: None,
        authentication_context: Some(ciba_approval_context(now)),
        binding_message: None,
        issued_at: now,
        status: CibaStatus::Approved,
        interval_seconds: 5,
        expires_at: now + 60,
        retention_expires_at: now + 180,
        last_poll_at: None,
        ping_notification: None,
    };
    let store = CibaStore::new(&connection);
    assert_eq!(
        store.create(&auth_req_id, &state).await.unwrap(),
        CibaAtomicResult::Applied
    );
    let key = nazo_valkey::test_support::state_storage_key(format!(
        "oauth:ciba:{}",
        blake3::hash(auth_req_id.as_bytes()).to_hex()
    ));
    let deadline = inspector.expire_time::<i64, _>(&key).await.unwrap();
    let first = CibaService::new(store.clone());
    let second = CibaService::new(store);
    let first_stored = first.load(&auth_req_id).await.unwrap().unwrap();
    let second_stored = second.load(&auth_req_id).await.unwrap().unwrap();
    let (first_result, second_result) = tokio::join!(
        first.poll(&auth_req_id, "client-a", first_stored, || now),
        second.poll(&auth_req_id, "client-a", second_stored, || now)
    );
    assert_eq!(
        [first_result, second_result]
            .into_iter()
            .filter(|result| matches!(result, Ok(CibaPollCommit::Approved(_))))
            .count(),
        2,
        "poll prepares issuance; PostgreSQL owns the final single-use fence"
    );
    let retained = first.load(&auth_req_id).await.unwrap().unwrap();
    assert_eq!(retained.state(), &state);
    assert_eq!(
        inspector.expire_time::<i64, _>(&key).await.unwrap(),
        deadline
    );
    inspector.del::<i64, _>(&key).await.unwrap();
}

#[tokio::test]
async fn ciba_decision_atomically_schedules_and_terminally_acks_ping_delivery() {
    let _ping_delivery_guard = CIBA_PING_DELIVERY_TEST_LOCK.lock().await;
    let Some((connection, inspector)) = setup().await else {
        return;
    };
    ping_delivery_contract(connection, server_time(&inspector).await).await;
}

async fn schedule_ping(store: &CibaStore, now: i64) -> String {
    let auth_req_id = format!("ciba-ping-{}", uuid::Uuid::now_v7());
    let user_id = uuid::Uuid::from_u128(7);
    let state = CibaRequestState {
        client_id: "ping-client".to_owned(),
        user_id,
        scopes: vec!["openid".to_owned()],
        audiences: vec!["resource".to_owned()],
        acr: None,
        authentication_context: None,
        binding_message: None,
        issued_at: now,
        status: CibaStatus::Pending,
        interval_seconds: 5,
        expires_at: now + 60,
        retention_expires_at: now + 180,
        last_poll_at: None,
        ping_notification: Some(CibaPingNotification {
            auth_req_id: None,
            endpoint: "https://client.example/ciba-notification".to_owned(),
            client_notification_token: Some("notification-token-0123456789".to_owned()),
            status: CibaPingNotificationStatus::AwaitingDecision,
            attempts: 0,
            next_attempt_at: None,
        }),
    };
    let generated_auth_req_id = auth_req_id.clone();
    assert_eq!(
        CibaService::new(store.clone())
            .create_unique(&state, || generated_auth_req_id.clone())
            .await
            .unwrap(),
        auth_req_id,
        "the core must allow a pre-persistence ping state while the adapter atomically binds auth_req_id"
    );
    CibaService::new(store.clone())
        .decide(
            &auth_req_id,
            CibaDecision::Approve(ciba_approval_context(now)),
            Some(user_id),
            || now,
        )
        .await
        .unwrap();

    auth_req_id
}

async fn ping_delivery_contract(connection: ValkeyConnection, now: i64) {
    let store = CibaStore::new(&connection);
    let auth_req_id = schedule_ping(&store, now).await;
    let claims =
        futures_util::future::join_all((0..2).map(|_| store.claim_due_ping(now, now + 15, 10)))
            .await;
    let deliveries: Vec<_> = claims
        .into_iter()
        .flat_map(|batch| batch.unwrap().deliveries)
        .collect();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].auth_req_id, auth_req_id);
    assert_eq!(deliveries[0].attempts, 1);
    assert_eq!(
        store
            .finish_ping(&deliveries[0], CibaPingFinishOutcome::Delivered)
            .await
            .unwrap(),
        CibaPingFinishResult::Applied
    );

    let stored = store.load(&auth_req_id).await.unwrap().unwrap();
    let notification = stored.state().ping_notification.as_ref().unwrap();
    assert_eq!(notification.status, CibaPingNotificationStatus::Delivered);
    assert!(notification.client_notification_token.is_none());
    assert!(
        store
            .claim_due_ping(now + 30, now + 45, 10)
            .await
            .unwrap()
            .deliveries
            .is_empty()
    );
}

#[tokio::test]
async fn ciba_ping_claim_reports_full_stale_and_mixed_scans_before_live_tail() {
    let Some((_, inspector)) = setup().await else {
        return;
    };
    let now = server_time(&inspector).await;
    for stale_count in [8, 7] {
        let epoch = uuid::Uuid::now_v7();
        let tenant = nazo_identity::TenantId::new(uuid::Uuid::now_v7()).unwrap();
        let connection = ValkeyConnection::from_existing_client(
            inspector.clone(),
            "ciba-stale-scan",
            epoch,
            tenant,
        )
        .unwrap();
        let store = CibaStore::new(&connection);
        for id in 0..9 {
            let auth_req_id = format!("scan-{id}");
            let state = CibaRequestState {
                client_id: "ping-client".to_owned(),
                user_id: uuid::Uuid::from_u128(7),
                scopes: vec!["openid".to_owned()],
                audiences: vec!["resource".to_owned()],
                acr: None,
                authentication_context: None,
                binding_message: None,
                issued_at: now,
                status: CibaStatus::Pending,
                interval_seconds: 5,
                expires_at: now + 60,
                retention_expires_at: now + 180,
                last_poll_at: None,
                ping_notification: Some(CibaPingNotification {
                    auth_req_id: None,
                    endpoint: "https://client.example/ciba-notification".to_owned(),
                    client_notification_token: Some("notification-token-0123456789".to_owned()),
                    status: CibaPingNotificationStatus::AwaitingDecision,
                    attempts: 0,
                    next_attempt_at: None,
                }),
            };
            assert_eq!(
                store.create(&auth_req_id, &state).await.unwrap(),
                CibaAtomicResult::Applied
            );
            CibaService::new(store.clone())
                .decide(
                    &auth_req_id,
                    CibaDecision::Approve(ciba_approval_context(now)),
                    Some(state.user_id),
                    || now + i64::from(id == 8),
                )
                .await
                .unwrap();
            if id < stale_count {
                // Simulate state TTL expiry while its ZSET member remains.
                let key = nazo_valkey::test_support::storage_key(
                    "ciba-stale-scan",
                    epoch,
                    tenant,
                    format!(
                        "oauth:ciba:{}",
                        blake3::hash(auth_req_id.as_bytes()).to_hex()
                    ),
                )
                .unwrap();
                assert_eq!(inspector.del::<i64, _>(key).await.unwrap(), 1);
            }
        }

        let first = store.claim_due_ping(now + 1, now + 16, 8).await.unwrap();
        assert_eq!(first.scanned, 8);
        assert_eq!(first.deliveries.len(), 8 - stale_count);
        let tail = store.claim_due_ping(now + 1, now + 16, 8).await.unwrap();
        assert_eq!(tail.scanned, 1);
        assert_eq!(tail.deliveries.len(), 1);
        assert_eq!(tail.deliveries[0].auth_req_id, "scan-8");
        assert_eq!(tail.deliveries[0].attempts, 1);
        for delivery in first.deliveries.iter().chain(&tail.deliveries) {
            assert_eq!(
                store
                    .finish_ping(delivery, CibaPingFinishOutcome::Delivered)
                    .await
                    .unwrap(),
                CibaPingFinishResult::Applied
            );
        }
        let empty = store.claim_due_ping(now + 1, now + 16, 8).await.unwrap();
        assert_eq!(empty.scanned, 0);
        assert!(empty.deliveries.is_empty());
    }
}

#[tokio::test]
async fn expired_ciba_ping_is_failed_without_exposing_its_notification_token() {
    let _ping_delivery_guard = CIBA_PING_DELIVERY_TEST_LOCK.lock().await;
    let Some((connection, inspector)) = setup().await else {
        return;
    };
    let auth_req_id = format!("ciba-expired-ping-{}", uuid::Uuid::now_v7());
    let user_id = uuid::Uuid::from_u128(8);
    let now = server_time(&inspector).await;
    let state = CibaRequestState {
        client_id: "ping-client".to_owned(),
        user_id,
        scopes: vec!["openid".to_owned()],
        audiences: vec!["resource".to_owned()],
        acr: None,
        authentication_context: None,
        binding_message: None,
        issued_at: now,
        status: CibaStatus::Pending,
        interval_seconds: 5,
        expires_at: now + 60,
        retention_expires_at: now + 180,
        last_poll_at: None,
        ping_notification: Some(CibaPingNotification {
            auth_req_id: None,
            endpoint: "https://client.example/ciba-notification".to_owned(),
            client_notification_token: Some("notification-token-0123456789".to_owned()),
            status: CibaPingNotificationStatus::AwaitingDecision,
            attempts: 0,
            next_attempt_at: None,
        }),
    };
    let store = CibaStore::new(&connection);
    assert_eq!(
        store.create(&auth_req_id, &state).await.unwrap(),
        CibaAtomicResult::Applied
    );
    CibaService::new(store.clone())
        .decide(
            &auth_req_id,
            CibaDecision::Approve(ciba_approval_context(now)),
            Some(user_id),
            || now,
        )
        .await
        .unwrap();

    assert!(
        store
            .claim_due_ping(now + 61, now + 76, 10)
            .await
            .unwrap()
            .deliveries
            .is_empty(),
        "an expired authorization request must never trigger outbound notification"
    );
    let stored = store.load(&auth_req_id).await.unwrap().unwrap();
    let notification = stored.state().ping_notification.as_ref().unwrap();
    assert_eq!(notification.status, CibaPingNotificationStatus::Failed);
    assert!(notification.client_notification_token.is_none());
}

fn pending_device(now: jiff::Timestamp) -> DeviceAuthorizationState {
    DeviceAuthorizationState::Pending {
        payload: DeviceAuthorizationPayload {
            client_id: "client-a".to_owned(),
            client_name: "Client A".to_owned(),
            scopes: vec!["openid".to_owned()],
            resource_indicators: vec![],
            authorization_details: json!([]),
            interval_seconds: 5,
            issued_at: now,
            expires_at: now + jiff::SignedDuration::from_secs(60),
        },
        last_poll_at: None,
        slow_down_count: 0,
    }
}

#[tokio::test]
async fn device_snapshot_preserves_raw_cas_value_and_rejects_missing_expiry_or_corruption() {
    use nazo_auth::{DeviceAtomicResult, DeviceStateStorePort};
    let Some((connection, inspector)) = setup().await else {
        return;
    };
    let store = DeviceStore::new(&connection);
    let device_code = format!("snapshot-{}", uuid::Uuid::now_v7());
    let key = nazo_valkey::test_support::state_storage_key(format!(
        "oauth:device:code:{}",
        blake3::hash(device_code.as_bytes()).to_hex()
    ));
    assert!(
        store
            .load_by_device_code(&device_code)
            .await
            .unwrap()
            .is_none()
    );
    let state = pending_device(Timestamp::now());
    let raw = serde_json::to_string_pretty(&state).unwrap();
    inspector
        .set::<(), _, _>(&key, &raw, Some(Expiration::PX(60_000)), None, false)
        .await
        .unwrap();
    let deadline = inspector.pexpire_time::<i64, _>(&key).await.unwrap();
    let stored = DeviceStateStorePort::load_by_device_code(&store, &device_code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.state(), &state);
    assert_eq!(stored.version().comparison_token(), raw);
    assert_eq!(
        DeviceStateStorePort::replace_by_device_code(
            &store,
            &device_code,
            stored.version(),
            &state
        )
        .await
        .unwrap(),
        DeviceAtomicResult::Applied
    );
    assert_eq!(
        inspector.pexpire_time::<i64, _>(&key).await.unwrap(),
        deadline
    );
    assert!(inspector.persist::<bool, _>(&key).await.unwrap());
    assert_eq!(
        store
            .load_by_device_code(&device_code)
            .await
            .unwrap_err()
            .kind(),
        nazo_valkey::ErrorKind::Protocol
    );
    inspector
        .set::<(), _, _>(&key, "not-json", Some(Expiration::EX(60)), None, false)
        .await
        .unwrap();
    assert_eq!(
        store
            .load_by_device_code(&device_code)
            .await
            .unwrap_err()
            .kind(),
        nazo_valkey::ErrorKind::Protocol
    );
    inspector.del::<i64, _>(&key).await.unwrap();
    assert!(
        store
            .load_by_device_code(&device_code)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn device_creation_is_atomic_and_collision_leaves_no_orphan() {
    let Some((connection, inspector)) = setup().await else {
        return;
    };
    let store = DeviceStore::new(&connection);
    let suffix = uuid::Uuid::now_v7().to_string();
    let device_code = format!("device-{suffix}");
    let user_code = format!("USER-{suffix}");
    let device_hash = blake3::hash(device_code.as_bytes()).to_hex();
    let normalized = user_code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_uppercase)
        .collect::<String>();
    let user_key = nazo_valkey::test_support::state_storage_key(format!(
        "oauth:device:user_code:{}",
        blake3::hash(normalized.as_bytes()).to_hex()
    ));
    let device_key =
        nazo_valkey::test_support::state_storage_key(format!("oauth:device:code:{device_hash}"));
    let state = pending_device(Timestamp::new(1_000, 0).unwrap());
    inspector
        .set::<(), _, _>(&user_key, "occupied", None, None, false)
        .await
        .unwrap();

    assert_eq!(
        store
            .create(&device_code, &user_code, &state, 30)
            .await
            .unwrap(),
        DeviceCreateResult::UserCodeCollision
    );
    assert_eq!(
        inspector.exists::<i64, _>(&device_key).await.unwrap(),
        0,
        "collision must not expose an orphan device record"
    );
    let _: i64 = inspector.del(&user_key).await.unwrap();
    assert_eq!(
        store
            .create(&device_code, &user_code, &state, 30)
            .await
            .unwrap(),
        DeviceCreateResult::Applied
    );
    assert!(
        store
            .load_by_device_code(&device_code)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store
            .resolve_user_code(&user_code)
            .await
            .unwrap()
            .as_deref(),
        Some(device_hash.as_str())
    );
}

#[tokio::test]
async fn concurrent_device_polls_atomically_accumulate_slow_down() {
    let Some((connection, inspector)) = setup().await else {
        return;
    };
    let now = Timestamp::new(server_time(&inspector).await, 0).unwrap();
    poll_race(connection, now).await;
}

async fn poll_race(connection: ValkeyConnection, now: Timestamp) {
    let device_code = format!("device-poll-{}", uuid::Uuid::now_v7());
    let user_code = format!("POLL-{}", uuid::Uuid::now_v7());
    let mut state = pending_device(now);
    let DeviceAuthorizationState::Pending { last_poll_at, .. } = &mut state else {
        unreachable!()
    };
    *last_poll_at = Some(now);
    let store = DeviceStore::new(&connection);
    store
        .create(&device_code, &user_code, &state, 60)
        .await
        .unwrap();
    let service = DeviceGrantService::new(store);
    let poll_time = now + jiff::SignedDuration::from_secs(1);

    assert!(matches!(
        service
            .poll(&device_code, "other-client", || poll_time)
            .await,
        Err(DevicePollFailure::ClientMismatch)
    ));

    let (first, second) = tokio::join!(
        service.poll(&device_code, "client-a", || poll_time),
        service.poll(&device_code, "client-a", || poll_time)
    );

    assert!(matches!(first, Ok(DevicePollCommit::SlowDown)));
    assert!(matches!(second, Ok(DevicePollCommit::SlowDown)));
    let stored = DeviceStore::new(&connection)
        .load_by_device_code(&device_code)
        .await
        .unwrap()
        .unwrap();
    let DeviceAuthorizationState::Pending {
        slow_down_count, ..
    } = stored
    else {
        panic!("poll state must remain pending")
    };
    assert_eq!(slow_down_count, 2);
}

#[tokio::test]
async fn approved_device_code_remains_retryable_for_owner_claim() {
    let Some((connection, inspector)) = setup().await else {
        return;
    };
    let now = Timestamp::new(server_time(&inspector).await, 0).unwrap();
    approved_device(connection, now).await;
}

async fn approved_device(connection: ValkeyConnection, now: Timestamp) {
    let device_code = format!("device-consume-{}", uuid::Uuid::now_v7());
    let user_code = format!("CONSUME-{}", uuid::Uuid::now_v7());
    let payload = match pending_device(now) {
        DeviceAuthorizationState::Pending { payload, .. } => payload,
        _ => unreachable!(),
    };
    let state = DeviceAuthorizationState::Approved {
        payload,
        approval: DeviceAuthorizationApproval {
            user_id: uuid::Uuid::from_u128(42),
            subject: "subject".to_owned(),
            auth_time: now.as_second(),
            amr: vec!["pwd".to_owned()],
            oidc_sid: None,
        },
        approved_at: now,
    };
    let store = DeviceStore::new(&connection);
    store
        .create(&device_code, &user_code, &state, 60)
        .await
        .unwrap();
    let service = DeviceGrantService::new(store);

    let (first, second) = tokio::join!(
        service.poll(&device_code, "client-a", || now),
        service.poll(&device_code, "client-a", || now)
    );

    let approved = [&first, &second]
        .into_iter()
        .filter(|result| matches!(result, Ok(DevicePollCommit::Approved(_))))
        .count();
    assert_eq!(approved, 2);
    assert!(
        DeviceStore::new(&connection)
            .load_by_device_code(&device_code)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn concurrent_device_denials_commit_one_terminal_result() {
    let Some((connection, inspector)) = setup().await else {
        return;
    };
    let now = Timestamp::new(server_time(&inspector).await, 0).unwrap();
    denial_race(connection, now).await;
}

async fn denial_race(connection: ValkeyConnection, now: Timestamp) {
    let device_code = format!("device-decision-{}", uuid::Uuid::now_v7());
    let user_code = format!("DECISION-{}", uuid::Uuid::now_v7());
    let state = pending_device(now);
    let store = DeviceStore::new(&connection);
    store
        .create(&device_code, &user_code, &state, 60)
        .await
        .unwrap();
    let service = DeviceGrantService::new(store);
    let first_prepared = service
        .prepare_decision(&user_code, || now)
        .await
        .unwrap()
        .unwrap();
    let second_prepared = service
        .prepare_decision(&user_code, || now)
        .await
        .unwrap()
        .unwrap();
    let (first, second) = tokio::join!(
        service.deny(&first_prepared, || now),
        service.deny(&second_prepared, || now)
    );

    assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
    assert!(matches!(
        first.as_ref().err().or_else(|| second.as_ref().err()),
        Some(DeviceDecisionFailure::Missing | DeviceDecisionFailure::AlreadyHandled)
    ));
    assert!(
        DeviceStore::new(&connection)
            .resolve_user_code(&user_code)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn device_claim_checks_live_mapping_and_recorded_snapshot_preserves_exact_deadline() {
    use nazo_auth::{DeviceAtomicResult, DeviceStateReplacement, DeviceStateStorePort};
    let Some((connection, inspector)) = setup().await else {
        return;
    };
    let now = Timestamp::new(server_time(&inspector).await, 0).unwrap();
    let device_code = format!("prepared-{}", uuid::Uuid::now_v7());
    let user_code = format!("PREPARED-{}", uuid::Uuid::now_v7());
    let device_key = nazo_valkey::test_support::device_code_storage_key(&device_code);
    let user_key = nazo_valkey::test_support::device_user_code_storage_key(&user_code);
    let store = DeviceStore::new(&connection);
    let pending = pending_device(now);
    store
        .create(&device_code, &user_code, &pending, 60)
        .await
        .unwrap();
    let device_hash = store.resolve_user_code(&user_code).await.unwrap().unwrap();
    let raw_pending = serde_json::to_string_pretty(&pending).unwrap();
    inspector
        .set::<(), _, _>(
            &device_key,
            &raw_pending,
            Some(Expiration::KEEPTTL),
            None,
            false,
        )
        .await
        .unwrap();
    let deadline = inspector.pexpire_time::<i64, _>(&device_key).await.unwrap();
    let initial = DeviceStateStorePort::load_by_device_code(&store, &device_code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(initial.version().comparison_token(), raw_pending);
    let DeviceAuthorizationState::Pending { payload, .. } = pending else {
        unreachable!()
    };
    let approval = DeviceAuthorizationApproval {
        user_id: uuid::Uuid::from_u128(42),
        subject: "subject".into(),
        auth_time: now.as_second(),
        amr: vec!["pwd".into()],
        oidc_sid: Some("sid".into()),
    };
    let claim_id = uuid::Uuid::now_v7();
    let claim = DeviceAuthorizationState::Approving {
        payload: payload.clone(),
        approval: approval.clone(),
        claim_id,
        grant_recorded: false,
        started_at: now,
    };
    inspector
        .set::<(), _, _>(
            &user_key,
            "replacement-hash",
            Some(Expiration::KEEPTTL),
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        DeviceStateStorePort::claim_decision(
            &store,
            &device_hash,
            &user_code,
            initial.version(),
            &claim
        )
        .await
        .unwrap(),
        DeviceAtomicResult::Conflict
    );
    inspector.del::<i64, _>(&user_key).await.unwrap();
    assert_eq!(
        DeviceStateStorePort::claim_decision(
            &store,
            &device_hash,
            &user_code,
            initial.version(),
            &claim
        )
        .await
        .unwrap(),
        DeviceAtomicResult::Conflict
    );
    assert_eq!(
        inspector.get::<String, _>(&device_key).await.unwrap(),
        raw_pending
    );
    inspector
        .set::<(), _, _>(
            &user_key,
            &device_hash,
            Some(Expiration::EX(60)),
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        DeviceStateStorePort::claim_decision(
            &store,
            &device_hash,
            &user_code,
            initial.version(),
            &claim
        )
        .await
        .unwrap(),
        DeviceAtomicResult::Applied
    );
    assert_eq!(
        inspector.pexpire_time::<i64, _>(&device_key).await.unwrap(),
        deadline
    );
    // The caller must reload after claiming, before its durable grant side effect.
    let claimed = DeviceStateStorePort::load_by_device_code(&store, &device_code)
        .await
        .unwrap()
        .unwrap();
    let recorded = DeviceAuthorizationState::Approving {
        payload: payload.clone(),
        approval: approval.clone(),
        claim_id,
        grant_recorded: true,
        started_at: now,
    };
    let DeviceStateReplacement::Applied(written) = DeviceStateStorePort::replace_by_device_hash(
        &store,
        &device_hash,
        claimed.version(),
        &recorded,
    )
    .await
    .unwrap() else {
        panic!("recorded CAS must succeed")
    };
    assert_eq!(
        written.comparison_token(),
        inspector.get::<String, _>(&device_key).await.unwrap()
    );
    assert_eq!(
        inspector.pexpire_time::<i64, _>(&device_key).await.unwrap(),
        deadline
    );
    assert!(matches!(
        DeviceStateStorePort::replace_by_device_hash(
            &store,
            &device_hash,
            claimed.version(),
            &recorded
        )
        .await
        .unwrap(),
        DeviceStateReplacement::Conflict
    ));
    let approved = DeviceAuthorizationState::Approved {
        payload,
        approval,
        approved_at: now,
    };
    assert_eq!(
        DeviceStateStorePort::complete_decision(
            &store,
            &device_hash,
            &user_code,
            &written,
            &approved
        )
        .await
        .unwrap(),
        DeviceAtomicResult::Applied
    );
    assert_eq!(
        inspector.pexpire_time::<i64, _>(&device_key).await.unwrap(),
        deadline
    );
    assert!(store.resolve_user_code(&user_code).await.unwrap().is_none());
}

fn protocol_ciba_deadline_state(now: i64) -> CibaRequestState {
    CibaRequestState {
        client_id: "deadline-contract-client".to_owned(),
        user_id: uuid::Uuid::now_v7(),
        scopes: vec!["openid".to_owned()],
        audiences: vec!["resource://default".to_owned()],
        acr: None,
        authentication_context: None,
        binding_message: None,
        issued_at: now,
        status: CibaStatus::Pending,
        interval_seconds: 5,
        expires_at: now + 600,
        retention_expires_at: now + 900,
        last_poll_at: None,
        ping_notification: None,
    }
}

#[tokio::test]
async fn protocol_ciba_deadline_create_rejects_every_explicit_elapsed_value() {
    let (connection, inspector) = setup()
        .await
        .expect("deadline regression requires explicit test Valkey");
    let store = CibaStore::new(&connection);
    let now = server_time(&inspector).await;
    let state = protocol_ciba_deadline_state(now);
    for deadline in [0, -1, now - 1, now] {
        let id = format!("ciba-create-deadline-{}", uuid::Uuid::now_v7());
        assert_eq!(
            store
                .create_with_authorization_deadline(&id, &state, Some(deadline))
                .await
                .unwrap(),
            CibaAtomicResult::DeadlineElapsed
        );
        assert!(
            store.load(&id).await.unwrap().is_none(),
            "explicit elapsed authority must not create state"
        );
    }
    for deadline in [None, Some(now + 300)] {
        let id = format!("ciba-create-valid-deadline-{}", uuid::Uuid::now_v7());
        assert_eq!(
            store
                .create_with_authorization_deadline(&id, &state, deadline)
                .await
                .unwrap(),
            CibaAtomicResult::Applied
        );
        let stored = store.load(&id).await.unwrap().unwrap();
        assert_eq!(stored.state(), &state);
        assert_eq!(
            store.delete(&id, stored.version()).await.unwrap(),
            CibaAtomicResult::Applied
        );
    }
}

#[tokio::test]
async fn protocol_ciba_deadline_replace_rejects_elapsed_authority_without_mutation() {
    let (connection, inspector) = setup()
        .await
        .expect("deadline regression requires explicit test Valkey");
    let store = CibaStore::new(&connection);
    let now = server_time(&inspector).await;
    let state = protocol_ciba_deadline_state(now);
    let id = format!("ciba-replace-deadline-{}", uuid::Uuid::now_v7());
    assert_eq!(
        store.create(&id, &state).await.unwrap(),
        CibaAtomicResult::Applied
    );
    let stored = store.load(&id).await.unwrap().unwrap();
    let mut replacement = state.clone();
    replacement.last_poll_at = Some(now);
    for deadline in [0, -1, now - 1, now] {
        assert_eq!(
            store
                .replace_with_authorization_deadline(
                    &id,
                    stored.version(),
                    &replacement,
                    Some(deadline)
                )
                .await
                .unwrap(),
            CibaAtomicResult::DeadlineElapsed
        );
        let after = store.load(&id).await.unwrap().unwrap();
        assert_eq!(after.state(), &state);
        assert_eq!(
            after.version().comparison_token(),
            stored.version().comparison_token()
        );
        assert_eq!(
            after.version().retention_expires_at(),
            stored.version().retention_expires_at()
        );
    }
    let wrong = nazo_auth::CibaStateVersion::new(
        "wrong-CAS-version".to_owned(),
        state.retention_expires_at,
    );
    assert_eq!(
        store
            .replace_with_authorization_deadline(&id, &wrong, &replacement, Some(now + 300))
            .await
            .unwrap(),
        CibaAtomicResult::Conflict
    );
    assert_eq!(store.load(&id).await.unwrap().unwrap().state(), &state);
    assert_eq!(
        store
            .replace_with_authorization_deadline(
                &id,
                stored.version(),
                &replacement,
                Some(now + 300)
            )
            .await
            .unwrap(),
        CibaAtomicResult::Applied
    );
    let after = store.load(&id).await.unwrap().unwrap();
    assert_eq!(after.state(), &replacement);
    assert_eq!(
        store.delete(&id, after.version()).await.unwrap(),
        CibaAtomicResult::Applied
    );
}

#[tokio::test]
async fn protocol_ciba_deadline_delete_rejects_elapsed_authority_without_mutation() {
    let (connection, inspector) = setup()
        .await
        .expect("deadline regression requires explicit test Valkey");
    let store = CibaStore::new(&connection);
    let now = server_time(&inspector).await;
    let state = protocol_ciba_deadline_state(now);
    let id = format!("ciba-delete-deadline-{}", uuid::Uuid::now_v7());
    assert_eq!(
        store.create(&id, &state).await.unwrap(),
        CibaAtomicResult::Applied
    );
    let stored = store.load(&id).await.unwrap().unwrap();
    for deadline in [0, -1, now - 1, now] {
        assert_eq!(
            store
                .delete_with_authorization_deadline(&id, stored.version(), Some(deadline))
                .await
                .unwrap(),
            CibaAtomicResult::DeadlineElapsed
        );
        let after = store.load(&id).await.unwrap().unwrap();
        assert_eq!(after.state(), &state);
        assert_eq!(
            after.version().comparison_token(),
            stored.version().comparison_token()
        );
        assert_eq!(
            after.version().retention_expires_at(),
            stored.version().retention_expires_at()
        );
    }
    let wrong = nazo_auth::CibaStateVersion::new(
        "wrong-CAS-version".to_owned(),
        state.retention_expires_at,
    );
    assert_eq!(
        store
            .delete_with_authorization_deadline(&id, &wrong, Some(now + 300))
            .await
            .unwrap(),
        CibaAtomicResult::Conflict
    );
    assert_eq!(store.load(&id).await.unwrap().unwrap().state(), &state);
    assert_eq!(
        store
            .delete_with_authorization_deadline(&id, stored.version(), Some(now + 300))
            .await
            .unwrap(),
        CibaAtomicResult::Applied
    );
    assert!(store.load(&id).await.unwrap().is_none());
}

#[cfg(feature = "embedded")]
mod support;

#[cfg(feature = "embedded")]
#[tokio::test]
async fn embedded_ciba_device_contract() {
    let (_dir, conn) = support::embedded().await;
    let now = Timestamp::new(Timestamp::now().as_second(), 0).unwrap();
    ping_delivery_contract(conn.clone(), now.as_second()).await;
    poll_race(conn.clone(), now).await;
    approved_device(conn.clone(), now).await;
    denial_race(conn, now).await;
}

#[cfg(feature = "embedded")]
#[tokio::test]
async fn embedded_ping_lease_and_attempt_survive_reopen() {
    let path = tempfile::tempdir().unwrap();
    let epoch = uuid::Uuid::now_v7();
    let tenant = nazo_identity::TenantId::new(uuid::Uuid::now_v7()).unwrap();
    let open = || async {
        let client =
            nazo_valkey::RespClient::open_embedded(&path, Duration::from_secs(5), "test", epoch)
                .await
                .unwrap();
        CibaStore::new(&client.for_tenant(tenant))
    };
    let now = Timestamp::now().as_second();
    let store = open().await;
    let id = schedule_ping(&store, now).await;
    let first = store
        .claim_due_ping(now, now + 15, 1)
        .await
        .unwrap()
        .deliveries
        .pop()
        .unwrap();
    drop(store);
    let store = open().await;
    assert!(
        store
            .claim_due_ping(now + 14, now + 29, 1)
            .await
            .unwrap()
            .deliveries
            .is_empty()
    );
    let retry = store
        .claim_due_ping(now + 15, now + 30, 1)
        .await
        .unwrap()
        .deliveries
        .pop()
        .unwrap();
    assert_eq!(retry.auth_req_id, id);
    assert_eq!(retry.attempts, 2);
    assert_eq!(
        store
            .finish_ping(&first, CibaPingFinishOutcome::Delivered)
            .await
            .unwrap(),
        CibaPingFinishResult::Conflict
    );
    assert_eq!(
        store
            .finish_ping(&retry, CibaPingFinishOutcome::Delivered)
            .await
            .unwrap(),
        CibaPingFinishResult::Applied
    );
    drop(store);
    assert_eq!(
        open()
            .await
            .claim_due_ping(now + 30, now + 45, 1)
            .await
            .unwrap()
            .scanned,
        0
    );
}
