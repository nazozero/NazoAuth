use super::*;

#[test]
fn userinfo_client_projection_preserves_complete_security_policy_validation() {
    fn row(policy: serde_json::Value) -> UserinfoClientRecord {
        UserinfoClientRecord {
            is_active: true,
            userinfo_signed_response_alg: None,
            userinfo_encrypted_response_alg: None,
            userinfo_encrypted_response_enc: None,
            jwks_uri: None,
            jwks: None,
            security_policy: policy,
        }
    }
    for policy in [
        serde_json::json!({"version":2}),
        serde_json::json!({"version":1,"unknown_security_rule":true}),
        serde_json::json!({"version":1,"assurance":"future-assurance"}),
        serde_json::json!({"version":1,"assurance":"fapi2","authorization_code_profile":"oauth21"}),
    ] {
        assert!(row(policy).into_domain().is_err());
    }
    assert!(
        !row(serde_json::to_value(nazo_auth::ClientSecurityPolicy::default()).unwrap())
            .into_domain()
            .unwrap()
            .require_fapi2
    );
    assert!(
        row(serde_json::to_value(nazo_auth::ClientSecurityPolicy::fapi2()).unwrap())
            .into_domain()
            .unwrap()
            .require_fapi2
    );
}

// Real PostgreSQL cursor/bind/transaction coverage. Session-local tables keep
// scale fixtures independent from all application and audit data.
#[tokio::test]
async fn owner_revocation_streams_large_sets_and_rolls_back_all_batches() {
    use diesel_async::SimpleAsyncConnection;
    let Some(url) = std::env::var("NAZO_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .ok()
    else {
        assert!(std::env::var_os("CI").is_none(), "CI requires PostgreSQL");
        return;
    };
    let mut connection = diesel_async::AsyncPgConnection::establish(&url)
        .await
        .unwrap();
    connection
        .batch_execute(
            "CREATE TEMP TABLE oauth_token_issuances (
            tenant_id uuid, client_id uuid, user_id uuid,
            access_token_jti text, access_token_expires_at timestamptz, principal_epoch_bound boolean NOT NULL DEFAULT FALSE);
         CREATE TEMP TABLE oauth_clients (id uuid, tenant_id uuid, client_id text);
         CREATE TEMP TABLE openid4vci_access_grants (
            tenant_id uuid, client_id text, subject_id uuid, token_id uuid,
            expires_at timestamptz, revoked_at timestamptz);
         CREATE TEMP TABLE access_token_revocations (
            id uuid, access_token_jti_blake3 text, client_id uuid, tenant_id uuid,
            revoked_at timestamptz, expires_at timestamptz,
            UNIQUE (tenant_id, access_token_jti_blake3));",
        )
        .await
        .unwrap();
    let tenant = Uuid::now_v7();
    let client = Uuid::now_v7();
    let user = Uuid::now_v7();
    #[derive(QueryableByName)]
    struct Count {
        #[diesel(sql_type = sql_types::BigInt)]
        count: i64,
    }
    for total in [0_i32, 1, 512, 513, 11_000, 100_000] {
        connection
            .batch_execute("TRUNCATE oauth_token_issuances, access_token_revocations")
            .await
            .unwrap();
        sql_query("INSERT INTO oauth_token_issuances SELECT $1, $2, $3, 'jti-' || n, CURRENT_TIMESTAMP + INTERVAL '1 hour' FROM generate_series(1, $4) n")
            .bind::<sql_types::Uuid, _>(tenant).bind::<sql_types::Uuid, _>(client)
            .bind::<sql_types::Uuid, _>(user).bind::<sql_types::Integer, _>(total)
            .execute(&mut connection).await.unwrap();
        let inserted = connection
            .transaction::<_, diesel::result::Error, _>(async |connection| {
                revoke_access_tokens_for_owner_on_connection(
                    connection,
                    tenant,
                    Some(client),
                    Some(user),
                )
                .await
            })
            .await
            .unwrap();
        assert_eq!(inserted, total as usize);
        let count = sql_query("SELECT count(*)::bigint AS count FROM access_token_revocations")
            .get_result::<Count>(&mut connection)
            .await
            .unwrap();
        assert_eq!(count.count, i64::from(total));
        let repeated = connection
            .transaction::<_, diesel::result::Error, _>(async |connection| {
                revoke_access_tokens_for_owner_on_connection(connection, tenant, Some(client), None)
                    .await
            })
            .await
            .unwrap();
        assert_eq!(repeated, 0);
    }

    connection
        .batch_execute("TRUNCATE oauth_token_issuances, access_token_revocations")
        .await
        .unwrap();
    sql_query("INSERT INTO oauth_clients VALUES ($1, $2, 'credential-client')")
        .bind::<sql_types::Uuid, _>(client)
        .bind::<sql_types::Uuid, _>(tenant)
        .execute(&mut connection)
        .await
        .unwrap();
    sql_query("INSERT INTO openid4vci_access_grants VALUES ($1, 'credential-client', $2, gen_random_uuid(), CURRENT_TIMESTAMP + INTERVAL '1 hour', NULL)")
        .bind::<sql_types::Uuid, _>(tenant).bind::<sql_types::Uuid, _>(user)
        .execute(&mut connection).await.unwrap();
    sql_query("INSERT INTO oauth_token_issuances SELECT $1, $2, $3, 'rollback-' || n, CURRENT_TIMESTAMP + INTERVAL '1 hour' FROM generate_series(1, 513) n")
        .bind::<sql_types::Uuid, _>(tenant).bind::<sql_types::Uuid, _>(client)
        .bind::<sql_types::Uuid, _>(user).execute(&mut connection).await.unwrap();
    for (scope_tenant, scope_client, scope_user) in [
        (Uuid::now_v7(), Some(client), Some(user)),
        (tenant, Some(Uuid::now_v7()), Some(user)),
        (tenant, Some(client), Some(Uuid::now_v7())),
    ] {
        let count = connection
            .transaction::<_, diesel::result::Error, _>(async |connection| {
                revoke_access_tokens_for_owner_on_connection(
                    connection,
                    scope_tenant,
                    scope_client,
                    scope_user,
                )
                .await
            })
            .await
            .unwrap();
        assert_eq!(count, 0, "revocation must preserve other owners");
    }
    let aborted = connection
        .transaction::<(), diesel::result::Error, _>(async |connection| {
            assert_eq!(
                revoke_access_tokens_for_owner_on_connection(connection, tenant, None, Some(user))
                    .await?,
                514
            );
            Err(diesel::result::Error::RollbackTransaction)
        })
        .await;
    assert!(matches!(
        aborted,
        Err(diesel::result::Error::RollbackTransaction)
    ));
    let count = sql_query("SELECT count(*)::bigint AS count FROM access_token_revocations")
        .get_result::<Count>(&mut connection)
        .await
        .unwrap();
    assert_eq!(count.count, 0);
    let active = sql_query(
        "SELECT count(*)::bigint AS count FROM openid4vci_access_grants WHERE revoked_at IS NULL",
    )
    .get_result::<Count>(&mut connection)
    .await
    .unwrap();
    assert_eq!(active.count, 1);
    let committed = connection
        .transaction::<_, diesel::result::Error, _>(async |connection| {
            revoke_access_tokens_for_owner_on_connection(connection, tenant, None, Some(user)).await
        })
        .await
        .unwrap();
    assert_eq!(committed, 514);
}

#[test]
fn commit_transaction_conversion_preserves_diesel_errors() {
    let error = CommitTransactionError::from(diesel::result::Error::NotFound);
    assert!(matches!(
        error,
        CommitTransactionError::Diesel(diesel::result::Error::NotFound)
    ));
}

#[test]
fn diesel_token_errors_preserve_conflicts_and_corruption_boundaries() {
    assert!(matches!(
        map_diesel_error(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            Box::new("duplicate".to_owned()),
        )),
        TokenPortError::Conflict
    ));
    assert!(matches!(
        map_diesel_error(diesel::result::Error::NotFound),
        TokenPortError::CorruptData
    ));
    assert!(matches!(
        map_diesel_error(diesel::result::Error::RollbackTransaction),
        TokenPortError::Unexpected
    ));
}
