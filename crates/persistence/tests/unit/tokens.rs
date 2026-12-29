use super::*;
use nazo_auth::TokenIssuedAuditFields;

fn valid_commit_input(mode: TokenIssuanceMode) -> CommitTokenIssuance {
    let user_id = Uuid::now_v7();
    CommitTokenIssuance {
        authorization_id: None,
        native_sso_source: None,
        principal_state: nazo_auth::TokenPrincipalState {
            client_epoch: 0,
            user_epoch: Some(0),
            subject_bound: false,
        },
        subject: user_id.to_string(),
        issuance_id: Uuid::now_v7(),
        tenant_id: Uuid::now_v7(),
        client_id: Uuid::now_v7(),
        user_id: Some(user_id),
        mode,
        access_token_jti: "access-jti".to_owned(),
        access_token_expires_at: (Timestamp::now() + jiff::SignedDuration::from_mins(5))
            .as_second(),
        refresh_token: None,
        audit_fields: TokenIssuedAuditFields {
            client_id: "client".to_owned(),
            subject_hash: "subject-hash".to_owned(),
            scope: "openid".to_owned(),
            audience: vec!["resource".to_owned()],
        },
    }
}

fn refresh_token_for(input: &CommitTokenIssuance) -> RefreshTokenCommit {
    RefreshTokenCommit::IssueNew {
        token: NewRefreshToken {
            raw_token: "refresh".to_owned(),
            member_id: Uuid::now_v7(),
            tenant_id: input.tenant_id,
            family_id: Uuid::now_v7(),
            rotated_from_id: None,
            lost_response_retry: None,
            client_id: input.client_id,
            user_id: input.user_id,
            audiences: vec!["resource".to_owned()],
            issued_at: Timestamp::now(),
            expires_at: Timestamp::now() + jiff::SignedDuration::from_hours(1),
            dpop_jkt: None,
            mtls_x5t_s256: None,
            client_attestation_jkt: None,
            id_token_sid: None,
        },
        contract: nazo_auth::RefreshContract {
            scopes: vec!["openid".to_owned()],
            audiences: vec!["resource".to_owned()],
            authorization_details: serde_json::json!([]),
            subject: input.subject.clone(),
            authentication_context: nazo_auth::RefreshTokenAuthenticationContext {
                version: nazo_auth::RefreshTokenAuthenticationContext::CURRENT_VERSION,
                issuer: "https://issuer.example".to_owned(),
                audience: "resource".to_owned(),
                auth_time: 1,
                amr: vec!["pwd".to_owned()],
                oidc_sid: None,
                acr: None,
                userinfo_claim_requests: Default::default(),
                id_token_claim_requests: Default::default(),
            },
        },
    }
}

#[test]
fn only_canonical_public_subjects_can_skip_the_binding() {
    let user = Uuid::from_u128(0xabcd);
    assert!(!requires_subject_binding(user, &user.to_string()));
    assert!(requires_subject_binding(
        user,
        &user.to_string().to_uppercase()
    ));
    assert!(requires_subject_binding(user, &user.simple().to_string()));
    assert!(requires_subject_binding(user, "private"));
}

#[test]
fn commit_input_validation_enforces_mode_ownership_and_expiry_contracts() {
    let fresh = valid_commit_input(TokenIssuanceMode::Fresh);
    assert!(validate_commit_input(&fresh).is_ok());

    let single = valid_commit_input(TokenIssuanceMode::SingleUse {
        grant_key: "grant".to_owned(),
        grant_expires_at: Timestamp::now() + jiff::SignedDuration::from_mins(5),
    });
    assert!(validate_commit_input(&single).is_ok());

    for malformed in [
        {
            let mut value = fresh.clone();
            value.issuance_id = Uuid::nil();
            value
        },
        {
            let mut value = fresh.clone();
            value.tenant_id = Uuid::nil();
            value
        },
        {
            let mut value = fresh.clone();
            value.client_id = Uuid::nil();
            value
        },
        {
            let mut value = fresh.clone();
            value.access_token_jti.clear();
            value
        },
    ] {
        assert!(matches!(
            validate_commit_input(&malformed),
            Err(RepositoryError::Consistency(message)) if message.contains("malformed")
        ));
    }

    let mut empty_grant_key = valid_commit_input(TokenIssuanceMode::SingleUse {
        grant_key: " ".to_owned(),
        grant_expires_at: Timestamp::now() + jiff::SignedDuration::from_mins(5),
    });
    assert!(matches!(
        validate_commit_input(&empty_grant_key),
        Err(RepositoryError::Consistency(message)) if message.contains("grant key is empty")
    ));
    empty_grant_key.mode = TokenIssuanceMode::SingleUse {
        grant_key: "grant".to_owned(),
        grant_expires_at: Timestamp::now() + jiff::SignedDuration::from_mins(5),
    };
    assert!(validate_commit_input(&empty_grant_key).is_ok());

    let mut wrong_owner = fresh.clone();
    wrong_owner.refresh_token = Some(refresh_token_for(&wrong_owner));
    let Some(RefreshTokenCommit::IssueNew { token, .. }) = wrong_owner.refresh_token.as_mut()
    else {
        unreachable!()
    };
    token.tenant_id = Uuid::now_v7();
    assert!(matches!(
        validate_commit_input(&wrong_owner),
        Err(RepositoryError::Consistency(message)) if message.contains("owner")
    ));

    let mut invalid_expiry = fresh;
    invalid_expiry.access_token_expires_at = i64::MAX;
    assert!(matches!(
        validate_commit_input(&invalid_expiry),
        Err(RepositoryError::Consistency(message)) if message.contains("expiry")
    ));
}

#[test]
fn audit_events_cover_issuance_rotation_and_reuse_shapes() {
    let mut input = valid_commit_input(TokenIssuanceMode::SingleUse {
        grant_key: "grant".to_owned(),
        grant_expires_at: Timestamp::now() + jiff::SignedDuration::from_mins(5),
    });

    let issued = token_issued_audit_event(&input);
    assert_eq!(issued.event_type, "token_issued");
    assert_eq!(issued.event_category, "token_lifecycle");
    assert_eq!(
        issued.payload["tenant_id"],
        serde_json::json!(input.tenant_id)
    );
    assert_eq!(
        issued.payload["issuance_id"],
        serde_json::json!(input.issuance_id)
    );
    assert_eq!(
        issued.payload["access_token_jti"],
        serde_json::json!(&input.access_token_jti)
    );
    assert_eq!(
        issued.payload["refresh_token_family_id"],
        serde_json::Value::Null
    );

    let mut refresh_commit = refresh_token_for(&input);
    let RefreshTokenCommit::IssueNew { token: refresh, .. } = &mut refresh_commit else {
        unreachable!()
    };
    refresh.rotated_from_id = Some(Uuid::now_v7());
    refresh.lost_response_retry = Some(nazo_auth::LostResponseRetry {
        original_id: Uuid::now_v7(),
        original_blake3: [7u8; 32],
        retry_started_at: Timestamp::now(),
    });
    // A rotation is the same logical issuance: the rotated_from_id fact rides
    // on the single token_issued event instead of a second ledger row.
    input.refresh_token = Some(refresh_commit);
    let rotated = token_issued_audit_event(&input);
    let mut refresh = input
        .refresh_token
        .as_ref()
        .unwrap()
        .token()
        .unwrap()
        .clone();
    assert_eq!(rotated.event_type, "token_issued");
    assert_eq!(
        rotated.payload["refresh_token_family_id"],
        serde_json::json!(refresh.family_id)
    );
    assert_eq!(
        rotated.payload["rotated_from_id"],
        serde_json::json!(refresh.rotated_from_id)
    );
    let reused = refresh_reuse_audit_event(&input, &refresh);
    assert_eq!(reused.event_type, "refresh_reuse_detected");
    assert_eq!(reused.event_category, "token_replay");
    assert_eq!(
        reused.payload["source_token_id"],
        serde_json::json!(
            refresh
                .lost_response_retry
                .as_ref()
                .map(|retry| retry.original_id)
        )
    );
    refresh.lost_response_retry = None;
    assert_eq!(
        refresh_reuse_audit_event(&input, &refresh).event_type,
        "refresh_reuse_detected"
    );
}

#[test]
fn refresh_token_validation_accepts_complete_current_context() {
    let mut input = valid_commit_input(TokenIssuanceMode::Fresh);
    input.refresh_token = Some(refresh_token_for(&input));
    validate_commit_input(&input).expect("complete refresh token is valid");
}

#[test]
fn refresh_token_validation_rejects_malformed_context_and_audiences() {
    let mut input = valid_commit_input(TokenIssuanceMode::Fresh);
    let mut reject = |mutate: fn(&mut NewRefreshToken, &mut nazo_auth::RefreshContract)| {
        let mut refresh = refresh_token_for(&input);
        let RefreshTokenCommit::IssueNew { token, contract } = &mut refresh else {
            unreachable!()
        };
        mutate(token, contract);
        input.refresh_token = Some(refresh);
        validate_commit_input(&input).unwrap_err()
    };
    assert!(matches!(
        reject(|_, contract| contract.authentication_context.version += 1),
        RepositoryError::Consistency(message) if message.contains("complete immutable")
    ));
    reject(|token, _| token.audiences.clear());
    reject(|token, _| token.audiences = vec!["  ".to_owned()]);
    reject(|token, contract| {
        contract.authentication_context.auth_time = token.issued_at.as_second() + 1
    });
    reject(|_, contract| contract.authentication_context.amr.clear());
}

#[test]
fn new_family_requires_current_encoding_and_nonblank_generation_sid() {
    let input = valid_commit_input(TokenIssuanceMode::Fresh);
    let mut legacy = refresh_token_for(&input);
    let RefreshTokenCommit::IssueNew { contract, .. } = &mut legacy else {
        unreachable!()
    };
    contract.authentication_context.version = 1;
    assert!(validate_refresh_commit(&legacy).is_err());
    for sid in ["", " "] {
        let mut invalid = refresh_token_for(&input);
        let RefreshTokenCommit::IssueNew { token, .. } = &mut invalid else {
            unreachable!()
        };
        token.id_token_sid = Some(sid.into());
        assert!(validate_refresh_commit(&invalid).is_err());
    }
}

#[test]
fn refresh_retry_window_includes_only_the_first_sixty_seconds_after_transition() {
    let spent_at = Timestamp::now();
    for (micros, expected) in [
        (-1, false),
        (0, true),
        (60_000_000, true),
        (60_000_001, false),
    ] {
        assert_eq!(
            within_refresh_retry_window(spent_at, spent_at + SignedDuration::from_micros(micros)),
            expected
        );
    }
}

#[test]
fn token_error_mappings_preserve_conflicts_and_corruption_boundaries() {
    assert!(matches!(
        map_repository_error(RepositoryError::Unavailable),
        TokenPortError::Unavailable
    ));
    assert!(matches!(
        map_repository_error(RepositoryError::Conflict),
        TokenPortError::Conflict
    ));
    assert!(matches!(
        map_repository_error(RepositoryError::AlreadyProcessed),
        TokenPortError::Conflict
    ));
    assert!(matches!(
        map_repository_error(RepositoryError::Consistency("bad row".to_owned())),
        TokenPortError::CorruptData
    ));
    assert!(matches!(
        map_repository_error(RepositoryError::NotFound),
        TokenPortError::Unexpected
    ));
    assert!(matches!(
        map_repository_error(RepositoryError::Unexpected("db".to_owned())),
        TokenPortError::Unexpected
    ));
}
