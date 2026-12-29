//! Shared checks and required audit events for durable token transitions.
//! The adapter locks and rechecks the current authority in its transaction.

use jiff::{SignedDuration, Timestamp};
use nazo_auth::{
    CommitTokenIssuance, NewRefreshToken, RefreshTokenCommit, TokenIssuanceMode, TokenPortError,
};
use nazo_identity::ports::RepositoryError;
use uuid::Uuid;

use crate::{SECURITY_AUDIT_SCHEMA_VERSION, SecurityAuditEvent};

/// Verified token facts used for a current authority check. Only legacy
/// tokens omit both epochs. A pairwise subject uses its persisted binding.
pub struct AccessTokenPrincipal {
    pub client_epoch: Option<i64>,
    pub user_epoch: Option<i64>,
    pub user_id: Option<Uuid>,
}

impl AccessTokenPrincipal {
    #[must_use]
    pub fn parse(
        subject_type: Option<&str>,
        user_id: Option<&str>,
        client_epoch: Option<i64>,
        user_epoch: Option<i64>,
    ) -> Option<Self> {
        let user_id = match (subject_type, client_epoch, user_epoch) {
            (_, None, None) => user_id.and_then(|id| Uuid::parse_str(id).ok()),
            (Some("client"), Some(0..), None) if user_id.is_none() => None,
            (Some("user"), Some(0..), Some(0..)) => {
                user_id.map(Uuid::parse_str).transpose().ok()?
            }
            _ => return None,
        };
        Some(Self {
            client_epoch,
            user_epoch,
            user_id,
        })
    }

    #[must_use]
    pub fn for_userinfo(tenant_id: Uuid, claims: &nazo_auth::Claims) -> Option<Self> {
        if tenant_id.is_nil()
            || claims.subject_type != "user"
            || Uuid::parse_str(&claims.tenant_id).ok()? != tenant_id
        {
            return None;
        }
        Self::parse(
            Some(&claims.subject_type),
            claims.user_id.as_deref(),
            claims.client_epoch,
            claims.user_epoch,
        )
    }
}

/// Only the canonical public UUID is its own owner reference.
#[must_use]
pub fn requires_subject_binding(user_id: Uuid, subject: &str) -> bool {
    user_id
        .hyphenated()
        .encode_lower(&mut Uuid::encode_buffer())
        != subject
}

/// Reject malformed ownership, grant and rotation facts before starting I/O.
/// Returns the representable access-token expiry used for single-use receipts.
pub fn validate_commit_input(input: &CommitTokenIssuance) -> Result<Timestamp, RepositoryError> {
    if input.issuance_id.is_nil()
        || input.tenant_id.is_nil()
        || input.client_id.is_nil()
        || input.access_token_jti.trim().is_empty()
        || input.subject.is_empty()
        || input.subject.chars().count() > 255
        || input.principal_state.client_epoch < 0
        || input
            .principal_state
            .user_epoch
            .is_some_and(|epoch| epoch < 0)
        || input.principal_state.user_epoch.is_some() != input.user_id.is_some()
    {
        return Err(RepositoryError::Consistency(
            "token issuance commit input is malformed".to_owned(),
        ));
    }
    if let TokenIssuanceMode::SingleUse { grant_key, .. }
    | TokenIssuanceMode::AuthorizationCode {
        code_identity: grant_key,
        ..
    } = &input.mode
        && grant_key.trim().is_empty()
    {
        return Err(RepositoryError::Consistency(
            "single-use token issuance grant key is empty".to_owned(),
        ));
    }
    if let TokenIssuanceMode::SingleUse { grant_key, .. } = &input.mode
        && grant_key.starts_with("authorization_code:")
    {
        return Err(RepositoryError::Consistency(
            "authorization codes require the code identity and holder contract".to_owned(),
        ));
    }
    if let TokenIssuanceMode::AuthorizationCode { code_identity, .. } = &input.mode
        && !code_identity.starts_with("authorization_code:v2:")
    {
        return Err(RepositoryError::Consistency(
            "authorization code identity is malformed".to_owned(),
        ));
    }
    let expected_authorization_id = input
        .refresh_token
        .as_ref()
        .map(RefreshTokenCommit::family_id)
        .unwrap_or(input.issuance_id);
    if input
        .authorization_id
        .is_some_and(|id| id != expected_authorization_id)
    {
        return Err(RepositoryError::Consistency(
            "authorization reference does not match issuance source".to_owned(),
        ));
    }
    if let Some(refresh) = input.refresh_token.as_ref() {
        let (tenant_id, client_id, user_id) = match refresh {
            RefreshTokenCommit::IssueNew { token, .. } => {
                (token.tenant_id, token.client_id, token.user_id)
            }
            RefreshTokenCommit::UseExisting { authority, .. } => {
                if !matches!(input.mode, TokenIssuanceMode::Fresh) {
                    return Err(RepositoryError::Consistency(
                        "refresh source cannot also redeem a single-use grant".to_owned(),
                    ));
                }
                (authority.tenant_id, authority.client_id, authority.user_id)
            }
        };
        if tenant_id != input.tenant_id
            || client_id != input.client_id
            || user_id != input.user_id
            || refresh.contract().subject != input.subject
        {
            return Err(RepositoryError::Consistency(
                "refresh token owner or subject does not match token issuance".to_owned(),
            ));
        }
        validate_refresh_commit(refresh)?;
    }
    if let Some(source) = input.native_sso_source.as_ref()
        && (source.tenant_id != input.tenant_id
            || Some(source.user_id) != input.user_id
            || source.family_id.is_nil()
            || source.source_client_id.is_empty()
            || !matches!(input.mode, TokenIssuanceMode::Fresh)
            || !matches!(
                input.refresh_token,
                Some(RefreshTokenCommit::IssueNew { .. })
            ))
    {
        return Err(RepositoryError::Consistency(
            "Native SSO source fence does not match destination issuance".to_owned(),
        ));
    }
    Timestamp::new(input.access_token_expires_at, 0).map_err(|_| {
        RepositoryError::Consistency("token issuance access-token expiry is invalid".to_owned())
    })
}

fn validate_refresh_commit(refresh: &RefreshTokenCommit) -> Result<(), RepositoryError> {
    let contract = refresh.contract();
    let valid_audiences = |values: &[String]| {
        !values.is_empty() && values.iter().all(|value| !value.trim().is_empty())
    };
    if !contract.authentication_context.is_well_formed()
        || contract.subject.trim().is_empty()
        || !valid_audiences(&contract.audiences)
    {
        return Err(RepositoryError::Consistency(
            "refresh token requires a complete immutable authentication contract".to_owned(),
        ));
    }
    match refresh {
        RefreshTokenCommit::IssueNew { token, contract } => {
            if contract.authentication_context.version
                != nazo_auth::RefreshTokenAuthenticationContext::CURRENT_VERSION
                || token.rotated_from_id.is_some()
                || token.lost_response_retry.is_some()
                || token.audiences != contract.audiences
            {
                return Err(RepositoryError::Consistency(
                    "new refresh family must retain the complete original grant".to_owned(),
                ));
            }
        }
        RefreshTokenCommit::UseExisting {
            authority,
            rotation,
        } => {
            if authority
                .id_token_sid
                .as_deref()
                .is_some_and(|sid| sid.trim().is_empty())
                || authority.family_id.is_nil()
                || authority.member_id.is_nil()
                || !valid_audiences(&authority.current_audiences)
                || !nazo_auth::is_subset(&authority.current_audiences, &contract.audiences)
            {
                return Err(RepositoryError::Consistency(
                    "refresh source audience exceeds its original grant".to_owned(),
                ));
            }
            if let Some(token) = rotation
                && (token.family_id != authority.family_id
                    || token.tenant_id != authority.tenant_id
                    || token.client_id != authority.client_id
                    || token.user_id != authority.user_id
                    || token.rotated_from_id != Some(authority.member_id)
                    || !nazo_auth::is_subset(&token.audiences, &authority.current_audiences)
                    || token.dpop_jkt != authority.dpop_jkt
                    || token.mtls_x5t_s256 != authority.mtls_x5t_s256
                    || token.client_attestation_jkt != authority.client_attestation_jkt)
            {
                return Err(RepositoryError::Consistency(
                    "refresh replacement does not preserve its source authority".to_owned(),
                ));
            }
        }
    }
    if let Some(token) = refresh.token()
        && (token.family_id.is_nil()
            || token.member_id.is_nil()
            || token.raw_token.is_empty()
            || token
                .id_token_sid
                .as_deref()
                .is_some_and(|sid| sid.trim().is_empty())
            || !valid_audiences(&token.audiences)
            || contract.authentication_context.auth_time > token.issued_at.as_second()
            || token.expires_at <= token.issued_at)
    {
        return Err(RepositoryError::Consistency(
            "refresh token requires a complete current authentication contract".to_owned(),
        ));
    }
    Ok(())
}

/// Both presentation and commit measure the retry from the spent transition.
#[must_use]
pub fn within_refresh_retry_window(spent_at: Timestamp, retry_started_at: Timestamp) -> bool {
    (SignedDuration::ZERO..=SignedDuration::from_secs(60))
        .contains(&retry_started_at.duration_since(spent_at))
}

/// One durable audit event per committed issuance. A rotation is the same
/// logical operation, so its `rotated_from_id` fact rides on this event
/// instead of producing a second ledger row — the two facts share the
/// issuance identity and transaction either way.
#[must_use]
pub fn token_issued_audit_event(input: &CommitTokenIssuance) -> SecurityAuditEvent {
    let refresh = input.refresh_token.as_ref();
    SecurityAuditEvent {
        // One identity for the operation and its required event; the pending
        // audit key rejects duplicates while present. Fresh has no generic
        // replay contract or permanent per-token uniqueness record.
        event_id: input.issuance_id,
        event_type: "token_issued".to_owned(),
        event_category: "token_lifecycle".to_owned(),
        payload: serde_json::json!({
            "schema_version": SECURITY_AUDIT_SCHEMA_VERSION, "tenant_id": input.tenant_id, "issuance_id": input.issuance_id,
            "event_category": "token_lifecycle", "user_id": input.user_id,
            "client_id": input.audit_fields.client_id, "subject_hash": input.audit_fields.subject_hash, "scope": input.audit_fields.scope,
            "audience": input.audit_fields.audience, "access_token_jti": input.access_token_jti,
            "refresh_token_family_id": refresh.map(RefreshTokenCommit::family_id),
            "rotated_from_id": refresh.and_then(RefreshTokenCommit::token).and_then(|token| token.rotated_from_id),
        }),
        occurred_at: Timestamp::now(),
    }
}

#[must_use]
pub fn refresh_reuse_audit_event(
    input: &CommitTokenIssuance,
    refresh: &NewRefreshToken,
) -> SecurityAuditEvent {
    SecurityAuditEvent {
        event_id: Uuid::now_v7(),
        event_type: "refresh_reuse_detected".to_owned(),
        event_category: "token_replay".to_owned(),
        payload: serde_json::json!({
            "schema_version": SECURITY_AUDIT_SCHEMA_VERSION, "tenant_id": input.tenant_id, "issuance_id": input.issuance_id,
            "event_category": "token_replay",
            "client_id": input.audit_fields.client_id, "token_family_id": refresh.family_id, "rotated_from_id": refresh.rotated_from_id,
            "source_token_id": refresh.lost_response_retry.map(|retry| retry.original_id),
        }),
        occurred_at: Timestamp::now(),
    }
}

#[must_use]
pub fn token_revoked_audit_event(
    tenant_id: Uuid,
    client_public_id: &str,
    raw_token_blake3: blake3::Hash,
    updated: usize,
    source_ip_hash: &str,
) -> SecurityAuditEvent {
    SecurityAuditEvent {
        event_id: Uuid::now_v7(),
        event_type: "token_revoked".to_owned(),
        event_category: "token_lifecycle".to_owned(),
        payload: serde_json::json!({
            "schema_version": SECURITY_AUDIT_SCHEMA_VERSION,
            "event_category": "token_lifecycle", "tenant_id": tenant_id,
            "client_id": client_public_id,
            "token_hash": raw_token_blake3.to_hex().to_string(),
            "updated": updated, "source_ip_hash": source_ip_hash,
        }),
        occurred_at: Timestamp::now(),
    }
}

#[must_use]
pub fn map_repository_error(error: RepositoryError) -> TokenPortError {
    match error {
        RepositoryError::Unavailable => TokenPortError::Unavailable,
        RepositoryError::Conflict | RepositoryError::AlreadyProcessed => TokenPortError::Conflict,
        RepositoryError::Consistency(_) => TokenPortError::CorruptData,
        RepositoryError::NotFound | RepositoryError::Unexpected(_) => TokenPortError::Unexpected,
    }
}

#[cfg(test)]
#[path = "../tests/unit/tokens.rs"]
mod tests;
