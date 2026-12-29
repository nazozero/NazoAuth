//! Authorization decision invariants and durable audit evidence.

use nazo_auth::{AuthorizationDecisionCommit, AuthorizationPortError};
use serde_json::{Value, json};
use uuid::Uuid;

/// Validate the command against the adapter's tenant before starting I/O.
pub fn validate_decision_input(
    input: &AuthorizationDecisionCommit,
    tenant_id: Uuid,
) -> Result<(), AuthorizationPortError> {
    if input.tenant_id != tenant_id
        || input.tenant_id.is_nil()
        || input.user_id.is_nil()
        || input.user_epoch < 0
        || input.event_id.is_nil()
        || input.request_id.is_empty()
        || input.request_id.len() > 512
        || input.client_id.is_empty()
        || input.client_id.len() > 512
        || input
            .pushed_request_uri
            .as_ref()
            .is_some_and(|uri| uri.is_empty() || uri.len() > 1024)
        || input.retain_until < input.valid_until
        || input.retain_until < input.occurred_at
        || !input.audit_fields.is_object()
        || !input.authorization_details.is_array()
    {
        return Err(AuthorizationPortError::CorruptData);
    }
    Ok(())
}

/// Bind the audit digests to the durable command, retaining only caller-supplied
/// public evidence. Return the same request and PAR hashes for binary replay keys.
pub fn bind_decision_audit_digests(
    input: &mut AuthorizationDecisionCommit,
) -> Result<(blake3::Hash, Option<blake3::Hash>), AuthorizationPortError> {
    let fields = input
        .audit_fields
        .as_object_mut()
        .ok_or(AuthorizationPortError::CorruptData)?;
    fields.retain(|key, _| {
        matches!(
            key.as_str(),
            "source_ip_hash"
                | "pushed_request_digest"
                | "code_id"
                | "code_hash"
                | "code_payload_digest"
        )
    });
    let request = blake3::hash(input.request_id.as_bytes());
    let par = input
        .pushed_request_uri
        .as_deref()
        .map(|uri| blake3::hash(uri.as_bytes()));
    let hex = |hash: blake3::Hash| Value::String(hash.to_hex().to_string());
    fields.insert("request_id_hash".into(), hex(request));
    if let Some(hash) = par {
        fields.insert("pushed_request_uri_hash".into(), hex(hash));
    }
    if !input.resource_indicators.is_empty() {
        let mut hasher = blake3::Hasher::new();
        for (index, resource) in input.resource_indicators.iter().enumerate() {
            if index > 0 {
                hasher.update(b"\x1f");
            }
            hasher.update(resource.as_bytes());
        }
        fields.insert("resource_digest".into(), hex(hasher.finalize()));
    }
    if input
        .authorization_details
        .as_array()
        .is_some_and(|details| !details.is_empty())
    {
        let mut hasher = blake3::Hasher::new();
        serde_json::to_writer(&mut hasher, &input.authorization_details)
            .map_err(|_| AuthorizationPortError::CorruptData)?;
        fields.insert(
            "authorization_details_digest".into(),
            hex(hasher.finalize()),
        );
    }
    Ok((request, par))
}

/// Complete the payload for adapters that do not assemble it in a stored procedure.
pub fn bind_decision_audit_payload(
    input: &mut AuthorizationDecisionCommit,
) -> Result<(blake3::Hash, Option<blake3::Hash>), AuthorizationPortError> {
    let hashes = bind_decision_audit_digests(input)?;
    let payload = &mut input.audit_fields;
    payload["schema_version"] = json!(crate::SECURITY_AUDIT_SCHEMA_VERSION);
    payload["event_category"] = json!("authorization");
    payload["tenant_id"] = json!(input.tenant_id);
    payload["user_id"] = json!(input.user_id);
    payload["client_id"] = json!(input.client_id);
    payload["decision"] = json!(input.decision.as_str());
    payload["scope"] = Value::String(input.scopes.join(" "));
    payload["valid_until"] = json!(input.valid_until);
    payload["retain_until"] = json!(input.retain_until);
    Ok(hashes)
}
