use super::db::DbError;
use nazo_auth::OAuthClient;
use nazo_persistence::client_registration::StoredRegistration;
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
pub(super) struct ClientRow {
    pub tenant_id: Uuid,
    pub id: Uuid,
    pub client_id: String,
    pub realm_id: Uuid,
    pub organization_id: Uuid,
    pub registration: String,
    pub secret_digest: Option<String>,
    pub epoch: i64,
    pub active: i64,
    pub require_mtls_bound_tokens: i64,
}

impl ClientRow {
    pub fn into_domain(self) -> Result<OAuthClient, DbError> {
        let value: StoredRegistration =
            serde_json::from_str(&self.registration).map_err(|_| DbError::CorruptData)?;
        let registration = value.into_domain().map_err(|_| DbError::CorruptData)?;
        if registration.client_id != self.client_id {
            return Err(DbError::CorruptData);
        }
        Ok(OAuthClient {
            id: self.id,
            tenant_id: self.tenant_id,
            realm_id: self.realm_id,
            organization_id: self.organization_id,
            is_active: self.active != 0,
            require_mtls_bound_tokens: self.require_mtls_bound_tokens != 0,
            registration,
        })
    }
}
