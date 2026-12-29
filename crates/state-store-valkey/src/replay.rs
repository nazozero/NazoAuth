use crate::connection::Transport;
use crate::{Error, RespConnection, command, keys};
use jiff::Timestamp;
use nazo_auth::{DpopStateFuture, DpopStateStoreError, DpopStateStorePort};
use nazo_identity::TenantId;
use nazo_resource_server::{
    DpopNonceStorage, DpopNonceValidationResult, DpopReplayConsumption,
    DpopReplayConsumptionResult, DpopReplayKey, ProtectedResourceDependencyError,
    ResourceServerPortFuture,
};

impl DpopStateStorePort for ReplayStore {
    fn consume_replay<'a>(
        &'a self,
        jkt: &'a str,
        jti: &'a str,
        ttl_seconds: u64,
    ) -> DpopStateFuture<'a, bool> {
        Box::pin(async move {
            self.consume_dpop(jkt, jti, ttl_seconds)
                .await
                .map_err(|_| DpopStateStoreError)
        })
    }

    fn issue_nonce<'a>(&'a self, nonce: &'a str, ttl_seconds: u64) -> DpopStateFuture<'a, ()> {
        Box::pin(async move {
            self.issue_dpop_nonce(nonce, ttl_seconds)
                .await
                .map_err(|_| DpopStateStoreError)
        })
    }

    fn validate_nonce<'a>(&'a self, nonce: &'a str) -> DpopStateFuture<'a, bool> {
        Box::pin(async move {
            self.validate_dpop_nonce(nonce)
                .await
                .map_err(|_| DpopStateStoreError)
        })
    }
}

// TIME, acceptance and NX belong to one replay owner. Rechecking expiry
// prevents reinsertion after marker expiry even when an application node's
// local clock still accepts the proof. The absolute deadline never slides.
const CLIENT_ATTESTATION_PROOF_SCRIPT: &str = r#"
local now = tonumber(redis.call('TIME')[1])
local not_before = tonumber(ARGV[1])
local expires_at = tonumber(ARGV[2])
if now < not_before or now >= expires_at then
  return 'rejected'
end
local result = redis.call('SET', KEYS[1], '1', 'NX', 'EXAT', expires_at)
if result then
  return 'accepted'
end
return 'rejected'
"#;

// The original JWT expiry is checked and installed in the same atomic owner operation.
const ABSOLUTE_REPLAY_SCRIPT: &str = r#"
local now = tonumber(redis.call('TIME')[1])
local expires_at = tonumber(ARGV[1])
if now >= expires_at then return 'rejected' end
local result = redis.call('SET', KEYS[1], '1', 'NX', 'EXAT', ARGV[1])
if result then return 'accepted' end
return 'rejected'
"#;

const FAPI_HTTP_SIGNATURE_FUTURE_SKEW_SECONDS: i64 = 5;

#[derive(Clone, Debug)]
pub struct ReplayStore {
    connection: RespConnection,
}

impl DpopReplayConsumption for ReplayStore {
    fn consume<'a>(
        &'a self,
        key: DpopReplayKey<'a>,
    ) -> ResourceServerPortFuture<
        'a,
        Result<DpopReplayConsumptionResult, ProtectedResourceDependencyError>,
    > {
        Box::pin(async move {
            self.consume_key_until(keys::dpop_replay(key.jkt, key.jti), key.expires_at)
                .await
                .map(|accepted| {
                    if accepted {
                        DpopReplayConsumptionResult::Accepted
                    } else {
                        DpopReplayConsumptionResult::Replay
                    }
                })
                .map_err(|_| ProtectedResourceDependencyError::DpopReplayStoreUnavailable)
        })
    }
}

impl DpopNonceStorage for ReplayStore {
    fn issue_nonce<'a>(
        &'a self,
        nonce: &'a str,
        expires_at: i64,
    ) -> ResourceServerPortFuture<'a, Result<(), ProtectedResourceDependencyError>> {
        Box::pin(async move {
            let ttl_seconds = expires_at
                .saturating_sub(Timestamp::now().as_second())
                .max(1) as u64;
            self.issue_dpop_nonce(nonce, ttl_seconds)
                .await
                .map_err(|_| ProtectedResourceDependencyError::DpopNonceStoreUnavailable)
        })
    }

    fn validate_nonce<'a>(
        &'a self,
        nonce: &'a str,
    ) -> ResourceServerPortFuture<
        'a,
        Result<DpopNonceValidationResult, ProtectedResourceDependencyError>,
    > {
        Box::pin(async move {
            self.validate_dpop_nonce(nonce)
                .await
                .map(|valid| {
                    if valid {
                        DpopNonceValidationResult::Accepted
                    } else {
                        DpopNonceValidationResult::Unknown
                    }
                })
                .map_err(|_| ProtectedResourceDependencyError::DpopNonceStoreUnavailable)
        })
    }
}

impl ReplayStore {
    pub fn new(connection: &RespConnection) -> Self {
        Self {
            connection: connection.clone(),
        }
    }

    /// Atomically consumes a FAPI HTTP-signature fingerprint.
    ///
    /// `true` means this caller consumed it; `false` means it was already present.
    pub async fn consume_fapi_http_signature(
        &self,
        tenant_id: TenantId,
        fingerprint: &[u8; 32],
        max_age_seconds: i64,
    ) -> Result<bool, Error> {
        let ttl_seconds = max_age_seconds
            .checked_add(FAPI_HTTP_SIGNATURE_FUTURE_SKEW_SECONDS)
            .and_then(|ttl| u64::try_from(ttl).ok())
            .ok_or_else(|| Error::unexpected("invalid FAPI HTTP-signature replay TTL"))?;
        command::set_ex_nx(
            &self.connection,
            keys::fapi_http_signature_replay(tenant_id, fingerprint),
            "1",
            ttl_seconds,
        )
        .await
    }

    pub async fn consume_dpop(
        &self,
        jkt: &str,
        jti: &str,
        ttl_seconds: u64,
    ) -> Result<bool, Error> {
        self.consume_key(keys::dpop_replay(jkt, jti), ttl_seconds)
            .await
    }

    pub async fn issue_dpop_nonce(&self, nonce: &str, ttl_seconds: u64) -> Result<(), Error> {
        command::set_ex(&self.connection, keys::dpop_nonce(nonce), "1", ttl_seconds).await
    }

    pub async fn validate_dpop_nonce(&self, nonce: &str) -> Result<bool, Error> {
        Ok(command::get(&self.connection, keys::dpop_nonce(nonce))
            .await?
            .is_some())
    }

    pub async fn consume_client_attestation_proof(
        &self,
        client_id: &str,
        jti: &str,
        window: nazo_auth::ClientAttestationProofWindow,
    ) -> Result<bool, Error> {
        let scoped = self
            .connection
            .state_key(keys::client_attestation_replay(client_id, jti));
        let reply = match &self.connection.client {
            Transport::Remote(client) => {
                command::eval_string(
                    client,
                    CLIENT_ATTESTATION_PROOF_SCRIPT,
                    vec![scoped],
                    vec![
                        window.not_before().to_string(),
                        window.expires_at().to_string(),
                    ],
                )
                .await
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => {
                return db
                    .consume(scoped, window.not_before(), window.expires_at())
                    .await;
            }
        }?;
        match reply.as_str() {
            "accepted" => Ok(true),
            "rejected" => Ok(false),
            _ => Err(Error::unexpected("invalid client attestation replay reply")),
        }
    }

    pub async fn consume_private_key_jwt(
        &self,
        client_id: &str,
        jti: &str,
        ttl_seconds: u64,
    ) -> Result<bool, Error> {
        self.consume_key(keys::private_key_jwt_replay(client_id, jti), ttl_seconds)
            .await
    }

    pub async fn consume_jar(
        &self,
        client_id: &str,
        jti: &str,
        expires_at: i64,
    ) -> Result<bool, Error> {
        self.consume_key_until(keys::jar_replay(client_id, jti), expires_at)
            .await
    }

    pub async fn consume_jwt_bearer(
        &self,
        client_id: &str,
        jti: &str,
        ttl_seconds: u64,
    ) -> Result<bool, Error> {
        self.consume_key(keys::jwt_bearer_replay(client_id, jti), ttl_seconds)
            .await
    }

    pub async fn consume_ciba_request_object(
        &self,
        client_id: &str,
        jti: &str,
        expires_at: i64,
    ) -> Result<bool, Error> {
        self.consume_key_until(keys::ciba_request_object_replay(client_id, jti), expires_at)
            .await
    }

    async fn consume_key_until(&self, key: String, expires_at: i64) -> Result<bool, Error> {
        let scoped = self.connection.state_key(key);
        let reply = match &self.connection.client {
            Transport::Remote(client) => {
                command::eval_string(
                    client,
                    ABSOLUTE_REPLAY_SCRIPT,
                    vec![scoped],
                    vec![expires_at.to_string()],
                )
                .await
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => return db.consume(scoped, i64::MIN, expires_at).await,
        }?;
        match reply.as_str() {
            "accepted" => Ok(true),
            "rejected" => Ok(false),
            _ => Err(Error::unexpected("invalid absolute replay reply")),
        }
    }

    async fn consume_key(&self, key: String, ttl_seconds: u64) -> Result<bool, Error> {
        command::set_ex_nx(&self.connection, key, "1", ttl_seconds).await
    }
}
