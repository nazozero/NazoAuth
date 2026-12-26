use crate::connection::Transport;
use crate::{Error, RespConnection, command, keys};
use nazo_identity::TenantId;
use serde_json::Value;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredEmailVerificationCode<S> {
    pub(crate) owner: S,
    pub(crate) password_hash: S,
    #[serde(default)]
    pub(crate) attempts: u64,
}

const STORE_OWNED_EMAIL_CODE: &str = r#"
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 'missing_or_changed' end
redis.call('SET', KEYS[2], ARGV[2], 'EX', ARGV[3])
return 'stored'
"#;

const RESERVE_EMAIL_CODE_ATTEMPT: &str = r#"
local raw = redis.call('GET', KEYS[1])
if not raw then return '' end
local value = cjson.decode(raw)
local attempts = value.attempts or 0
if attempts >= tonumber(ARGV[1]) then return '' end
value.attempts = attempts + 1
raw = cjson.encode(value)
redis.call('SET', KEYS[1], raw, 'KEEPTTL')
return raw
"#;

const CONSUME_EMAIL_CODE: &str = r#"
local raw = redis.call('GET', KEYS[1])
if not raw then return 'missing' end
local current = cjson.decode(raw)
local expected = cjson.decode(ARGV[1])
if current.owner ~= expected[1] or current.password_hash ~= expected[2] then return 'changed' end
redis.call('DEL', KEYS[1])
return 'deleted'
"#;

const DELETE_OWNED_EMAIL_CODE: &str = r#"
local raw = redis.call('GET', KEYS[1])
if not raw then return 'missing' end
local ok, value = pcall(cjson.decode, raw)
if not ok or type(value) ~= 'table' or value.owner ~= ARGV[1] then
  return 'changed'
end
redis.call('DEL', KEYS[1])
return 'deleted'
"#;

const TAKE_BOUND_FEDERATION_STATE: &str = r#"
local raw = redis.call('GET', KEYS[1])
if not raw then return '' end
local ok, value = pcall(cjson.decode, raw)
if not ok or type(value) ~= 'table'
    or type(value.browser_binding_hash) ~= 'string'
    or value.browser_binding_hash ~= ARGV[1] then
  return ''
end
redis.call('DEL', KEYS[1])
return raw
"#;

#[derive(Clone, Debug)]
pub struct AuthenticationStore {
    connection: RespConnection,
}
impl AuthenticationStore {
    pub fn new(connection: &RespConnection) -> Self {
        Self {
            connection: connection.clone(),
        }
    }
    pub async fn reserve_email_send(
        &self,
        tenant_id: TenantId,
        email: &str,
        owner: &str,
        ttl: u64,
    ) -> Result<bool, Error> {
        command::set_ex_nx(
            &self.connection,
            keys::email_send(tenant_id, email),
            owner.to_owned(),
            ttl,
        )
        .await
    }
    pub async fn reserve_email_peer_send(
        &self,
        tenant_id: TenantId,
        subject: &str,
        owner: &str,
        ttl: u64,
    ) -> Result<bool, Error> {
        command::set_ex_nx(
            &self.connection,
            keys::email_peer_send(tenant_id, subject),
            owner.to_owned(),
            ttl,
        )
        .await
    }
    pub async fn store_email_code(
        &self,
        tenant_id: TenantId,
        email: &str,
        owner: &str,
        code: &str,
        ttl: u64,
    ) -> Result<bool, Error> {
        let raw = serde_json::to_string(&StoredEmailVerificationCode {
            owner,
            password_hash: code,
            attempts: 0,
        })
        .map_err(|_| Error::protocol("failed to serialize owned email verification code"))?;
        let scoped = self.connection.state_keys(vec![
            keys::email_send(tenant_id, email),
            keys::email_code(tenant_id, email),
        ]);
        let reply = match &self.connection.client {
            Transport::Remote(client) => {
                command::eval_string(
                    client,
                    STORE_OWNED_EMAIL_CODE,
                    scoped,
                    vec![owner.to_owned(), raw, ttl.min(i64::MAX as u64).to_string()],
                )
                .await
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => {
                return db.store_email(scoped, owner.to_owned(), raw, ttl).await;
            }
        }?;
        match reply.as_str() {
            "stored" => Ok(true),
            "missing_or_changed" => Ok(false),
            _ => Err(Error::unexpected("unexpected owned email-code store reply")),
        }
    }
    pub async fn load_email_code(
        &self,
        tenant_id: TenantId,
        email: &str,
    ) -> Result<Option<String>, Error> {
        command::get(&self.connection, keys::email_code(tenant_id, email))
            .await?
            .map(|raw| {
                serde_json::from_str::<StoredEmailVerificationCode<String>>(&raw)
                    .map(|stored| stored.password_hash)
                    .map_err(|_| Error::corrupt_data("malformed owned email verification code"))
            })
            .transpose()
    }
    async fn delete_email_code(
        &self,
        tenant_id: TenantId,
        email: &str,
        owner: &str,
    ) -> Result<(), Error> {
        let scoped = self
            .connection
            .state_key(keys::email_code(tenant_id, email));
        let reply = match &self.connection.client {
            Transport::Remote(client) => {
                command::eval_string(
                    client,
                    DELETE_OWNED_EMAIL_CODE,
                    vec![scoped],
                    vec![owner.to_owned()],
                )
                .await
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => return db.delete_email(scoped, owner.to_owned()).await,
        }?;
        match reply.as_str() {
            "deleted" | "missing" | "changed" => Ok(()),
            _ => Err(Error::unexpected(
                "unexpected owned email-code cleanup reply",
            )),
        }
    }
    async fn delete_email_send(
        &self,
        tenant_id: TenantId,
        email: &str,
        owner: &str,
    ) -> Result<(), Error> {
        command::compare_delete(&self.connection, keys::email_send(tenant_id, email), owner)
            .await
            .map(|_| ())
    }
    async fn delete_email_peer_send(
        &self,
        tenant_id: TenantId,
        subject: &str,
        owner: &str,
    ) -> Result<(), Error> {
        command::compare_delete(
            &self.connection,
            keys::email_peer_send(tenant_id, subject),
            owner,
        )
        .await
        .map(|_| ())
    }
    pub async fn store_passkey_registration(
        &self,
        id: &str,
        value: &Value,
        ttl: u64,
    ) -> Result<(), Error> {
        self.store_value(keys::passkey_registration(id), value, ttl)
            .await
    }
    pub async fn take_passkey_registration(&self, id: &str) -> Result<Option<Value>, Error> {
        self.take_value(keys::passkey_registration(id)).await
    }
    pub async fn store_passkey_authentication(
        &self,
        id: &str,
        value: &Value,
        ttl: u64,
    ) -> Result<(), Error> {
        self.store_value(keys::passkey_authentication(id), value, ttl)
            .await
    }
    pub async fn take_passkey_authentication(&self, id: &str) -> Result<Option<Value>, Error> {
        self.take_value(keys::passkey_authentication(id)).await
    }
    pub async fn reserve_saml_federation_replay(
        &self,
        signature: &str,
        ttl: u64,
    ) -> Result<bool, Error> {
        command::set_ex_nx(
            &self.connection,
            keys::saml_federation_replay(signature),
            "1",
            ttl,
        )
        .await
    }
    async fn store_value<T: serde::Serialize + ?Sized>(
        &self,
        key: String,
        value: &T,
        ttl: u64,
    ) -> Result<(), Error> {
        let raw = serde_json::to_string(value).map_err(|e| {
            Error::protocol(format!("failed to serialize authentication state: {e}"))
        })?;
        command::set_ex(&self.connection, key, raw, ttl).await
    }
    async fn take_federation_value<T: serde::de::DeserializeOwned>(
        &self,
        key: String,
        expected_browser_binding_hash: &str,
    ) -> Result<Option<T>, Error> {
        // Comparison and consumption share one atomic operation. Nonowners never
        // refresh or delete the initiating browser's state.
        let scoped = self.connection.state_key(key);
        let raw = match &self.connection.client {
            Transport::Remote(client) => {
                command::eval_string(
                    client,
                    TAKE_BOUND_FEDERATION_STATE,
                    vec![scoped],
                    vec![expected_browser_binding_hash.to_owned()],
                )
                .await
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => {
                db.take_bound(scoped, expected_browser_binding_hash.to_owned())
                    .await
            }
        }?;
        if raw.is_empty() {
            return Ok(None);
        }
        serde_json::from_str(&raw).map(Some).map_err(|error| {
            Error::corrupt_data(format!("malformed authentication state: {error}"))
        })
    }

    async fn take_value<T: serde::de::DeserializeOwned>(
        &self,
        key: String,
    ) -> Result<Option<T>, Error> {
        command::take(&self.connection, key)
            .await?
            .map(|raw| {
                serde_json::from_str(&raw).map_err(|e| {
                    Error::corrupt_data(format!("malformed authentication state: {e}"))
                })
            })
            .transpose()
    }
}

impl nazo_identity::ports::EmailVerificationStorePort for AuthenticationStore {
    fn reserve_peer_send<'a>(
        &'a self,
        tenant_id: TenantId,
        subject: &'a str,
        owner: &'a str,
        ttl_seconds: u64,
    ) -> nazo_identity::ports::RepositoryFuture<'a, bool> {
        Box::pin(async move {
            self.reserve_email_peer_send(tenant_id, subject, owner, ttl_seconds)
                .await
                .map_err(crate::identity_repository_error)
        })
    }

    fn reserve_email_send<'a>(
        &'a self,
        tenant_id: TenantId,
        email: &'a str,
        owner: &'a str,
        ttl_seconds: u64,
    ) -> nazo_identity::ports::RepositoryFuture<'a, bool> {
        Box::pin(async move {
            AuthenticationStore::reserve_email_send(self, tenant_id, email, owner, ttl_seconds)
                .await
                .map_err(crate::identity_repository_error)
        })
    }

    fn store_code<'a>(
        &'a self,
        tenant_id: TenantId,
        email: &'a str,
        owner: &'a str,
        password_hash: nazo_identity::ports::PasswordHashInput,
        ttl_seconds: u64,
    ) -> nazo_identity::ports::RepositoryFuture<'a, ()> {
        Box::pin(async move {
            self.store_email_code(
                tenant_id,
                email,
                owner,
                &password_hash.into_persistence_value(),
                ttl_seconds,
            )
            .await
            .map_err(crate::identity_repository_error)
            .and_then(|stored| {
                if stored {
                    Ok(())
                } else {
                    Err(nazo_identity::ports::RepositoryError::Conflict)
                }
            })
        })
    }

    fn reserve_code_attempt<'a>(
        &'a self,
        tenant_id: TenantId,
        email: &'a str,
        max_attempts: u64,
    ) -> nazo_identity::ports::RepositoryFuture<
        'a,
        Option<nazo_identity::ports::EmailVerificationRecord>,
    > {
        Box::pin(async move {
            let key = self
                .connection
                .state_key(keys::email_code(tenant_id, email));
            let stored: StoredEmailVerificationCode<String> = match &self.connection.client {
                Transport::Remote(client) => {
                    let raw = command::eval_string(
                        client,
                        RESERVE_EMAIL_CODE_ATTEMPT,
                        vec![key],
                        vec![max_attempts.to_string()],
                    )
                    .await
                    .map_err(crate::identity_repository_error)?;
                    if raw.is_empty() {
                        return Ok(None);
                    }
                    serde_json::from_str(&raw).map_err(|_| {
                        nazo_identity::ports::RepositoryError::Consistency(
                            "malformed owned email verification code".into(),
                        )
                    })?
                }
                #[cfg(feature = "embedded")]
                Transport::Embedded(db) => {
                    let Some(value) = db
                        .reserve_attempt(key, max_attempts)
                        .await
                        .map_err(crate::identity_repository_error)?
                    else {
                        return Ok(None);
                    };
                    value
                }
            };
            // The challenge identity excludes its mutable attempt count.
            let opaque_version = serde_json::to_string(&(&stored.owner, &stored.password_hash))
                .map_err(|_| {
                    nazo_identity::ports::RepositoryError::Consistency(
                        "invalid email code version".into(),
                    )
                })?;
            let password_hash =
                nazo_identity::PasswordHash::new(stored.password_hash).map_err(|error| {
                    nazo_identity::ports::RepositoryError::Consistency(error.to_string())
                })?;
            Ok(Some(nazo_identity::ports::EmailVerificationRecord {
                password_hash,
                opaque_version,
            }))
        })
    }

    fn consume_code<'a>(
        &'a self,
        tenant_id: TenantId,
        email: &'a str,
        expected_version: &'a str,
    ) -> nazo_identity::ports::RepositoryFuture<'a, nazo_identity::ports::EmailVerificationConsume>
    {
        Box::pin(async move {
            let scoped = self
                .connection
                .state_key(keys::email_code(tenant_id, email));
            let result = match &self.connection.client {
                Transport::Remote(client) => {
                    command::eval_string(
                        client,
                        CONSUME_EMAIL_CODE,
                        vec![scoped],
                        vec![expected_version.to_owned()],
                    )
                    .await
                }
                #[cfg(feature = "embedded")]
                Transport::Embedded(db) => {
                    return db
                        .consume_email(scoped, expected_version.to_owned())
                        .await
                        .map_err(crate::identity_repository_error);
                }
            }
            .map_err(crate::identity_repository_error)?;
            match result.as_str() {
                "deleted" => Ok(nazo_identity::ports::EmailVerificationConsume::Consumed),
                "missing" | "changed" => {
                    Ok(nazo_identity::ports::EmailVerificationConsume::MissingOrChanged)
                }
                _ => Err(nazo_identity::ports::RepositoryError::Consistency(
                    "unexpected email code consume result".into(),
                )),
            }
        })
    }

    fn delete_code<'a>(
        &'a self,
        tenant_id: TenantId,
        email: &'a str,
        owner: &'a str,
    ) -> nazo_identity::ports::RepositoryFuture<'a, ()> {
        Box::pin(async move {
            self.delete_email_code(tenant_id, email, owner)
                .await
                .map_err(crate::identity_repository_error)
        })
    }

    fn release_email_send<'a>(
        &'a self,
        tenant_id: TenantId,
        email: &'a str,
        owner: &'a str,
    ) -> nazo_identity::ports::RepositoryFuture<'a, ()> {
        Box::pin(async move {
            self.delete_email_send(tenant_id, email, owner)
                .await
                .map_err(crate::identity_repository_error)
        })
    }

    fn release_peer_send<'a>(
        &'a self,
        tenant_id: TenantId,
        subject: &'a str,
        owner: &'a str,
    ) -> nazo_identity::ports::RepositoryFuture<'a, ()> {
        Box::pin(async move {
            self.delete_email_peer_send(tenant_id, subject, owner)
                .await
                .map_err(crate::identity_repository_error)
        })
    }
}

impl nazo_identity::ports::PasskeyCeremonyPort for AuthenticationStore {
    fn store_registration<'a>(
        &'a self,
        ceremony_id: &'a str,
        ceremony: &'a nazo_identity::StoredPasskeyRegistration,
        ttl_seconds: u64,
    ) -> nazo_identity::ports::RepositoryFuture<'a, ()> {
        Box::pin(async move {
            self.store_value(
                keys::passkey_registration(ceremony_id),
                ceremony,
                ttl_seconds,
            )
            .await
            .map_err(crate::identity_repository_error)
        })
    }

    fn take_registration<'a>(
        &'a self,
        ceremony_id: &'a str,
    ) -> nazo_identity::ports::RepositoryFuture<'a, Option<nazo_identity::StoredPasskeyRegistration>>
    {
        Box::pin(async move {
            self.take_value(keys::passkey_registration(ceremony_id))
                .await
                .map_err(crate::identity_repository_error)
        })
    }

    fn store_authentication<'a>(
        &'a self,
        ceremony_id: &'a str,
        ceremony: &'a nazo_identity::StoredPasskeyAuthentication,
        ttl_seconds: u64,
    ) -> nazo_identity::ports::RepositoryFuture<'a, ()> {
        Box::pin(async move {
            self.store_value(
                keys::passkey_authentication(ceremony_id),
                ceremony,
                ttl_seconds,
            )
            .await
            .map_err(crate::identity_repository_error)
        })
    }

    fn take_authentication<'a>(
        &'a self,
        ceremony_id: &'a str,
    ) -> nazo_identity::ports::RepositoryFuture<
        'a,
        Option<nazo_identity::StoredPasskeyAuthentication>,
    > {
        Box::pin(async move {
            self.take_value(keys::passkey_authentication(ceremony_id))
                .await
                .map_err(crate::identity_repository_error)
        })
    }
}

impl nazo_identity::ports::FederationStatePort for AuthenticationStore {
    fn store_oidc<'a>(
        &'a self,
        state: &'a str,
        value: &'a nazo_identity::OidcFederationState,
        ttl_seconds: u64,
    ) -> nazo_identity::ports::RepositoryFuture<'a, ()> {
        Box::pin(async move {
            self.store_value(keys::oidc_federation(state), value, ttl_seconds)
                .await
                .map_err(crate::identity_repository_error)
        })
    }

    fn take_oidc<'a>(
        &'a self,
        state: &'a str,
        expected_browser_binding_hash: &'a str,
    ) -> nazo_identity::ports::RepositoryFuture<'a, Option<nazo_identity::OidcFederationState>>
    {
        Box::pin(async move {
            self.take_federation_value(keys::oidc_federation(state), expected_browser_binding_hash)
                .await
                .map_err(crate::identity_repository_error)
        })
    }

    fn store_social<'a>(
        &'a self,
        state: &'a str,
        value: &'a nazo_identity::SocialFederationState,
        ttl_seconds: u64,
    ) -> nazo_identity::ports::RepositoryFuture<'a, ()> {
        Box::pin(async move {
            self.store_value(keys::social_federation(state), value, ttl_seconds)
                .await
                .map_err(crate::identity_repository_error)
        })
    }

    fn take_social<'a>(
        &'a self,
        state: &'a str,
        expected_browser_binding_hash: &'a str,
    ) -> nazo_identity::ports::RepositoryFuture<'a, Option<nazo_identity::SocialFederationState>>
    {
        Box::pin(async move {
            self.take_federation_value(
                keys::social_federation(state),
                expected_browser_binding_hash,
            )
            .await
            .map_err(crate::identity_repository_error)
        })
    }

    fn reserve_saml_replay<'a>(
        &'a self,
        assertion_signature: &'a str,
        ttl_seconds: u64,
    ) -> nazo_identity::ports::RepositoryFuture<'a, bool> {
        Box::pin(async move {
            self.reserve_saml_federation_replay(assertion_signature, ttl_seconds)
                .await
                .map_err(crate::identity_repository_error)
        })
    }
}
