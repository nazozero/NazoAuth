use crate::connection::Transport;
use jiff::Timestamp;
use nazo_identity::{
    AvatarUploadAuthorization, AvatarUploadClaim, TenantId, UserId,
    ports::{AvatarUploadStatePort, RepositoryError, RepositoryFuture},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const CLAIM_SCRIPT: &str = r#"
local raw = redis.call('GET', KEYS[1])
if not raw then return 'missing' end
local ok, state = pcall(cjson.decode, raw)
if not ok then return 'corrupt' end
local now = tonumber(redis.call('TIME')[1])
if tonumber(state['expires_at'] or 0) <= now then
  redis.call('DEL', KEYS[1])
  return 'missing'
end
if state['user_id'] ~= ARGV[1] then return 'missing' end
if state['status'] == 'completed' then
  if type(state['final_object_id']) ~= 'string' then return 'corrupt' end
  return cjson.encode({outcome = 'completed', final_object_id = state['final_object_id']})
end
if state['status'] ~= 'pending' and state['status'] ~= 'publishing' then return 'corrupt' end
if (tonumber(state['lease_until']) or 0) > now then return 'busy' end
local generation = tonumber(state['claim_generation'])
if not generation or generation < 0 then return 'corrupt' end
generation = generation + 1
local ownership_token = tostring(generation)
state['claim_generation'] = generation
-- The returned token is a projection of the generation, not another authority.
-- Remove the redundant member when reclaiming a record written by an older version.
state['ownership_token'] = nil
state['lease_until'] = tonumber(ARGV[2])
redis.call('SET', KEYS[1], cjson.encode(state), 'KEEPTTL')
if state['status'] == 'pending' then
  return cjson.encode({outcome = 'pending', authorization = state, ownership_token = ownership_token})
end
if type(state['staged_version']) ~= 'string' or type(state['final_object_id']) ~= 'string' then
  return 'corrupt'
end
return cjson.encode({
  outcome = 'publishing',
  authorization = state,
  ownership_token = ownership_token,
  staged_version = state['staged_version'],
  final_object_id = state['final_object_id']
})
"#;

const RECORD_CANDIDATE_SCRIPT: &str = r#"
local raw = redis.call('GET', KEYS[1])
if not raw then return 'rejected' end
local ok, state = pcall(cjson.decode, raw)
if not ok then return 'corrupt' end
local now = tonumber(redis.call('TIME')[1])
if tonumber(state['expires_at'] or 0) <= now then
  redis.call('DEL', KEYS[1])
  return 'rejected'
end
if state['user_id'] ~= ARGV[1]
  or type(state['claim_generation']) ~= 'number'
  or tostring(state['claim_generation']) ~= ARGV[2]
  or (tonumber(state['lease_until']) or 0) <= now then
  return 'rejected'
end
if state['status'] == 'publishing' then
  if state['staged_version'] == ARGV[3] and state['final_object_id'] == ARGV[4] then
    return 'applied'
  end
  return 'rejected'
end
if state['status'] ~= 'pending' then return 'rejected' end
state['status'] = 'publishing'
state['ownership_token'] = nil
state['staged_version'] = ARGV[3]
state['final_object_id'] = ARGV[4]
redis.call('SET', KEYS[1], cjson.encode(state), 'KEEPTTL')
return 'applied'
"#;

const COMPLETE_SCRIPT: &str = r#"
local raw = redis.call('GET', KEYS[1])
if not raw then return 'rejected' end
local ok, state = pcall(cjson.decode, raw)
if not ok then return 'corrupt' end
local now = tonumber(redis.call('TIME')[1])
if tonumber(state['expires_at'] or 0) <= now then
  redis.call('DEL', KEYS[1])
  return 'rejected'
end
if state['user_id'] ~= ARGV[1] then return 'rejected' end
if state['status'] == 'completed' then
  if type(state['final_object_id']) ~= 'string' then return 'corrupt' end
  if state['final_object_id'] == ARGV[3] then return 'applied' end
  return 'rejected'
end
if state['status'] ~= 'publishing'
  or type(state['claim_generation']) ~= 'number'
  or tostring(state['claim_generation']) ~= ARGV[2]
  or (tonumber(state['lease_until']) or 0) <= now then
  return 'rejected'
end
-- Terminal retries need only the owner, original deadline and published result.
-- Preparation and lease fields no longer have a consumer after completion.
local completed = {
  status = 'completed',
  user_id = state['user_id'],
  expires_at = state['expires_at'],
  final_object_id = ARGV[3]
}
redis.call('SET', KEYS[1], cjson.encode(completed), 'KEEPTTL')
return 'applied'
"#;

const RELEASE_SCRIPT: &str = r#"
local raw = redis.call('GET', KEYS[1])
if not raw then return 'rejected' end
local ok, state = pcall(cjson.decode, raw)
if not ok then return 'corrupt' end
local now = tonumber(redis.call('TIME')[1])
if tonumber(state['expires_at'] or 0) <= now then
  redis.call('DEL', KEYS[1])
  return 'rejected'
end
if state['user_id'] ~= ARGV[1]
  or (state['status'] ~= 'pending' and state['status'] ~= 'publishing')
  or type(state['claim_generation']) ~= 'number'
  or tostring(state['claim_generation']) ~= ARGV[2]
  or (tonumber(state['lease_until']) or 0) <= now then
  return 'rejected'
end
state['ownership_token'] = nil
state['lease_until'] = nil
redis.call('SET', KEYS[1], cjson.encode(state), 'KEEPTTL')
return 'applied'
"#;

use crate::{Error, RespConnection, command, keys};

/// Initial authorization only. Later-stage fields are installed by their
/// owning atomic transition, never serialized as unused placeholders.
#[derive(Serialize)]
struct AvatarUploadWireState<'a> {
    status: &'static str,
    upload_id: &'a str,
    tenant_id: Uuid,
    user_id: Uuid,
    expected_avatar_url: Option<&'a str>,
    expected_avatar_revision: String,
    staging_object_id: &'a str,
    expires_at: i64,
    claim_generation: u64,
}

impl<'a> From<&'a AvatarUploadAuthorization> for AvatarUploadWireState<'a> {
    fn from(value: &'a AvatarUploadAuthorization) -> Self {
        Self {
            status: "pending",
            upload_id: &value.upload_id,
            tenant_id: value.tenant_id.as_uuid(),
            user_id: value.user_id.as_uuid(),
            expected_avatar_url: value.expected_avatar_url.as_deref(),
            expected_avatar_revision: value.expected_avatar_revision.to_string(),
            staging_object_id: &value.staging_object_id,
            expires_at: value.expires_at.as_second(),
            claim_generation: 0,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum AvatarUploadClaimWire {
    Pending {
        authorization: AvatarUploadAuthorizationWire,
        ownership_token: String,
    },
    Publishing {
        authorization: AvatarUploadAuthorizationWire,
        ownership_token: String,
        staged_version: String,
        final_object_id: String,
    },
    Completed {
        final_object_id: String,
    },
}

#[derive(Debug, Deserialize)]
pub(crate) struct AvatarUploadAuthorizationWire {
    upload_id: String,
    tenant_id: Uuid,
    user_id: Uuid,
    expected_avatar_url: Option<String>,
    expected_avatar_revision: String,
    staging_object_id: String,
    expires_at: i64,
}

impl TryFrom<AvatarUploadAuthorizationWire> for AvatarUploadAuthorization {
    type Error = Error;

    fn try_from(value: AvatarUploadAuthorizationWire) -> Result<Self, Self::Error> {
        Ok(Self {
            upload_id: value.upload_id,
            tenant_id: TenantId::new(value.tenant_id).map_err(|error| {
                Error::corrupt_data(format!("invalid avatar upload tenant: {error}"))
            })?,
            user_id: UserId::new(value.user_id).map_err(|error| {
                Error::corrupt_data(format!("invalid avatar upload user: {error}"))
            })?,
            expected_avatar_url: value.expected_avatar_url,
            expected_avatar_revision: value
                .expected_avatar_revision
                .parse::<i64>()
                .ok()
                .filter(|revision| *revision >= 0)
                .ok_or_else(|| Error::corrupt_data("invalid avatar revision"))?,
            staging_object_id: value.staging_object_id,
            expires_at: Timestamp::new(value.expires_at, 0)
                .map_err(|_| Error::corrupt_data("invalid avatar upload expiry"))?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct AvatarUploadStateStore {
    connection: RespConnection,
}

impl AvatarUploadStateStore {
    pub fn new(connection: &RespConnection) -> Self {
        Self {
            connection: connection.clone(),
        }
    }

    fn key(upload_id: &str) -> String {
        keys::avatar_upload(upload_id)
    }

    async fn claim(
        &self,
        user_id: UserId,
        upload_id: &str,
        lease_until: Timestamp,
    ) -> Result<AvatarUploadClaim, Error> {
        let scoped = self.connection.state_key(Self::key(upload_id));
        let reply = match &self.connection.client {
            Transport::Remote(client) => {
                command::eval_string(
                    client,
                    CLAIM_SCRIPT,
                    vec![scoped],
                    vec![
                        user_id.as_uuid().to_string(),
                        lease_until.as_second().to_string(),
                    ],
                )
                .await
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => {
                return db
                    .claim_avatar(scoped, user_id, lease_until.as_second())
                    .await;
            }
        }?;
        match reply.as_str() {
            "missing" => Ok(AvatarUploadClaim::Missing),
            "busy" => Ok(AvatarUploadClaim::Busy),
            "corrupt" => Err(Error::corrupt_data("malformed avatar upload state")),
            raw => {
                let result: AvatarUploadClaimWire = serde_json::from_str(raw).map_err(|error| {
                    Error::corrupt_data(format!("malformed avatar upload claim: {error}"))
                })?;
                Ok(match result {
                    AvatarUploadClaimWire::Pending {
                        authorization,
                        ownership_token,
                    } => AvatarUploadClaim::Pending {
                        authorization: authorization.try_into()?,
                        ownership_token,
                    },
                    AvatarUploadClaimWire::Publishing {
                        authorization,
                        ownership_token,
                        staged_version,
                        final_object_id,
                    } => AvatarUploadClaim::Publishing {
                        authorization: authorization.try_into()?,
                        ownership_token,
                        staged_version,
                        final_object_id,
                    },
                    AvatarUploadClaimWire::Completed { final_object_id } => {
                        AvatarUploadClaim::Completed { final_object_id }
                    }
                })
            }
        }
    }

    async fn transition(
        &self,
        user_id: UserId,
        upload_id: &str,
        ownership_token: &str,
        edit: AvatarEdit,
    ) -> Result<bool, Error> {
        let key = self.connection.state_key(Self::key(upload_id));
        match &self.connection.client {
            Transport::Remote(client) => {
                let mut args = vec![user_id.as_uuid().to_string(), ownership_token.to_owned()];
                let script = match edit {
                    AvatarEdit::Release => RELEASE_SCRIPT,
                    AvatarEdit::Complete(id) => {
                        args.push(id);
                        COMPLETE_SCRIPT
                    }
                    AvatarEdit::Record { version, id } => {
                        args.extend([version, id]);
                        RECORD_CANDIDATE_SCRIPT
                    }
                };
                match command::eval_string(client, script, vec![key], args)
                    .await?
                    .as_str()
                {
                    "applied" => Ok(true),
                    "rejected" => Ok(false),
                    "corrupt" => Err(Error::corrupt_data("malformed avatar upload state")),
                    _ => Err(Error::unexpected(
                        "unexpected avatar upload transition result",
                    )),
                }
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => {
                db.edit_avatar(key, user_id, ownership_token.to_owned(), edit)
                    .await
            }
        }
    }
}

pub(crate) enum AvatarEdit {
    Release,
    Complete(String),
    Record { version: String, id: String },
}

impl AvatarUploadStatePort for AvatarUploadStateStore {
    fn create<'a>(
        &'a self,
        authorization: &'a AvatarUploadAuthorization,
        ttl_seconds: u64,
    ) -> RepositoryFuture<'a, ()> {
        Box::pin(async move {
            let raw = serde_json::to_string(&AvatarUploadWireState::from(authorization)).map_err(
                |error| {
                    RepositoryError::Unexpected(format!("serialize avatar upload state: {error}"))
                },
            )?;
            command::set_ex_nx(
                &self.connection,
                Self::key(&authorization.upload_id),
                raw,
                ttl_seconds,
            )
            .await
            .map_err(crate::identity_repository_error)?
            .then_some(())
            .ok_or(RepositoryError::Conflict)
        })
    }

    fn claim<'a>(
        &'a self,
        user_id: UserId,
        upload_id: &'a str,
        lease_until: Timestamp,
    ) -> RepositoryFuture<'a, AvatarUploadClaim> {
        Box::pin(async move {
            AvatarUploadStateStore::claim(self, user_id, upload_id, lease_until)
                .await
                .map_err(crate::identity_repository_error)
        })
    }

    fn complete<'a>(
        &'a self,
        user_id: UserId,
        upload_id: &'a str,
        ownership_token: &'a str,
        final_object_id: &'a str,
    ) -> RepositoryFuture<'a, bool> {
        Box::pin(async move {
            self.transition(
                user_id,
                upload_id,
                ownership_token,
                AvatarEdit::Complete(final_object_id.to_owned()),
            )
            .await
            .map_err(crate::identity_repository_error)
        })
    }

    fn record_candidate<'a>(
        &'a self,
        user_id: UserId,
        upload_id: &'a str,
        ownership_token: &'a str,
        staged_version: &'a str,
        final_object_id: &'a str,
    ) -> RepositoryFuture<'a, bool> {
        Box::pin(async move {
            self.transition(
                user_id,
                upload_id,
                ownership_token,
                AvatarEdit::Record {
                    version: staged_version.to_owned(),
                    id: final_object_id.to_owned(),
                },
            )
            .await
            .map_err(crate::identity_repository_error)
        })
    }

    fn release<'a>(
        &'a self,
        user_id: UserId,
        upload_id: &'a str,
        ownership_token: &'a str,
    ) -> RepositoryFuture<'a, bool> {
        Box::pin(async move {
            self.transition(user_id, upload_id, ownership_token, AvatarEdit::Release)
                .await
                .map_err(crate::identity_repository_error)
        })
    }
}

#[cfg(test)]
#[path = "../tests/unit/avatar_upload_state.rs"]
mod tests;
