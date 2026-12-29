use crate::connection::Transport;
use nazo_auth::{
    CibaAtomicResult, CibaPingClaimBatch, CibaPingDelivery, CibaPingFinishOutcome,
    CibaPingFinishResult, CibaPingNotificationStatus, CibaRequestState, CibaStatePortError,
    CibaStateStorePort, CibaStateVersion, CibaStoredRequest,
};

use crate::{Error, RespConnection, command, keys};

const SNAPSHOT_SCRIPT: &str = r#"
local value = redis.call('GET', KEYS[1])
if not value then return false end
return {value, redis.call('EXPIRETIME', KEYS[1])}
"#;
const SET_NX_DEADLINE_SCRIPT: &str = r#"
local authorization_deadline = tonumber(ARGV[3])
local now = tonumber(redis.call('TIME')[1])
if authorization_deadline and now >= authorization_deadline then return 'deadline_elapsed' end
local deadline = tonumber(ARGV[2])
if now >= deadline then return 'deadline_elapsed' end
if redis.call('SETNX', KEYS[1], ARGV[1]) == 0 then return 'conflict' end
redis.call('EXPIREAT', KEYS[1], deadline)
if redis.call('EXISTS', KEYS[1]) == 0 then return 'deadline_elapsed' end
return 'applied'
"#;
const COMPARE_SET_DEADLINE_SCRIPT: &str = r#"
local deadline = tonumber(ARGV[3])
local now = tonumber(redis.call('TIME')[1])
local authorization_deadline = tonumber(ARGV[6])
if authorization_deadline and now >= authorization_deadline then
  return 'deadline_elapsed'
end
if now >= deadline then
  local expired = redis.call('GET', KEYS[1])
  if expired and expired == ARGV[1] then
    redis.call('DEL', KEYS[1])
    redis.call('ZREM', KEYS[2], ARGV[4])
  end
  return 'deadline_elapsed'
end
local current = redis.call('GET', KEYS[1])
if not current or current ~= ARGV[1] then return 'conflict' end
redis.call('SET', KEYS[1], ARGV[2])
redis.call('EXPIREAT', KEYS[1], deadline)
if redis.call('EXISTS', KEYS[1]) == 0 then return 'deadline_elapsed' end
if ARGV[5] == '' then
  redis.call('ZREM', KEYS[2], ARGV[4])
else
  redis.call('ZADD', KEYS[2], tonumber(ARGV[5]), ARGV[4])
end
return 'applied'
"#;
const COMPARE_DELETE_DEADLINE_SCRIPT: &str = r#"
local deadline = tonumber(ARGV[2])
local now = tonumber(redis.call('TIME')[1])
local authorization_deadline = tonumber(ARGV[4])
if authorization_deadline and now >= authorization_deadline then
  return 'deadline_elapsed'
end
if now >= deadline then
  local expired = redis.call('GET', KEYS[1])
  if expired and expired == ARGV[1] then
    redis.call('DEL', KEYS[1])
    redis.call('ZREM', KEYS[2], ARGV[3])
  end
  return 'deadline_elapsed'
end
local current = redis.call('GET', KEYS[1])
if not current or current ~= ARGV[1] then return 'conflict' end
redis.call('DEL', KEYS[1])
redis.call('ZREM', KEYS[2], ARGV[3])
return 'applied'
"#;

const CLAIM_DUE_PING_SCRIPT: &str = r#"
local now = tonumber(ARGV[1])
local lock_until = tonumber(ARGV[2])
local deliveries = {}
for i = 3, #ARGV do
  local member = ARGV[i]
  local score = redis.call('ZSCORE', KEYS[1], member)
  if score and tonumber(score) <= now then
    local state_key = KEYS[i - 1]
    local raw = redis.call('GET', state_key)
    if not raw then
      redis.call('ZREM', KEYS[1], member)
    else
      local ok, state = pcall(cjson.decode, raw)
      local notification = ok and state['ping_notification'] or nil
      if ok and tonumber(state['expires_at'] or 0) <= now then
        if notification then
          notification['status'] = 'failed'
          notification['next_attempt_at'] = nil
          notification['client_notification_token'] = nil
          state['ping_notification'] = notification
          redis.call('SET', state_key, cjson.encode(state), 'KEEPTTL')
        end
        redis.call('ZREM', KEYS[1], member)
      elseif notification
        and notification['status'] == 'pending'
        and notification['auth_req_id']
        and notification['client_notification_token']
        and tonumber(notification['next_attempt_at'] or 0) <= now then
        notification['attempts'] = tonumber(notification['attempts'] or 0) + 1
        notification['next_attempt_at'] = lock_until
        state['ping_notification'] = notification
        redis.call('SET', state_key, cjson.encode(state), 'KEEPTTL')
        redis.call('ZADD', KEYS[1], lock_until, member)
        table.insert(deliveries, {
          auth_req_id_hash = member,
          auth_req_id = notification['auth_req_id'],
          endpoint = notification['endpoint'],
          client_notification_token = notification['client_notification_token'],
          attempts = notification['attempts'],
          expires_at = state['expires_at']
        })
      elseif notification
        and notification['status'] == 'pending'
        and tonumber(notification['next_attempt_at'] or 0) > now then
        redis.call('ZADD', KEYS[1], tonumber(notification['next_attempt_at']), member)
      else
        redis.call('ZREM', KEYS[1], member)
      end
    end
  end
end
if #deliveries == 0 then return '[]' end
return cjson.encode(deliveries)
"#;

const FINISH_PING_SCRIPT: &str = r#"
local raw = redis.call('GET', KEYS[1])
if not raw then
  redis.call('ZREM', KEYS[2], ARGV[1])
  return 'missing'
end
local ok, state = pcall(cjson.decode, raw)
if not ok or not state['ping_notification'] then
  redis.call('ZREM', KEYS[2], ARGV[1])
  return 'corrupt'
end
local notification = state['ping_notification']
if notification['status'] ~= 'pending'
  or tonumber(notification['attempts'] or 0) ~= tonumber(ARGV[2]) then
  return 'conflict'
end
if ARGV[3] == 'retry' then
  notification['next_attempt_at'] = tonumber(ARGV[4])
  redis.call('ZADD', KEYS[2], tonumber(ARGV[4]), ARGV[1])
else
  notification['status'] = ARGV[3]
  notification['next_attempt_at'] = nil
  notification['client_notification_token'] = nil
  redis.call('ZREM', KEYS[2], ARGV[1])
end
state['ping_notification'] = notification
redis.call('SET', KEYS[1], cjson.encode(state), 'KEEPTTL')
return 'applied'
"#;

#[derive(Clone, Debug)]
pub struct CibaStore {
    connection: RespConnection,
}

impl CibaStore {
    pub fn new(connection: &RespConnection) -> Self {
        Self {
            connection: connection.clone(),
        }
    }

    pub async fn create(
        &self,
        auth_req_id: &str,
        state: &CibaRequestState,
    ) -> Result<CibaAtomicResult, Error> {
        self.create_with_authorization_deadline(auth_req_id, state, None)
            .await
    }

    pub async fn create_with_authorization_deadline(
        &self,
        auth_req_id: &str,
        state: &CibaRequestState,
        authorization_deadline: Option<i64>,
    ) -> Result<CibaAtomicResult, Error> {
        let mut state = state.clone();
        if let Some(notification) = state.ping_notification.as_mut() {
            notification.auth_req_id = Some(auth_req_id.to_owned());
        }
        let raw = serde_json::to_string(&state).map_err(serialization_error)?;
        let scoped = self.connection.state_key(keys::ciba(auth_req_id));
        let reply = match &self.connection.client {
            Transport::Remote(client) => {
                command::eval_string(
                    client,
                    SET_NX_DEADLINE_SCRIPT,
                    vec![scoped],
                    vec![
                        raw,
                        state.retention_expires_at.to_string(),
                        authorization_deadline.map_or_else(String::new, |value| value.to_string()),
                    ],
                )
                .await
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => {
                return db
                    .create_ciba(
                        scoped,
                        raw,
                        state.retention_expires_at,
                        authorization_deadline,
                    )
                    .await;
            }
        }?;
        parse_atomic(&reply)
    }

    pub async fn load(
        &self,
        auth_req_id: &str,
    ) -> Result<Option<CibaStoredRequest<CibaStateVersion>>, Error> {
        use fred::prelude::LuaInterface;
        let key = self.connection.state_key(keys::ciba(auth_req_id));
        let snapshot: Option<(String, i64)> = match &self.connection.client {
            Transport::Remote(client) => client
                .eval(SNAPSHOT_SCRIPT, vec![key], Vec::<String>::new())
                .await
                .map_err(Error::from_fred)?,
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => db.snapshot(&key)?.map(|(raw, ms)| (raw, ms / 1000)),
        };
        let Some((raw, deadline)) = snapshot else {
            return Ok(None);
        };
        let value: CibaRequestState = serde_json::from_str(&raw).map_err(serialization_error)?;
        if value.retention_expires_at != deadline {
            return Err(Error::protocol(
                "CIBA retention deadline disagrees with EXPIRETIME",
            ));
        }
        Ok(Some(CibaStoredRequest::new(
            value,
            CibaStateVersion::new(raw, deadline),
        )))
    }

    pub async fn replace(
        &self,
        auth_req_id: &str,
        expected: &CibaStateVersion,
        replacement: &CibaRequestState,
    ) -> Result<CibaAtomicResult, Error> {
        self.replace_with_authorization_deadline(auth_req_id, expected, replacement, None)
            .await
    }

    pub async fn replace_with_authorization_deadline(
        &self,
        auth_req_id: &str,
        expected: &CibaStateVersion,
        replacement: &CibaRequestState,
        authorization_deadline: Option<i64>,
    ) -> Result<CibaAtomicResult, Error> {
        if replacement.retention_expires_at != expected.retention_expires_at() {
            return Err(Error::protocol(
                "CIBA replacement changed retention deadline",
            ));
        }
        let raw = serde_json::to_string(replacement).map_err(serialization_error)?;
        let auth_req_id_hash = keys::ciba_hash(auth_req_id);
        let due_at = replacement
            .ping_notification
            .as_ref()
            .filter(|notification| notification.status == CibaPingNotificationStatus::Pending)
            .and_then(|notification| notification.next_attempt_at);
        let scoped = self.connection.state_keys(vec![
            keys::ciba_from_hash(&auth_req_id_hash),
            keys::ciba_ping_queue(),
        ]);
        let reply = match &self.connection.client {
            Transport::Remote(client) => {
                command::eval_string(
                    client,
                    COMPARE_SET_DEADLINE_SCRIPT,
                    scoped,
                    vec![
                        expected.comparison_token().to_owned(),
                        raw,
                        expected.retention_expires_at().to_string(),
                        auth_req_id_hash,
                        due_at.map_or_else(String::new, |value| value.to_string()),
                        authorization_deadline.map_or_else(String::new, |value| value.to_string()),
                    ],
                )
                .await
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => {
                return db
                    .change_ciba(
                        scoped,
                        expected.clone(),
                        Some(raw),
                        auth_req_id_hash,
                        due_at,
                        authorization_deadline,
                    )
                    .await;
            }
        }?;
        parse_atomic(&reply)
    }

    pub async fn delete(
        &self,
        auth_req_id: &str,
        expected: &CibaStateVersion,
    ) -> Result<CibaAtomicResult, Error> {
        self.delete_with_authorization_deadline(auth_req_id, expected, None)
            .await
    }

    pub async fn delete_with_authorization_deadline(
        &self,
        auth_req_id: &str,
        expected: &CibaStateVersion,
        authorization_deadline: Option<i64>,
    ) -> Result<CibaAtomicResult, Error> {
        let auth_req_id_hash = keys::ciba_hash(auth_req_id);
        let scoped = self.connection.state_keys(vec![
            keys::ciba_from_hash(&auth_req_id_hash),
            keys::ciba_ping_queue(),
        ]);
        let reply = match &self.connection.client {
            Transport::Remote(client) => {
                command::eval_string(
                    client,
                    COMPARE_DELETE_DEADLINE_SCRIPT,
                    scoped,
                    vec![
                        expected.comparison_token().to_owned(),
                        expected.retention_expires_at().to_string(),
                        auth_req_id_hash,
                        authorization_deadline.map_or_else(String::new, |value| value.to_string()),
                    ],
                )
                .await
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => {
                return db
                    .change_ciba(
                        scoped,
                        expected.clone(),
                        None,
                        auth_req_id_hash,
                        None,
                        authorization_deadline,
                    )
                    .await;
            }
        }?;
        parse_atomic(&reply)
    }

    pub async fn claim_due_ping(
        &self,
        now: i64,
        lock_until: i64,
        limit: usize,
    ) -> Result<CibaPingClaimBatch, Error> {
        // Declare every accessed key. Candidates can move between selection and
        // claim, so recheck each lease inside the atomic transition.
        let queue = self.connection.state_key(keys::ciba_ping_queue());
        use fred::interfaces::SortedSetsInterface;
        match &self.connection.client {
            Transport::Remote(client) => {
                let limit =
                    i64::try_from(limit).map_err(|_| Error::unexpected("invalid scan limit"))?;
                let members: Vec<String> = client
                    .zrangebyscore(queue.clone(), "-inf", now as f64, false, Some((0, limit)))
                    .await
                    .map_err(Error::from_fred)?;
                let scanned = members.len();
                if scanned == 0 {
                    return Ok(CibaPingClaimBatch {
                        scanned,
                        deliveries: Vec::new(),
                    });
                }
                let mut keys = Vec::with_capacity(scanned + 1);
                keys.push(queue);
                keys.extend(
                    members
                        .iter()
                        .map(|member| self.connection.state_key(keys::ciba_from_hash(member))),
                );
                let mut args = Vec::with_capacity(scanned + 2);
                args.extend([now.to_string(), lock_until.to_string()]);
                args.extend(members);
                let raw = command::eval_string(client, CLAIM_DUE_PING_SCRIPT, keys, args).await?;
                Ok(CibaPingClaimBatch {
                    scanned,
                    deliveries: serde_json::from_str(&raw).map_err(serialization_error)?,
                })
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => {
                db.claim_ping(&self.connection, queue, now, lock_until, limit)
                    .await
            }
        }
    }

    pub async fn finish_ping(
        &self,
        delivery: &CibaPingDelivery,
        outcome: CibaPingFinishOutcome,
    ) -> Result<CibaPingFinishResult, Error> {
        let scoped = self.connection.state_keys(vec![
            keys::ciba_from_hash(&delivery.auth_req_id_hash),
            keys::ciba_ping_queue(),
        ]);
        let reply = match &self.connection.client {
            Transport::Remote(client) => {
                command::eval_string(client, FINISH_PING_SCRIPT, scoped, {
                    let (status, next_attempt_at) = match outcome {
                        CibaPingFinishOutcome::Delivered => ("delivered", String::new()),
                        CibaPingFinishOutcome::Failed => ("failed", String::new()),
                        CibaPingFinishOutcome::RetryAt(next_attempt_at) => {
                            ("retry", next_attempt_at.to_string())
                        }
                    };
                    vec![
                        delivery.auth_req_id_hash.clone(),
                        delivery.attempts.to_string(),
                        status.to_owned(),
                        next_attempt_at,
                    ]
                })
                .await
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => {
                return db
                    .finish_ping(
                        scoped,
                        delivery.auth_req_id_hash.clone(),
                        delivery.attempts,
                        outcome,
                    )
                    .await;
            }
        }?;
        match reply.as_str() {
            "applied" => Ok(CibaPingFinishResult::Applied),
            "missing" => Ok(CibaPingFinishResult::Missing),
            "conflict" => Ok(CibaPingFinishResult::Conflict),
            "corrupt" => Err(Error::protocol("corrupt CIBA ping notification state")),
            other => Err(Error::unexpected(format!(
                "unexpected CIBA ping finish result {other:?}"
            ))),
        }
    }
}

impl CibaStateStorePort for CibaStore {
    type Version = CibaStateVersion;

    fn load<'a>(
        &'a self,
        auth_req_id: &'a str,
    ) -> nazo_auth::CibaStateFuture<'a, Option<CibaStoredRequest<Self::Version>>> {
        Box::pin(async move { CibaStore::load(self, auth_req_id).await.map_err(port_error) })
    }

    fn create<'a>(
        &'a self,
        auth_req_id: &'a str,
        state: &'a CibaRequestState,
    ) -> nazo_auth::CibaStateFuture<'a, CibaAtomicResult> {
        Box::pin(async move {
            CibaStore::create(self, auth_req_id, state)
                .await
                .map_err(port_error)
        })
    }

    fn create_with_authorization_deadline<'a>(
        &'a self,
        auth_req_id: &'a str,
        state: &'a CibaRequestState,
        authorization_deadline: Option<i64>,
    ) -> nazo_auth::CibaStateFuture<'a, CibaAtomicResult> {
        Box::pin(async move {
            CibaStore::create_with_authorization_deadline(
                self,
                auth_req_id,
                state,
                authorization_deadline,
            )
            .await
            .map_err(port_error)
        })
    }

    fn replace<'a>(
        &'a self,
        auth_req_id: &'a str,
        version: &'a Self::Version,
        state: &'a CibaRequestState,
    ) -> nazo_auth::CibaStateFuture<'a, CibaAtomicResult> {
        Box::pin(async move {
            CibaStore::replace(self, auth_req_id, version, state)
                .await
                .map_err(port_error)
        })
    }

    fn replace_with_authorization_deadline<'a>(
        &'a self,
        auth_req_id: &'a str,
        version: &'a Self::Version,
        state: &'a CibaRequestState,
        authorization_deadline: Option<i64>,
    ) -> nazo_auth::CibaStateFuture<'a, CibaAtomicResult> {
        Box::pin(async move {
            CibaStore::replace_with_authorization_deadline(
                self,
                auth_req_id,
                version,
                state,
                authorization_deadline,
            )
            .await
            .map_err(port_error)
        })
    }

    fn delete<'a>(
        &'a self,
        auth_req_id: &'a str,
        version: &'a Self::Version,
    ) -> nazo_auth::CibaStateFuture<'a, CibaAtomicResult> {
        Box::pin(async move {
            CibaStore::delete(self, auth_req_id, version)
                .await
                .map_err(port_error)
        })
    }

    fn delete_with_authorization_deadline<'a>(
        &'a self,
        auth_req_id: &'a str,
        version: &'a Self::Version,
        authorization_deadline: Option<i64>,
    ) -> nazo_auth::CibaStateFuture<'a, CibaAtomicResult> {
        Box::pin(async move {
            CibaStore::delete_with_authorization_deadline(
                self,
                auth_req_id,
                version,
                authorization_deadline,
            )
            .await
            .map_err(port_error)
        })
    }
}

fn serialization_error(error: serde_json::Error) -> Error {
    Error::protocol(format!("invalid CIBA state: {error}"))
}

fn port_error(error: Error) -> CibaStatePortError {
    match error.kind() {
        crate::ErrorKind::Timeout | crate::ErrorKind::Unavailable => {
            CibaStatePortError::Unavailable
        }
        crate::ErrorKind::Protocol | crate::ErrorKind::CorruptData => {
            CibaStatePortError::CorruptData
        }
        crate::ErrorKind::UnexpectedResult => CibaStatePortError::Unexpected,
    }
}
fn parse_atomic(reply: &str) -> Result<CibaAtomicResult, Error> {
    match reply {
        "applied" => Ok(CibaAtomicResult::Applied),
        "conflict" => Ok(CibaAtomicResult::Conflict),
        "deadline_elapsed" => Ok(CibaAtomicResult::DeadlineElapsed),
        other => Err(Error::unexpected(format!(
            "unexpected atomic result {other:?}"
        ))),
    }
}
