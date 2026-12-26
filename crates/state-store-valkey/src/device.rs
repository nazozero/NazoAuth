use crate::connection::Transport;
use nazo_auth::DeviceAuthorizationState;
use nazo_auth::{
    DeviceAtomicResult, DeviceCreateResult, DeviceStatePortError, DeviceStateReplacement,
    DeviceStateStorePort, DeviceStateVersion, StoredDeviceAuthorization,
};

use crate::{Error, RespConnection, command, keys};

const CREATE_DEVICE_SCRIPT: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 1 then return 'device_collision' end
if redis.call('EXISTS', KEYS[2]) == 1 then return 'user_collision' end
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[3])
redis.call('SET', KEYS[2], ARGV[2], 'EX', ARGV[3])
return 'applied'
"#;
const SNAPSHOT_DEVICE_SCRIPT: &str = r#"
local value = redis.call('GET', KEYS[1])
if not value then return false end
return {value, redis.call('PEXPIRETIME', KEYS[1])}
"#;
const COMPARE_SET_DEVICE_SCRIPT: &str = r#"
local current = redis.call('GET', KEYS[1])
if not current or current ~= ARGV[1] then return 'conflict' end
if #KEYS == 2 and redis.call('GET', KEYS[2]) ~= ARGV[3] then return 'conflict' end
local deadline = redis.call('PEXPIRETIME', KEYS[1])
if deadline == -2 then return 'deadline_elapsed' end
if deadline == -1 then return 'invalid_deadline' end
local time = redis.call('TIME')
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
if now >= deadline then redis.call('DEL', KEYS[1]); return 'deadline_elapsed' end
redis.call('SET', KEYS[1], ARGV[2])
redis.call('PEXPIREAT', KEYS[1], deadline)
return 'applied'
"#;
const COMPLETE_DEVICE_DECISION_SCRIPT: &str = r#"
local current = redis.call('GET', KEYS[1])
if not current or current ~= ARGV[1] then return 'conflict' end
if redis.call('GET', KEYS[2]) ~= ARGV[3] then return 'conflict' end
local deadline = redis.call('PEXPIRETIME', KEYS[1])
if deadline == -2 then redis.call('DEL', KEYS[2]); return 'deadline_elapsed' end
if deadline == -1 then return 'invalid_deadline' end
local time = redis.call('TIME')
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
if now >= deadline then
  redis.call('DEL', KEYS[1])
  redis.call('DEL', KEYS[2])
  return 'deadline_elapsed'
end
redis.call('SET', KEYS[1], ARGV[2])
redis.call('PEXPIREAT', KEYS[1], deadline)
redis.call('DEL', KEYS[2])
return 'applied'
"#;

#[derive(Clone, Debug)]
pub struct DeviceStore {
    connection: RespConnection,
}
impl DeviceStore {
    pub fn new(connection: &RespConnection) -> Self {
        Self {
            connection: connection.clone(),
        }
    }

    pub async fn create(
        &self,
        device_code: &str,
        user_code: &str,
        state: &DeviceAuthorizationState,
        ttl_seconds: u64,
    ) -> Result<DeviceCreateResult, Error> {
        let raw = serialize_state(state)?;
        let device_hash = blake3::hash(device_code.as_bytes()).to_hex().to_string();
        let scoped = self.connection.state_keys(vec![
            keys::device_code_hash(&device_hash),
            keys::device_user_code(user_code),
        ]);
        let reply = match &self.connection.client {
            Transport::Remote(client) => {
                command::eval_string(
                    client,
                    CREATE_DEVICE_SCRIPT,
                    scoped,
                    vec![raw, device_hash, ttl_seconds.to_string()],
                )
                .await
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => {
                return db
                    .create_device(scoped, raw, device_hash, ttl_seconds)
                    .await;
            }
        }?;
        match reply.as_str() {
            "applied" => Ok(DeviceCreateResult::Applied),
            "device_collision" => Ok(DeviceCreateResult::DeviceCodeCollision),
            "user_collision" => Ok(DeviceCreateResult::UserCodeCollision),
            other => Err(Error::unexpected(format!(
                "unexpected device create result {other:?}"
            ))),
        }
    }

    pub async fn load_by_device_code(
        &self,
        device_code: &str,
    ) -> Result<Option<DeviceAuthorizationState>, Error> {
        self.load_snapshot(keys::device_code(device_code))
            .await
            .map(|stored| stored.map(StoredDeviceAuthorization::into_state))
    }
    pub async fn load_by_device_hash(
        &self,
        device_hash: &str,
    ) -> Result<Option<DeviceAuthorizationState>, Error> {
        self.load_snapshot(keys::device_code_hash(device_hash))
            .await
            .map(|stored| stored.map(StoredDeviceAuthorization::into_state))
    }
    pub async fn resolve_user_code(&self, user_code: &str) -> Result<Option<String>, Error> {
        command::get(&self.connection, keys::device_user_code(user_code)).await
    }
    async fn load_snapshot(
        &self,
        key: String,
    ) -> Result<Option<StoredDeviceAuthorization<DeviceStateVersion>>, Error> {
        use fred::prelude::LuaInterface;
        let key = self.connection.state_key(key);
        let snapshot: Option<(String, i64)> = match &self.connection.client {
            Transport::Remote(client) => client
                .eval(SNAPSHOT_DEVICE_SCRIPT, vec![key], Vec::<String>::new())
                .await
                .map_err(Error::from_fred)?,
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => db.snapshot(&key)?,
        };
        let Some((raw, deadline)) = snapshot else {
            return Ok(None);
        };
        if deadline == -2 {
            return Ok(None);
        }
        if deadline == -1 {
            return Err(Error::protocol("device state has no absolute expiry"));
        }
        let value = serde_json::from_str(&raw)
            .map_err(|error| Error::protocol(format!("malformed device state: {error}")))?;
        Ok(Some(StoredDeviceAuthorization::new(
            value,
            DeviceStateVersion::new(raw),
        )))
    }
    async fn replace_snapshot(
        &self,
        key: String,
        expected: &DeviceStateVersion,
        replacement: String,
        user_code_mapping: Option<(&str, &str)>,
    ) -> Result<DeviceAtomicResult, Error> {
        let mut keys = vec![key];
        if let Some((user_code, _)) = user_code_mapping {
            keys.push(keys::device_user_code(user_code));
        }
        let scoped = self.connection.state_keys(keys);
        let reply = match &self.connection.client {
            Transport::Remote(client) => {
                command::eval_string(client, COMPARE_SET_DEVICE_SCRIPT, scoped, {
                    let mut arguments = vec![expected.comparison_token().to_owned(), replacement];
                    if let Some((_, hash)) = user_code_mapping {
                        arguments.push(hash.to_owned());
                    }
                    arguments
                })
                .await
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => {
                return db
                    .replace_device(
                        scoped,
                        expected.comparison_token().to_owned(),
                        replacement,
                        user_code_mapping.map(|(_, hash)| hash.to_owned()),
                        false,
                    )
                    .await;
            }
        }?;
        parse_atomic_result(&reply)
    }

    async fn complete_decision_snapshot(
        &self,
        device_hash: &str,
        user_code: &str,
        expected: &DeviceStateVersion,
        replacement: &DeviceAuthorizationState,
    ) -> Result<DeviceAtomicResult, Error> {
        let replacement = serialize_state(replacement)?;
        let scoped = self.connection.state_keys(vec![
            keys::device_code_hash(device_hash),
            keys::device_user_code(user_code),
        ]);
        let reply = match &self.connection.client {
            Transport::Remote(client) => {
                command::eval_string(
                    client,
                    COMPLETE_DEVICE_DECISION_SCRIPT,
                    scoped,
                    vec![
                        expected.comparison_token().to_owned(),
                        replacement,
                        device_hash.to_owned(),
                    ],
                )
                .await
            }
            #[cfg(feature = "embedded")]
            Transport::Embedded(db) => {
                return db
                    .replace_device(
                        scoped,
                        expected.comparison_token().to_owned(),
                        replacement,
                        Some(device_hash.to_owned()),
                        true,
                    )
                    .await;
            }
        }?;
        parse_atomic_result(&reply)
    }
}

impl DeviceStateStorePort for DeviceStore {
    type Version = DeviceStateVersion;

    fn create<'a>(
        &'a self,
        device_code: &'a str,
        user_code: &'a str,
        state: &'a DeviceAuthorizationState,
        ttl_seconds: u64,
    ) -> nazo_auth::DeviceStateFuture<'a, DeviceCreateResult> {
        Box::pin(async move {
            DeviceStore::create(self, device_code, user_code, state, ttl_seconds)
                .await
                .map_err(port_error)
        })
    }

    fn load_by_device_code<'a>(
        &'a self,
        device_code: &'a str,
    ) -> nazo_auth::DeviceStateFuture<'a, Option<StoredDeviceAuthorization<Self::Version>>> {
        Box::pin(async move {
            self.load_snapshot(keys::device_code(device_code))
                .await
                .map_err(port_error)
        })
    }

    fn load_by_device_hash<'a>(
        &'a self,
        device_hash: &'a str,
    ) -> nazo_auth::DeviceStateFuture<'a, Option<StoredDeviceAuthorization<Self::Version>>> {
        Box::pin(async move {
            self.load_snapshot(keys::device_code_hash(device_hash))
                .await
                .map_err(port_error)
        })
    }

    fn resolve_user_code<'a>(
        &'a self,
        user_code: &'a str,
    ) -> nazo_auth::DeviceStateFuture<'a, Option<String>> {
        Box::pin(async move {
            DeviceStore::resolve_user_code(self, user_code)
                .await
                .map_err(port_error)
        })
    }

    fn replace_by_device_code<'a>(
        &'a self,
        device_code: &'a str,
        version: &'a Self::Version,
        replacement: &'a DeviceAuthorizationState,
    ) -> nazo_auth::DeviceStateFuture<'a, DeviceAtomicResult> {
        Box::pin(async move {
            self.replace_snapshot(
                keys::device_code(device_code),
                version,
                serialize_state(replacement).map_err(port_error)?,
                None,
            )
            .await
            .map_err(port_error)
        })
    }

    fn replace_by_device_hash<'a>(
        &'a self,
        device_hash: &'a str,
        version: &'a Self::Version,
        replacement: &'a DeviceAuthorizationState,
    ) -> nazo_auth::DeviceStateFuture<'a, DeviceStateReplacement<Self::Version>> {
        Box::pin(async move {
            let raw = serialize_state(replacement).map_err(port_error)?;
            let result = self
                .replace_snapshot(
                    keys::device_code_hash(device_hash),
                    version,
                    raw.clone(),
                    None,
                )
                .await
                .map_err(port_error)?;
            Ok(match result {
                DeviceAtomicResult::Applied => {
                    DeviceStateReplacement::Applied(DeviceStateVersion::new(raw))
                }
                DeviceAtomicResult::Conflict => DeviceStateReplacement::Conflict,
                DeviceAtomicResult::DeadlineElapsed => DeviceStateReplacement::DeadlineElapsed,
            })
        })
    }

    fn claim_decision<'a>(
        &'a self,
        device_hash: &'a str,
        user_code: &'a str,
        version: &'a Self::Version,
        replacement: &'a DeviceAuthorizationState,
    ) -> nazo_auth::DeviceStateFuture<'a, DeviceAtomicResult> {
        Box::pin(async move {
            self.replace_snapshot(
                keys::device_code_hash(device_hash),
                version,
                serialize_state(replacement).map_err(port_error)?,
                Some((user_code, device_hash)),
            )
            .await
            .map_err(port_error)
        })
    }

    fn complete_decision<'a>(
        &'a self,
        device_hash: &'a str,
        user_code: &'a str,
        version: &'a Self::Version,
        replacement: &'a DeviceAuthorizationState,
    ) -> nazo_auth::DeviceStateFuture<'a, DeviceAtomicResult> {
        Box::pin(async move {
            self.complete_decision_snapshot(device_hash, user_code, version, replacement)
                .await
                .map_err(port_error)
        })
    }

    fn delete_user_code_if_matches<'a>(
        &'a self,
        user_code: &'a str,
        device_hash: &'a str,
    ) -> nazo_auth::DeviceStateFuture<'a, DeviceAtomicResult> {
        Box::pin(async move {
            match command::compare_delete(
                &self.connection,
                keys::device_user_code(user_code),
                device_hash,
            )
            .await
            .map_err(port_error)?
            {
                command::CompareDelete::Deleted => Ok(DeviceAtomicResult::Applied),
                command::CompareDelete::MissingOrChanged => Ok(DeviceAtomicResult::Conflict),
            }
        })
    }
}

fn serialize_state(state: &DeviceAuthorizationState) -> Result<String, Error> {
    serde_json::to_string(state)
        .map_err(|error| Error::protocol(format!("failed to serialize device state: {error}")))
}

fn parse_atomic_result(reply: &str) -> Result<DeviceAtomicResult, Error> {
    match reply {
        "applied" => Ok(DeviceAtomicResult::Applied),
        "conflict" => Ok(DeviceAtomicResult::Conflict),
        "deadline_elapsed" => Ok(DeviceAtomicResult::DeadlineElapsed),
        "invalid_deadline" => Err(Error::protocol("device state has no absolute expiry")),
        other => Err(Error::unexpected(format!(
            "unexpected device atomic result {other:?}"
        ))),
    }
}

fn port_error(error: Error) -> DeviceStatePortError {
    match error.kind() {
        crate::ErrorKind::Timeout | crate::ErrorKind::Unavailable => {
            DeviceStatePortError::Unavailable
        }
        crate::ErrorKind::Protocol | crate::ErrorKind::CorruptData => {
            DeviceStatePortError::CorruptData
        }
        crate::ErrorKind::UnexpectedResult => DeviceStatePortError::Unexpected,
    }
}
