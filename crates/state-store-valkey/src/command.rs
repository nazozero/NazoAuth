use fred::prelude::{Expiration, KeysInterface, LuaInterface, SetOptions};

use crate::{Error, RespConnection, connection::Transport};

const COMPARE_DELETE_SCRIPT: &str = r#"
local current = redis.call('GET', KEYS[1])
if not current then
  return 'missing'
end
if current ~= ARGV[1] then
  return 'changed'
end
redis.call('DEL', KEYS[1])
return 'deleted'
"#;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CompareDelete {
    Deleted,
    MissingOrChanged,
}

pub(crate) async fn set_ex_nx(
    connection: &RespConnection,
    key: String,
    value: impl Into<fred::types::Value> + Into<Vec<u8>> + Send,
    ttl_seconds: u64,
) -> Result<bool, Error> {
    connection
        .client
        .set(connection.state_key(key), value, ttl_seconds, true)
        .await
}

pub(crate) async fn set_ex(
    connection: &RespConnection,
    key: String,
    value: impl Into<fred::types::Value> + Into<Vec<u8>> + Send,
    ttl_seconds: u64,
) -> Result<(), Error> {
    connection
        .client
        .set(connection.state_key(key), value, ttl_seconds, false)
        .await
        .map(|_| ())
}

impl Transport {
    async fn set(
        &self,
        key: String,
        value: impl Into<fred::types::Value> + Into<Vec<u8>> + Send,
        ttl: u64,
        nx: bool,
    ) -> Result<bool, Error> {
        let client = match self {
            Self::Remote(client) => client,
            #[cfg(feature = "embedded")]
            Self::Embedded(store) => return store.set(key, value.into(), ttl, nx).await,
        };
        let reply: Option<String> = client
            .set(
                key,
                Into::<fred::types::Value>::into(value),
                Some(Expiration::EX(ttl.min(i64::MAX as u64) as i64)),
                nx.then_some(SetOptions::NX),
                false,
            )
            .await
            .map_err(Error::from_fred)?;
        match reply.as_deref() {
            Some("OK") => Ok(true),
            None if nx => Ok(false),
            _ => Err(Error::unexpected("unexpected SET reply")),
        }
    }

    pub(crate) async fn get(&self, key: String) -> Result<Option<String>, Error> {
        match self {
            Self::Remote(client) => client.get(key).await.map_err(Error::from_fred),
            #[cfg(feature = "embedded")]
            Self::Embedded(client) => client.get(&key),
        }
    }
}

pub(crate) async fn take(
    connection: &RespConnection,
    key: String,
) -> Result<Option<String>, Error> {
    let key = connection.state_key(key);
    match &connection.client {
        Transport::Remote(client) => client.getdel(key).await.map_err(Error::from_fred),
        #[cfg(feature = "embedded")]
        Transport::Embedded(client) => client.take(key).await,
    }
}

pub(crate) async fn get(connection: &RespConnection, key: String) -> Result<Option<String>, Error> {
    connection.client.get(connection.state_key(key)).await
}

pub(crate) async fn get_many(
    connection: &RespConnection,
    keys: Vec<String>,
) -> Result<Vec<Option<String>>, Error> {
    let key = connection.state_keys(keys);
    match &connection.client {
        Transport::Remote(client) => client.mget(key).await.map_err(Error::from_fred),
        #[cfg(feature = "embedded")]
        Transport::Embedded(client) => client.get_many(&key),
    }
}

pub(crate) async fn delete(connection: &RespConnection, key: String) -> Result<i64, Error> {
    let key = connection.state_key(key);
    match &connection.client {
        Transport::Remote(client) => client.del(key).await.map_err(Error::from_fred),
        #[cfg(feature = "embedded")]
        Transport::Embedded(client) => client.delete(key).await,
    }
}

pub(crate) async fn compare_delete(
    connection: &RespConnection,
    key: String,
    expected: &str,
) -> Result<CompareDelete, Error> {
    let key = connection.state_key(key);
    match &connection.client {
        Transport::Remote(client) => {
            match eval_string(
                client,
                COMPARE_DELETE_SCRIPT,
                vec![key],
                vec![expected.to_owned()],
            )
            .await?
            .as_str()
            {
                "deleted" => Ok(CompareDelete::Deleted),
                "missing" | "changed" => Ok(CompareDelete::MissingOrChanged),
                reply => Err(Error::unexpected(format!(
                    "unexpected compare-delete reply {reply:?}"
                ))),
            }
        }
        #[cfg(feature = "embedded")]
        Transport::Embedded(db) => {
            db.compare_delete(key, expected.to_owned())
                .await
                .map(|removed| {
                    if removed {
                        CompareDelete::Deleted
                    } else {
                        CompareDelete::MissingOrChanged
                    }
                })
        }
    }
}

pub(crate) async fn eval_string<V>(
    client: &fred::prelude::Client,
    script: &'static str,
    keys: Vec<String>,
    args: V,
) -> Result<String, Error>
where
    V: TryInto<fred::types::MultipleValues> + Send,
    V::Error: Into<fred::error::Error> + Send,
{
    client
        .eval(script, keys, args)
        .await
        .map_err(Error::from_fred)
}

#[cfg(test)]
#[path = "../tests/unit/command.rs"]
mod tests;
