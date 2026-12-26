use fred::prelude::{Expiration, FromValue, KeysInterface, LuaInterface, SetOptions};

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
    value: impl Into<fred::types::Value> + Send,
    ttl_seconds: u64,
) -> Result<bool, Error> {
    let reply = connection
        .client
        .set(connection.state_key(key), value.into(), ttl_seconds, true)
        .await?;
    match reply.as_deref() {
        Some("OK") => Ok(true),
        None => Ok(false),
        Some(other) => Err(Error::unexpected(format!(
            "unexpected SET NX reply {other:?}"
        ))),
    }
}

pub(crate) async fn set_ex(
    connection: &RespConnection,
    key: String,
    value: impl Into<fred::types::Value> + Send,
    ttl_seconds: u64,
) -> Result<(), Error> {
    match connection
        .client
        .set(connection.state_key(key), value.into(), ttl_seconds, false)
        .await?
        .as_deref()
    {
        Some("OK") => Ok(()),
        _ => Err(Error::unexpected("unexpected SET reply")),
    }
}

impl Transport {
    pub(crate) async fn due_members(
        &self,
        key: String,
        now: i64,
        limit: usize,
    ) -> Result<Vec<String>, Error> {
        use fred::interfaces::SortedSetsInterface;
        let limit = i64::try_from(limit).map_err(|_| Error::unexpected("invalid scan limit"))?;
        match self {
            Self::Remote(client) => client
                .zrangebyscore(key, "-inf", now as f64, false, Some((0, limit)))
                .await
                .map_err(Error::from_fred),
            #[cfg(feature = "embedded")]
            Self::Embedded(client) => {
                client
                    .run(
                        "ZRANGEBYSCORE",
                        vec![
                            key.into(),
                            "-inf".into(),
                            now.to_string().into(),
                            "LIMIT".into(),
                            "0".into(),
                            limit.to_string().into(),
                        ],
                    )
                    .await
            }
        }
    }

    async fn set(
        &self,
        key: String,
        value: fred::types::Value,
        ttl: u64,
        nx: bool,
    ) -> Result<Option<String>, Error> {
        let ttl = ttl.min(i64::MAX as u64) as i64;
        match self {
            Self::Remote(client) => client
                .set(
                    key,
                    value,
                    Some(Expiration::EX(ttl)),
                    nx.then_some(SetOptions::NX),
                    false,
                )
                .await
                .map_err(Error::from_fred),
            #[cfg(feature = "embedded")]
            Self::Embedded(client) => {
                let mut args = vec![key.into(), value, "EX".into(), ttl.to_string().into()];
                if nx {
                    args.push("NX".into());
                }
                client.run("SET", args).await
            }
        }
    }

    pub(crate) async fn get(&self, key: String) -> Result<Option<String>, Error> {
        match self {
            Self::Remote(client) => client.get(key).await.map_err(Error::from_fred),
            #[cfg(feature = "embedded")]
            Self::Embedded(client) => client.run("GET", vec![key.into()]).await,
        }
    }

    pub(crate) async fn eval<R: FromValue, V>(
        &self,
        script: &'static str,
        keys: Vec<String>,
        args: V,
    ) -> Result<R, Error>
    where
        V: TryInto<fred::types::MultipleValues> + Send,
        V::Error: Into<fred::error::Error> + Send,
    {
        match self {
            Self::Remote(client) => client
                .eval(script, keys, args)
                .await
                .map_err(Error::from_fred),
            #[cfg(feature = "embedded")]
            Self::Embedded(client) => {
                let args = args
                    .try_into()
                    .map_err(|e| Error::from_fred(e.into()))?
                    .into_array();
                let mut argv = Vec::with_capacity(2 + keys.len() + args.len());
                argv.push(script.into());
                argv.push(keys.len().to_string().into());
                argv.extend(keys.into_iter().map(Into::into));
                argv.extend(args);
                client.run("EVAL", argv).await
            }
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
        Transport::Embedded(client) => client.run("GETDEL", vec![key.into()]).await,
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
        Transport::Embedded(client) => {
            client
                .run("MGET", key.into_iter().map(Into::into).collect())
                .await
        }
    }
}

pub(crate) async fn delete(connection: &RespConnection, key: String) -> Result<i64, Error> {
    let key = connection.state_key(key);
    match &connection.client {
        Transport::Remote(client) => client.del(key).await.map_err(Error::from_fred),
        #[cfg(feature = "embedded")]
        Transport::Embedded(client) => client.run("DEL", vec![key.into()]).await,
    }
}

pub(crate) async fn compare_delete(
    connection: &RespConnection,
    key: String,
    expected: &str,
) -> Result<CompareDelete, Error> {
    match eval_string(
        connection,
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

pub(crate) async fn eval_string<V>(
    connection: &RespConnection,
    script: &'static str,
    keys: Vec<String>,
    args: V,
) -> Result<String, Error>
where
    V: TryInto<fred::types::MultipleValues> + Send,
    V::Error: Into<fred::error::Error> + Send,
{
    connection
        .client
        .eval(script, connection.state_keys(keys), args)
        .await
}

#[cfg(test)]
#[path = "../tests/unit/command.rs"]
mod tests;
