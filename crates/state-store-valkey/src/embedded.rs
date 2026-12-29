//! Direct reads and native transactions. Writes wait for OS acceptance of the
//! complete WAL frame. Periodic synchronization runs outside the request path.
use crate::{Error, ErrorKind};
use nazo_state::{Change, EntryRef, FixedClock, WriteStore};
use std::{
    io,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, UNIX_EPOCH},
};

mod authentication;
mod authorization;
mod avatar;
mod ciba;
mod delivery;
mod device;
mod session;

type Row<'a> = Option<EntryRef<'a, [u8]>>;
type Edit = Change<Vec<u8>>;

#[derive(Clone)]
pub(crate) struct Embedded {
    store: Arc<WriteStore>,
    maintenance: Arc<tokio::task::JoinHandle<io::Result<()>>>,
    timeout: Duration,
}

fn store_error(error: io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::InvalidData => Error::corrupt_data("invalid native state"),
        io::ErrorKind::InvalidInput => Error::protocol("invalid native state operation"),
        _ => Error::embedded(ErrorKind::Unavailable),
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn now_ms() -> io::Result<i64> {
    let (wall, _) = FixedClock::shared().sample().ok_or_else(invalid)?;
    Ok(wall
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid())?
        .as_millis() as i64)
}

fn now() -> io::Result<i64> {
    Ok(now_ms()? / 1000)
}

fn absolute(ms: i64) -> io::Result<Instant> {
    let wall = UNIX_EPOCH
        .checked_add(Duration::from_millis(ms.try_into().map_err(|_| invalid())?))
        .ok_or_else(invalid)?;
    FixedClock::shared().to_instant(wall).ok_or_else(invalid)
}

fn seconds(s: i64) -> io::Result<Instant> {
    absolute(s.checked_mul(1000).ok_or_else(invalid)?)
}

fn expires(ttl: u64) -> io::Result<Instant> {
    if ttl == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let (_, now) = FixedClock::shared().sample().ok_or_else(invalid)?;
    now.checked_add(Duration::from_secs(ttl))
        .ok_or(io::ErrorKind::InvalidInput.into())
}

fn text(bytes: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| invalid())
}

fn json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    serde_json::from_slice(bytes).map_err(|_| invalid())
}

fn encode(value: &impl serde::Serialize) -> io::Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| invalid())
}

async fn maintain(store: std::sync::Weak<WriteStore>) -> io::Result<()> {
    let mut synced = 0;
    let mut last_checkpoint = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.tick().await;
    loop {
        tick.tick().await;
        let Some(db) = store.upgrade() else {
            return Ok(());
        };
        let written = db.written_prefix()?.sequence();
        let checkpoint = last_checkpoint.elapsed() >= Duration::from_secs(60);
        if written == synced && !checkpoint {
            continue;
        }
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            if written != synced {
                db.sync()?;
            }
            if checkpoint {
                // Replay keys usually expire without another read.
                db.sweep(usize::MAX)?;
                if let Err(error) = db.checkpoint()
                    && error.kind() != io::ErrorKind::WouldBlock
                {
                    return Err(error);
                }
            }
            Ok(())
        })
        .await??;
        synced = written;
        if checkpoint {
            last_checkpoint = Instant::now();
        }
    }
}

impl Embedded {
    pub(crate) async fn open(path: PathBuf, timeout: Duration) -> Result<Self, Error> {
        let store = tokio::task::spawn_blocking(move || {
            // WAL records include session and delivery data. Restrict new directories
            // at creation without changing permissions on an existing mount.
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&path)?;
            }
            WriteStore::open(path)
        })
        .await
        .map_err(|_| Error::embedded(ErrorKind::Unavailable))?
        .map_err(store_error)?;
        let store = Arc::new(store);
        let maintenance = tokio::spawn(maintain(Arc::downgrade(&store)));
        Ok(Self {
            store,
            maintenance: Arc::new(maintenance),
            timeout,
        })
    }

    pub(crate) fn health(&self) -> Result<(), Error> {
        if self.maintenance.is_finished() {
            return Err(Error::embedded(ErrorKind::Unavailable));
        }
        self.store.written_prefix().map(|_| ()).map_err(store_error)
    }

    async fn write<T: Send + 'static>(
        &self,
        run: impl FnOnce(&WriteStore) -> io::Result<T> + Send + 'static,
    ) -> Result<T, Error> {
        let store = self.store.clone();
        let mut task = tokio::task::spawn_blocking(move || run(&store));
        match tokio::time::timeout(self.timeout, &mut task).await {
            Ok(result) => result
                .map_err(|_| Error::embedded(ErrorKind::Unavailable))?
                .map_err(store_error),
            Err(_) => {
                // Cancel queued work. A started WAL commit has an unknown outcome.
                task.abort();
                Err(Error::embedded(ErrorKind::Timeout))
            }
        }
    }

    async fn update<T: Send + 'static>(
        &self,
        key: String,
        edit: impl FnOnce(Row<'_>) -> io::Result<(Edit, T)> + Send + 'static,
    ) -> Result<T, Error> {
        self.write(move |db| {
            db.update(key, |row| match edit(row) {
                Ok((change, result)) => (change, Ok(result)),
                Err(error) => (Change::Keep, Err(error)),
            })?
        })
        .await
    }

    async fn transaction<T: Send + 'static>(
        &self,
        keys: Vec<String>,
        edit: impl FnOnce(&[Row<'_>], &mut [Edit]) -> io::Result<T> + Send + 'static,
    ) -> Result<T, Error> {
        self.write(move |db| {
            let keys = keys.iter().map(String::as_bytes).collect::<Vec<_>>();
            db.transaction_dyn(&keys, |rows| {
                let mut edits = (0..rows.len()).map(|_| Change::Keep).collect::<Vec<_>>();
                let result = edit(rows, &mut edits)?;
                Ok((edits, result))
            })
        })
        .await
    }

    pub(crate) fn get(&self, key: &str) -> Result<Option<String>, Error> {
        self.store
            .read(key.as_bytes(), |value| {
                value.map(|v| text(v).map(str::to_owned)).transpose()
            })
            .and_then(|v| v)
            .map_err(store_error)
    }

    pub(crate) fn get_many(&self, keys: &[String]) -> Result<Vec<Option<String>>, Error> {
        let keys = keys.iter().map(String::as_bytes).collect::<Vec<_>>();
        self.store
            .read_many_all(&keys, |values| {
                values
                    .iter()
                    .map(|v| v.map(|b| text(b).map(str::to_owned)).transpose())
                    .collect()
            })
            .and_then(|v| v)
            .map_err(store_error)
    }

    pub(crate) fn snapshot(&self, key: &str) -> Result<Option<(String, i64)>, Error> {
        self.store
            .read_entry(key.as_bytes(), |row| {
                row.map(|entry| {
                    let expires = entry
                        .expires_at
                        .and_then(|at| FixedClock::shared().to_wall(at))
                        .ok_or_else(invalid)?;
                    let ms = expires
                        .duration_since(UNIX_EPOCH)
                        .map_err(|_| invalid())?
                        .as_millis() as i64;
                    Ok((text(entry.value)?.to_owned(), ms))
                })
                .transpose()
            })
            .and_then(|v| v)
            .map_err(store_error)
    }

    pub(crate) async fn set(
        &self,
        key: String,
        value: Vec<u8>,
        ttl: u64,
        nx: bool,
    ) -> Result<bool, Error> {
        self.write(move |db| {
            let deadline = expires(ttl)?;
            if nx {
                db.insert_if_absent(key, value, Some(deadline))
            } else {
                db.insert_until(key.into_bytes(), value, deadline)
                    .map(|_| true)
            }
        })
        .await
    }

    pub(crate) async fn take(&self, key: String) -> Result<Option<String>, Error> {
        self.write(move |db| {
            db.remove(key)?
                .map(|v| String::from_utf8(v).map_err(|_| invalid()))
                .transpose()
        })
        .await
    }

    pub(crate) async fn delete(&self, key: String) -> Result<i64, Error> {
        self.write(move |db| Ok(i64::from(db.remove(key)?.is_some())))
            .await
    }

    pub(crate) async fn compare_delete(
        &self,
        key: String,
        expected: String,
    ) -> Result<bool, Error> {
        self.update(key, move |row| {
            Ok(if row.is_some_and(|e| e.value == expected.as_bytes()) {
                (Change::Delete, true)
            } else {
                (Change::Keep, false)
            })
        })
        .await
    }

    pub(crate) async fn publish_directory(
        &self,
        key: String,
        value: String,
    ) -> Result<bool, Error> {
        self.update(key, move |row| {
            Ok(if row.is_some_and(|e| e.value == value.as_bytes()) {
                (Change::Keep, false)
            } else {
                (Change::set(value.into_bytes()), true)
            })
        })
        .await
    }

    pub(crate) async fn consume(
        &self,
        key: String,
        not_before: i64,
        until: i64,
    ) -> Result<bool, Error> {
        self.update(key, move |row| {
            let now = now()?;
            if row.is_some() || now < not_before || now >= until {
                return Ok((Change::Keep, false));
            }
            Ok((Change::until(vec![b'1'], seconds(until)?), true))
        })
        .await
    }

    pub(crate) async fn increment(&self, key: String, window: u64) -> Result<u64, Error> {
        self.update(key, move |row| {
            let (count, deadline) = match row {
                Some(entry) => (
                    text(entry.value)?
                        .parse::<i64>()
                        .map_err(|_| invalid())?
                        .checked_add(1)
                        .ok_or_else(invalid)?,
                    entry.expires_at.ok_or_else(invalid)?,
                ),
                None => (1, expires(window)?),
            };
            Ok((
                Change::until(count.to_string().into_bytes(), deadline),
                count.try_into().map_err(|_| invalid())?,
            ))
        })
        .await
    }
}
