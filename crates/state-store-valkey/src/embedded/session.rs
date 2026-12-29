use super::*;
use nazo_identity::{
    SessionRotationOutcome as Rotation, SessionUpdateOutcome as Update,
    ports::LoginSessionCreate as Create,
};

impl Embedded {
    pub(crate) fn upstream_active(&self, keys: &[String], started: i64) -> Result<bool, Error> {
        let keys = keys.iter().map(String::as_bytes).collect::<Vec<_>>();
        self.store
            .read_many_all(&keys, |rows| {
                rows.iter().all(|v| {
                    v.and_then(|b| text(b).ok()?.parse::<i64>().ok())
                        .is_some_and(|cutoff| cutoff < started)
                })
            })
            .map_err(store_error)
    }

    pub(crate) async fn advance_upstream(
        &self,
        keys: Vec<String>,
        cutoff: i64,
        retain_until: i64,
    ) -> Result<(), Error> {
        self.transaction(keys, move |rows, edits| {
            let until = seconds(retain_until)?;
            for (row, edit) in rows.iter().zip(edits) {
                let previous = match row {
                    Some(e) => text(e.value)?.parse::<i64>().map_err(|_| invalid())?,
                    None => 0,
                };
                let deadline = row
                    .and_then(|e| e.expires_at)
                    .map_or(until, |at| at.max(until));
                *edit = Change::until(previous.max(cutoff).to_string().into_bytes(), deadline);
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn create_session(
        &self,
        mut keys: Vec<String>,
        raw: String,
        ttl: u64,
    ) -> Result<Create, Error> {
        keys.dedup();
        self.transaction(keys, move |rows, edits| {
            if rows[0].is_some() {
                return Ok(Create::Collision);
            }
            edits[0] = Change::until(raw.into_bytes(), expires(ttl)?);
            if let Some(old) = edits.get_mut(1) {
                *old = Change::Delete
            }
            Ok(Create::Created)
        })
        .await
    }

    pub(crate) async fn rotate(
        &self,
        mut keys: Vec<String>,
        expected: Vec<u8>,
        raw: String,
        ttl: u64,
    ) -> Result<Rotation, Error> {
        keys.dedup();
        self.transaction(keys, move |rows, edits| {
            if !rows[0].is_some_and(|e| e.value == expected) {
                return Ok(Rotation::Conflict);
            }
            if rows.len() == 1 || rows[1].is_some() {
                return Ok(Rotation::Collision);
            }
            edits[0] = Change::Delete;
            edits[1] = Change::until(raw.into_bytes(), expires(ttl)?);
            Ok(Rotation::Applied)
        })
        .await
    }

    pub(crate) async fn replace_session(
        &self,
        key: String,
        expected: Vec<u8>,
        raw: String,
    ) -> Result<Update, Error> {
        self.update(key, move |row| {
            let Some(entry) = row else {
                return Ok((Change::Keep, Update::Missing));
            };
            if entry.value != expected {
                return Ok((Change::Keep, Update::Conflict));
            }
            Ok((
                Change::Put {
                    value: raw.into_bytes(),
                    expires_at: entry.expires_at,
                },
                Update::Applied,
            ))
        })
        .await
    }
}
