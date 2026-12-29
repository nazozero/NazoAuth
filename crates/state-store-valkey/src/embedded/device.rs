use super::*;
use nazo_auth::{DeviceAtomicResult as Atomic, DeviceCreateResult as Create};

impl Embedded {
    pub(crate) async fn create_device(
        &self,
        keys: Vec<String>,
        raw: String,
        hash: String,
        ttl: u64,
    ) -> Result<Create, Error> {
        self.transaction(keys, move |rows, edits| {
            if rows[0].is_some() {
                return Ok(Create::DeviceCodeCollision);
            }
            if rows[1].is_some() {
                return Ok(Create::UserCodeCollision);
            }
            let deadline = expires(ttl)?;
            edits[0] = Change::until(raw.into_bytes(), deadline);
            edits[1] = Change::until(hash.into_bytes(), deadline);
            Ok(Create::Applied)
        })
        .await
    }

    pub(crate) async fn replace_device(
        &self,
        keys: Vec<String>,
        expected: String,
        raw: String,
        mapping: Option<String>,
        complete: bool,
    ) -> Result<Atomic, Error> {
        self.transaction(keys, move |rows, edits| {
            let Some(device) = rows[0] else {
                return Ok(Atomic::Conflict);
            };
            if device.value != expected.as_bytes()
                || mapping.is_some_and(|hash| !rows[1].is_some_and(|e| e.value == hash.as_bytes()))
            {
                return Ok(Atomic::Conflict);
            }
            let deadline = device.expires_at.ok_or_else(invalid)?;
            if complete {
                edits[1] = Change::Delete;
            }
            if deadline <= Instant::now() {
                edits[0] = Change::Delete;
                return Ok(Atomic::DeadlineElapsed);
            }
            edits[0] = Change::until(raw.into_bytes(), deadline);
            Ok(Atomic::Applied)
        })
        .await
    }
}
