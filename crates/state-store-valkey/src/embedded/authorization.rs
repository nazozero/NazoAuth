use super::*;
use crate::authorization::{CodeWireRef, StoredCode};
use nazo_auth::{
    AuthorizationCodeBeginResult as Begin, AuthorizationCodeState as Code,
    AuthorizationCodeTransitionResult as Mark, DecisionMaterialDiscardOutcome as Discard,
};

impl Embedded {
    pub(crate) async fn discard(
        &self,
        keys: Vec<String>,
        versions: Vec<String>,
    ) -> Result<Discard, Error> {
        self.transaction(keys, move |rows, edits| {
            // Preserve consent deletion even if the PAR version changed.
            for (i, (row, version)) in rows.iter().zip(versions).enumerate() {
                if !row.is_some_and(|e| e.value == version.as_bytes()) {
                    return Ok(if i == 0 {
                        Discard::ConsentMissingOrChanged
                    } else {
                        Discard::ParMissingOrChanged
                    });
                }
                edits[i] = Change::Delete;
            }
            Ok(Discard::Discarded)
        })
        .await
    }

    pub(crate) async fn begin_code(
        &self,
        key: String,
        consuming_at: jiff::Timestamp,
    ) -> Result<Begin, Error> {
        self.update(key, move |row| {
            let Some(entry) = row else {
                return Ok((Change::Keep, Begin::Missing));
            };
            let result = match json::<StoredCode>(entry.value) {
                Ok(StoredCode(Code::Pending { payload })) => {
                    let next = Code::Consuming {
                        payload,
                        consuming_at,
                    };
                    let value = encode(&CodeWireRef(&next))?;
                    let Code::Consuming { payload, .. } = next else {
                        unreachable!("constructed above")
                    };
                    return Ok((
                        Change::Put {
                            value,
                            expires_at: entry.expires_at,
                        },
                        Begin::Consuming(payload),
                    ));
                }
                Ok(StoredCode(Code::Consuming { .. })) => Begin::Busy,
                Ok(StoredCode(Code::Consumed)) => Begin::Consumed(Code::Consumed),
                Ok(StoredCode(Code::Failed { .. })) => Begin::Failed,
                Err(_) => Begin::Malformed,
            };
            Ok((Change::Keep, result))
        })
        .await
    }

    pub(crate) async fn mark_code(
        &self,
        key: String,
        raw: String,
        ttl: u64,
    ) -> Result<Mark, Error> {
        self.update(key, move |row| {
            let Some(entry) = row else {
                return Ok((Change::Keep, Mark::Missing));
            };
            let result = match json::<StoredCode>(entry.value) {
                Ok(StoredCode(Code::Consuming { .. })) => {
                    return Ok((
                        Change::until(raw.into_bytes(), expires(ttl)?),
                        Mark::Applied,
                    ));
                }
                Ok(StoredCode(Code::Pending { .. })) => Mark::Pending,
                Ok(StoredCode(Code::Consumed)) => Mark::Consumed,
                Ok(StoredCode(Code::Failed { .. })) => Mark::Failed,
                Err(_) => Mark::Malformed,
            };
            Ok((Change::Keep, result))
        })
        .await
    }
}
