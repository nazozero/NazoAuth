use super::*;
use crate::{RespConnection, keys};
use nazo_auth::{
    CibaAtomicResult as Atomic, CibaPingClaimBatch, CibaPingDelivery,
    CibaPingFinishOutcome as Outcome, CibaPingFinishResult as Finish,
    CibaPingNotificationStatus as Status, CibaRequestState, CibaStateVersion,
};
use nazo_state::native::{encode_sorted_set, sorted_set_members, sorted_set_stream};

// The request and its due index always share a single WAL transaction.
fn schedule(queue: Row<'_>, member: &str, due: Option<i64>) -> io::Result<Edit> {
    let value = queue.map(|e| e.value);
    let member = member.as_bytes();
    let score = due.map(|at| at as f64);
    // Poll requests normally have no due entry, even in a busy ping queue.
    if sorted_set_stream(value)?.score(member)? == score {
        return Ok(Change::Keep);
    }
    let mut entries = sorted_set_members(value, false)?;
    if let Some(score) = score {
        entries.insert(member, score);
    } else {
        entries.remove(member);
    }
    encode_sorted_set(entries)
}

impl Embedded {
    pub(crate) async fn create_ciba(
        &self,
        key: String,
        raw: String,
        until: i64,
        auth: Option<i64>,
    ) -> Result<Atomic, Error> {
        self.update(key, move |row| {
            let now = now()?;
            if now >= until || auth.is_some_and(|end| now >= end) {
                return Ok((Change::Keep, Atomic::DeadlineElapsed));
            }
            if row.is_some() {
                return Ok((Change::Keep, Atomic::Conflict));
            }
            Ok((
                Change::until(raw.into_bytes(), seconds(until)?),
                Atomic::Applied,
            ))
        })
        .await
    }

    pub(crate) async fn change_ciba(
        &self,
        keys: Vec<String>,
        expected: CibaStateVersion,
        raw: Option<String>,
        member: String,
        due: Option<i64>,
        auth: Option<i64>,
    ) -> Result<Atomic, Error> {
        self.transaction(keys, move |rows, edits| {
            let now = now()?;
            if auth.is_some_and(|end| now >= end) {
                return Ok(Atomic::DeadlineElapsed);
            }
            let matches =
                rows[0].is_some_and(|e| e.value == expected.comparison_token().as_bytes());
            if now >= expected.retention_expires_at() {
                if matches {
                    edits[0] = Change::Delete;
                    edits[1] = schedule(rows[1], &member, None)?;
                }
                return Ok(Atomic::DeadlineElapsed);
            }
            if !matches {
                return Ok(Atomic::Conflict);
            }
            edits[0] = match raw {
                Some(value) => Change::until(
                    value.into_bytes(),
                    seconds(expected.retention_expires_at())?,
                ),
                None => Change::Delete,
            };
            edits[1] = schedule(rows[1], &member, due)?;
            Ok(Atomic::Applied)
        })
        .await
    }

    pub(crate) async fn finish_ping(
        &self,
        keys: Vec<String>,
        member: String,
        attempts: u32,
        outcome: Outcome,
    ) -> Result<Finish, Error> {
        self.transaction(keys, move |rows, edits| {
            let Some(entry) = rows[0] else {
                edits[1] = schedule(rows[1], &member, None)?;
                return Ok(Finish::Missing);
            };
            let mut state: CibaRequestState = json(entry.value)?;
            let ping = state.ping_notification.as_mut().ok_or_else(invalid)?;
            if ping.status != Status::Pending || ping.attempts != attempts {
                return Ok(Finish::Conflict);
            }
            match outcome {
                Outcome::RetryAt(at) => ping.next_attempt_at = Some(at),
                Outcome::Delivered | Outcome::Failed => {
                    ping.status = if outcome == Outcome::Delivered {
                        Status::Delivered
                    } else {
                        Status::Failed
                    };
                    ping.next_attempt_at = None;
                    ping.client_notification_token = None;
                }
            }
            edits[1] = schedule(rows[1], &member, ping.next_attempt_at)?;
            edits[0] = Change::Put {
                value: encode(&state)?,
                expires_at: entry.expires_at,
            };
            Ok(Finish::Applied)
        })
        .await
    }

    pub(crate) async fn claim_ping(
        &self,
        connection: &RespConnection,
        queue: String,
        now: i64,
        lock_until: i64,
        limit: usize,
    ) -> Result<CibaPingClaimBatch, Error> {
        let members = self
            .store
            .read(queue.as_bytes(), |value| -> io::Result<_> {
                let mut cursor = sorted_set_stream(value)?;
                let mut members = Vec::new();
                while members.len() < limit
                    && let Some((member, score)) = cursor.next_entry()?
                    && score <= now as f64
                {
                    members.push(text(member)?.to_owned());
                }
                Ok(members)
            })
            .and_then(|v| v)
            .map_err(store_error)?;
        let mut batch = CibaPingClaimBatch {
            scanned: members.len(),
            deliveries: Vec::new(),
        };
        for candidates in members.chunks(nazo_state::MAX_WRITE_KEYS - 1) {
            let mut keys = Vec::with_capacity(candidates.len() + 1);
            keys.push(queue.clone());
            keys.extend(
                candidates
                    .iter()
                    .map(|m| connection.state_key(keys::ciba_from_hash(m))),
            );
            let candidates = candidates.to_vec();
            let claimed = self
                .transaction(keys, move |rows, edits| {
                    let mut index = sorted_set_members(rows[0].map(|e| e.value), false)?;
                    let mut deliveries = Vec::new();
                    let mut changed = false;
                    for (i, member) in candidates.iter().enumerate() {
                        // Recheck after selection. A different worker may have won the lease.
                        let Some(&score) = index.get(member.as_bytes()) else {
                            continue;
                        };
                        if score > now as f64 {
                            continue;
                        }
                        index.remove(member.as_bytes());
                        changed = true;
                        let Some(entry) = rows[i + 1] else { continue };
                        let Ok(mut state) = json::<CibaRequestState>(entry.value) else {
                            // A malformed candidate must not block later deliveries.
                            continue;
                        };
                        let Some(ping) = state.ping_notification.as_mut() else {
                            continue;
                        };
                        if state.expires_at <= now {
                            ping.status = Status::Failed;
                            ping.next_attempt_at = None;
                            ping.client_notification_token = None;
                        } else if ping.status == Status::Pending {
                            if let Some(due) = ping.next_attempt_at
                                && due > now
                            {
                                index.insert(member.as_bytes(), due as f64);
                                continue;
                            }
                            let (Some(id), Some(token)) =
                                (&ping.auth_req_id, &ping.client_notification_token)
                            else {
                                continue;
                            };
                            ping.attempts = ping.attempts.checked_add(1).ok_or_else(invalid)?;
                            ping.next_attempt_at = Some(lock_until);
                            index.insert(member.as_bytes(), lock_until as f64);
                            deliveries.push(CibaPingDelivery {
                                auth_req_id_hash: member.clone(),
                                auth_req_id: id.clone(),
                                endpoint: ping.endpoint.clone(),
                                client_notification_token: token.clone(),
                                attempts: ping.attempts,
                                expires_at: state.expires_at,
                            });
                        } else {
                            continue;
                        }
                        edits[i + 1] = Change::Put {
                            value: encode(&state)?,
                            expires_at: entry.expires_at,
                        };
                    }
                    if changed {
                        edits[0] = encode_sorted_set(index)?;
                    }
                    Ok(deliveries)
                })
                .await?;
            batch.deliveries.extend(claimed);
        }
        Ok(batch)
    }
}
