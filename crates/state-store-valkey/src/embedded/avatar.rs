use super::*;
use crate::avatar_upload_state::{AvatarEdit, AvatarUploadAuthorizationWire};
use nazo_identity::{AvatarUploadClaim as Claim, UserId};
use serde::Deserialize;
use serde_json::{Value, json};

fn field(state: &Value, name: &str) -> io::Result<String> {
    state[name].as_str().map(str::to_owned).ok_or_else(invalid)
}

impl Embedded {
    pub(crate) async fn claim_avatar(
        &self,
        key: String,
        user: UserId,
        lease: i64,
    ) -> Result<Claim, Error> {
        self.update(key, move |row| {
            let Some(entry) = row else {
                return Ok((Change::Keep, Claim::Missing));
            };
            let mut state: Value = json(entry.value)?;
            let now = now()?;
            if state["expires_at"].as_i64().ok_or_else(invalid)? <= now {
                return Ok((Change::Delete, Claim::Missing));
            }
            if state["user_id"] != user.as_uuid().to_string() {
                return Ok((Change::Keep, Claim::Missing));
            }
            if state["status"] == "completed" {
                return Ok((
                    Change::Keep,
                    Claim::Completed {
                        final_object_id: field(&state, "final_object_id")?,
                    },
                ));
            }
            if state["lease_until"].as_i64().is_some_and(|at| at > now) {
                return Ok((Change::Keep, Claim::Busy));
            }
            let generation = state["claim_generation"]
                .as_u64()
                .and_then(|v| v.checked_add(1))
                .ok_or_else(invalid)?;
            state["claim_generation"] = generation.into();
            state["lease_until"] = lease.into();
            state
                .as_object_mut()
                .ok_or_else(invalid)?
                .remove("ownership_token");
            let value = encode(&state)?;
            let ownership_token = generation.to_string();
            let wire = AvatarUploadAuthorizationWire::deserialize(&state).map_err(|_| invalid())?;
            let authorization = wire.try_into().map_err(|_| invalid())?;
            let claim = match state["status"].as_str() {
                Some("pending") => Claim::Pending {
                    authorization,
                    ownership_token,
                },
                Some("publishing") => Claim::Publishing {
                    authorization,
                    ownership_token,
                    staged_version: field(&state, "staged_version")?,
                    final_object_id: field(&state, "final_object_id")?,
                },
                _ => return Err(invalid()),
            };
            Ok((
                Change::Put {
                    value,
                    expires_at: entry.expires_at,
                },
                claim,
            ))
        })
        .await
    }

    pub(crate) async fn edit_avatar(
        &self,
        key: String,
        user: UserId,
        token: String,
        edit: AvatarEdit,
    ) -> Result<bool, Error> {
        self.update(key, move |row| {
            let Some(entry) = row else {
                return Ok((Change::Keep, false));
            };
            let mut state: Value = json(entry.value)?;
            let now = now()?;
            if state["expires_at"].as_i64().ok_or_else(invalid)? <= now {
                return Ok((Change::Delete, false));
            }
            if state["user_id"] != user.as_uuid().to_string() {
                return Ok((Change::Keep, false));
            }
            if state["status"] == "completed" {
                let applied =
                    matches!(edit, AvatarEdit::Complete(id) if state["final_object_id"] == id);
                return Ok((Change::Keep, applied));
            }
            let generation = state["claim_generation"].as_u64().ok_or_else(invalid)?;
            if !matches!(state["status"].as_str(), Some("pending" | "publishing"))
                || generation.to_string() != token
                || state["lease_until"].as_i64().is_none_or(|at| at <= now)
            {
                return Ok((Change::Keep, false));
            }
            let fields = state.as_object_mut().ok_or_else(invalid)?;
            fields.remove("ownership_token");
            match edit {
                AvatarEdit::Record { version, id } => {
                    if state["status"] == "publishing" {
                        let applied =
                            state["staged_version"] == version && state["final_object_id"] == id;
                        return Ok((Change::Keep, applied));
                    }
                    state["status"] = "publishing".into();
                    state["staged_version"] = version.into();
                    state["final_object_id"] = id.into();
                }
                AvatarEdit::Complete(id) => {
                    if state["status"] != "publishing" {
                        return Ok((Change::Keep, false));
                    }
                    state = json!({
                        "status": "completed",
                        "user_id": state["user_id"],
                        "expires_at": state["expires_at"],
                        "final_object_id": id
                    });
                }
                AvatarEdit::Release => {
                    fields.remove("lease_until");
                }
            }
            let value = encode(&state)?;
            Ok((
                Change::Put {
                    value,
                    expires_at: entry.expires_at,
                },
                true,
            ))
        })
        .await
    }
}
