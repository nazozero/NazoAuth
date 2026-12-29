use super::*;
use crate::authentication::StoredEmailVerificationCode;
use nazo_identity::ports::EmailVerificationConsume;

impl Embedded {
    pub(crate) async fn store_email(
        &self,
        keys: Vec<String>,
        owner: String,
        raw: String,
        ttl: u64,
    ) -> Result<bool, Error> {
        self.transaction(keys, move |rows, edits| {
            if !rows[0].is_some_and(|e| e.value == owner.as_bytes()) {
                return Ok(false);
            }
            edits[1] = Change::until(raw.into_bytes(), expires(ttl)?);
            Ok(true)
        })
        .await
    }

    pub(crate) async fn delete_email(&self, key: String, owner: String) -> Result<(), Error> {
        self.update(key, move |row| {
            let owned = row
                .and_then(|e| json::<StoredEmailVerificationCode<String>>(e.value).ok())
                .is_some_and(|code| code.owner == owner);
            Ok((if owned { Change::Delete } else { Change::Keep }, ()))
        })
        .await
    }

    pub(crate) async fn reserve_attempt(
        &self,
        key: String,
        max: u64,
    ) -> Result<Option<StoredEmailVerificationCode<String>>, Error> {
        self.update(key, move |row| {
            let Some(entry) = row else {
                return Ok((Change::Keep, None));
            };
            let mut code: StoredEmailVerificationCode<String> = json(entry.value)?;
            if code.attempts >= max {
                return Ok((Change::Keep, None));
            }
            code.attempts += 1;
            Ok((
                Change::Put {
                    value: encode(&code)?,
                    expires_at: entry.expires_at,
                },
                Some(code),
            ))
        })
        .await
    }

    pub(crate) async fn consume_email(
        &self,
        key: String,
        expected: String,
    ) -> Result<EmailVerificationConsume, Error> {
        self.update(key, move |row| {
            if let Some(entry) = row {
                let code: StoredEmailVerificationCode<String> = json(entry.value)?;
                let (owner, hash): (String, String) = json(expected.as_bytes())?;
                if code.owner == owner && code.password_hash == hash {
                    return Ok((Change::Delete, EmailVerificationConsume::Consumed));
                }
            }
            Ok((Change::Keep, EmailVerificationConsume::MissingOrChanged))
        })
        .await
    }

    pub(crate) async fn take_bound(&self, key: String, binding: String) -> Result<String, Error> {
        self.update(key, move |row| {
            if let Some(entry) = row
                && let Ok(value) = json::<serde_json::Value>(entry.value)
                && value["browser_binding_hash"].as_str() == Some(&binding)
            {
                return Ok((Change::Delete, text(entry.value)?.to_owned()));
            }
            Ok((Change::Keep, String::new()))
        })
        .await
    }
}
