use super::*;
use nazo_identity::ports::{DeliveryPublish, DeliveryRecord, DeliveryStageResult};

impl Embedded {
    pub(crate) async fn stage(
        &self,
        key: String,
        record: DeliveryRecord,
    ) -> Result<DeliveryStageResult, Error> {
        self.update(key, move |row| {
            let until = record.expires_at.as_millisecond();
            if until <= now_ms()? {
                return Ok((Change::Keep, DeliveryStageResult::Expired));
            }
            if row.is_some() {
                return Ok((Change::Keep, DeliveryStageResult::Existing));
            }
            let change = Change::until(record.opaque_version.as_bytes().to_vec(), absolute(until)?);
            Ok((change, DeliveryStageResult::Created(record)))
        })
        .await
    }

    pub(crate) async fn publish(
        &self,
        key: String,
        expected: String,
        raw: String,
    ) -> Result<DeliveryPublish, Error> {
        self.update(key, move |row| {
            if let Some(entry) = row
                && entry.value == expected.as_bytes()
                && let Some(at) = entry.expires_at
                && at > Instant::now()
            {
                return Ok((
                    Change::until(raw.into_bytes(), at),
                    DeliveryPublish::Published,
                ));
            }
            Ok((Change::Keep, DeliveryPublish::MissingOrChanged))
        })
        .await
    }
}
