//! Expiry-ordered scans bound work by candidates, including stale index entries.

use nazo_identity::ports::RepositoryError;
use nazo_persistence::{
    CleanupBatchResult, CleanupScope, SecurityStateMaintenanceFuture, SecurityStateMaintenancePort,
};
use rocksdb::{Transaction, TransactionDB};

use crate::{
    RocksDb, authorization, control,
    db::{EXPIRY, HISTORY_EXPIRY, expiration, map_error},
    digital_credentials::{issuance, presentation},
    logout, mfa, scim, tokens,
    users::corrupt,
};

const BATCH: usize = 512;

fn remove_expired(
    tx: &Transaction<'_, TransactionDB>,
    key: &[u8],
    raw: &[u8],
    result: &mut CleanupBatchResult,
) -> Result<(), RepositoryError> {
    match key[0] {
        mfa::REMEMBERED => result.remembered_mfa_devices += 1,
        tokens::FAMILY => {
            tokens::cleanup_family(tx, key, raw)?;
            result.refresh_tokens += 1;
            result.refresh_contracts += 1;
        }
        tokens::SPENT => result.spent_refresh_proofs += 1,
        tokens::RECEIPT => result.issuances += 1,
        tokens::REVOCATION => result.revocations += 1,
        control::APPROVAL => result.identity_approvals += 1,
        authorization::REQUEST => result.authorization_decisions += 1,
        authorization::DEVICE => result.device_authorization_decisions += 1,
        logout::DELIVERY => {
            logout::cleanup(tx, raw)?;
            result.logout_deliveries += 1;
        }
        scim::EVENT => result.scim_security_events += 1,
        issuance::OFFER => result.credential_offers += 1,
        issuance::ACCESS => result.credential_access_grants += 1,
        issuance::NONCE => result.credential_nonces += 1,
        issuance::DEFERRED => result.deferred_credentials += 1,
        issuance::RESPONSE => result.credential_responses += 1,
        issuance::NOTIFICATION => result.credential_notifications += 1,
        presentation::TRANSACTION => result.presentations += 1,
        _ => {} // Secondary entries have independent, equally bounded expiry.
    }
    tx.delete(key).map_err(map_error)
}

impl SecurityStateMaintenancePort for RocksDb {
    fn cleanup_batch(
        &self,
        scope: CleanupScope,
    ) -> SecurityStateMaintenanceFuture<'_, CleanupBatchResult> {
        Box::pin(async move {
            let mut result = self
                .run(move |store| {
                    let now = jiff::Timestamp::now().as_microsecond();
                    let mut result = CleanupBatchResult::default();
                    let indexes: &[u8] = if scope == CleanupScope::IncludingHistory {
                        &[EXPIRY, HISTORY_EXPIRY]
                    } else {
                        &[EXPIRY]
                    };
                    for &index in indexes {
                        let mut iterator = store.db.raw_iterator();
                        iterator.seek([index]);
                        let mut candidates = Vec::with_capacity(BATCH);
                        while let Some(key) = iterator.key()
                            && key.first() == Some(&index)
                        {
                            let encoded: [u8; 8] = key
                                .get(1..9)
                                .and_then(|bytes| bytes.try_into().ok())
                                .ok_or_else(|| corrupt("invalid expiry index"))?;
                            let expires = (u64::from_be_bytes(encoded) ^ (1 << 63)) as i64;
                            // Index precision is microseconds; leave the current
                            // bucket until every nanosecond deadline has elapsed.
                            if expires >= now {
                                break;
                            }
                            if candidates.len() == BATCH {
                                result.saturated = true;
                                break;
                            }
                            candidates.push((key.to_vec(), expires));
                            iterator.next();
                        }
                        iterator.status().map_err(map_error)?;
                        drop(iterator);
                        if candidates.is_empty() {
                            continue;
                        }
                        let tx = store.transaction();
                        for (index_key, expires) in candidates {
                            let record_key = index_key
                                .get(9..)
                                .filter(|key| !key.is_empty())
                                .ok_or_else(|| corrupt("invalid expiry record key"))?;
                            // A concurrent renewal may have replaced this candidate.
                            if let Some(raw) = tx
                                .get_pinned_for_update(record_key, true)
                                .map_err(map_error)?
                                && expiration(&raw)? == expires
                            {
                                remove_expired(&tx, record_key, &raw, &mut result)?;
                            }
                            tx.delete(index_key).map_err(map_error)?;
                        }
                        tx.commit().map_err(map_error)?;
                    }
                    Ok(result)
                })
                .await?;
            if scope == CleanupScope::IncludingHistory {
                result.totp_rewrapped = self.rewrap_totp_batch().await?;
                result.saturated |= result.totp_rewrapped == 256;
            }
            Ok(result)
        })
    }
}

#[cfg(test)]
#[path = "../tests/unit/maintenance.rs"]
mod tests;
