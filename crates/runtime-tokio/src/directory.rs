use std::{sync::Arc, time::Duration};

use nazoauth::runtime::TenantRuntimeRefresher;
use tokio::sync::oneshot;

pub(super) async fn run(
    refresher: Arc<TenantRuntimeRefresher>,
    mut shutdown: oneshot::Receiver<()>,
) {
    let mut cache = tokio::time::interval(Duration::from_secs(1));
    cache.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut database = tokio::time::interval(Duration::from_secs(5));
    database.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    cache.tick().await;
    database.tick().await;
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => return,
            _ = database.tick() => {
                if let Err(error) = refresher.reconcile_database_once().await {
                    tracing::warn!(%error, "tenant directory database reconciliation incomplete");
                }
            }
            _ = cache.tick() => {
                if let Err(error) = refresher.refresh_cache_once().await {
                    tracing::warn!(%error, "tenant directory cache reconciliation incomplete");
                }
            }
        }
    }
}
