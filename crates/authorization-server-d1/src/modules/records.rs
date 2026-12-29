use nazo_identity::ports::RepositoryError;
use nazo_persistence::runtime_wire;
use nazo_runtime_modules::ModuleRevision;

pub(super) use runtime_wire::{bounded, invalid};

// D1 transports JSON integers through JavaScript numbers.
const MAX: i64 = 9_007_199_254_740_991;
pub(super) type DesiredRow = runtime_wire::Desired<MAX>;
pub(super) type EventRow = runtime_wire::Event<MAX>;
pub(super) type InstanceRow = runtime_wire::Instance<MAX>;

pub(super) fn revision(value: ModuleRevision) -> Result<i64, RepositoryError> {
    runtime_wire::revision::<MAX>(value)
}
