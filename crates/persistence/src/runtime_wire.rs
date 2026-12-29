//! Runtime module JSON shared by the embedded and Worker stores.
//! Each adapter supplies its largest exactly representable signed integer.

use std::time::Duration;

use nazo_identity::ports::RepositoryError;
use nazo_runtime_modules::{
    DesiredMode, DesiredStateRecord, HistoricalDesiredMode, InstanceStateRecord, ModuleEventRecord,
    ModuleEventState, ModuleEventType, ModuleId, ModuleRevision, ModuleState,
};
use serde::{Deserialize, Serialize};
use web_time::{SystemTime, UNIX_EPOCH};

pub fn invalid(message: &str) -> RepositoryError {
    RepositoryError::Consistency(message.to_owned())
}

pub fn revision<const MAX: i64>(value: ModuleRevision) -> Result<i64, RepositoryError> {
    i64::try_from(value.get())
        .ok()
        .filter(|value| (0..=MAX).contains(value))
        .ok_or_else(|| invalid("runtime revision exceeds the exact database range"))
}

fn time<const MAX: i64>(value: SystemTime) -> Result<i64, RepositoryError> {
    let value = match value.duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_micros()).ok(),
        Err(error) => i64::try_from(error.duration().as_micros())
            .ok()
            .and_then(i64::checked_neg),
    };
    value
        .filter(|value| (-MAX..=MAX).contains(value))
        .ok_or_else(|| invalid("runtime timestamp exceeds the exact database range"))
}

fn stored_time<const MAX: i64>(value: i64) -> Result<SystemTime, RepositoryError> {
    if !(-MAX..=MAX).contains(&value) {
        return Err(invalid("runtime timestamp is invalid"));
    }
    let duration = Duration::from_micros(value.unsigned_abs());
    if value >= 0 {
        UNIX_EPOCH.checked_add(duration)
    } else {
        UNIX_EPOCH.checked_sub(duration)
    }
    .ok_or_else(|| invalid("runtime timestamp is invalid"))
}

fn stored_revision<const MAX: i64>(value: i64) -> Result<ModuleRevision, RepositoryError> {
    if !(0..=MAX).contains(&value) {
        return Err(invalid("runtime revision is invalid"));
    }
    Ok(ModuleRevision::new(value as u64))
}

fn optional_id(value: Option<&str>) -> Result<Option<String>, RepositoryError> {
    value
        .map(|value| {
            uuid::Uuid::parse_str(value)
                .map(|value| value.to_string())
                .map_err(|_| invalid("runtime actor id is invalid"))
        })
        .transpose()
}

pub fn bounded(value: &str, limit: usize, label: &str) -> Result<(), RepositoryError> {
    let length = value.chars().count();
    if value.trim().is_empty() || length > limit {
        return Err(invalid(label));
    }
    Ok(())
}

fn optional_text(value: Option<&str>, limit: usize) -> Result<(), RepositoryError> {
    if let Some(value) = value {
        bounded(value, limit, "runtime event text is out of bounds")?;
    }
    Ok(())
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Desired<const MAX: i64> {
    pub module_id: ModuleId,
    pub mode: DesiredMode,
    pub revision: i64,
    pub actor_id: Option<String>,
    pub reason: Option<String>,
    pub updated_at: i64,
}

impl<const MAX: i64> Desired<MAX> {
    pub fn from_record(value: &DesiredStateRecord) -> Result<Self, RepositoryError> {
        if value.revision.get() == 0 {
            return Err(invalid("runtime desired revision must be positive"));
        }
        optional_text(value.reason.as_deref(), 500)?;
        Ok(Self {
            module_id: value.module_id,
            mode: value.mode,
            revision: revision::<MAX>(value.revision)?,
            actor_id: optional_id(value.actor_id.as_deref())?,
            reason: value.reason.clone(),
            updated_at: time::<MAX>(value.updated_at)?,
        })
    }

    pub fn into_record(self) -> Result<DesiredStateRecord, RepositoryError> {
        if self.revision == 0 {
            return Err(invalid("runtime desired revision must be positive"));
        }
        optional_text(self.reason.as_deref(), 500)?;
        Ok(DesiredStateRecord {
            module_id: self.module_id,
            mode: self.mode,
            revision: stored_revision::<MAX>(self.revision)?,
            actor_id: optional_id(self.actor_id.as_deref())?,
            reason: self.reason,
            updated_at: stored_time::<MAX>(self.updated_at)?,
        })
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Instance<const MAX: i64> {
    pub instance_id: String,
    pub module_id: ModuleId,
    pub state: ModuleState,
    pub transition_revision: i64,
    pub applied_revision: Option<i64>,
    pub drain_deadline: Option<i64>,
    pub error_code: Option<String>,
    pub updated_at: i64,
}

impl<const MAX: i64> Instance<MAX> {
    fn validate(value: &InstanceStateRecord) -> Result<(), RepositoryError> {
        bounded(
            &value.instance_id,
            255,
            "runtime instance id is out of bounds",
        )?;
        optional_text(value.error_code.as_deref(), 128)?;
        if value
            .applied_revision
            .is_some_and(|r| r > value.transition_revision)
        {
            return Err(invalid("runtime applied revision is invalid"));
        }
        Ok(())
    }

    pub fn from_record(value: &InstanceStateRecord) -> Result<Self, RepositoryError> {
        Self::validate(value)?;
        Ok(Self {
            instance_id: value.instance_id.clone(),
            module_id: value.module_id,
            state: value.state,
            transition_revision: revision::<MAX>(value.transition_revision)?,
            applied_revision: value.applied_revision.map(revision::<MAX>).transpose()?,
            drain_deadline: value.drain_deadline.map(time::<MAX>).transpose()?,
            error_code: value.error_code.clone(),
            updated_at: time::<MAX>(value.updated_at)?,
        })
    }

    pub fn into_record(self) -> Result<InstanceStateRecord, RepositoryError> {
        let record = InstanceStateRecord {
            instance_id: self.instance_id,
            module_id: self.module_id,
            state: self.state,
            transition_revision: stored_revision::<MAX>(self.transition_revision)?,
            applied_revision: self
                .applied_revision
                .map(stored_revision::<MAX>)
                .transpose()?,
            drain_deadline: self.drain_deadline.map(stored_time::<MAX>).transpose()?,
            error_code: self.error_code,
            updated_at: stored_time::<MAX>(self.updated_at)?,
        };
        Self::validate(&record)?;
        Ok(record)
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Event<const MAX: i64> {
    pub event_id: String,
    pub module_id: ModuleId,
    pub event_type: String,
    pub revision: i64,
    pub instance_id: Option<String>,
    pub actor_id: Option<String>,
    pub reason: Option<String>,
    pub before_state: Option<String>,
    pub after_state: Option<String>,
    pub outcome_code: Option<String>,
    pub occurred_at: i64,
}

impl<const MAX: i64> Event<MAX> {
    pub fn from_record(value: &ModuleEventRecord) -> Result<Self, RepositoryError> {
        optional_text(value.instance_id.as_deref(), 255)?;
        optional_text(value.reason.as_deref(), 500)?;
        optional_text(value.outcome_code.as_deref(), 128)?;
        if [value.before, value.after]
            .into_iter()
            .flatten()
            .any(|state| {
                matches!(state, ModuleEventState::Desired(_))
                    != (value.event_type == ModuleEventType::DesiredStateChanged)
            })
        {
            return Err(invalid("runtime state does not match event kind"));
        }
        Ok(Self {
            event_id: uuid::Uuid::parse_str(&value.event_id)
                .map_err(|_| invalid("runtime event id is invalid"))?
                .to_string(),
            module_id: value.module_id,
            event_type: event_type(value.event_type).to_owned(),
            revision: revision::<MAX>(value.revision)?,
            instance_id: value.instance_id.clone(),
            actor_id: optional_id(value.actor_id.as_deref())?,
            reason: value.reason.clone(),
            before_state: value.before.map(event_state).map(str::to_owned),
            after_state: value.after.map(event_state).map(str::to_owned),
            outcome_code: value.outcome_code.clone(),
            occurred_at: time::<MAX>(value.occurred_at)?,
        })
    }

    pub fn into_record(self) -> Result<ModuleEventRecord, RepositoryError> {
        optional_text(self.instance_id.as_deref(), 255)?;
        optional_text(self.reason.as_deref(), 500)?;
        optional_text(self.outcome_code.as_deref(), 128)?;
        let event_type = ModuleEventType::ALL
            .into_iter()
            .find(|kind| event_type(*kind) == self.event_type)
            .ok_or_else(|| invalid("runtime event type is invalid"))?;
        Ok(ModuleEventRecord {
            event_id: uuid::Uuid::parse_str(&self.event_id)
                .map_err(|_| invalid("runtime event id is invalid"))?
                .to_string(),
            module_id: self.module_id,
            event_type,
            revision: stored_revision::<MAX>(self.revision)?,
            instance_id: self.instance_id,
            actor_id: optional_id(self.actor_id.as_deref())?,
            reason: self.reason,
            before: self
                .before_state
                .as_deref()
                .map(|state| parse_event_state(event_type, state))
                .transpose()?,
            after: self
                .after_state
                .as_deref()
                .map(|state| parse_event_state(event_type, state))
                .transpose()?,
            outcome_code: self.outcome_code,
            occurred_at: stored_time::<MAX>(self.occurred_at)?,
        })
    }
}

const fn event_type(value: ModuleEventType) -> &'static str {
    match value {
        ModuleEventType::DesiredStateChanged => "desired_state_changed",
        ModuleEventType::TransitionStarted => "transition_started",
        ModuleEventType::TransitionCompleted => "transition_completed",
        ModuleEventType::TransitionFailed => "transition_failed",
        ModuleEventType::DrainStarted => "drain_started",
        ModuleEventType::DrainCompleted => "drain_completed",
        ModuleEventType::StaleTransitionDiscarded => "stale_transition_discarded",
    }
}

fn event_state(value: ModuleEventState) -> &'static str {
    match value {
        ModuleEventState::Desired(HistoricalDesiredMode::Inherit) => "inherit",
        ModuleEventState::Desired(HistoricalDesiredMode::Enabled)
        | ModuleEventState::Actual(ModuleState::Enabled) => "enabled",
        ModuleEventState::Desired(HistoricalDesiredMode::Disabled)
        | ModuleEventState::Actual(ModuleState::Disabled) => "disabled",
        ModuleEventState::Actual(ModuleState::Starting) => "starting",
        ModuleEventState::Actual(ModuleState::Draining) => "draining",
        ModuleEventState::Actual(ModuleState::Failed) => "failed",
    }
}

fn parse_event_state(
    kind: ModuleEventType,
    value: &str,
) -> Result<ModuleEventState, RepositoryError> {
    if kind == ModuleEventType::DesiredStateChanged {
        return Ok(ModuleEventState::Desired(match value {
            "inherit" => HistoricalDesiredMode::Inherit,
            "enabled" => HistoricalDesiredMode::Enabled,
            "disabled" => HistoricalDesiredMode::Disabled,
            _ => return Err(invalid("runtime desired event state is invalid")),
        }));
    }
    ModuleState::deserialize(
        serde::de::value::StrDeserializer::<serde::de::value::Error>::new(value),
    )
    .map(ModuleEventState::Actual)
    .map_err(|_| invalid("runtime actual event state is invalid"))
}
