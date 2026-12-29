# PostgreSQL and Transient State Operations

## Scope

PostgreSQL stores durable business facts. Embedded Nazo-State (single server)
or a shared RESP endpoint stores transient protocol state. Production operation requires explicit availability, backup, restore,
timeout, and partial-outage rules for both.

## State Classification

| Store | State | Loss impact | Recovery expectation |
| --- | --- | --- | --- |
| PostgreSQL | users, clients, grants, refresh tokens, access-token revocation state, client metadata, committed authorization-decision facts and consumption fences, audit-relevant durable rows | durable account, client, token, and grant state can be lost or rolled back | restore from tested backups or promote a consistent replica |
| Nazo-State or shared RESP | sessions, authorization codes, PAR handles, DPoP proof replay keys, client assertion replay keys, rate-limit counters, immutable consent preparation | in-flight browser/API transactions fail; replay/rate controls must not silently weaken | fail closed for security-sensitive paths; restart transactions after recovery |
| PostgreSQL signing-key generation + deployment wrapping root | active, prepublished, and retained token-signing private/public keys plus request-object recipient | issued tokens can become unverifiable or signing continuity can break | restore the matching encrypted row and wrapping root before serving traffic |
| Configured avatar storage | tenant-isolated local files or S3-compatible objects | profile media can be lost or desynchronized from PostgreSQL metadata | restore objects and metadata consistently; independent local disks are not shared storage |

Managed OpenID4VC certificate chains, IACA private material, and local DS
revocation facts live in the same encrypted tenant keyset aggregate. Replicas
read that shared generation; they do not mount independent authority files or
mint replacement IACAs. See [managed OpenID4VC state](mdoc-shared-state.md).

## State epoch and restore boundary

Keep the deployment ID, `VALKEY_STATE_EPOCH` and state storage together on
ordinary restarts. Never roll back transient security state independently of
PostgreSQL or start with an empty replacement volume to bypass an open error.

For embedded Nazo-State, keep the complete directory on a persistent local
volume. Only one process can open it. A successful write has reached the OS.
The [periodic WAL sync](configuration.md#transient-state) can leave an
unsynchronized interval during host failure. Treat suspected loss as a
recovery event. Keep ingress closed until prior proofs and assertions can no
longer be accepted, invalidate affected sessions and establish a fresh epoch.
A fresh epoch alone cannot make a previously accepted proof expire.

For a PostgreSQL restore, the managed recovery flow selects a new UUIDv7 state
epoch before the candidate starts. The new namespace leaves pre-restore pending
state unaddressed. `RecoveryInvalidate` durably revokes refresh tokens and
returns a `not_before` time that covers the maximum access-token or ID-token
TTL plus clock skew. The controller keeps public ingress closed until strictly
after that deadline; this is the boundary for stateless tokens that cannot be
revoked retroactively.

## PostgreSQL High Availability

Production deployments use a managed PostgreSQL service or an equivalent HA cluster with:

- synchronous or bounded-lag replication for the primary region
- automated primary failover with a tested DNS, virtual IP, or proxy cutover path
- connection pooling sized below the database `max_connections`
- TLS on application-to-database connections when traffic leaves a single trusted host boundary
- least-privilege application credentials that cannot create superusers, change replication, or read unrelated databases
- maintenance windows for major upgrades and extension changes

`DATABASE_URL` points at the HA endpoint when production traffic depends on it. Failover must preserve read-after-write expectations for OAuth state; stale replicas must not serve token, consent, revocation, or client-management writes.

## PostgreSQL Backup and Restore

Backup controls:

- continuous WAL archiving or provider point-in-time recovery
- at least daily logical or physical backups
- backup encryption at rest
- backup access limited separately from application database credentials
- retention long enough to cover compromise detection and operational rollback windows
- restore rehearsal for a recent backup before first production launch and after backup tooling changes

Restore rehearsal proves:

- migrations can run on the restored database
- a known user, OAuth client, grant, refresh token, and revocation row are present
- discovery, JWKS, login, authorization, token, introspection, and revocation endpoints start successfully against the restored database
- refresh-token family state and revoked-token state remain consistent after restore

Point-in-time restore can roll back security events. Apply the state-epoch,
refresh-invalidation, and ingress-deadline procedure above; review affected
administrative credentials and OAuth client changes. Reconcile the restored
ledger with the [external audit receiver](../security/audit-anchor.md) before
resuming export.

## PostgreSQL Failure Behavior

When PostgreSQL is unavailable or the pool is exhausted:

- `/live` checks process liveness. `/health` probes the database,
  transient state, and signing-key lifecycle and returns `503` when not ready.
- Discovery and JWKS can still serve if the process has loaded the keyset and configuration. A failed lifecycle refresh immediately makes signing fail closed. Each database generation and any signing lease also has a two-hour hard expiry, so an old snapshot cannot remain usable indefinitely if lifecycle supervision is interrupted.
- Login, consent, authorization code issuance, token issuance, refresh, introspection, revocation, admin APIs, profile APIs, and userinfo that requires durable lookup fail with server errors.
- The service must not mint tokens, mark grants, or accept revocation/introspection decisions from stale or partial durable state.

Operational response:

- page on sustained connection failures, pool timeout growth, replication lag, storage saturation, or failed backup jobs
- stop rollout or migration automation until the durable store is healthy
- prefer failover or restore over ad hoc manual row edits during an incident

## Security-State Maintenance

Every server process runs exactly one PostgreSQL maintenance worker owned by
the host. There is no leader election: each instance runs its own worker, and
per-family advisory locks plus `FOR UPDATE SKIP LOCKED` keep concurrent
instances from double-processing the same rows.

- The first batch runs immediately at startup. A saturated batch immediately
  schedules another, yielding between batches, until no category is saturated
  or the cycle reaches its 30-second scheduling budget. There is no batch-count
  cap. A drained cycle waits 60 seconds; a budget-limited cycle waits its own
  elapsed duration before continuing, keeping sustained catch-up at no more
  than half of wall time. An in-flight bounded batch finishes normally even if
  it crosses the budget. Cycle logs report stop reason, batches, rows, issuance
  rows, elapsed time and the next delay; individual batch logs are debug-only.
- Each batch is bounded: at most 256 expired-state candidates per category and
  256 refresh-token families per pass. Backlog drains across successive
  batches, not in one unbounded transaction. Orphan contracts and credential
  grants scan at most 256 age-eligible parent keys before checking references
  and taking `FOR UPDATE SKIP LOCKED`; a separate READ COMMITTED delete rechecks
  references while those parent locks are held. Composite age/key indexes
  support forward progress without scanning live grants or sorting an entire
  expiry bucket. Process-local cursors advance past referenced and locked keys,
  keep a fixed cutoff for each pass, and wrap after its final page. Clones share
  progress; restart only repeats a scan. Cursor updates follow successful commit.
  Saturation includes a full scan page even when it deleted nothing, so later
  orphans cannot be starved by referenced parents at the head. These bounds do
  not bound physical I/O from dead tuples or replace normal PostgreSQL vacuum;
  the scheduling budget cannot interrupt an in-flight query.
- Refresh-token leaf reclaim takes the same family advisory lock used by
  refresh-token writers (`pg_try_advisory_xact_lock`). A family whose lock is
  held by an active writer or PreserveExisting reader is skipped for that pass,
  and lock-free rows are rechecked inside the reclaim transaction. A batch uses
  one candidate read,
  one bounded advisory-lock query and one bulk delete. The delete is a separate
  READ COMMITTED statement so it sees a rotation committed before lock acquisition.
  Families with an active successor are never reclaimed. PreserveExisting token
  issuance takes that advisory lock in shared mode plus `FOR SHARE OF f`
  through its final commit. Independent preserves can overlap; the advisory
  lock keeps reclaim nonblocking, while the row lock also fences direct
  UPDATE/DELETE revokers that do not take the advisory lock. PreserveExisting
  cannot issue from a source retired or revoked before that locked check. Expiry
  is checked after source lock acquisition.
- Expired spent proofs are removed at their own expiry. Unbound public families
  retain all unexpired proofs; confidential or actually DPoP/mTLS-bound families
  retain at most 64. Family deletion cascades remaining proofs. The public
  footprint depends on rotation rate × original token TTL plus cleanup lag;
  the 60-second normal maintenance delay is not a deletion SLA.
  Long-retained SCIM audit history is included initially and once per hour after
  a drained history cycle; its 180-day retention is unchanged. Failed or
  budget-limited cycles remain due. Protocol expiry is still checked at use.
- Before migration `20261001000500`, stop old token writers. The migration
  revokes existing unbound public refresh families once, with transactional
  audit evidence, because previously trimmed opaque history cannot be restored.
  These clients need fresh authorization; confidential/sender-bound families
  are unaffected by the cutover. Do not mix old/new issuers or expect rollback
  to revive revoked credentials. See the [upgrade contract](../protocol/refresh-token-rotation.md#upgrade-and-rollback-boundary).
  The current family row remains authoritative until its current token expires.
- Capacity retirement removes the family and its proofs in the issuance
  transaction, retaining its Required audit. Orphan contract deletion runs only
  in maintenance after a one-hour creation grace and an indexed reference check.
- OpenID4VCI offers, nonces, deferred credentials, notifications and response
  replays are reclaimed at their own expiry. Credential access grants remain
  until expiry plus the access-token clock-skew allowance (60 seconds), because
  they still resolve access-token ownership in that interval. Each child table
  is reclaimed in its own bounded batch; a grant is deleted only when no child
  remains, preventing unbounded cascading deletes. Credential authorization
  datasets and audit history are not expiration-sweep categories.
- A failed batch logs a warning; the worker waits for the next interval
  instead of retrying in a tight loop. The worker is aborted and awaited
  during shutdown.
- Covered state: expired consumed grants, SingleUse receipts and remaining legacy
  token-issuance rows (Fresh issuance creates none), SCIM
  security events and historical SCIM audit rows past retention (successful
  credential use now emits only the unified audit event), completed backchannel-logout
  deliveries, expired access-token revocations, and expired OpenID4VP
  presentation requests.

Migrations do not delete expired security state. A fresh database therefore
needs no cleanup step at deploy time, and an existing deployment must keep at
least one healthy server process running so the worker can drain the backlog.

## Valkey High Availability

Configure a single writable primary endpoint. A managed HA service or external
failover layer must preserve this endpoint and support atomic multi-key
operations on the same primary. The built-in client does not discover Sentinel
primaries or route commands across Cluster shards. Required controls:

- authenticated connections and network isolation from untrusted clients
- TLS when traffic crosses a host or private-network boundary that is not otherwise encrypted
- bounded memory policy with alerting before eviction affects OAuth state
- selected persistence policy: AOF or managed persistence for faster recovery, or documented acceptance of losing transient security state
- failover tests that include in-flight sessions, PAR handles, authorization codes, and replay caches

Valkey is not the durable source of truth for durable grants. Losing a
transient payload interrupts its flow, but losing an acknowledged replay marker
can permit an externally signed proof to be presented again. Keep ingress closed
across uncertain marker loss until the relevant proof acceptance windows are
drained or their trust/credentials are invalidated. A namespace change alone
does not invalidate those proofs.

Client-attestation token/PAR consumption checks the signed absolute interval
against Valkey `TIME` and writes NX/EXAT in the same atomic script. Preserve
unexpired markers, ensure owner-clock continuity, and quiesce old TTL-based
consumers during upgrade. An unknown ACK fails closed, while an ACK lost after
NX may leave a committed marker. See the
[client-attestation replay cutover](../protocol/client-attestation-replay.md#clock-failover-and-upgrade-requirements)
for the required clock bound and ingress boundary; there is no unconditional
fixed-duration wait when that bound cannot be established.

## Valkey Timeouts

`VALKEY_COMMAND_TIMEOUT_MS` controls Valkey command, connection, and internal command timeouts. The value must be greater than zero. Production values stay short enough to avoid request pileups and long enough to tolerate normal network jitter; start with `1000` ms and adjust based on measured latency.

Timeout guidance:

- alert when p95 command latency exceeds 25 percent of `VALKEY_COMMAND_TIMEOUT_MS`
- alert when timeout errors occur on security-sensitive paths
- do not increase the timeout to mask saturation or packet loss
- prefer capacity, topology, or network fixes over broad retry loops in protocol handlers

## Valkey Partial-Outage Behavior

When Valkey is unavailable or times out:

| Area | Expected behavior |
| --- | --- |
| Sessions | authenticated profile/admin flows fail or require re-login; session lookup must not be bypassed |
| Authorization codes | code creation, lookup, and single-use transitions fail closed; consumed-code replay evidence lives on the PostgreSQL issuance row, so a Valkey loss cannot weaken replay protection — it only fails outstanding redemptions |
| PAR | pushed request storage and lookup fail closed; authorization requests must not fall back to unsigned or unpushed parameters in FAPI/PAR-required profiles |
| DPoP replay cache | proof replay checks fail closed; a token must not be issued or accepted without replay state when the profile requires it |
| `private_key_jwt` replay cache | assertion `jti` storage failures reject the assertion |
| Client-attestation PoP | unavailable/unknown atomic window consumption returns `503` before token/PAR publication; an existing marker or expired owner window rejects authentication |
| Rate limiting | rate-limit storage errors fail closed for protected auth/token-management paths instead of disabling limits |
| Consent preparation | missing/unavailable preparation fails closed before decision commit. After durable commit, preparation-disposal failure cannot release its consumption fence or undo the grant. Code-store failure still prevents a successful response |

The CI real HTTP matrix includes Valkey outage injection to verify externally visible fail-closed behavior.

## Recovery Runbook

PostgreSQL incident:

1. Freeze deploys and migrations.
2. Identify whether the issue is connectivity, pool exhaustion, primary failure, replication lag, storage, or data corruption.
3. Fail over through the managed HA path when the primary is unhealthy.
4. Restore from backup only after selecting a recovery point and documenting expected token/client/grant rollback.
5. Apply the supported recovery procedure: use a new state epoch, invalidate
   refresh tokens, reconcile audit checkpoints, and keep ingress closed through
   the returned token-lifetime deadline. Run migrations and smoke checks.
6. Review client, grant, refresh-token, and admin changes near the incident window.

Valkey incident:

1. Confirm whether the issue is node failure, failover, network partition, memory eviction, or timeout saturation.
2. Restore HA service or promote a replica through the managed path.
3. Expect users to restart browser authorization flows and reauthenticate if sessions were lost.
4. Treat replay cache loss as security-sensitive; do not relax DPoP, PAR, authorization-code, or client-assertion checks to recover traffic.
5. Run the Valkey outage injection script and core authorization/token smoke tests after recovery.

## Evidence to Preserve

For each production environment, preserve:

- PostgreSQL HA topology and failover owner
- PostgreSQL backup schedule, retention, last successful backup, and last restore rehearsal date
- Valkey HA topology, persistence policy, memory limit, and eviction policy
- configured `VALKEY_COMMAND_TIMEOUT_MS`
- incident runbooks and paging rules
- results from the latest restore rehearsal and Valkey outage test

## OpenID4VC authority state

Managed mdoc certificates, IACA private material and revocation facts use the
shared encrypted tenant keyset. See [import, rotation, and revocation](mdoc-shared-state.md).
Import accepts complete externally prepared material for an existing current
keyset; it is not an automatic historical-format conversion.

### Token principal epoch upgrade

The token-state reduction release requires a coordinated application upgrade:
stop admission and drain old instances, apply the additive migrations, upgrade
all authorization-server and online protected-resource instances, then reopen
admission. Old binaries do not check the new signed principal epochs; do not
mix them with instances issuing epoch-bound tokens. Pre-upgrade tokens remain
supported through their original JTI/ownership records and retention policy.
After new issuance starts, application rollback to an epoch-unaware release is
not supported. Database downgrade is explicitly refused by the principal-state
migration. Standalone offline verifiers continue to use signed-token validation.

## Authorization-code identity cutover

These historical cutovers must complete in v0.3.2 before adopting the current
schema baseline. Baseline adoption preserves the resulting state without
replaying these transformations.

Migration `20261003000100_authorization_code_identity` requires closed ingress,
drained and isolated old issuers, and expiration/invalidation of old pending codes
under a new transient-state epoch. Historical receipts remain lookup-only; the
new constraint rejects old single-use writers rather than allowing mixed identity
schemes. A down migration cannot remove live version-two fences. Follow the full
[upgrade and rollback contract](../protocol/authorization-code-redemption.md#coordinated-upgrade)
before reopening ingress; an isolated old primary must stay isolated.

## Authorization-decision ownership cutover

Do not mix old cache-consumption authority and new durable-decision authority
for authorization requests. Quiesce/drain the old authorization handlers before
activating the new adapter contract across all serving instances. Apply the
corresponding migration first. Authorization-code redemption uses its separate
SingleUse fence.

Do not roll back while retained or unexported decision facts remain. The
audit checkpoint is not permission to drop a still-live consent/PAR fence.
Restore durable grant state and decision facts from the same consistency
boundary. Losing transient payloads can fail outstanding flows but must not
permit an already committed decision to execute again.
