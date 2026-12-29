# Workspace Architecture

## Design Rule

NazoAuth is a Cargo workspace with native and Cloudflare Workers hosts. Both
hosts compose the same protocol and application crates. Crate boundaries follow
domain, infrastructure, transport and security responsibilities; calls between
them are ordinary in-process Rust calls.

The root manifest is a virtual workspace with resolver 3. The `nazoauth` package
is the framework-neutral embedding facade. The `nazo-server` package owns the
native environment composition root and releases the `nazoauth` executable.
The executable consumes the same tenant runtime and transport adapters as an
embedded host. `nazo-runtime-tokio` owns their shared native scheduling.

The default workspace build selects only `nazo-server`. Native release and image
builds select that package and binary explicitly; they do not build the Worker or
frontend. Their runtime dependency graph excludes the Workers SDK, D1 adapter and
JavaScript/WASM runtime bindings. The image copies only the native executable and
its source identity into the runtime stage; Worker/Web assets and generated output
are excluded from its build context.

The optional native `rocksdb` feature enables a local `file:` database URL in
`nazoauth`. The host binds the same persistence ports to `nazo-rocksdb` for
that URL. Transient state is selected independently. One process owns the local database;
the [RocksDB deployment guide](../operations/rocksdb.md) defines its offline
operator, audit and backup boundaries. The default executable and releases
continue to select PostgreSQL.

The facade's default `deployment-control` feature contains deployment identity,
controller registry, independent recovery and cross-tenant administrator routes.
The native host selects it explicitly. The Worker uses the same
facade without that feature, so those services and routes are absent from its
compiled application. Tenant user/client administration and shared protocol
capabilities remain available. The Worker host is built independently with
`--no-default-features`; offline provisioning is a separate native feature.
`ServerPersistenceProvider` supplies shared application persistence. The native
launcher supplies the authoritative directory and cache ports to the shared
`nazoauth::runtime` reconciler for startup and refresh. A host
enabling deployment control supplies the controller registry and recovery-root
ports explicitly in `DeploymentCapabilities`, together with its deployment
identity and tenant index.
The [Rust embedding guide](../integration/rust-embedding.md) describes the public
builder, standard HTTP transport contract and adapter conformance kit.
Its CLI includes the version-coupled server and operator-task work; the
independently released host lifecycle controller lives in
[`nazozero/NazoAuthCtl`](https://github.com/nazozero/NazoAuthCtl) and consumes
the exact versioned `nazo-operator-protocol` contract from this repository.

Every direct child of `crates/` is named for its bounded responsibility.
Technology names appear only where the crate is a concrete adapter. Cargo
package names retain the `nazo-` namespace and do not determine directory names.

## Crate Responsibilities

| Directory | Cargo package | Responsibility |
| --- | --- | --- |
| `authorization-server-core` | `nazo-auth` | Framework-independent OAuth, OIDC, FAPI and CIBA authorization-server policy, protocol types, grants, claims, metadata capability projection, sender constraints, and security profiles. It does not depend on Actix, Diesel, Fred, database rows, or configuration loading. |
| `digital-credentials` | `nazo-digital-credentials` | Framework-independent credential contracts, JSON claim models, status, revocation and application trust policy shared by OpenID4VC issuance, verification and key management. ISO mdoc parsing, cryptography and certificate profiles belong to `nazo-mdoc`. |
| `identity` | `nazo-identity` | Framework-independent users, tenants, organizations, login, sessions, MFA, passkeys, verification, federation, external identities, subject claims, and authentication context. Federation owns OIDC RP authorization requests, ID Token validation and upstream identity normalization. It depends on `nazo-crypto` for cryptographic operations and `nazo-scim-events` for SCIM event types, not on `nazo-auth`, Actix, Diesel, Fred, or database rows. |
| `resource-server` | `nazo-resource-server` | Standalone JWT access-token and sender-constraint verification. It is independent of the authorization server, identity, and every Web framework. |
| `http-signatures` | `nazo-http-signatures` | Reusable HTTP Message Signatures, structured-field, content-digest, signing, and verification primitives. Authorization-server FAPI policy remains in `nazo-auth`. |
| `key-management` | `nazo-key-management` | Key generation, purpose-specific lifecycle, rotation, JWKS material, signing implementations, an external-signer port, and OpenID4VC signing material. The native host owns external-command execution; `nazo-runtime-tokio` owns shared refresh scheduling. |
| `operator-protocol` | `nazo-operator-protocol` | Versioned signed control-operation requests, receipts, identity and recovery contracts shared by the runtime and NazoAuthCtl. It contains no host-execution adapter. |
| `scim-events` | `nazo-scim-events` | Framework-neutral SCIM security-event and delivery data types used by identity, persistence, and HTTP presentation. |
| `openid4vci` | `nazo-openid4vci` | Framework-independent OpenID4VCI issuance protocol types, validation, and transaction behavior. |
| `openid4vp` | `nazo-openid4vp` | Framework-independent OpenID4VP verifier protocol types, validation, and presentation behavior. |
| `persistence` | `nazo-persistence` | Database-neutral semantic persistence contracts and application-facing records, including tenant directory and protocol/credential stores. Shared checks bind token and authorization audit evidence to the accepted input. JSON-backed stores share client and runtime record decoding while their adapters set numeric precision. It contains no SQL, connection, transaction, or driver API. |
| `persistence-postgres` | `nazo-postgres` | Durable PostgreSQL adapter: Diesel schema and rows, pool, queries, repository implementations, explicit row/domain conversion, migrations, and transaction boundaries. Rows never leave this crate. |
| `persistence-rocksdb` | `nazo-rocksdb` | Optional single-process native persistence and provider: tenant-scoped keys, pinned reads, synchronous WAL transactions, snapshots, durable replay and required audit. The native launcher owns the database directory and lifecycle. |
| `state-store-valkey` | `nazo-valkey` | Shared key namespace, payloads and transient-state ports. Remote standalone RESP uses Fred and atomic Lua scripts. Embedded Nazo-State uses the core WriteStore API, native transactions and periodic WAL synchronization. It owns storage mechanics, not protocol or identity policy. |
| `runtime-tokio` | `nazo-runtime-tokio` | Reusable Tokio task ownership for fixed and dynamic deployments: directory synchronization, module reconciliation, key refresh, CIBA and logout delivery, and security-state maintenance. It uses semantic ports and has no HTTP-framework or database-driver dependency. |
| `runtime-capabilities` | `nazo-runtime-modules` | Runtime-controllable protocol capability identifiers, desired and actual lifecycle state, revision rules, immutable active snapshots, dependency checks, disable policy, request leases, and audit event types. |
| `http-actix` | `nazo-http-actix` | Actix request/body conversion, route binding and response conversion through the public `nazoauth` adapter contract. It supplies connection facts and does not construct application services or interpret protocol policy. |
| `http-tower` | `nazo-http-tower` | Mount selection and bounded HTTP-body decoding through standard Tower services and service factories. Hosts prepare their services and project trusted connection facts at connection creation. Axum and Hyper consumers share this adapter; it has no framework-specific dependency or request dispatch. |
| `http-worker` | `nazo-http-worker` | Cloudflare Workers transport conversion, bounded streaming and authenticated ingress facts through the same facade. |
| `authorization-server-d1` | `nazo-oauth-server-d1` | Primary D1 persistence and transient-state ports, atomic SQL changes, expiry and required audit. |
| `server-worker` | `nazo-server-worker` | Workers bindings/secrets, host profile selection, prepared application lifecycle and scheduled maintenance; native offline provisioning is feature gated. |
| `authorization-server` | `nazo-oauth-server` | Host-independent application capabilities: authorization and token flows, domain operations, typed contracts, semantic ports, and worker operations. It does not load process configuration, register Actix routes, open connections, or schedule native background tasks. |
| `authorization-server-postgres` | `nazo-oauth-server-postgres` | PostgreSQL provider: binds an existing pool and repositories to application persistence ports. Native startup, migration/operator execution, and pool construction belong to `nazo-server`. It has no Valkey dependency. |
| `authorization-server-valkey` | `nazo-oauth-server-valkey` | State provider: composes tenant-scoped transient-state ports and namespace bindings from a supplied client, with no persistent-database dependency. The native launcher owns configuration and connection startup. |
| `authorization-server-object-store` | `nazo-oauth-server-object-store` | Concrete S3-compatible avatar storage, including credentials and request signing. The native host selects local or S3 storage and constructs the tenant binding. |
| `nazoauth` | `nazoauth` | Framework-neutral embedding API, application composition, immutable tenant selection/directory reconciliation and HTTP protocol adaptation. It owns route identity, request interpretation, security presentation and response bytes, including OpenID4VC endpoints. Its integration contract uses standard HTTP values and connection facts. |
| `server` | `nazo-server` | Native host and `nazoauth` executable: process configuration, launchers, tenant/bootstrap resources, HTTP listener wiring, CLI/operator tasks, TLS, process adapters and local storage; it consumes the shared runtime scheduler. It binds concrete infrastructure to the neutral facade. |

Actix, Tower and Cloudflare Workers consume the same facade contract. The
resource-server core uses framework-neutral `http` types.

## Dependency Direction

Dependencies point from policy consumers to stable domain APIs and from
infrastructure adapters to the ports they implement. The composition root is
the only package expected to see every concrete launch adapter. The manifests are the authority for individual direct dependencies. The main
ownership direction is:

```text
native host (nazo-server) -> facade, HTTP/runtime adapters, infrastructure adapters
Tokio runtime adapter    -> shared tenant runtime, application workers and domain ports
HTTP adapter             -> nazoauth public integration contract
facade (nazoauth)         -> application capabilities and domain APIs
application              -> domain APIs and semantic ports
driver adapters          -> the ports they implement
```

`authorization-server` owns the application layer; `nazoauth` owns embedding
and HTTP protocol adaptation; `runtime-tokio` owns shared task execution;
`server` supplies native resources and listeners.
A type using framework-neutral `http`, futures, or `Arc` does not
by itself create a native-host dependency. See each crate's `Cargo.toml` for
the current dependency edges rather than copying an exhaustive graph here.

Application code calls database and KV ports without identifying the backend.
The composition root binds the enabled implementation; adapters own backend
operations and translate their semantics into the shared contracts. Preserve
the crate and adapter boundaries when adding backends: another database or KV
implementation plugs into these contracts without backend branches in business
logic.

The enforced prohibitions are more important than a broad graph:

- `identity` does not depend on `authorization-server-core`.
- `resource-server` does not depend on `authorization-server-core`, `identity`, or Actix.
- `authorization-server-core` does not depend on Actix, PostgreSQL, Diesel,
  Valkey, Fred, or rows.
- `authorization-server` does not depend on the facade, Actix, native launchers, or database/state drivers.
- `nazoauth` does not depend on concrete HTTP adapters, native hosts, runtimes or storage drivers.
- HTTP adapters depend on the facade, not its internal application/domain packages or storage drivers.
- The Tokio runtime adapter depends on the facade and semantic application/domain ports, not hosts, HTTP adapters or storage drivers.
- integration does not introduce a generic request, response, framework, executor or runtime abstraction.
- no crate cycle, workspace-wide prelude, or cross-crate glob re-export is
  allowed.

The native request path is:

```text
Actix request and connection facts -> standard HTTP request and Bytes
                                  -> neutral route and HTTP interpretation
                                  -> application capabilities and semantic ports
                                  -> standard HTTP response and Bytes
                                  -> Actix response
```

The shared runtime publishes the host index as a complete immutable snapshot.
Dynamic transports select authority and authenticated SNI before filtering
headers or connection facts. Canonical host hits borrow request bytes; fixed
tenant mounts bypass the index and selection entirely. A request has no
second directory lookup and no default-tenant fallback; an unknown Host is
rejected before a tenant graph is selected. The facade owns real HTTP behavior
and composition; it does not add forwarding managers between handlers and
their focused services. Traits
are reserved for a real dependency inversion: infrastructure, external
providers, clocks/test substitutes, or multiple genuine implementations.

## WASM Portability Boundary

Every package with the `domain`, `application` or `facade` role in
[`PACKAGE_ROLES`](../../scripts/verify_static_contracts.py) belongs to the
`wasm32-unknown-unknown` production contract:

| Role | Packages |
| --- | --- |
| Facade | `nazoauth` |
| Application | `nazo-oauth-server` |
| Domain and shared capabilities | `nazo-auth`, `nazo-crypto`, `nazo-digital-credentials`, `nazo-http-signatures`, `nazo-identity`, `nazo-key-management`, `nazo-openid4vci`, `nazo-openid4vp`, `nazo-operator-protocol`, `nazo-persistence`, `nazo-resource-server`, `nazo-runtime-modules`, `nazo-scim-events` |

`nazo-server` supplies native process resources, filesystem, HTTP/TLS listeners,
outbound transports and database/cache adapters. Shared Tokio lifecycle and
scheduling live in `nazo-runtime-tokio`, which stays outside the Worker graph. A WASM host consumes the same neutral facade and domain code and
implements the existing semantic ports for its storage and remote operations.
It drives one-shot application and background-batch futures itself. Neither
protocol decisions nor discovery rules depend on the compilation target.

The supported WASM runtime supplies JavaScript `Date`, `performance` and
`crypto.getRandomValues` through the libraries' WASM bindings. Jiff provides
UTC wall time, UUID supplies timestamped identifiers, `getrandom` supplies
cryptographic entropy, and `web-time` provides the portable clock operations
that the standard library cannot execute on this target. Native clock calls
continue to use the standard implementation through `web-time`. A non-JavaScript
embedding must supply compatible imports; this boundary does not include a
Cloudflare, browser transport, or bare-engine host implementation. Timezone-name
validation queries the bundled `jiff-tzdb` IANA index directly without consulting
the host's filesystem or constructing a timezone runtime.

Certificate validity and CRL publication calculations use Jiff, with `time`
values constructed only at the rcgen/ASN.1 API boundary.

`nazo-crypto` retains the six portable capabilities `jose`, `ecdh`, `aead`,
`password`, `ed25519`, and `x509`. Backend selection stays inside that crate and
applies the same algorithm, key-format, certificate and signature policy across
targets. Native JOSE and RSA paths retain AWS-LC; WASM uses the RustCrypto JWT
provider and portable RSA-OAEP/AES key-wrap implementations. Local signing
generations retain parsed Ed25519, P-256 and RSA key pairs for signatures and
public JWK projection. Async signing on Workers uses WebCrypto for RS256, PS256,
ES256 and Ed25519 through the same `nazo-crypto` API. The cache retains only
completed CryptoKey imports: concurrent cold requests own their import promises,
and input bytes are copied before a cold import can yield or WASM memory can grow.
The backend validates standard Ed25519 PKCS#8 v1 and v2 inputs before normalizing
the WebCrypto import; generated storage encodings are unchanged. Synchronous
WASM signing and verification retain the portable implementation. Cargo selects
the target backend without duplicating protocol signing policy in the host.

Each key generation also owns decoded OpenID4VC certificate DER shared by verifier
requests and pinned signing leases; path selection, validity and revocation checks
remain at the request boundary, and scoped trust anchors are borrowed directly.

The `nazo-mdoc/certificate-profile` feature supplies ISO certificate profiles
and borrowed leaf evidence. KeyManager also prepares the exact DS profile,
key and validity interval for reuse by repeated issuance and matching
presentations, without carrying those facts to untrusted certificates. It
prepares configured IACA root profiles and self-signatures with each immutable
certificate generation. Request-scoped
roots are authenticated when used; the application selects certificate paths
and applies current validity, revocation and status policy. JSON dataset mapping
and signing-key leases stay in the application.

The WebAuthn dependency enables `nazo-passkey/aws-lc` to reuse native AWS-LC for
ES256 verification. Its WASM target retains RustCrypto ES256, and Ed25519 keeps
the library's strict RustCrypto verification path on both targets. This selection
does not change persisted credential key material or the MFA eligibility policy.

Local CA/certificate/CRL provisioning is the separate
`certificate-issuance` native-host feature. Certificate verification and
OpenID4VC credential issuance remain in the portable graph; enabling native
certificate provisioning from an inner consumer is an architecture violation.

An unavailable external signer, storage adapter or other deployment capability
must be rejected by host composition before its module becomes active. The
existing module lifecycle publishes enabled capabilities only after their
dependencies are ready, so unavailable behavior cannot appear in discovery.
The portable boundary adds no fallback signer, storage implementation, runtime
wrapper, or weakened protocol path.

The [portability gate](../../.github/workflows/wasm-portability.yml) checks each
inner package independently and checks their combined portable feature closure.
It inspects resolved normal dependencies and active features, including
transitive dependencies, to reject native execution that may still compile as
an unusable WASM stub. Existing source and dependency guards enforce the same
ownership rules on native builds. Build-host procedural macros and compiler
helpers are separate from the target's runtime graph.

## Runtime Modules

Optional protocol and product capabilities are compiled into the single
binary. Runtime enablement is capability selection, not dynamic code loading.
Routes remain statically registered so route shape and CORS/security middleware
cannot drift during a transition.

Deployment controls are a host build capability, separate from runtime modules.
Disabling `deployment-control` removes that host's control routes at compilation;
it does not change the shared protocol module lifecycle or tenant administration.

Each `ModuleId` declares:

- dependencies;
- an explicit persisted `desired_state`: `enabled` or `disabled`;
- actual state: `Disabled`, `Starting`, `Enabled`, `Draining`, or `Failed`;
- a `DisablePolicy`: immediate, finish executing requests, drain stored
  transactions with a bound, or not runtime-disableable.

An administrator PATCH changes only desired state and returns `202 Accepted`.
The UI must show the request as pending until actual state and revision confirm
completion. Desired state is durable; actual state is reconciled by each
server instance. The native host's one-second reconciliation pass reads the
tenant's desired state and its instance's actual state in one PostgreSQL snapshot. The snapshot
only skips already-settled modules whose dependency and admission checks still
hold; modules requiring action retain fresh reads and the revision-fenced state
machine. No durable snapshot is cached between passes. The Worker reads D1
authority before protocol admission and advances the shared state machine in
bounded, resumable steps. Both hosts use the same revisions, dependency policy
and drain deadlines.

Every asynchronous transition carries the desired-state revision. The worker
revalidates that revision before publishing an active snapshot, before
completing drain, and before persisting final state. A stale worker discards its
result rather than overwriting a newer administrator decision.

The audit stream distinguishes the management request from execution:

- `DesiredStateChanged`
- `TransitionStarted`
- `TransitionCompleted`
- `TransitionFailed`
- `DrainStarted`
- `DrainCompleted`
- `StaleTransitionDiscarded`

Enablement publishes capability and discovery metadata atomically only after
configuration, dependencies, storage, tasks, and health are ready. Disablement
first withdraws capability from metadata, rejects new work, and then follows
the module's declared drain policy. Existing transactions may continue only
where that policy explicitly allows it. Discovery is generated from one typed,
immutable active-capability snapshot; modules never mutate shared JSON.

## Configuration and State Injection

Configuration keys and environment precedence are validated at startup. The
composition root derives small immutable configuration values for each
consumer. A handler must not receive the complete settings object, PostgreSQL
pool, Valkey connection, key manager, or a global application state merely
because another handler needs it.

Framework adapters receive the facade rather than its internal service graph.
Within that boundary, endpoint dependencies stay focused: metadata handlers
receive metadata configuration, keys, and the
capability snapshot; session handlers receive session policy and session
storage; repositories are injected only into flows that query them.
Hosts select `Configuration.protocol.deployment_profile` from the shared
`DeploymentProfile::{Full, PasskeyOnly, MachineToMachine}`. The core owns its
module and grant limits; the facade's canonical endpoint inventory applies its
route policy. Token dispatch, Token Exchange subject policy, dynamic registration
and metadata enforce the same profile. OAuth metadata serialization and
advertisement rules stay in the core.

## Token Issuance and Security State

Token issuance commits through `TokenIssuanceRepository`. Its two modes retain
only state required by their semantics:

- `Fresh` creates no `oauth_token_issuances` row. Refresh rotation/family
  changes, a first non-public subject binding when needed, and Required audit
  commit together. PreserveExisting also carries and locks its source family
  through commit, even though it writes no new refresh member. The refresh
  commit enum owns one original contract: new-family creation or an existing
  source with an optional replacement. Current AT/RT selections never rebuild
  that immutable contract. A client-credentials grant records only the configured success audit. With that option disabled, its final client-version check has no business mutation to commit.
- `SingleUse` retains a compact receipt under the 32-byte BLAKE3 grant fence,
  with the issued JTI, acceptance deadline and optional refresh family needed
  for replay handling. New receipts do not store user ownership. Grant expiry
  is rechecked in the transaction; expiry rolls it back and returns the healthy
  connection to the pool.

Each client authentication snapshot reads current client policy, epoch and
secret verifier in one tenant-scoped query. Basic and POST secret authentication
verify the existing HMAC digest locally using a constant-time comparison.
Each issuance carries the authenticated client epoch through the final check.
OIDC issuance with a public
subject also reuses the user epoch returned with the active subject claims in
`PreparedTokenSubject`. This
request-local snapshot belongs to the authorization core; its security version
is not serialized into the public subject claims. Non-OIDC user issuance reads only its user epoch and exact subject binding
in one narrow snapshot before signing. The commit
locks client then user and rechecks activity and these exact epochs. A
concurrent deactivate/reactivate cycle cannot admit an older signed snapshot.
Principal deactivation increments its epoch in the same database row update;
reactivation never resets it. Online token validation combines individual JTI
revocation with current principal activity and signed epoch checks in one read.
The offline signature verifier retains its existing offline-only guarantee.

`DbPool` parses its immutable connection settings once at construction; malformed settings fail before checkout, while network connections remain lazy. New physical connections still load the current platform TLS roots. `DbPool` records its creating runtime as the connection I/O owner. The issuance
transaction executes on that same runtime, so its sequential statements do not
repeatedly wake the HTTP worker runtime. Pure contract preparation still happens
before checkout. The request owns the transaction task through `JoinSet`:
cancellation aborts it, and `DiscardOnDrop` removes the physical connection unless
commit or rollback was confirmed. This preserves the transaction's lock order,
atomic audit append and rollback behavior without creating another runtime.

The audit adapter batches up to 64 events for at most 10 ms from the first
arrival; full batches and closed channels flush immediately. Standalone
Required records have a separate bounded channel and wait for the batch's
successful durable commit before callers continue. Queue saturation, channel
closure, worker termination and append failure return errors. Failed Required
batches report their first error without retrying or blocking subsequent
batches; caller cancellation never turns an unconfirmed append into success.
Other cross-store Required intents still precede their destructive mutations.
System tenant administrator changes register Required evidence and commit the
canonical `system_tenant_admin_updated` ledger event in the same PostgreSQL
transaction as the target role change. Its target tenant and explicit actor
source come from locked account facts; the HTTP boundary supplies only the
source IP hash. Tenant-local identity events omit a cross-tenant actor, while
the atomic ledger retains the complete actor and target attribution. The HTTP
handler preserves the audit preflight and does not append the outcome again.
Controller identity and Recovery Root services validate decoded request shapes,
key identifiers and key material before constructing persistence commands. Each
rotation carries its deployment once, in the proposed identity. Persistence
rechecks current actor authority and consumes the bound approval under the
deployment lock, then commits the mutation and canonical audit event in one
transaction. Recovery allocation and challenge signatures are checked against
the current root inside that same state-serialization boundary.

PAR and consent are immutable preparation material. Their cache deletion is
post-commit cleanup, not authorization or cancellation authority. Explicit
approval, denial, and prompt-none compete for the same durable consumption
identities; prompt-none does not increment explicit approval counters. The
accepting transaction checks the browser session's user authorization epoch
against the active tenant account under its principal fence. Interactive
decisions read session authentication evidence without a separate account
query; this evidence alone cannot authorize a decision. The
code and its payload are prepared in memory and bound to the fact. Only an
affirmative durable result permits code storage/publication. An unknown result
fails closed. A later code-store or response failure leaves a committed,
possibly undelivered decision. The consumption fence and grant remain committed;
a retry observes that committed decision.

The audit guarantee covers committed decisions, including committed denials.
A crash before a decision takes effect need not preserve an attempted-decision
record. Chain construction and export derive from the same immutable fact;
export ACK cannot delete a fact before its business retention closes. No new
outbox or second audit copy is introduced. The concrete adapter's pending
indexes, retention cleanup, and chain entry checks own this lifecycle.

Telemetry retains its independent queue, FIFO whole-batch retry and overflow
behavior. Its counters exclude Required records. Both channels reuse the same
batch worker implementation, existing runtime, pool and ledger transaction;
a retrying Telemetry batch cannot block the Required channel. Bootstrap installs
their senders and readiness repository together in one process-lifetime owner.

Public subjects carry their existing user identity. Pairwise/non-public
subjects resolve through `oauth_subject_bindings`, keyed by tenant and subject;
repeated issuance reuses the relation without writing it again. Existing `sub`
values and internal-user confidentiality are unchanged. Bindings end with their
owning user, not with individual token expiry. Epoch-less tokens retain legacy
JTI revocation and issuance-based ownership during the remaining acceptance
window. Old records drain under their existing retention policy. Principal-wide
revocation enumerates only these legacy records and the separately owned
OpenID4VC preauthorized grants; new SingleUse receipts are excluded.

OIDC token preparation reads the active subject claims, their user epoch and
ownership of the exact token subject in one snapshot. The request-local
`PreparedTokenSubject` carries that checked subject and binding result; shared
issuance validates tenant, user and token-subject identity before reusing it.
It retains the authenticated client epoch and the claims snapshot's user epoch,
never refreshing an epoch independently of the claims it endorses. The final
principal locks, epoch checks and first-binding collision check remain mandatory.
Public subjects require no binding lookup; non-OIDC issuance retains its narrow
principal snapshot without reading a profile.

Authorization-code issuance uses a separate typed mode with one stable code
identity and independent versioned holder evidence. PostgreSQL commits its fence,
refresh family and Required audit together. Cache Busy, Failed, Missing or Consumed
states never authorize a new identity or revocation by themselves. A fresh replay
must meet the original possession requirements retained by the durable receipt;
dependency errors fail closed. Historical exact-request receipts are lookup-only.
Payload versioning and a new-write schema constraint require a coordinated upgrade;
see [authorization-code redemption](../protocol/authorization-code-redemption.md).

Client-attestation PoP carries a verified absolute acceptance window through a
dedicated authorization state port. The core owns its age/skew policy; the
transient-state adapter owns atomic owner-clock acceptance and NX consumption. Token and
PAR use the same replay key and deadline. Unknown consumption rejects the
request before publication. Clock continuity, preserved replay markers and
coordinated upgrades remain deployment requirements; see
[client-attestation replay](../protocol/client-attestation-replay.md).

Device and CIBA SingleUse identities depend only on the immutable device code
or `auth_req_id`; tenant and client fences remain PostgreSQL-owned. Sender
proofs are still validated and constrain the issued tokens, but cannot create
another consumption identity. CIBA Approved polling returns an owned snapshot
and preserves the original TTL. Precommit failures remain retryable; only the
successful issuance transaction consumes the grant. An explicit authorization
deadline still uses the store-clock CAS before returning Approved. Healthy
postcommit replay returns `invalid_grant` without recovering the original
response or revoking another holder's tokens. A dependency outage can still
return 503 before replay detection.

When upgrading from sender-derived Device/CIBA fence keys, drain old token
requests and expire or invalidate pending authorizations before switching
writers. The current code-only consumption identities reject those old writers.

CIBA's retry boundary follows [CIBA Core §10.1 and §10.1.1](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0-final.html):
503 permits retry; an `auth_req_id` becomes invalid after successful redemption.

The generic path accepts no `Idempotency-Key`, stores no request digest or
response envelope, and implements no generic response recovery. Authorization
code, device, JWT Bearer and CIBA atomic consumption, refresh-family reuse and
bounded lost-response recovery, DPoP/mTLS binding, tenant isolation and Required
audit remain mandatory. OpenID4VC preauthorized issuance keeps its own storage.

OpenID4VC preauthorized transaction-code verification uses the host's shared,
bounded password verifier. The repository releases its read connection before
waiting for Argon2, then conditionally consumes the unchanged offer in one
statement. That write rechecks the database clock, tenant, code, verifier and
authorization snapshot; concurrent requests still have exactly one winner.
Verifier saturation returns storage unavailable rather than an invalid code.

Expired security state is reclaimed by a bounded host-owned worker: each
server process runs one maintenance worker, each batch is capped per
category, and refresh-token families are processed under the same advisory
locks writers use. Operational detail lives in
[ha-operations.md](../operations/ha-operations.md#security-state-maintenance).
Databases are created by the current migrations; pre-refactor schemas and
envelope-encrypted response rows have no read-back or upgrade path.

## Frontend Repository Discovery

The administration UI lives in a separate sibling repository named
`NazoAuthWeb`. Automation must discover it relative to the resolved backend
repository root, unless an explicit worktree path is supplied. Documentation
and scripts must never embed a workstation-specific absolute path.

Before a coordinated candidate build or deployment, resolve both worktrees:

1. Resolve each repository with `git rev-parse --show-toplevel` and reject a
   path that is not a Git worktree.
2. Verify the normalized `origin` URL is the expected NazoAuth or NazoAuthWeb
   repository; do not accept a same-named unrelated directory.
3. Build the current working-tree contents, including intentional uncommitted
   changes, and identify the produced server/UI artifacts by their content
   digests. Candidate validation must not require a commit or a clean worktree.
4. Select the frontend package manager from its lockfile and execute
   the scripts that actually exist in `package.json`. Do not assume an
   `npm test` script. Missing required lint, unit, browser-security, delivery,
   or build coverage is a repository defect to fix, not a check to silently
   skip.

Official release tagging and CI happen only after this candidate has passed the
real deployment and functional matrix. The live deployment wrapper consumes
released artifacts and never builds source; see
[deployment.md](../operations/deployment.md).

## Compatibility and Verification

Within an implementation refactor, preserve the selected current contracts:
routes, configuration, migration history, persisted data, transient-state
keys/payloads/TTL, token claims, protocol errors, discovery, and profile behavior.
Contract tests must be in place before moving an implementation across a
boundary. Before 0.5.0, configuration, state and control messages use the current
formats. Unsupported formats are rejected. See the
[update and recovery contract](../operations/one-click-update.md).

Production/test source boundaries, private-unit mounts, support seams, and
integration-test placement are normative in [testing.md](testing.md). The
static-contract gate enforces that structure across every workspace crate.

Use the commands and isolated service prerequisites in
[testing.md](testing.md#verification). Choose validation for the changed
boundary and record the tested revision, configuration and result.

The refresh-family collision probe uses an uncached parameterized query: a named plan selected for an empty family table can retain a sequential scan after rapid growth. It checks the tenant/family primary key before retirement or insertion. Other typed principal and lock queries reuse prepared plans.

### Shared session authority

Identity `SessionService` owns browser-session resolution, invalidation and
version-checked RP membership updates. The authorization-server resolver adapts
its result without maintaining a second storage/validation algorithm. Both
interactive and successful silent OIDC authorization bind the RP to the current
OP session before returning an authorization code; a missing session or failed
binding cannot return the code. A committed decision is not undone by a later
session-binding or response failure.

Interactive decisions retain only the session's tenant, user, epoch and OIDC
session identifier after validating its authentication metadata. This evidence
is not an admitted `Principal`: the durable decision checks the live account
and its original epoch atomically before writing a grant or publishing a code.

Authorization, administrator and runtime-module guards resolve `Principal`
through the existing tenant-scoped narrow query. Profile and MFA consumers use
`PublicAccount` from a single full projection. Both projections pass through the
same session metadata, pending-MFA and active-account gates; profile consumers do
not first load a principal and then query the account again.

Identity owns the resolved `CurrentSession` value. Application session resolution
transfers that value with its authentication buffers, and logout consumes its
session ID and client list. Stored-session payload fixtures belong to HTTP test
support; production persistence uses the identity session record and its adapter.

Authorization-code replay compares borrowed fresh proof digests against the
receipt's checked original requirements. The legacy receipt lookup reuses the
request's issuance-holder result; neither path reconstructs holder evidence for
comparison or repeats its structural validation.

Token grant orchestration belongs to `authorization-server::token::dispatch`;
the core owns `GrantType` and admission policy. Rust callers use the application
dispatcher and its form model. HTTP signature parsers return
`ParsedSignatureInput`; signature verification and replay consumption remain with
the key-owning verifier.

High-impact administration uses one identity-owned interactive-MFA predicate:
`mfa` plus `otp` or `recovery_code`, with an authentication age from zero through
300 seconds inclusive. Future authentication times do not count as completed
step-ups. The separate 30-second clock allowance for ordinary session metadata
is unchanged; endpoint-specific administrator levels remain separate policy.

Token-management authentication rejects an inactive requesting client immediately
after its authentication snapshot, before key resolution, cryptographic proof
validation or assertion consumption. Introspection and revocation share this
requester gate; the token issuer's own activity checks remain separate.

Native SSO exchange carries a separate family-level source fence into the
final destination issuance transaction. After destination writes and capacity
retirement, a source `FOR SHARE NOWAIT` lock rechecks tenant, user, source client,
revocation, reuse and both family/device-secret expiry using a fresh clock, and
holds through required audit and commit. Normal source member rotation remains
valid. Busy source locks return retryable dependency failure; invalid sources
roll back every destination write. Same-client capacity transfer accepts only
the exact active source retired by this transaction's successful UPDATE
RETURNING, with its original expiry and owner preserved under the row lock.
A device secret prepared before a failed commit cannot authorize an exchange
without its committed refresh family; its existing expiry bounds cache residue.

Host binding selects one immutable tenant runtime graph for request data and
CORS policy. Dynamic CORS uses that request's selected settings, including
synchronous preflight admission; missing selection denies the origin. Runtime
replacement affects subsequent requests without changing an in-flight policy.

Profile updates retain phone verification only when the current database row
is verified and its phone equals the newly stored phone, with nullable equality.
A stale profile snapshot cannot restore verification after a concurrent change.

Registration sends use one attempt owner for the email and peer cooldowns and
stored code. Code publication atomically checks the current email reservation
owner before SET EX, so a delayed hash cannot overwrite a later sender's code.
Cleanup compares that owner atomically, so a late SMTP failure
cannot remove a later sender's state. When upgrading from raw email-code hashes
to owned records, drain pending registration sends and codes before switching
writers. The current format rejects unbound records.

Tenant graph retirement synchronously aborts both module reconciliation and
CIBA ping loops before awaiting either join. Dropping the final lifecycle owner
also aborts still-owned loops; retained snapshots delay that final drop. Signing
key refresh uses its existing cooperative shutdown and completes current writes.
All displaced graphs receive stop signals before any join is awaited. Closing
a runtime also closes publication, so a concurrent directory builder cannot
reopen it. Namespace reservations and publication share one control-plane lock;
requests only read the immutable index.

Credential issuance enforces the batch limit on validated holder bindings after
proof expansion and before nonce claiming. A configuration without proof types
and holder-binding methods issues its unbound credential without a proof nonce;
stray proofs remain invalid. The same rules apply to deferred preparation.

### Federation upstream configuration and logout

The facade resolves configured OIDC issuer metadata through the federation
HTTP port and binds the validated endpoints to the browser's login state.
Identity owns issuer, token and upstream session semantics. Native and Worker
enforce their outbound policies on discovered destinations at the transport
boundary. An embedding host can opt into discovery by implementing the
discovered-request capability on the existing federation HTTP port.

Opted-in sessions carry digests for the upstream subject and optional session
ID. The session backend maintains a monotonic revocation cutoff for each
tenant-scoped digest and checks it when loading linked sessions. A subject
cutoff compares the local login flow's start time with the local time at which
the logout is accepted, both in seconds. Upstream `iat` only validates token
freshness. A session ID cutoff revokes that entire upstream session through its
retained lifetime. This preserves
logout across local session rotation and prevents an older callback or logout
retry from reviving a session. Before returning a linked session, identity
rechecks the original flow deadline after the final storage await, so an
expired revocation marker cannot admit a callback that ran past its deadline.
An embedding session backend that enables this
feature implements the upstream logout operation and enforces its cutoff when
reading sessions.

Opted-in RP-initiated logout stores the verified ID Token hint and discovered
end-session endpoint encrypted in the local session. The facade reuses the
session and CSRF guards before handing the end-session form to the browser.

### Federation browser ownership

OIDC/social HTTP owns canonical browser-seed cookies and their secure/dev
attributes. Identity owns domain-separated tenant-and-seed hashing and passes
the expected digest through `FederationStatePort`. Native Valkey and Worker D1
adapters provide atomic matching take: nonowners preserve raw state and expiry;
only the matching browser removes it before the existing typed and protocol
checks. Callback never rotates or clears the seed, so established-cookie flows
can run in parallel. Deployment cutover and the cold-start race are documented in
[external federation](../features/federation.md#browser-binding-and-callback-state).

### Short authentication validity boundaries

Passkey login uses the configured pending MFA session TTL until MFA is satisfied; remembered MFA and users without MFA retain the full session TTL. The login cookie and response presentation remain consistent with password login.

CIBA request validity starts after the mandatory audit intent and replay reservations complete. Creation and approval or denial enforce the original authorization expiry in the state-store atomic command, independently of the longer retention TTL. Expired-state cleanup retains its existing deletion semantics.

### Runtime construction and independent transitions

VCI and VP availability is immutable for each constructed tenant graph. Their desired history is retained, but an absent service has Disabled actual state, no request admission or advertisement, and cannot be enabled without constructing a new graph. Unavailable children do not block their dependencies. VP drain duration is the configured transaction TTL clamped to at least 30 seconds, independent of browser session TTL.

The tenant reconciler owns at most one transition future per module. A retained planning future reads joined desired and instance facts once per tick while other transitions continue, so a long stored-transaction drain does not hold up unrelated modules. Dropping the tenant worker drops all its owned planning and transition futures.

The registry and request handlers share one process-local lease tracker through
`SnapshotStore`. Single-capability endpoints retain a `RequestLease`; multi-capability
application operations retain a `RequestSnapshot` that leases only capabilities
actually admitted by that request. These guards live across awaits and release on
completion or cancellation. Loading a metadata snapshot does not acquire request leases.
Publishing closed admission and fencing delayed old-generation acquisitions are
serialized with lease acquisition. Finish-executing policies close admission
before waiting. Stored-transaction policies admit existing transactions until
their original drain deadline, then close that admission before waiting for
requests from every retained generation. The deadline bounds admission of stored
transactions; it does not cancel requests already executing. SCIM remains enabled
while its security-event child is draining.

Stored-transaction deadlines derive from the accepted desired-state timestamp
and the catalog lifetime, including on cold instances. A same-mode update keeps
its revision and timestamp, and an existing earlier deadline never moves later.
Catalog lifetimes must remain stable while that intent drains. Invocation-bound
hosts use the same registry's resumable synchronization entrypoint: each request
reads coherent authority independently, stable admission does not await another
request's I/O, and unfinished transitions remain explicit. A failed authority
read closes admission and invalidates older in-flight reads; recovery must
revalidate the current generation before reopening it.
One synchronization invocation advances at most one module, with a rotating
pending cursor so long drains do not block unrelated transitions. A cold
management view projects an applied revision only from the matching, settled
local snapshot.

### Resource token presentation

UserInfo performs three steps:

1. Verify the access token, audience, tenant, user subject type and `openid` scope.
2. Read JTI revocation, current principal activity and epochs, subject ownership,
   profile and client response policy in one database snapshot. Both principal
   epochs must match when the token carries them.
3. Check DPoP replay and mTLS binding, then return the permitted claims. Response
   execution uses the prepared snapshot without another authority read.

The client projection contains activity, UserInfo JOSE metadata, the JWKS source
and validated security policy. Unrelated registration and issuance metadata does
not gate this response. A signed response uses the verified client ID as its
audience. Legacy tokens retain individual JTI revocation and the adapter's
ownership lookup; PostgreSQL can resolve their subject from a retained issuance
when no active reusable subject binding exists.

The neutral HTTP extractor rejects multiple physical Authorization headers, repeated decoded form token fields including blank values, and a selected header or form token combined with a query token. Query-only tokens remain unsupported. Invalid form input cannot be hidden by a valid header. UserInfo Bearer presentation rejects a token carrying a DPoP `jkt` even if it also carries an mTLS thumbprint; the generic resource verifier likewise requires `jkt` for DPoP presentation and compares proof HTTP methods exactly. Introspection and revocation metadata derive their supported authentication methods from the token endpoint policy with each management endpoint's exclusions.

MFA verification retains the confirmed TOTP credential row UUID as the generation proof. Remembered-device insertion takes a key-share lock on that exact row; backup-code regeneration takes an update lock on it after hashing. A retired generation cannot publish a remember cookie, replace a new generation’s codes, or disable a new enrollment. Disabling carries the already consumed factor proof and source-IP hash to `clear_mfa_state_if_current_with_required_audit`; the adapter atomically checks that exact confirmed generation before clearing its dependent state, without consuming a second factor. Clearing MFA uses READ COMMITTED and orders writes TOTP → backup codes → remembered devices → user; enrollment confirmation follows the same order. An unavailable clear ACK
can follow a committed effect; it must not be interpreted as proof that the old
generation remains active. Retrying that consumed proof after a formal new
generation is installed returns stale-proof rejection and preserves all of the
new generation's credential, flag, backup codes and remembered devices.

Credential revocation’s scoped unknown-status exemption follows the successfully authenticated path anchor DER. Scoped anchors are considered before global anchors during the same path validation; an unrelated loaded or attached scoped certificate supplies no exemption. Known revocation and missing/stale required snapshots remain failures.

Local avatar upload synchronizes the candidate and its directory lineage through the configured storage root only. Deployment must precreate and durably provision that root and its parent entry before serving uploads; upload code operates within that storage root.

MFA profile operations classify active or pending MFA state from one validated
session snapshot and check the account once. An active session with no pending
challenge returns the existing challenge-missing response without clearing
cookies; inactive or corrupt sessions are invalidated, while dependency failures
retain the browser session and return its unavailable response.

## Access-request credential delivery

Approval stages one immutable attempt if the delivery key is absent, with an
absolute disclosure deadline and private secret-generation binding. A competing
attempt cannot replace it. The PostgreSQL approval still creates the client and
resolves Pending in one transaction. Known non-commit conflicts may retire only
the producer's exact unpublished version; uncertain acknowledgements retain the
original attempt until its deadline.

Recovery verifies the actual Approved request, owner, active approved client and
current secret generation, and validates the staged issued secret against its
binding. It publishes only the exact existing stage and preserves its original
expiry. Missing, changed, consumed or expired stages cannot be recreated by a
late publisher or recovery. Consumption retains current approval matching and
the exact version take. Storage metadata is never part of the disclosed payload.

An access-delivery consumer that sees an unpublished stage returns an invalid
delivery response without retiring the stage. PostgreSQL approval can precede
exact Valkey publication; the original producer retains that publication attempt
and its original TTL. Committed wrong-owner/material checks and exact one-time
consumption still apply. The live requester/publisher barrier regression checks
the stage is retained, publication succeeds and only one secret is disclosed.

## HTTP Signature Body Evidence

`nazo-http-signatures::BodyDigest` owns a validated or generated field value and
borrows the exact immutable body for its lifetime. Request verification and
response preparation may reuse it only for the same slice and field value, after
the ordinary unique-header checks. Evidence does not authorize a request or
replace signature coverage, cryptographic verification, sender binding, time or
replay checks. A changed body or field rejects reuse. Received response
verification always checks its actual body without supplied evidence.

The neutral FAPI HTTP endpoint keeps one request-local digest result for its captured
immutable body, including a failed result, and uses one generated digest for its
outgoing response. Error response linkage preserves the existing omission of an
invalid request digest. This removes repeated body hashes on the normal path;
latency and throughput are measured by the performance runner.

MFA disable uses a purpose-specific identity port which accepts the exact
confirmed generation and commits its dependent deletes, active-account update,
and canonical Required `mfa_disabled` event together. The application preserves
the dynamic audit readiness check before consuming the factor and does not
append the outcome after the effect. The adapter retains the established lock
order and discards its physical connection on error or cancellation; successful
results follow the transaction ACK. A missing required capability fails closed
before any clear. The ordinary repository clear remains available for fixture
setup/cleanup and is not the profile operation's accepting contract. PostgreSQL regressions cover append rollback, committed-but-unknown responses and rejection of old proofs after new enrollment.

Access-request approval and rejection use neutral purpose ports. The PG owner
locks Pending and the current
tenant/realm/organization principals, checks the active administrator, commits
the client/request change and canonical Required outcome together, and returns
the committed view only after the full ACK. Its connection is discarded on
error/cancellation. Approval records the canonical event UUID on the business
row in the same transaction. This commit marker holds no copied payload or
secret and survives reclamation of the delivered audit event. Historical
approvals without the marker cannot activate a staged delivery. Recovery checks
that marker, tenant/requester/request/client ownership, active client and current
secret generation directly on the business rows. It does not reread delivered
audit payloads; runtime audit-table reads remain forbidden.
Normal publication follows the Required transaction ACK. An Unknown response
retains the same stage and original expiry; recovery checks the same owner and
does not create another client, secret or audit event. Valkey stage/publish is
an independent recovery contract, not a transaction shared with PostgreSQL.
Dynamic audit-health preflight remains on initial decisions and recovery.
The applicant's one-time consumption uses the same Required evidence predicate;
historical Approved rows alone do not authorize secret disclosure there either.

MFA confirmation and backup-code regeneration use purpose-specific Required
repository capabilities. Their existing PostgreSQL owner locks the pending or
proved generation, preserves dependent-state lock order, and rechecks the active
self principal before appending the canonical successful outcome in that same
commit. Backup codes and a newly rotated session cookie are disclosed only after
the owner's full acknowledgement. Error or unknown completion retains no public
rotation receipt and discards the unpublished session; the owner connection is
physically discarded on cancellation or unconfirmed transaction completion.
Legacy bare methods remain explicit fixture/setup capabilities and are never a
fallback from the Required production profile path. Attempt audit records retain
their existing purpose; they do not replace the committed mutation outcome.

管理员客户端创建和更新由专用 Required 端口进入现有 PostgreSQL insert/CAS owner。owner 在客户端 authority 后锁定同 tenant/realm/organization 的当前管理员事实，并将 `client_created`/`client_updated` canonical outcome 与实际返回的客户端行一起提交；写入、审计或最终 ACK 失败不返回成功视图和一次性客户端 secret。不支持该 capability 的适配器在变更前返回 unavailable，不回退到 bare setup 端口。DCR 继续使用同一 insert body 和其原有 dynamic registration outcome；管理路径不在效果提交后另写 Required 审计。

管理员用户创建和 patch 通过专用 Required capability 进入现有用户创建/层级修改 owner，使用同一 tenant/realm/organization 的当前 actor/target 事实。创建共享完整返回行的 insert body；patch 保持排序行锁与 `authorize_admin_update` 的唯一层级权限策略、既有拒绝结果和租户内 identity event。成功和 no-op 的 `admin_user_created`/`admin_user_updated` canonical outcome 基于实际返回账户，在同一事务最终 ACK 后才允许 HTTP 成功视图；canonical 写失败同时回滚账户和 identity event，Unknown 不返回账户 receipt。无该 capability 的适配器不回退 bare setup 方法。

Administrative controller approval, slot create/rotate/revoke, and proactive recovery-root approval/rotation use explicit Required purpose commands. Existing validation and mutation owners remain authoritative: current active administrator in the exact tenant/realm/organization is locked through canonical outcome and commit ACK; returned slot/root rows supply the outcome. Approval issuance drains its actual returned binding before publishing a token. Creation keeps its initial root atomic; rotation/revocation preserve exact single-use approval binding and existing deployment locks. Errors or cancellation discard the accepting connection. Unsupported purpose capabilities fail without bare mutation. HTTP performs transactional readiness and presents only the accepted owner result. Signed break-glass challenges, allocation proofs and independent offline recovery retain their existing authority and do not acquire an admin requirement.

### Request-local refresh and logout verification projections

Refresh presentation lookup uses one typed PostgreSQL statement snapshot for
current-or-spent identity, immutable contract and optional direct successor.
Holder verification uses the original presentation; successor projection errors
are considered after that verification. Final token issuance still owns its
principal and family locks, expected member/digest, original spent edge, expiry,
sender bindings, canonical audit and commit ACK.

The RP logout-hint verifier uses prepared verification material from the current
KeyManager generation, checks its algorithm and retirement, and returns typed
subject/audience/SID plus the original expiry. The logout application and core
still apply issuer, client audience and current/recent session policy. JWKS construction
moves its already prepared public Value array into the document; signing-key
private-member stripping and the separate encryption-key projection remain.

### Registration and request representation ownership

Prepared registration separates its undisclosed secret into a Drop owner.
Administrative create and DCR consume the validated registration into their
actual write input. DCR replacement and tenant-resource preparation move the
registration too. Readiness rejection, persistence failure and cancellation keep
the secret guarded; administrative/DCR response plaintext is taken only after
the accepting write acknowledges commit. The borrowed setup helper retains its
metadata copy because its caller keeps the input. Explicit creation transactions
still own the complete returned projection, Required outcome and commit ACK.

Token dispatch and token-management authentication select a borrowed credential
view over live framework-neutral request facts. Source precedence and malformed
Basic scheme presence remain facts, and registered client policy and proof keep
authority. PAR/CIBA prepared commands retain their owning credential copy because
they execute after the transport preparation call returns. HTTP message-signature
capture borrows unique request header values and normalized names while the outer
handler holds the request and body; no request extension guard crosses a port.
The signature-fields command and response header map still own data required by
their independent consumers. Remote JWKS cache entries, resolver results and client registration snapshots
share an immutable `Arc<Value>`. Request-local refresh replaces the shared handle;
cache hits and client clones do not copy the JSON keyset. Registration wire inputs
still own their JSON, and persistence borrows the shared value when serializing. Current account and tenant-trust decisions
remain fresh authority reads, and Bytes/DER Arc clones remain shared storage.
The native host uses official rustls. Its connection callback owns the peer
certificate chain once through `peer_certificates`; requests then share the
immutable `Arc` facts without copying DER per request. RFC 9440 decoding moves
DER into the same certificate representation; tenant CA verification borrows
that chain. The connection-boundary copy does not change certificate validation.


Operator presentation holds private immutable original compact segments, decoded
operation and canonical bytes. Request hashing and the later admitted-key signature
verification use that same presentation; signature verification checks the original
signed segments and canonical equality before consuming it into the operation.
Independent public verifier policy and error order remain checked. Journal result
wire preparation validates once before terminal publication and its failpoint;
the terminal journal binding is checked separately. Independent journal checkpoint
helpers reread/recover durable state and keep safe-file checks and fsynced phases;
they do not share a guaranteed lock-held API lifetime. Terminal publication still
precedes stdout, and a recovered result remains validated on the public wire path.

Refresh issuance retains its source consistency guard because TokenIssue fields
remain publicly mutable, including signer claims, narrowed scope/audience and
nested SID/binding state. The original authentication context survives successor
replacement. Final family/member/expiry locks and actual persisted contract
content remain authoritative; a content-reference key does not authenticate an
otherwise mutable payload.

The database-backed signing-key refresh always reads the authoritative record.
An unchanged authenticated record reuses its prepared keys until the next
rotation, prepublication or retirement boundary. CRL observation freshness is
renewed only after that successful read. Read/integrity failures retain the
existing signing-health failure behavior; reuse does not extend a held request's
old key lease. Local protocol keys support PS256 access and logout tokens as
well as ID tokens, JARM and signed introspection, without changing the generic
active signing algorithm.

A successful authoritative tenant-directory read applies removed or changed
identity bindings before building replacement graphs. A failure to build another
tenant cannot preserve a withdrawn route. Runtime-only replacements retain the
previous eligible graph until their replacement is ready; directory read
failure does not invent a revocation. No request-side directory read is added.
