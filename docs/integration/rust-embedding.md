# Rust embedding and framework adapters

`nazoauth` is the framework-neutral product library. `nazo-server` owns native
configuration loading, PostgreSQL, embedded Nazo-State or standalone RESP,
listeners, TLS, file and network adapters. `nazo-runtime-tokio` supplies the
shared task lifecycle used by both native and embedded Tokio hosts. The distributed executable is named
`nazoauth`. `nazo-http-actix`, `nazo-http-tower` and `nazo-http-worker` translate
their hosts' transport values into the same public library contract.

## Dependencies in an external workspace

For a published crates.io release, run `cargo add nazoauth` in the consuming
project. Use `cargo add nazoauth --no-default-features` for a host that does
not expose deployment control. If you use this repository's Actix, Tower or Worker
adapter from Git, select the same Git tag or commit for the adapter and facade
so that they share the same Rust types. The [workspace manifest](../../Cargo.toml) selects the
crates.io releases of `nazo-mdoc`, `nazo-passkey` and Actix. Cargo records
their versions and checksums in the consuming workspace's lockfile.
The native host also uses official rustls releases. Its connection callback
owns the peer certificate chain once and shares immutable facts across requests;
there is no per-request DER copy. rustls is not a dependency of the neutral facade.

### Native HTTP protocol support

The shipped native host serves HTTP/1.1 on plaintext, TLS and mTLS listeners.
Inbound HTTP/2 is disabled at build time while upstream Actix uses the affected
`h2` 0.3 backend (RUSTSEC-2026-0258). There is no runtime switch to enable it.
TLS 1.3, mTLS, keep-alive, streaming bodies and protocol authentication remain
available. Clients requiring HTTP/2 must use a maintained HTTP/2-terminating
proxy with an HTTP/1.1 upstream, or a separate safe host adapter. Proxy deployments
must retain the documented connection-fact and certificate trust boundaries.
Outbound clients may still use patched HTTP/2 dependencies.

An Actix embedder should use `default-features = false` and explicitly enable its
needed TLS, macros, compression and cookie features without `http2`. Resolve
`actix-http` 3.21.3 or later for the chunked-body and keep-alive timeout fixes. Cargo
features are additive; another dependency can re-enable Actix HTTP/2. Run
`python3 scripts/check_native_transport.py` to check the actual workspace graph,
and verify negotiated ALPN in the deployment. `.auto_h2c(false)` controls only
cleartext connections; Cargo features govern the compiled HTTP/2 support.

### Dependency upgrades

Changing a credential-library version requires updating the lockfile,
checking advisories and running its registration, authentication, issuance or
presentation contracts on native and WASM targets.

### mdoc adapter contract

`nazo-mdoc` is the protocol core in the `nazozero/nazo-mdoc`
repository. Embedders migrate
once to `nazo_mdoc` and use `issue` only where credentials are constructed.
The WASM issuer enables its `wasm-js` randomness backend. Upgrades require mdoc
issuance, presentation, status, transcript and WASM regressions.

Before deploying the new verifier, inventory credentials issued by the old
`mdoc-rs` production revision `9dd3ef60fb98b427065d7ad940cfbdd9a400b2bc`.
Its issuer sampled digest identifiers across the full `u32` range;
[ISO/IEC 18013-5:2021 §9.1.2.4](https://law.resource.org/pub/us/cfr/ibr/inc/iec/iec.18013-5.2021.pdf)
requires each value to be smaller than `2^31`. The maintained issuer generates
identifiers within that range, and the verifier rejects larger identifiers in
both IssuerSignedItem and MSO valueDigests. Reissue affected
credentials through the authorized issuance flow before using the current
verifier. Identifiers participate in signed issuer data: editing or re-encoding
stored credentials cannot repair them. Preserve the strict protocol check.

Direct core callers use `nazo_mdoc::Timestamp` for validity and verification
times. Unix constructors are fallible and preserve ordinary nanoseconds;
RFC 3339 parsing retains whole leap seconds, whose Unix accessors return `None`.
NazoAuth converts its existing application time values at the mdoc boundary.
An authenticated historical whole leap second remains a distinct MSO timestamp;
it is not converted to an ordinary Unix instant to validate a certificate path.

mdoc issuance uses the existing key lease asynchronously: the protocol core
prepares the COSE signing input, `Openid4vcSigningLease` signs it, and the core
completes the credential. There is no separate mdoc signing capability, native
runtime adapter, private-key import or blocking runtime bridge to supply.
Signing material retains the authenticated issuing authority from the selected
lease. The issuer removes configured trust anchors by their exact certificate
identity before building `IssuerAuth.x5chain`; the IACA root is not sent.

The core returns `PendingTrustDocumentRef` after authenticating issuer data, holder
proof and protocol constraints. NazoAuth separately validates the current X.509
path, the configured certificate revocation policy and any authenticated MSO
status reference before returning `VerifiedCredential`. MSO `signed` must be
within the DS certificate's validity interval; live path and certificate
revocation checks use the same current-time observation as MSO validity checks.
The mdoc boundary requires a non-CA Document Signer with a critical
`digitalSignature`-only KeyUsage, critical `1.0.18013.5.1.2` EKU, and a validity
period no longer than 457 days. Its PrintableString country and any required
state must match the actual authenticated issuing CA. Pinning an IACA as a
scoped trust anchor does not authorize that CA to act as a Document Signer.
The shared profile implementation also checks serial, SKI/AKI, issuer contact,
CRL URI and extension constraints; native material admission uses the same
rules. When mDL issuer attributes are disclosed, their country matches DS
country and their jurisdiction matches DS state when present. Unrevealed
attributes remain valid selective disclosures. See the
[protocol responsibility matrix](../protocol/openid4vc-validation.md#mdoc-protocol-and-trust-responsibilities)
for the distinction between these profile checks and path authentication.

`MdocStatusIssuancePolicy::Disabled` is the default and rejects a supplied
status reference. `PublishedTokenStatusList` enables references only when a
configured resolver can authenticate an already published, current list under
the credential's IACA and confirm that the allocated index is active. The
caller owns durable allocation and publication. The shipped issuance endpoints
do not allocate references. Verification preserves authenticated status presence
and rejects unsupported mechanisms; certificate revocation and credential
status are separate checks.

When calling `CredentialVerifierPort` directly for mdoc, construct
`PresentedCredential.mdoc_session_transcript` from the verifier's retained
request context: nonce, full client ID, response URI and actual response
encryption key. The built-in `PresentationService` owns this construction.
Wallet-supplied transcript bytes cannot serve as the expected transcript;
`expected_nonce` and `expected_audience` alone cannot validate an opaque
handover hash. The core checks the supplied CBOR and verifies the holder's
signature against those exact bytes.

### Passkey adapter contract

The integration uses `nazo-passkey` under `nazo_passkey`. Existing credential JSONB
remains readable without a schema migration or re-registration. Optional UV and
backup history missing from an older record must remain unknown; adapters must
not replace missing history with trusted values. The relational credential ID
and sign counter remain authoritative.

Stored COSE metadata remains subject to its declared schema and usage: when
`key_ops` is present it must permit signature verification. Malformed or
contradictory metadata is not a compatibility exception. Ed25519 uses dalek 3
with the verifier's existing strict acceptance policy over borrowed transcript
parts. Do not enable dalek's `legacy_compatibility` feature in an embedding
application; it relaxes the signature scalar bound.

Custom `PasskeyRepositoryPort` implementations use `update_authentication` to
commit the counter and signed backup facts together. Compare both the expected
counter and prior backup eligibility before writing, and return `Conflict` when
either changed. An authorized `initialize_user_verification` update only promotes
UV history to true; concurrent updates must never revert it. Session creation
follows this successful update. Zero-only counters remain supported, with
one-time ceremony consumption providing replay protection.

`PasskeyLoginFinishCommand::csrf_verified` is a trusted transport fact. Set it
only after validating the existing session cookie's CSRF proof; false preserves
ordinary login without authorizing UV initialization. Do not accept it from the
client JSON. The application separately resolves the session and checks fresh,
independent OTP or recovery-code evidence for the same tenant and user. The
HTTP finish request wraps standard `PublicKeyCredential.toJSON()` output under
`response`. NazoAuth owns this HTTP envelope and the pending-ceremony lifecycle;
`nazo-passkey` supplies the protocol parser and verifier. NazoAuth consumes pending
state once and reports missing, expired or incompatible state through the existing
ceremony-expired response. A fresh begin request uses the current verifier state
without changing stored credentials. See the [passkey guide](../features/passkeys.md)
for the wire format and MFA behavior.

## Build one tenant

Create `nazoauth::config::Configuration` with the tenant context, issuer and
client-secret pepper. Its constructor supplies the existing product defaults;
`NazoAuthBuilder::build` validates the completed configuration. Configuration is
plain data and does not read environment variables or files.

```rust
let configuration = nazoauth::config::Configuration::new(
    tenant,
    "https://issuer.example",
    client_secret_pepper,
)?;
let application = std::sync::Arc::new(
    nazoauth::NazoAuthBuilder::new(configuration, capabilities, instance_id)
        .build()
        .await?,
);
```

The host supplies `capabilities::Capabilities`: prepared persistence and
transient-state bindings, keys, password work, audit, outbound documents,
verification email, federation HTTP, module lifecycle and SCIM event delivery.
These are real I/O capabilities. The builder creates the authorization, token,
identity, credential and HTTP endpoint graphs once. A framework adapter receives
the completed `NazoAuth`; it does not construct these graphs.

Optional builder methods install avatar storage, signed mdoc CRL delivery and a
constructed runtime module availability ceiling. The ceiling constrains enablement
without replacing persistent desired state. Hosts built with `deployment-control`
can also install `DeploymentCapabilities`: deployment identity, control tenant,
tenant index, controller-registry port and recovery-root port. These ports are
separate from the shared `ServerPersistenceProvider`; the Worker omits this
feature. Deployment controls are restricted to their configured control tenant.
Tokio hosts use `nazo-runtime-tokio` for module reconciliation, signing-key
refresh, CIBA ping delivery, logout delivery and security-state maintenance.
`StoredTransactionLifecycle` supplies the existing waiting drain policy through
`ModuleLifecycle`. The neutral library does not spawn a timer or task. Hosts whose invocations cannot wait for stored-transaction
lifetimes call `synchronize_runtime_modules_step` before admission and implement
the lifecycle's nonblocking `poll_stored_transactions`. A `Pending` result keeps
the transition open for the next invocation. Native hosts use the waiting
lifecycle entrypoint. Hosts supply SCIM long polling through `EventPollerPort`;
the Worker implementation waits with the platform's asynchronous delay.

For a native composition example, see
[`application_capabilities`](../../crates/server/src/bootstrap/startup/services/capabilities.rs)
and [startup assembly](../../crates/server/src/bootstrap/startup/services.rs).

## Run the shared lifecycle

A fixed deployment builds one graph and mounts its `Arc<NazoAuth>` directly.
Create its task owner from the same graph, key manager and prepared CIBA delivery
worker. Process workers use the existing delivery and persistence ports:

```rust
let tenant_tasks = std::sync::Arc::new(nazo_runtime_tokio::TenantTasks::new(
    auth.clone(),
    keys,
    key_settings.prepublish_window,
    ciba_ping_worker,
));
let runtime = nazo_runtime_tokio::Runtime::fixed(tenant_tasks, process_workers)?;

// Mount `auth`, then run the host listener.
runtime.run(serve(listener, auth)).await?;
```

`ProcessWorkers` contains one `BackchannelLogoutWorker` and one
`SecurityStateMaintenancePort`. The runtime schedules these once per instance;
CIBA, module reconciliation and key refresh are owned per tenant. Prepare
outbound clients and other fallible environment resources before starting it.
`run` waits for lifecycle shutdown on every listener completion, including errors.
Keep the runtime owner until the listener stops and requests finish. `shutdown`
withdraws the current directory and waits for in-progress refreshes and
signing-key writes, including those of replaced tenants. Dropping the owner
signals all tasks and withdraws a dynamic directory.
A fixed tenant's host controls request admission. The independent controller retains host
recovery and process-management responsibilities.

## Dynamic tenants and hot updates

`nazoauth::runtime` owns the directory index, authoritative reconciliation and
publication rules for every host. Supply `TenantDirectoryStore`,
`TenantDirectoryCachePort` and a `TenantRuntimeBuildPort`. The factory binds the
selected tenant's existing persistence/state ports, settings, key manager and
outbound clients, builds it with `NazoAuthBuilder`, then returns
`TenantRuntime::new(binding, application, lifecycle)`. Construction checks the
full tenant context and issuer against the directory binding. A directory entry
owns one canonical hostname: both the public issuer and mTLS endpoint base use
that hostname, with different listener ports allowed. Fixed mounts can use a
separate mTLS hostname. `TenantTasks` is the shared Tokio implementation of that
lifecycle.

```rust
let registry = nazoauth::runtime::TenantRuntimeRegistry::empty();
let initial = directory.load_active().await?;
let refresher = std::sync::Arc::new(nazoauth::runtime::TenantRuntimeRefresher::new(
    registry.clone(), directory, directory_cache, tenant_factory,
));
let runtime = nazo_runtime_tokio::Runtime::dynamic(
    refresher, initial, process_workers,
).await?;

let app = actix_web::App::new()
    .route("/api/health", actix_web::web::get().to(|| async { "healthy" }))
    .wrap(nazo_http_actix::DynamicMount::new(registry, &["/api"])?);
// The host listener finishes after it stops accepting and drains requests.
runtime.run(serve(listener, app)).await?;
```

Tower hosts use `mount_dynamic(existing_service, registry, occupied_paths)` or
`mount_make_service_dynamic(existing_factory, registry, occupied_paths, facts)`.
Both select the tenant before route/header filtering and body decoding. The
native executable uses `DynamicMount` and `Runtime::dynamic`; it has no separate
tenant selection, synchronization or task scheduler.

Declare occupied host namespaces before serving. They bypass tenant selection,
and every later tenant publication must respect those reservations. Adapters
sharing one registry share the union of its reservations. A known tenant's paths
outside its mount, including its UI, continue to the host. Missing or unknown
HTTP authority is rejected on the remaining paths. HTTP/1 absolute-form uses its
URI authority; origin-form uses the unique Host field. HTTP/2 requires URI
authority, and an optional Host must identify the same normalized authority.
HTTP/3 permits a unique nonempty Host when URI authority is absent; if both are
present, their values must agree exactly. Invalid or duplicate Host fields are
rejected before selection or body reading. Authenticated direct-TLS server name
must match the selected canonical host. Forwarded headers never select a tenant.

Each request selects one immutable snapshot. Ordinary canonical host lookups
borrow the authority bytes; noncanonical DNS/IP aliases use the shared
canonicalization. No request reads the directory database or cache. An existing
request retains its graph across a hot update. A confirmed removed or changed
routing identity is withdrawn before fallible replacement construction; a
runtime-only update keeps the preceding eligible graph if construction fails.
The cache supplies invalidation hints, and only the authoritative directory
can publish a routing change. Module desired-state changes use the same
reconciler and drain rules in fixed and dynamic deployments.

The fixed `mount` and `mount_make_service` types remain separate from dynamic
mounts: they perform no tenant selection, registry lookup or directory task.
To expose deployment controls, compile `deployment-control` and supply
`DeploymentCapabilities` to the same builder. Use `registry.availability()` for
the dynamically published tenant membership; only the configured control tenant
admits deployment-level operations.

## Mount in an existing application

Configure the public issuer with its intended path. The builder derives its
mount from that issuer; an issuer without a path mounts at `/`. An explicit
`mount_path` must agree with the issuer. The mTLS base URL must use the same
path. These values are validated before service assembly and never inferred
from request headers.

```rust
let configuration = nazoauth::config::Configuration::new(
    tenant,
    "https://example.com/testauth",
    client_secret_pepper,
)?;
let auth = std::sync::Arc::new(
    nazoauth::NazoAuthBuilder::new(configuration, capabilities, instance_id)
        .build()
        .await?,
);

let app = actix_web::App::new()
    .route("/api/health", actix_web::web::get().to(|| async { "healthy" }))
    .configure(nazo_http_actix::mount(auth, &["/api"])?);
```

The single `mount` call registers the prefix scope and its required discovery
exceptions. Every ordinary endpoint comes from the existing manifest, including
future additions and optional modules. The lower-level `configure` entry point
remains available for an already-bound tenant. Both forms forward unknown methods
and paths inside the authentication scope to the same facade policy.
Register existing Actix routes before mounting, as above, so matching host
requests reach their handlers before the authentication scope is considered.

### Tower service factories, including Axum

`nazo-http-tower` accepts the standard Tower service and service-factory
contracts. It has no Axum dependency or framework-specific feature. For an
existing Axum application, prepare its normal make-service and mount once:

```rust
use std::net::SocketAddr;
use axum::{Router, routing::get, serve::IncomingStream};
use nazoauth::ConnectionFacts;
use tokio::net::TcpListener;

let app = Router::new()
    .route("/api/health", get(|| async { "healthy" }))
    .route("/users/me", get(current_user))
    .fallback(application_not_found);

let app = nazo_http_tower::mount_make_service(
    app.into_make_service_with_connect_info::<SocketAddr>(),
    auth,
    &["/api", "/users"],
    |connection: &IncomingStream<'_, TcpListener>| ConnectionFacts {
        peer_addr: Some(*connection.remote_addr()),
        ..ConnectionFacts::default()
    },
)?;

axum::serve(listener, app).await?;
```

The returned factory wraps each request service produced by the original
factory. Axum's own `into_make_service_with_connect_info` prepares its routes
at startup and continues to supply `ConnectInfo` to its business handlers.
The mount selects NazoAuth before the original router runs. It preserves the
raw URI, existing handlers, method rejection and fallback; discovery exceptions
are part of the same call. Complete the router's routes and state first.
Middleware on that router continues to cover its routes. Request middleware
intended for both surfaces belongs outside the mounted request services.

The final closure projects the host's real connection target into the public
`ConnectionFacts` once per connection. The shared adapter does not inspect
framework-specific extensions. Resources requiring those facts receive them
only when the request has no `ConnectionFacts` already. Facts supplied by the
host's TLS or authenticated ingress boundary remain intact, including
certificate and server-name facts. Forwarding headers never establish
authenticated facts. Other Tower factories supply their own connection target
through the same API. See the
[external Axum application](../../examples/axum-embedding) for a complete
consumer of this API.

### Other Tower and Hyper hosts

`nazo_http_tower::mount(existing_service, auth, occupied_paths)` uses the existing
Tower `Service` contract with standard HTTP requests and `http_body::Body`
chunks. It accepts response body types implementing `From<Bytes>`, including
Axum's `Body` and Hyper's `Full<Bytes>`. Compatible hosts share this adapter's
mount selection and bounded content decoding. The
[external Hyper example](../../examples/hyper-embedding) bridges the mounted
Tower service to Hyper with `hyper_util::service::TowerToHyperService`.

Both the factory and request service delegate `poll_ready` to the original
service and call that same instance. A request must pass the host's readiness
gate before either branch runs; place limits intended to cover authentication
work around the mounted request service. The host branch retains its original
future and response. The authentication branch shares the prepared graph and
moves standard request and response heads. Only authentication requests box
their future, keeping that asynchronous state out of the host branch's fixed
future size. `mount_make_service` creates one context per connection; `mount`
shares one context across clones of the supplied request service. Each context
uses one `Arc`, including when Hyper's bridge clones the service per request.
Authentication futures retain that same context; requests do not clone the
deployment-wide `Arc<NazoAuth>`. Compressed input creates its decoder and bounded
buffers on the first body poll, so rejection before body consumption does not
allocate them.

Hosts outside the Tower ecosystem implement the public transport contract below
at their own registration boundary. Protocol handlers and route inventories
remain shared. Native handler futures are `Send` when the input body stream is
`Send`; local streams remain supported, and WASM endpoint dispatch retains local
futures. No adapter creates a listener, runtime, storage connection or service
graph per request.

### Public identifiers and discovery

For `https://example.com/testauth`, the locations are:

| Surface | Public path |
| --- | --- |
| Ordinary endpoints | `/testauth/authorize`, `/testauth/token`, `/testauth/auth/login`, `/testauth/admin/clients`, etc. |
| OIDC discovery | `/testauth/.well-known/openid-configuration` |
| OAuth AS metadata (RFC 8414) | `/.well-known/oauth-authorization-server/testauth` |
| Credential issuer metadata (OpenID4VCI) | `/.well-known/openid-credential-issuer/testauth`, when enabled and registered |
| Protected resource metadata (RFC 9728) | `/.well-known/oauth-protected-resource/testauth/fapi/resource` for resource identifier `https://example.com/testauth/fapi/resource` |

`auth.mount().discovery_paths()` exposes the exact paths for host registration.
`auth.mount().route_path(route)` projects a canonical route for an integration
that needs its external pattern. Runtime registration, deployment profile and
tenant capability admission still belong to NazoAuth.

The mTLS base may use a different configured origin, but it must use the same
mount path. The protected resource identifier must use the issuer origin;
this single-resource mount does not implement query-based resource selection.
Its metadata path preserves the resource's exact path spelling, including
percent escapes and a trailing slash. Equivalent decoded spellings are not
additional discovery locations.
Arbitrary protected-resource suffix aliases are not served. These locations
follow [OIDC Discovery §4](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfig),
[RFC 8414 §3](https://www.rfc-editor.org/rfc/rfc8414.html#section-3),
[OpenID4VCI §12.2.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html#section-12.2.2)
and [RFC 9728 §3](https://www.rfc-editor.org/rfc/rfc9728.html#section-3).

Enabled upstream provider callbacks must use
`{issuer}/auth/federation/{provider_id}/callback`; a configured fixed query is
retained in the complete callback URL. Update the provider's own
client registration to that URL; mounting cannot change an upstream service.
Published authorization, token, session, SCIM and credential URLs use the same
configured issuer. Internal avatar storage references stay unchanged; HTTP
views project their mount path, and OIDC picture claims use an absolute URL.

### Paths, collisions and host-owned UI

Mount paths contain literal unescaped URL segments. Nested paths are supported;
one trailing slash is removed. Empty segments, `.`/`..`, escaped separators,
query strings and fragments are rejected in the configured prefix. Request
prefixes match exactly at a segment boundary: `/testauth2`, `/%74estauth` and
`/testauth%2Ftoken` cannot select `/testauth`. The ordinary endpoint portion
retains its existing escape handling; `/testauth/%74oken` reaches `/token`,
while the original URI and repeated query values remain available to proof
verification. Request dot segments and trailing slashes are not redirected or
normalized into a different endpoint.

`mount` checks the host's declared occupied namespaces before installing any
routes. Declare literal external namespace prefixes such as `/api` or `/users`,
which cover their descendants; discovery reservations retain their raw escapes.
Namespaces are paths and cannot contain a query or fragment.
An opaque framework router cannot expose registrations
it has already accepted, so the host must declare all of its namespaces. A
conflict with the authentication prefix or a required discovery path is an
error, including aliases that overlap after the existing routing escape
normalization. Declare UI reservations using the canonical `{mount}/ui`
namespace; request aliases follow the host router's semantics. Discovery paths
must also avoid the mount's own ordinary endpoints. These checks run at startup.
At `/`, declared host namespaces and the host-owned `/ui` subtree retain their
original routing and fallback; all remaining paths belong to
NazoAuth, including unknown paths. At a non-root prefix, requests outside that
prefix and its exact discovery paths retain the host's original fallback.
When composing multiple mounts, include the other mount's `path()` and
`discovery_paths()` in those reservations; checking only its prefix cannot
detect a shared protected-resource discovery URL.

The literal `/ui` subtree under a mount belongs to the host. For example,
register assets and the frontend router at `/testauth/ui/`; the Actix mount
leaves those routes reachable even when registered after the authentication
scope. Configure the supplied frontend's asset/navigation base for that path
and its API base for the effective issuer. `frontend_base_url` defaults to
`{issuer}/ui/` and may instead select a separately hosted frontend. NazoAuth
does not read, bundle or rewrite frontend assets. Apply the adapter's security
headers to host-owned UI responses.

### Cookies on a shared origin

Cookie paths remain `/`, including deletion. `__Host-` names retain `Secure`
and have no `Domain` attribute. Choose distinct names for all four
`Configuration.session` fields for each instance sharing an origin:

| Field | Example for the `/testauth` instance |
| --- | --- |
| `session_cookie_name` | `__Host-testauth-session` |
| `csrf_cookie_name` | `__Host-testauth-csrf` |
| `remembered_mfa_cookie_name` | `__Host-testauth-mfa` |
| `federation_binding_cookie_name` | `__Host-testauth-federation` |

Names must also avoid cookies owned by the surrounding application. A mount
does not silently change cookie names or narrow `__Host-` cookies to its prefix.
The native host exposes the auxiliary names through
`REMEMBERED_MFA_COOKIE_NAME` and `FEDERATION_BINDING_COOKIE_NAME`.

## Adapt a Web framework

The adapter contract is `http::Request` / `http::Response`, `bytes::Bytes`,
`integration::ConnectionFacts`, and the canonical route manifest. There is no
framework or runtime trait to implement.

Use the supplied Actix, Tower or Worker adapter when it matches the host.
The following steps describe implementing another transport adapter; applications
using a supplied adapter do not repeat this work.

The manifest exposes transport metadata. CORS, route guards and method rejection
rules remain internal to the facade.

1. Bind a default request forwarding handler so the facade receives known and
   unknown paths. Keep framework-owned UI resources separate. Use
   `application.route_for_path(request.uri().path())` to obtain transport
   metadata through the prepared mount. This lookup does not apply method,
   registration or capability policy. `integration::routes()` exposes the whole
   inventory for mechanical coverage checks.
2. Preserve the original method and URI. `Route::request_headers()` declares
   which request headers the resource consumes: `None` requires every header;
   a list permits forwarding only those names, retaining all their repeated
   values. Forward all headers for unknown paths. Do not rebuild a URL from
   forwarded headers, decode the raw target, collapse duplicate values, parse
   form fields, or deserialize JSON in framework glue.
3. Use the matched resource's `Route::needs_connection_facts()` declaration to
   decide whether to put `ConnectionFacts` in the standard request extensions;
   retain facts for unknown paths. `peer_addr` is the actual socket peer. Supply
   the actual TLS server name and client certificate facts captured from the
   connection. Trusted-proxy interpretation and token binding remain inside
   NazoAuth. The declaration applies to the whole resource, including unsupported
   methods, because admission checks may precede method resolution.
   A host with an authenticated ingress source can supply
   `authenticated_client_ip` when the platform does not expose a socket peer.
   Source-IP budgets and auditing use that fact before considering proxy headers.
   Socket-peer and certificate trust use their separate authenticated facts.
   Ordinary client-supplied forwarding headers cannot populate this field.
4. Forward the body with `NazoAuth::handle_stream`. Its input is an ordinary
   `Request<S>` where `S: Stream<Item = Result<Bytes, E>>` and
   `E: Error + Send + Sync + 'static`. The stream may be local and need not be
   `Send`. Route registration, body-header validation and the endpoint's
   pre-body admission checks run before the stream is polled.
5. Move the returned status, repeated headers and `Bytes` into the framework
   response. Preserve redirect locations, challenge headers, cookies, DPoP
   nonces, cache headers and retained replay bytes verbatim.

`NazoAuth::handle(Request<Bytes>)` is the convenience entry point when an embedding
already has the complete body. Request bodies must retain their original bytes;
serializing a parsed JSON or form value changes signed and replay-sensitive input.

### Content decoding and body limits

An adapter with framework-provided content decoding consumes the manifest's
`Route::body(method)` metadata. `BodyMode::decode_content()` distinguishes the
existing decoded JSON/form/byte extractors from raw CIBA/logout and multipart
streams. Use `BodyMode::limit()` to bound the decoder itself before it allocates
an oversized output chunk. Report decoder overflow as
`std::io::ErrorKind::FileTooLarge`; other stream errors remain ordinary errors.
The facade owns the endpoint-specific error response and final byte budget.

Multipart avatar uploads remain incremental. Unrelated fields are skipped, and
the avatar service enforces the uploaded file's bound. The adapter must not
collect the entire multipart body or invent a total upload limit.

The official Actix adapter uses HTTP 0.2 metadata while the facade uses HTTP 1.x.
The adapter converts the head once, preserving original URI spelling, repeated
header values, opaque bytes and sensitivity flags. URI/header metadata may be
copied across these versions; this is not a fully zero-allocation boundary.
Body chunks, completed response bodies and stored replay bytes retain their
`Bytes` storage. No protocol re-parsing or per-value ownership wrapper is added.

The four public discovery/authorization-server/protected-resource/JWKS metadata
endpoints consume only `Origin`, `Access-Control-Request-Method` and
`Access-Control-Request-Headers` for CORS, and do not consume connection facts.
Their four manifest resources let adapters omit unused request-header storage and
the connection-facts extension. Dynamic adapters select through the shared
registry using the original authority and TLS server name before forwarding. All other resources
retain every header and connection facts, including the credential nonce
resource's IP budget for unsupported methods. The two transport requirements are
independent declarations for the whole resource and are computed from the
manifest at compile time. The standalone `nazo_http_actix::forward_request`
conversion always preserves every header and complete facts; the registered
forwarding handler consumes the resource declarations.

Uncompressed `Bytes` chunks and completed response bodies retain their storage.
The collector reuses a single chunk and combines chunks only when the endpoint
needs a contiguous body. Content decoding, serialization and combining multiple
chunks perform the work required by their inputs.

### Routing and host response policy

The manifest is the sole endpoint inventory. NazoAuth uses a radix tree to find a
resource, checks process registration separately from tenant capability, applies
CORS, and resolves the method. Path normalization is distinct from the original
URI: ordinary escapes are decoded for matching, while escaped slash, percent and
plus remain protected until parameter extraction. Framework glue does not apply
OAuth or administrative policy to captures.

`Configuration.protocol.deployment_profile` defaults to `DeploymentProfile::Full`.
An embedding can select `PasskeyOnly` or `MachineToMachine`; the shared core owns
their module and grant limits, and the facade owns their endpoint admission.
The same profile constrains token dispatch, dynamic registration and discovery.
Host adapters pass requests through the canonical manifest and select the
profile during composition.

The facade applies its security headers to every response it produces. Hosts
also need the same policy on listener rejections and static UI responses.
`integration::security_headers(path)` supplies immutable default headers for
that purpose; add only headers not already supplied by the response.

An Actix host selects deployment control through its own `nazoauth` dependency.
For a build without control routes, disable the facade's default features and
leave `deployment-control` disabled throughout the dependency graph.
Install `web::Data::from(application)` and
`.configure(nazo_http_actix::configure)`. The adapter installs one default
forwarding service and looks up transport metadata with `route_for_path`.
Framework-owned resources, including the native host's static UI, retain their
own handlers. The facade performs its own authoritative lookup for captures,
guards, CORS and method resolution.

The native request observer keeps an Actix route pattern for host-owned resources
and otherwise uses the manifest's canonical `Route::path`; unknown paths and
framework errors are labeled `unmatched`. Catch-all API labels therefore use
`{*tail}`, replacing the adapter's former Actix `{tail:.*}` spelling. The adapter,
facade and observer each use the canonical radix tree; no lookup result or
parameter captures are passed through request extensions.

Apply `nazo_http_actix::security_headers` to host-owned routes; facade responses
already contain the policy. The native host applies it to its static UI and adds
the same defaults when rejecting tenant selection. Dynamic adapters bind one
immutable tenant snapshot before forwarding; they never build a graph per request.

## Run the adapter conformance kit

Declare `nazoauth` once in the embedding workspace's dependencies, then enable
`conformance` on the adapter's development dependency.

```toml
[dev-dependencies]
nazoauth = { workspace = true, features = ["conformance"] }
```

`nazoauth::integration::conformance` supplies the reusable checks below. Its
inputs and outputs are standard HTTP types, so the adapter test needs only its
framework's ordinary test client and conversion functions.

| Check | How to run it |
| --- | --- |
| Complete registration | `registration_requests()` pairs each request with its expected manifest route. Verify `route_for_path` returns that route, including captured and catch-all paths, and send every case through the production forwarder. Use the public facade comparison to verify the resulting protocol behavior. |
| Request fidelity | Pass `transport_requests()` through the real request conversion and call `assert_request`; it checks method, raw target, repeated headers, body bytes and connection facts. |
| Response fidelity | Pass each `response_cases()` response through the real framework response conversion and call `assert_response`. The corpus invokes production presenters for redirects, OAuth challenges, cache policy, DPoP nonces, cookies and retained credential JSON/JWT bytes. |
| Public facade equivalence | Build a fresh tenant fixture, then call `assert_adapter(&application, send).await`, where `send` uses the framework's production registration and returns a standard HTTP response. |
| Connection provenance | Use a real listener connection callback to supply TLS facts and verify the converted facts with `assert_request`; supply conflicting forwarded headers to ensure the bridge does not replace connection facts. |
| Stateful replay | Use the host's real credential/token fixture to obtain a retained response and send its replay through the adapter. Use `assert_response` to compare the original bytes, status and headers. |

Run the facade comparison with optional protocols both enabled and disabled and
with process registration independent from tenant enablement. The built-in
request corpus uses invalid methods and unauthenticated/malformed requests to
avoid generating random challenges or performing mutations. The response
comparison ignores only wire-generated `Date`, `Content-Length` and
`Transfer-Encoding`; it does not normalize nonces, reorder duplicate values,
deserialize response JSON, or ignore body differences.

The shared facade corpus projects its cases through the built tenant's mount,
including discovery exceptions. The
[Actix transport tests](../../crates/http-actix/tests/unit/transport.rs) and
[Tower transport tests](../../crates/http-tower/tests/unit/transport.rs) exercise
the conversions. The
[native facade comparison](../../crates/server/tests/unit/facade_conformance.rs)
runs the [prefixed Actix fixture](../../crates/server/tests/unit/facade_mount.rs)
and the independent [Hyper](../../examples/hyper-embedding) and
[Axum](../../examples/axum-embedding) consumers against real host capabilities.
The [credential replay fixture](../../crates/server/tests/unit/facade_credentials.rs)
seeds subject data through the configured persistence capability, creates offers
and tokens through the public facade, and verifies original JSON and encrypted
JWT response bytes on repeated calls through both transports.
The `test-support` feature exposes internal services only for focused regression
tests in the `nazo-server` and `nazo-runtime-tokio` dev-dependencies. Architecture
checks reject it in production dependencies and other adapters; new adapters use
`conformance` and the public embedding API.
