//! One-call mounting for hosts using Tower services and standard HTTP bodies.
//!
//! [`mount`] wraps a complete request service. [`mount_make_service`] wraps the
//! host's native connection factory, retaining its startup preparation and
//! projecting trusted connection facts once per connection. Both select the
//! prepared namespace before host routing and preserve the original URI.
//! [`mount_dynamic`] and [`mount_make_service_dynamic`] use the same transport
//! boundary with the shared live tenant directory. Fixed mounts do no selection.

#![forbid(unsafe_code)]

use std::{
    error::Error,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures_util::future::{BoxFuture, Either};
use http::{Request, Response};
use http_body::Body;
use nazoauth::{ConnectionFacts, NazoAuth, integration::BodyMode};
use tower_service::Service;

mod dynamic;
mod make_service;
mod transport;

pub use dynamic::{DynamicMounted, mount_dynamic};
pub use make_service::{
    DynamicMakeServiceFuture, DynamicMountedMakeService, MakeServiceFuture, MountedMakeService,
    mount_make_service, mount_make_service_dynamic,
};

/// Existing host service with a fixed application or live tenant directory.
#[derive(Clone)]
pub struct Mounted<S, A = Arc<NazoAuth>> {
    existing: S,
    context: Arc<MountContext<A>>,
}

#[derive(Clone)]
struct Registration<A> {
    target: A,
    occupied_paths: Arc<[String]>,
}

struct MountContext<A> {
    registration: Registration<A>,
    connection_facts: Option<ConnectionFacts>,
}

impl<A> Registration<A> {
    fn new(target: A, occupied_paths: &[&str]) -> Self {
        Self {
            target,
            occupied_paths: occupied_paths
                .iter()
                .map(|path| path.trim_end_matches('/').to_owned())
                .collect(),
        }
    }

    fn occupies(&self, path: &str) -> bool {
        self.occupied_paths.iter().any(|prefix| {
            path.strip_prefix(prefix)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
        })
    }

    fn mount<S>(self, existing: S) -> Mounted<S, A> {
        Mounted {
            existing,
            context: Arc::new(MountContext {
                registration: self,
                connection_facts: None,
            }),
        }
    }
}

impl Registration<Arc<NazoAuth>> {
    fn fixed(application: Arc<NazoAuth>, occupied_paths: &[&str]) -> anyhow::Result<Self> {
        application.mount().check_conflicts(occupied_paths)?;
        let paths = if application.mount().path() == "/" {
            occupied_paths
        } else {
            &[]
        };
        Ok(Self::new(application, paths))
    }
}

/// Mount every configured endpoint, including discovery outside the prefix.
///
/// Declare the existing host's literal path namespaces in `occupied_paths` so
/// conflicts fail before serving traffic. At `/`, these namespaces retain their
/// existing handlers and fallback; NazoAuth owns the remaining non-UI surface.
/// At a non-root prefix, all unowned paths reach the existing service unchanged.
///
/// The host supplies trusted connection facts through request extensions, owns
/// TLS/listeners and I/O capabilities, and keeps its shared runtime owner alive.
/// Complete host preparation, routing and middleware before mounting. Middleware
/// that must apply to both services belongs outside the returned service.
pub fn mount<S>(
    existing: S,
    application: Arc<NazoAuth>,
    occupied_paths: &[&str],
) -> anyhow::Result<Mounted<S>> {
    Ok(Registration::fixed(application, occupied_paths)?.mount(existing))
}

impl<S, B, R> Service<Request<B>> for Mounted<S>
where
    S: Service<Request<B>, Response = Response<R>>,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn Error + Send + Sync>>,
    R: From<Bytes>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Either<S::Future, BoxFuture<'static, Result<Self::Response, Self::Error>>>;

    // Both branches pass the host's readiness gate. For host requests, call the
    // same instance whose readiness was checked, preserving reserved capacity.
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.existing.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<B>) -> Self::Future {
        let registration = &self.context.registration;
        let path = request.uri().path();
        if registration.occupies(path) || !registration.target.mount().owns_path(path) {
            return Either::Left(self.existing.call(request));
        }
        let admission = if request.version() >= http::Version::HTTP_2 {
            nazoauth::integration::request_authority(&request)
                .map(|_| ())
                .ok_or(http::StatusCode::BAD_REQUEST)
        } else {
            transport::validate_host(&request)
        };
        if let Err(status) = admission {
            let response = transport::rejection(status, path);
            return Either::Right(Box::pin(async move { Ok(response.map(R::from)) }));
        }
        let body_mode = prepare(
            &registration.target,
            &mut request,
            self.context.connection_facts.as_ref(),
        );
        let context = self.context.clone();
        // Keep the larger authentication future off every host request's frame.
        // Retain the mount context without touching the shared application's
        // reference count on the request path.
        Either::Right(Box::pin(async move {
            Ok(context
                .registration
                .target
                .handle_stream(transport::forward_request(request, body_mode))
                .await
                .map(R::from))
        }))
    }
}

fn prepare<B>(
    application: &NazoAuth,
    request: &mut Request<B>,
    facts: Option<&ConnectionFacts>,
) -> BodyMode {
    let route = application.route_for_path(request.uri().path());
    if route.is_some_and(nazoauth::integration::Route::needs_connection_facts) {
        connection_facts(request, facts);
    }
    route.map_or(BodyMode::None, |route| route.body(request.method()))
}

fn connection_facts<B>(request: &mut Request<B>, facts: Option<&ConnectionFacts>) {
    if let Some(facts) = facts
        && request.extensions().get::<ConnectionFacts>().is_none()
    {
        request.extensions_mut().insert(facts.clone());
    }
}

#[cfg(test)]
#[path = "../tests/unit/connection_facts.rs"]
mod tests;
