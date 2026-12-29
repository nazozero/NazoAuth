//! Live tenant selection over the same standard HTTP transport contract.

use std::{
    error::Error,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures_util::future::{BoxFuture, Either};
use http::{Request, Response, StatusCode};
use http_body::Body;
use nazoauth::{ConnectionFacts, integration::request_authority, runtime::TenantRuntimeRegistry};
use tower_service::Service;

use crate::{Mounted, Registration};

/// A host service mounted against an atomically replaceable tenant directory.
pub type DynamicMounted<S> = Mounted<S, TenantRuntimeRegistry>;

impl Registration<TenantRuntimeRegistry> {
    pub(super) fn dynamic(
        registry: TenantRuntimeRegistry,
        occupied_paths: &[&str],
    ) -> anyhow::Result<Self> {
        registry.require_mount_paths(occupied_paths)?;
        Ok(Self::new(registry, occupied_paths))
    }
}

/// Mount a live directory. Reserved host namespaces bypass tenant selection;
/// other requests select by actual authority and authenticated TLS server name.
/// Unowned paths of a known tenant continue to the host with its `Arc<NazoAuth>`
/// in request extensions, retaining the selected generation for UI and other
/// host handlers. Invalid HTTP/1 Host fields return 400; unknown tenants fail
/// closed. Future snapshots honor the same reservations.
pub fn mount_dynamic<S>(
    existing: S,
    registry: TenantRuntimeRegistry,
    occupied_paths: &[&str],
) -> anyhow::Result<DynamicMounted<S>> {
    Ok(Registration::dynamic(registry, occupied_paths)?.mount(existing))
}

impl<S, B, R> Service<Request<B>> for DynamicMounted<S>
where
    S: Service<Request<B>, Response = Response<R>>,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn Error + Send + Sync>>,
    R: From<Bytes>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Either<S::Future, BoxFuture<'static, Result<Self::Response, Self::Error>>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.existing.poll_ready(context)
    }

    fn call(&mut self, mut request: Request<B>) -> Self::Future {
        let registration = &self.context.registration;
        let path = request.uri().path();
        if registration.occupies(path) {
            return Either::Left(self.existing.call(request));
        }
        let server_name = request
            .extensions()
            .get::<ConnectionFacts>()
            .or(self.context.connection_facts.as_ref())
            .and_then(|facts| facts.server_name.as_deref());
        let selected = super::transport::validate_host(&request)
            .and_then(|()| {
                request_authority(&request).ok_or(if request.version() >= http::Version::HTTP_2 {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::NOT_FOUND
                })
            })
            .and_then(|authority| registration.target.resolve(authority, server_name));
        let runtime = match selected {
            Ok(runtime) => runtime,
            Err(status) => {
                let response = super::transport::rejection(status, path);
                return Either::Right(Box::pin(async move { Ok(response.map(R::from)) }));
            }
        };
        if !runtime.application().mount().owns_path(path) {
            request
                .extensions_mut()
                .insert(runtime.application().clone());
            return Either::Left(self.existing.call(request));
        }
        let body_mode = super::prepare(
            runtime.application(),
            &mut request,
            self.context.connection_facts.as_ref(),
        );
        // Retaining the selected generation keeps this request coherent across a
        // directory swap without touching the application's own Arc counter.
        Either::Right(Box::pin(async move {
            Ok(runtime
                .application()
                .handle_stream(super::transport::forward_request(request, body_mode))
                .await
                .map(R::from))
        }))
    }
}

#[cfg(test)]
#[path = "../tests/unit/dynamic.rs"]
mod tests;
