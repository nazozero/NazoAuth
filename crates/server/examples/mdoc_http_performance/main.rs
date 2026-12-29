//! Standalone native measurements and fresh shared synthetic fixture creation.
//! Preparation does not depend on the server's unrelated unit-test tree.
// Shared native files contain APIs outside this deliberately narrow workload.
#![allow(dead_code, unused_imports)]
#![forbid(unsafe_code)]

use nazo_server as _;

#[path = "../../src"]
mod native {
    pub(crate) mod adapters;
    #[path = "bootstrap/startup/services/capabilities.rs"]
    pub(crate) mod capabilities;
    pub(crate) mod config;
    pub(crate) mod settings;

    #[path = "bootstrap"]
    pub(crate) mod services {
        pub(crate) mod authentication_services;
        pub(crate) mod registration_services;
    }
}
use native::services::{authentication_services, registration_services};
pub(crate) use native::{adapters, config, settings};

mod bootstrap {
    pub(crate) use crate::authentication_services::LoginPasswordVerifier;
    pub(crate) use crate::registration_services::RegistrationSecretHasher;

    pub(crate) mod test_support {
        pub(crate) use crate::native::capabilities::application_capabilities;
    }
}

mod api;
mod native_crypto;
mod test_support;

#[path = "../../tests/unit/mdoc_http_performance.rs"]
mod measurement;

fn main() {
    actix_web::rt::System::new().block_on(async {
        match std::env::var("NAZO_MDOC_ACTION")
            .as_deref()
            .unwrap_or("http")
        {
            "prepare-fixture" => api::prepare_fixture().await,
            "http" => measurement::run().await,
            "native-api" => api::measure().await,
            "interop-export" => api::export().await,
            "interop-verify" => api::verify_export().await,
            other => panic!("unknown NAZO_MDOC_ACTION: {other}"),
        }
    });
}
