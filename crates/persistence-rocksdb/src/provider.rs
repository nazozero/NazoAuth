//! Native durable capabilities; the host binds transient state separately.
use crate::RocksDb;
use std::sync::Arc;

impl nazo_oauth_server::ports::persistence::ServerPersistenceProvider for RocksDb {
    fn security_audit_ledger(&self) -> Arc<dyn nazo_persistence::SecurityAuditLedger> {
        Arc::new(self.clone())
    }

    fn database_health(&self) -> Arc<dyn nazo_persistence::DatabaseHealthPort> {
        Arc::new(self.clone())
    }

    fn security_state_maintenance(
        &self,
    ) -> Arc<dyn nazo_persistence::SecurityStateMaintenancePort> {
        Arc::new(self.clone())
    }

    fn runtime_modules(
        &self,
        tenant_id: uuid::Uuid,
    ) -> Arc<dyn nazo_persistence::RuntimeModuleStore> {
        Arc::new(self.for_tenant(tenant_id))
    }

    fn signing_key_repository(
        &self,
        tenant_id: uuid::Uuid,
    ) -> Arc<dyn nazo_key_management::SigningKeyRepository> {
        Arc::new(self.for_tenant(tenant_id))
    }

    fn authorization_repository(
        &self,
        tenant_id: uuid::Uuid,
    ) -> Arc<dyn nazo_auth::AuthorizationRepositoryPort> {
        Arc::new(self.for_tenant(tenant_id))
    }

    fn device_grant_repository(
        &self,
        tenant_id: uuid::Uuid,
    ) -> Arc<dyn nazo_auth::DeviceGrantRepositoryPort> {
        Arc::new(self.for_tenant(tenant_id))
    }

    fn token_repository(&self) -> Arc<dyn nazo_auth::TokenRepositoryPort> {
        Arc::new(self.clone())
    }

    fn access_token_revocations(
        &self,
    ) -> Arc<dyn nazo_resource_server::AccessTokenRevocationLookup> {
        Arc::new(self.clone())
    }

    fn admin_clients(&self) -> Arc<dyn nazo_auth::AdminClientRepositoryPort> {
        Arc::new(self.clone())
    }

    fn dynamic_registration_clients(&self) -> Arc<dyn nazo_auth::DynamicRegistrationClientStore> {
        Arc::new(self.clone())
    }

    fn logout_clients(&self) -> Arc<dyn nazo_auth::LogoutClientRepositoryPort> {
        Arc::new(self.clone())
    }

    fn authorized_applications(
        &self,
    ) -> Arc<dyn nazo_identity::ports::AuthorizedApplicationRepositoryPort> {
        Arc::new(self.clone())
    }

    fn grant_summaries(&self) -> Arc<dyn nazo_identity::ports::GrantSummaryRepositoryPort> {
        Arc::new(self.clone())
    }

    fn admin_grants(&self) -> Arc<dyn nazo_auth::AdminGrantRepositoryPort> {
        Arc::new(self.clone())
    }

    fn session_accounts(&self) -> Arc<dyn nazo_identity::ports::SessionAccountPort> {
        Arc::new(self.clone())
    }

    fn login_accounts(&self) -> Arc<dyn nazo_identity::ports::LoginAccountRepositoryPort> {
        Arc::new(self.clone())
    }

    fn registration_accounts(
        &self,
    ) -> Arc<dyn nazo_identity::ports::RegistrationAccountRepositoryPort> {
        Arc::new(self.clone())
    }

    fn admin_users(&self) -> Arc<dyn nazo_identity::ports::AdminUserRepositoryPort> {
        Arc::new(self.clone())
    }

    fn profiles(&self) -> Arc<dyn nazo_identity::ports::ProfileRepositoryPort> {
        Arc::new(self.clone())
    }

    fn avatars(&self) -> Arc<dyn nazo_identity::ports::AvatarRepositoryPort> {
        Arc::new(self.clone())
    }

    fn passkey_accounts(&self) -> Arc<dyn nazo_identity::ports::PasskeyAccountRepositoryPort> {
        Arc::new(self.clone())
    }

    fn passkeys(&self) -> Arc<dyn nazo_identity::ports::PasskeyRepositoryPort> {
        Arc::new(self.clone())
    }

    fn ciba_accounts(&self) -> Arc<dyn nazo_persistence::CibaAccountStore> {
        Arc::new(self.clone())
    }

    fn openid4vc_subjects(&self) -> Arc<dyn nazo_persistence::Openid4vcSubjectStore> {
        Arc::new(self.clone())
    }

    fn mfa_repository(&self) -> Arc<dyn nazo_identity::ports::MfaRepositoryPort> {
        Arc::new(self.clone())
    }

    fn remembered_mfa_devices(&self) -> Arc<dyn nazo_identity::ports::RememberedMfaDevicePort> {
        Arc::new(self.clone())
    }

    fn federation_links(&self) -> Arc<dyn nazo_identity::ports::FederationLinkRepositoryPort> {
        Arc::new(self.clone())
    }

    fn federation_logins(&self) -> Arc<dyn nazo_identity::ports::FederationLoginRepositoryPort> {
        Arc::new(self.clone())
    }

    fn access_requests(&self) -> Arc<dyn nazo_identity::ports::AccessRequestRepositoryPort> {
        Arc::new(self.clone())
    }

    fn admin_access_requests(&self) -> Arc<dyn nazo_persistence::AdminAccessRequestStore> {
        Arc::new(self.clone())
    }

    fn scim_repository(
        &self,
        event_retention_seconds: u64,
    ) -> Arc<dyn nazo_identity::ports::ScimRepositoryPort> {
        Arc::new(crate::scim::ScimRepository {
            store: self.clone(),
            retention_seconds: event_retention_seconds,
        })
    }

    fn scim_credentials(&self) -> Arc<dyn nazo_identity::ports::ScimCredentialPort> {
        Arc::new(self.clone())
    }

    fn scim_event_store(&self) -> Arc<dyn nazo_scim_events::EventStorePort> {
        Arc::new(self.clone())
    }

    fn logout_outbox(&self) -> Arc<dyn nazo_auth::BackchannelLogoutOutboxPort> {
        Arc::new(self.clone())
    }

    fn logout_delivery_store(&self) -> Arc<dyn nazo_persistence::BackchannelLogoutDeliveryStore> {
        Arc::new(self.clone())
    }

    fn mtls_trust_anchors(&self) -> Arc<dyn nazo_identity::ports::MtlsTrustAnchorStore> {
        Arc::new(self.clone())
    }

    fn openid4vc_trust_policies(&self) -> Arc<dyn nazo_persistence::Openid4vcTrustPolicyStore> {
        Arc::new(self.clone())
    }

    fn openid4vci_store(
        &self,
        data_key: [u8; 32],
        secret_verifier: Arc<dyn nazo_identity::ports::SecretVerifyPort>,
    ) -> Arc<dyn nazo_persistence::Openid4vciStore> {
        Arc::new(crate::digital_credentials::issuance::IssuerStore::new(
            self.clone(),
            data_key,
            secret_verifier,
        ))
    }

    fn openid4vci_authorization_offers(
        &self,
        data_key: [u8; 32],
        secret_verifier: Arc<dyn nazo_identity::ports::SecretVerifyPort>,
    ) -> Arc<dyn nazo_openid4vci::AuthorizationOfferPort> {
        Arc::new(crate::digital_credentials::issuance::IssuerStore::new(
            self.clone(),
            data_key,
            secret_verifier,
        ))
    }

    fn openid4vci_datasets(
        &self,
        data_key: [u8; 32],
    ) -> Arc<dyn nazo_persistence::Openid4vciDatasetStore> {
        Arc::new(crate::digital_credentials::datasets::DatasetStore::new(
            self.clone(),
            data_key,
        ))
    }

    fn openid4vp_store(
        &self,
        tenant_id: uuid::Uuid,
        data_key: [u8; 32],
    ) -> Arc<dyn nazo_persistence::Openid4vpStore> {
        Arc::new(
            crate::digital_credentials::presentation::PresentationStore::new(
                self.for_tenant(tenant_id),
                data_key,
            ),
        )
    }
}
