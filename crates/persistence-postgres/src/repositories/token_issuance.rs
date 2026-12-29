use diesel::{
    BoolExpressionMethods, ExpressionMethods, IntoSql, JoinOnDsl, NullableExpressionMethods,
    OptionalExtension, QueryDsl, QueryableByName, SelectableHelper, sql_query, sql_types,
};
use diesel_async::{AsyncConnection, RunQueryDsl};
use jiff::Timestamp;
use nazo_auth::{
    CommitTokenIssuance, CommitTokenIssuanceResult, RefreshToken, RefreshTokenCommit,
    RefreshTokenPersistResult, SingleUseRedemption, TokenFuture, TokenIssuanceMode, TokenPortError,
    TokenRepositoryPort, TokenRevocation, UserinfoClient, UserinfoSnapshot,
};
use nazo_identity::{TenantId, UserId, ports::RepositoryError};
use nazo_persistence::tokens::{
    AccessTokenPrincipal, map_repository_error, refresh_reuse_audit_event,
    token_issued_audit_event, validate_commit_input,
};
use nazo_resource_server::MAX_ACCESS_TOKEN_CLOCK_SKEW_SECONDS;
use uuid::Uuid;

use crate::{
    DbPool, get_conn,
    pool::DiscardOnDrop,
    schema::{
        access_token_revocations, oauth_clients, oauth_subject_bindings, oauth_token_issuances,
        users,
    },
};

use super::{
    AuthorizationRepository, TokenRepository, UserRepository,
    access_token_revocation::{NewAccessTokenRevocation, upsert_access_token_revocations},
    audit_ledger::append_fresh_security_audit_on_connection,
    clients::client_security_policy,
    tokens::prepare_refresh_contract,
};
use crate::{convert::identity, rows::identity::SubjectClaimsRow};

#[derive(diesel::Queryable, diesel::Selectable)]
#[diesel(table_name = oauth_clients)]
struct UserinfoClientRecord {
    is_active: bool,
    userinfo_signed_response_alg: Option<String>,
    userinfo_encrypted_response_alg: Option<String>,
    userinfo_encrypted_response_enc: Option<String>,
    jwks_uri: Option<String>,
    jwks: Option<serde_json::Value>,
    security_policy: serde_json::Value,
}

impl UserinfoClientRecord {
    fn into_domain(self) -> Result<UserinfoClient, RepositoryError> {
        Ok(UserinfoClient {
            is_active: self.is_active,
            signed_response_alg: self.userinfo_signed_response_alg,
            encrypted_response_alg: self.userinfo_encrypted_response_alg,
            encrypted_response_enc: self.userinfo_encrypted_response_enc,
            jwks_uri: self.jwks_uri,
            jwks: self.jwks.map(Into::into),
            require_fapi2: client_security_policy(self.security_policy)?.requires_fapi2_security(),
        })
    }
}

/// Resolve ownership inside the response snapshot. Only pre-epoch tokens may
/// use a retained issuance when no active reusable binding is available.
struct UserinfoSubjectId<'a> {
    tenant_id: Uuid,
    user_id: Option<Uuid>,
    subject: &'a str,
    jti: &'a str,
    legacy: bool,
    horizon: jiff_diesel::Timestamp,
}

impl diesel::query_builder::QueryId for UserinfoSubjectId<'_> {
    type QueryId = UserinfoSubjectId<'static>;
    const HAS_STATIC_QUERY_ID: bool = true;
}

impl diesel::Expression for UserinfoSubjectId<'_> {
    type SqlType = sql_types::Nullable<sql_types::Uuid>;
}

impl<QS> diesel::AppearsOnTable<QS> for UserinfoSubjectId<'_> {}

impl<GB> diesel::expression::ValidGrouping<GB> for UserinfoSubjectId<'_> {
    type IsAggregate = diesel::expression::is_aggregate::No;
}

impl diesel::query_builder::QueryFragment<diesel::pg::Pg> for UserinfoSubjectId<'_> {
    fn walk_ast<'b>(
        &'b self,
        mut out: diesel::query_builder::AstPass<'_, 'b, diesel::pg::Pg>,
    ) -> diesel::QueryResult<()> {
        out.push_sql("COALESCE(");
        out.push_bind_param::<sql_types::Nullable<sql_types::Uuid>, _>(&self.user_id)?;
        out.push_sql(
            "::uuid, (SELECT b.user_id FROM oauth_subject_bindings b WHERE b.tenant_id = ",
        );
        out.push_bind_param::<sql_types::Uuid, _>(&self.tenant_id)?;
        out.push_sql(" AND b.subject = ");
        out.push_bind_param::<sql_types::Text, _>(self.subject)?;
        out.push_sql(" AND (NOT ");
        out.push_bind_param::<sql_types::Bool, _>(&self.legacy)?;
        out.push_sql(" OR EXISTS (SELECT 1 FROM users owner WHERE owner.tenant_id = b.tenant_id AND owner.id = b.user_id AND owner.is_active))), (SELECT i.user_id FROM oauth_token_issuances i WHERE ");
        out.push_bind_param::<sql_types::Bool, _>(&self.legacy)?;
        out.push_sql(" AND i.tenant_id = ");
        out.push_bind_param::<sql_types::Uuid, _>(&self.tenant_id)?;
        out.push_sql(" AND i.access_token_jti = ");
        out.push_bind_param::<sql_types::Text, _>(self.jti)?;
        out.push_sql(" AND i.access_token_expires_at > ");
        out.push_bind_param::<sql_types::Timestamptz, _>(&self.horizon)?;
        out.push_sql("))");
        Ok(())
    }
}

#[derive(QueryableByName)]
struct OwnedAccessTokenRow {
    #[diesel(sql_type = sql_types::Uuid)]
    client_id: Uuid,
    #[diesel(sql_type = sql_types::Text)]
    access_token_jti: String,
    #[diesel(sql_type = sql_types::Timestamptz)]
    #[diesel(deserialize_as = jiff_diesel::Timestamp)]
    expires_at: Timestamp,
}

pub(crate) async fn revoke_access_tokens_for_owner_on_connection(
    connection: &mut diesel_async::AsyncPgConnection,
    tenant_id: Uuid,
    client_id: Option<Uuid>,
    user_id: Option<Uuid>,
) -> Result<usize, diesel::result::Error> {
    debug_assert!(client_id.is_some() || user_id.is_some());
    let now = Timestamp::now();
    // Both sources store the full retention deadline (exp + maximum verifier
    // clock skew) so the revocation fact outlives every still-acceptable
    // presentation of the revoked token.
    sql_query(
        "DECLARE nazo_owner_token_revocations NO SCROLL CURSOR WITHOUT HOLD FOR \
         SELECT issuance.client_id, issuance.access_token_jti, \
                issuance.access_token_expires_at + $5 * interval '1 second' AS expires_at \
         FROM oauth_token_issuances AS issuance \
         WHERE issuance.tenant_id = $1 AND NOT issuance.principal_epoch_bound \
           AND issuance.access_token_expires_at > $4 - $5 * interval '1 second' \
           AND ($2::uuid IS NULL OR issuance.client_id = $2) \
           AND ($3::uuid IS NULL OR issuance.user_id = $3) \
         UNION ALL \
         SELECT client.id AS client_id, grant_row.token_id::text AS access_token_jti, \
                grant_row.expires_at + $5 * interval '1 second' AS expires_at \
         FROM openid4vci_access_grants AS grant_row \
         JOIN oauth_clients AS client ON client.tenant_id = grant_row.tenant_id AND client.client_id = grant_row.client_id \
         WHERE grant_row.tenant_id = $1 AND grant_row.revoked_at IS NULL AND grant_row.expires_at > $4 - $5 * interval '1 second' \
           AND ($2::uuid IS NULL OR client.id = $2) \
           AND ($3::uuid IS NULL OR grant_row.subject_id = $3)",
    )
    .bind::<sql_types::Uuid, _>(tenant_id)
    .bind::<sql_types::Nullable<sql_types::Uuid>, _>(client_id)
    .bind::<sql_types::Nullable<sql_types::Uuid>, _>(user_id)
    .bind::<sql_types::Timestamptz, _>((now).to_diesel())
    .bind::<sql_types::Integer, _>(MAX_ACCESS_TOKEN_CLOCK_SKEW_SECONDS as i32)
    .execute(connection)
    .await?;
    let mut affected = 0;
    loop {
        let rows = sql_query("FETCH FORWARD 512 FROM nazo_owner_token_revocations")
            .load::<OwnedAccessTokenRow>(connection)
            .await?;
        if rows.is_empty() {
            break;
        }
        // A single INSERT ... ON CONFLICT command must not touch the same
        // authority key twice; deduplicate inside the batch, keeping the
        // longest deadline and rejecting contradictory ownership.
        let mut deduplicated = std::collections::BTreeMap::new();
        for row in rows {
            let jti_digest = blake3::hash(row.access_token_jti.as_bytes())
                .to_hex()
                .to_string();
            let key = (tenant_id, jti_digest.clone());
            match deduplicated.entry(key) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(NewAccessTokenRevocation {
                        access_token_jti_blake3: jti_digest,
                        client_id: row.client_id,
                        tenant_id,
                        revoked_at: (now).into(),
                        expires_at: (row.expires_at).into(),
                    });
                }
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    let existing: &mut NewAccessTokenRevocation = entry.get_mut();
                    if existing.client_id != row.client_id {
                        return Err(diesel::result::Error::DeserializationError(Box::new(
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "conflicting access-token revocation ownership",
                            ),
                        )));
                    }
                    if row.expires_at > existing.expires_at.into() {
                        existing.expires_at = row.expires_at.into();
                    }
                }
            }
        }
        let revocations: Vec<NewAccessTokenRevocation> = deduplicated.into_values().collect();
        affected += upsert_access_token_revocations(connection, &revocations).await?;
    }
    sql_query("CLOSE nazo_owner_token_revocations")
        .execute(connection)
        .await?;
    sql_query(
        "UPDATE openid4vci_access_grants AS grant_row SET revoked_at = $4 \
         FROM oauth_clients AS client \
         WHERE client.tenant_id = grant_row.tenant_id AND client.client_id = grant_row.client_id \
           AND grant_row.tenant_id = $1 AND grant_row.revoked_at IS NULL \
           AND ($2::uuid IS NULL OR client.id = $2) \
           AND ($3::uuid IS NULL OR grant_row.subject_id = $3)",
    )
    .bind::<sql_types::Uuid, _>(tenant_id)
    .bind::<sql_types::Nullable<sql_types::Uuid>, _>(client_id)
    .bind::<sql_types::Nullable<sql_types::Uuid>, _>(user_id)
    .bind::<sql_types::Timestamptz, _>((now).to_diesel())
    .execute(connection)
    .await?;
    Ok(affected)
}

/// PostgreSQL transaction boundary used by authorization-code and refresh-token issuance.
#[derive(Clone)]
pub struct TokenIssuanceRepository {
    pool: DbPool,
    tokens: TokenRepository,
    authorization: AuthorizationRepository,
    users: UserRepository,
}

impl TokenIssuanceRepository {
    #[must_use]
    pub fn new(pool: DbPool) -> Self {
        Self {
            pool: pool.clone(),
            tokens: TokenRepository::new(pool.clone()),
            authorization: AuthorizationRepository::new(pool.clone()),
            users: UserRepository::new(pool),
        }
    }

    async fn connection(&self) -> Result<crate::DbConnection, RepositoryError> {
        get_conn(&self.pool)
            .await
            .map_err(|_| RepositoryError::Unavailable)
    }

    /// Read token authority, subject ownership and response facts from one
    /// fresh statement snapshot. Legacy tokens retain JTI-only revocation;
    /// modern tokens must also match both active principal epochs.
    pub async fn userinfo_snapshot(
        &self,
        tenant_id: Uuid,
        verified_claims: &nazo_auth::Claims,
    ) -> Result<Option<UserinfoSnapshot>, RepositoryError> {
        let Some(principal) = AccessTokenPrincipal::for_userinfo(tenant_id, verified_claims) else {
            return Ok(None);
        };
        let legacy = principal.client_epoch.is_none();
        let owner = UserinfoSubjectId {
            tenant_id,
            user_id: principal.user_id,
            subject: &verified_claims.sub,
            jti: &verified_claims.jti,
            legacy,
            horizon: (Timestamp::now()
                - jiff::SignedDuration::from_secs(MAX_ACCESS_TOKEN_CLOCK_SKEW_SECONDS))
            .to_diesel(),
        };
        let jti_blake3 = blake3::hash(verified_claims.jti.as_bytes()).to_hex();
        let mut connection = self.connection().await?;
        let row = users::table
            .left_join(
                oauth_clients::table.on(oauth_clients::tenant_id
                    .eq(users::tenant_id)
                    .and(oauth_clients::client_id.eq(&verified_claims.client_id))),
            )
            .filter(users::tenant_id.eq(tenant_id))
            .filter(users::id.nullable().eq(owner))
            .filter(users::is_active.eq(true))
            .filter(diesel::dsl::not(diesel::dsl::exists(
                access_token_revocations::table
                    .filter(access_token_revocations::tenant_id.eq(tenant_id))
                    .filter(
                        access_token_revocations::access_token_jti_blake3.eq(jti_blake3.as_str()),
                    ),
            )))
            .filter(
                legacy
                    .into_sql::<sql_types::Bool>()
                    .or(oauth_clients::is_active
                        .eq(true)
                        .and(
                            oauth_clients::access_token_epoch
                                .nullable()
                                .eq(principal.client_epoch),
                        )
                        .and(
                            users::access_token_epoch
                                .nullable()
                                .eq(principal.user_epoch),
                        )),
            )
            .select((
                SubjectClaimsRow::as_select(),
                Option::<UserinfoClientRecord>::as_select(),
            ))
            .first::<(SubjectClaimsRow, Option<UserinfoClientRecord>)>(&mut connection)
            .await
            .optional()
            .map_err(|error| RepositoryError::Unexpected(error.to_string()))?;
        let Some((claims_row, client_row)) = row else {
            return Ok(None);
        };
        let subject = identity::active_subject_claims(claims_row)
            .map_err(|error| RepositoryError::Consistency(error.0))?;
        let client = client_row
            .map(UserinfoClientRecord::into_domain)
            .transpose()?;
        Ok(Some(UserinfoSnapshot { subject, client }))
    }

    /// Resolve a verified non-public subject through its reusable binding.
    /// Only legacy tokens fall back to issuance ownership within retention.
    pub async fn active_subject_id_by_access_token(
        &self,
        tenant_id: Uuid,
        jti: &str,
        subject: &str,
    ) -> Result<Option<Uuid>, RepositoryError> {
        let mut connection = self.connection().await?;
        let bound = users::table
            .inner_join(
                oauth_subject_bindings::table.on(users::id
                    .eq(oauth_subject_bindings::user_id)
                    .and(users::tenant_id.eq(oauth_subject_bindings::tenant_id))),
            )
            .filter(oauth_subject_bindings::tenant_id.eq(tenant_id))
            .filter(oauth_subject_bindings::subject.eq(subject))
            .filter(users::is_active.eq(true))
            .select(users::id)
            .first::<Uuid>(&mut connection)
            .await
            .optional()
            .map_err(|error| RepositoryError::Unexpected(error.to_string()))?;
        if bound.is_some() {
            return Ok(bound);
        }
        let horizon =
            Timestamp::now() - jiff::SignedDuration::from_secs(MAX_ACCESS_TOKEN_CLOCK_SKEW_SECONDS);
        users::table
            .inner_join(
                oauth_token_issuances::table.on(users::id
                    .nullable()
                    .eq(oauth_token_issuances::user_id)
                    .and(users::tenant_id.eq(oauth_token_issuances::tenant_id))),
            )
            .filter(oauth_token_issuances::tenant_id.eq(tenant_id))
            .filter(oauth_token_issuances::access_token_jti.eq(jti))
            .filter(oauth_token_issuances::access_token_expires_at.gt((horizon).to_diesel()))
            .filter(users::is_active.eq(true))
            .select(users::id)
            .get_result(&mut connection)
            .await
            .optional()
            .map_err(|error| RepositoryError::Unexpected(error.to_string()))
    }
}

enum CommitTransactionError {
    Diesel(diesel::result::Error),
    Repository(RepositoryError),
    /// Aborts the transaction so the already inserted single-use row rolls
    /// back; the outer boundary maps this to `CommitTokenIssuanceResult::GrantExpired`.
    GrantExpired,
    NativeSsoSourceUnavailable,
    NativeSsoDependencyUnavailable,
}
impl From<diesel::result::Error> for CommitTransactionError {
    fn from(error: diesel::result::Error) -> Self {
        Self::Diesel(error)
    }
}

/// This is the last authority check before required audit and COMMIT. NOWAIT
/// avoids cross-client capacity wait cycles; a busy source is a retryable
/// dependency failure, while an invalid source aborts all destination writes.
async fn fence_native_sso_source(
    connection: &mut diesel_async::AsyncPgConnection,
    source: &nazo_auth::NativeSsoSourceFence,
    retired: Option<&super::tokens::RetiredNativeSsoSource>,
) -> Result<(), CommitTransactionError> {
    if let Some(retired) = retired {
        let now = Timestamp::now();
        if retired.tenant_id == source.tenant_id
            && retired.user_id == Some(source.user_id)
            && retired.token_family_id == source.family_id
            && retired.source_client_id == source.source_client_id
            && retired.expires_at > now
            && source.device_secret_expires_at > now
        {
            return Ok(());
        }
        return Err(CommitTransactionError::NativeSsoSourceUnavailable);
    }
    #[derive(QueryableByName)]
    struct SourceState {
        #[diesel(sql_type = sql_types::Timestamptz)]
        #[diesel(deserialize_as = jiff_diesel::Timestamp)]
        expires_at: Timestamp,
        #[diesel(sql_type = sql_types::Nullable<sql_types::Timestamptz>)]
        #[diesel(deserialize_as = jiff_diesel::NullableTimestamp)]
        revoked_at: Option<Timestamp>,
        #[diesel(sql_type = sql_types::Nullable<sql_types::Timestamptz>)]
        #[diesel(deserialize_as = jiff_diesel::NullableTimestamp)]
        reuse_detected_at: Option<Timestamp>,
    }
    let state = sql_query(
        "SELECT family.current_expires_at AS expires_at, family.revoked_at, family.reuse_detected_at \
         FROM oauth_refresh_families AS family \
         JOIN oauth_clients AS client ON client.tenant_id=family.tenant_id AND client.id=family.client_id \
         WHERE family.tenant_id=$1 AND family.user_id=$2 AND client.client_id=$3 AND family.token_family_id=$4 \
         FOR SHARE OF family NOWAIT",
    ).bind::<sql_types::Uuid,_>(source.tenant_id)
        .bind::<sql_types::Uuid,_>(source.user_id)
        .bind::<sql_types::Text,_>(&source.source_client_id)
        .bind::<sql_types::Uuid,_>(source.family_id)
        .get_result::<SourceState>(connection).await.optional()
        .map_err(|error| { tracing::warn!(%error, "Native SSO source row could not be fenced"); CommitTransactionError::NativeSsoDependencyUnavailable })?;
    let now = Timestamp::now();
    if state.is_some_and(|state| {
        state.revoked_at.is_none()
            && state.reuse_detected_at.is_none()
            && state.expires_at > now
            && source.device_secret_expires_at > now
    }) {
        Ok(())
    } else {
        Err(CommitTransactionError::NativeSsoSourceUnavailable)
    }
}

/// The fence is returned even when the principal is inactive or a receipt already exists.
#[derive(QueryableByName)]
struct SingleUseInsertRow {
    #[diesel(embed)]
    fence: super::token_principals::Fence,
    #[diesel(sql_type = sql_types::Nullable<sql_types::Bool>)]
    grant_valid: Option<bool>,
}

struct SingleUseReceiptInsert<'a> {
    fence: super::token_principals::PrincipalFence,
    input: &'a CommitTokenIssuance,
    digest: &'a [u8; 32],
    access_token_expires_at: jiff_diesel::Timestamp,
    retain_until: jiff_diesel::Timestamp,
    refresh_token_family_id: Option<Uuid>,
    authorization_code_holder: Option<&'a serde_json::Value>,
    grant_expires_at: jiff_diesel::Timestamp,
}

impl diesel::query_builder::QueryId for SingleUseReceiptInsert<'_> {
    type QueryId = SingleUseReceiptInsert<'static>;
    const HAS_STATIC_QUERY_ID: bool = true;
}

impl diesel::query_builder::Query for SingleUseReceiptInsert<'_> {
    type SqlType = sql_types::Untyped;
}

impl diesel::query_dsl::RunQueryDslSupport for SingleUseReceiptInsert<'_> {}

impl diesel::query_builder::QueryFragment<diesel::pg::Pg> for SingleUseReceiptInsert<'_> {
    fn walk_ast<'b>(
        &'b self,
        mut out: diesel::query_builder::AstPass<'_, 'b, diesel::pg::Pg>,
    ) -> diesel::QueryResult<()> {
        out.push_sql("WITH fence AS MATERIALIZED (");
        self.fence.walk_ast(out.reborrow())?;
        out.push_sql("), receipt AS (INSERT INTO oauth_token_issuances (issuance_id, tenant_id, client_id, user_id, single_use_key_blake3, access_token_jti, access_token_expires_at, retain_until, refresh_token_family_id, principal_epoch_bound, receipt_contract_version, authorization_code_holder) SELECT ");
        out.push_bind_param::<sql_types::Uuid, _>(&self.input.issuance_id)?;
        out.push_sql(", ");
        out.push_bind_param::<sql_types::Uuid, _>(&self.input.tenant_id)?;
        out.push_sql(", ");
        out.push_bind_param::<sql_types::Uuid, _>(&self.input.client_id)?;
        out.push_sql(", NULL, ");
        out.push_bind_param::<sql_types::Binary, _>(self.digest.as_slice())?;
        out.push_sql(", ");
        out.push_bind_param::<sql_types::Varchar, _>(self.input.access_token_jti.as_str())?;
        out.push_sql(", ");
        out.push_bind_param::<sql_types::Timestamptz, _>(&self.access_token_expires_at)?;
        out.push_sql(", ");
        out.push_bind_param::<sql_types::Timestamptz, _>(&self.retain_until)?;
        out.push_sql(", ");
        out.push_bind_param::<sql_types::Nullable<sql_types::Uuid>, _>(
            &self.refresh_token_family_id,
        )?;
        out.push_sql(", TRUE, 2, ");
        out.push_bind_param::<sql_types::Nullable<sql_types::Jsonb>, _>(
            &self.authorization_code_holder,
        )?;
        out.push_sql(" FROM fence WHERE outcome = 'ok' ON CONFLICT (client_id, single_use_key_blake3) WHERE single_use_key_blake3 IS NOT NULL DO NOTHING RETURNING (clock_timestamp() < ");
        out.push_bind_param::<sql_types::Timestamptz, _>(&self.grant_expires_at)?;
        out.push_sql(") AS grant_valid) SELECT fence.*, receipt.grant_valid FROM fence LEFT JOIN receipt ON TRUE");
        Ok(())
    }
}

impl TokenRepositoryPort for TokenIssuanceRepository {
    fn machine_client_active(
        &self,
        tenant_id: Uuid,
        client_id: Uuid,
        epoch: i64,
    ) -> TokenFuture<'_, bool> {
        Box::pin(async move {
            let result = self
                .pool
                .read(move |conn| {
                    Box::pin(async move {
                        use diesel_async::{AnsiTransactionManager, TransactionManager};
                        // This transaction owns only a row lock. Once admission is known,
                        // release it without committing a persistent change.
                        AnsiTransactionManager::begin_transaction(conn).await?;
                        let result = super::token_principals::lock_and_recheck(
                            conn, tenant_id, client_id, epoch, None, None,
                        )
                        .await;
                        AnsiTransactionManager::rollback_transaction(conn).await?;
                        result
                    })
                })
                .await
                .map_err(|_| TokenPortError::Unavailable)?
                .map_err(map_diesel_error)?;
            match result {
                Ok(_) => Ok(true),
                Err(CommitTokenIssuanceResult::ClientInactive) => Ok(false),
                Err(_) => Err(TokenPortError::CorruptData),
            }
        })
    }

    fn token_principal_state<'a>(
        &'a self,
        tenant_id: Uuid,
        client_epoch: i64,
        user_id: Option<Uuid>,
        subject: &'a str,
    ) -> TokenFuture<'a, nazo_auth::TokenPrincipalState> {
        Box::pin(async move {
            let mut connection = self.connection().await.map_err(map_repository_error)?;
            super::token_principals::snapshot(
                &mut connection,
                tenant_id,
                client_epoch,
                user_id,
                subject,
            )
            .await
            .map_err(map_repository_error)
        })
    }

    fn commit_token_issuance<'a>(
        &'a self,
        input: CommitTokenIssuance,
    ) -> TokenFuture<'a, CommitTokenIssuanceResult> {
        Box::pin(async move {
            let access_token_expires_at =
                validate_commit_input(&input).map_err(map_repository_error)?;
            // A SingleUse receipt retains replay-revocation evidence until the
            // token acceptance window and grant deadline both close. Fresh
            // has no receipt and persists neither deadline.
            let single_use = match &input.mode {
                TokenIssuanceMode::Fresh => None,
                TokenIssuanceMode::SingleUse {
                    grant_key,
                    grant_expires_at,
                }
                | TokenIssuanceMode::AuthorizationCode {
                    code_identity: grant_key,
                    grant_expires_at,
                    ..
                } => {
                    let ownership_horizon = access_token_expires_at
                        .checked_add(jiff::SignedDuration::from_secs(
                            MAX_ACCESS_TOKEN_CLOCK_SKEW_SECONDS,
                        ))
                        .map_err(|_| TokenPortError::CorruptData)?;
                    Some((
                        <[u8; 32]>::from(blake3::hash(grant_key.as_bytes())),
                        *grant_expires_at,
                        ownership_horizon.max(*grant_expires_at),
                    ))
                }
            };
            let authorization_code_holder = match &input.mode {
                TokenIssuanceMode::AuthorizationCode { holder, .. } => {
                    Some(serde_json::to_value(holder).map_err(|_| TokenPortError::CorruptData)?)
                }
                _ => None,
            };
            // Pure preparation before the connection checkout: contract
            // serialization and its digest carry no database state, so they
            // must not occupy pool occupancy time. Authoritative state
            // validation stays inside the transaction unchanged.
            let prepared_contract = input
                .refresh_token
                .as_ref()
                .map(prepare_refresh_contract)
                .transpose()
                .map_err(map_repository_error)?
                .flatten();
            // Keep the transaction's sequential SQL and its connection driver
            // on the same runtime. A request crosses that boundary once instead
            // of waking another runtime for each statement. Dropping JoinSet
            // cancels the operation; DiscardOnDrop still discards an unconfirmed
            // transaction's physical connection.
            let pool = self.pool.clone();
            let mut operation = tokio::task::JoinSet::new();
            operation.spawn_on(
                async move {
                    let mut guard = DiscardOnDrop::new(
                        get_conn(&pool)
                            .await
                            .map_err(|_| TokenPortError::Unavailable)?,
                    );
                    let transaction = guard
                        .connection()
                        .transaction::<CommitTokenIssuanceResult, CommitTransactionError, _>(
                            async |connection| {
                                let client_type = if let Some((digest, grant_expires_at, retain_until)) = single_use {
                                    let row = SingleUseReceiptInsert {
                                        fence: super::token_principals::PrincipalFence {
                                            tenant_id: input.tenant_id,
                                            client_id: input.client_id,
                                            client_epoch: input.principal_state.client_epoch,
                                            user_id: input.user_id,
                                            user_epoch: input.principal_state.user_epoch,
                                        },
                                        input: &input,
                                        digest: &digest,
                                        access_token_expires_at: access_token_expires_at.to_diesel(),
                                        retain_until: retain_until.to_diesel(),
                                        refresh_token_family_id: input
                                            .refresh_token
                                            .as_ref()
                                            .map(RefreshTokenCommit::family_id),
                                        authorization_code_holder: authorization_code_holder.as_ref(),
                                        grant_expires_at: grant_expires_at.to_diesel(),
                                    }
                                    .get_result::<SingleUseInsertRow>(connection)
                                    .await?;
                                    let client_type = match row.fence.result()? {
                                        Ok(client_type) => client_type,
                                        Err(result) => return Ok(result),
                                    };
                                    match row.grant_valid {
                                        None => return Ok(CommitTokenIssuanceResult::AlreadyUsed),
                                        Some(false) => return Err(CommitTransactionError::GrantExpired),
                                        Some(true) => client_type,
                                    }
                                } else {
                                    match super::token_principals::lock_and_recheck(
                                        connection,
                                        input.tenant_id,
                                        input.client_id,
                                        input.principal_state.client_epoch,
                                        input.user_id,
                                        input.principal_state.user_epoch,
                                    )
                                    .await?
                                    {
                                        Ok(client_type) => client_type,
                                        Err(result) => return Ok(result),
                                    }
                                };
                                let mut retired_native_source = None;
                                if let Some(refresh) = input.refresh_token.as_ref() {
                                    match TokenRepository::persist_refresh_token_on_connection(
                                        connection,
                                        refresh,
                                        &client_type,
                                        input.issuance_id,
                                        prepared_contract.as_ref(),
                                        input.native_sso_source.as_ref(),
                                    )
                                    .await
                                    .map_err(CommitTransactionError::Repository)?
                                    {
                                        (RefreshTokenPersistResult::Inserted, retired) => { retired_native_source = retired; }
                                        (RefreshTokenPersistResult::InvalidSource, _) => {
                                            return Ok(CommitTokenIssuanceResult::RefreshGrantUnavailable);
                                        }
                                        (RefreshTokenPersistResult::RotationConflict, _) => {
                                            // Keep the family compromise written by the
                                            // rotation attempt, drop only this request's
                                            // issuance row, and commit the reuse audit.
                                            if single_use.is_some() {
                                                diesel::delete(
                                                    oauth_token_issuances::table
                                                        .filter(
                                                            oauth_token_issuances::issuance_id
                                                                .eq(input.issuance_id),
                                                        )
                                                        .filter(
                                                            oauth_token_issuances::tenant_id
                                                                .eq(input.tenant_id),
                                                        ),
                                                )
                                                .execute(connection)
                                                .await?;
                                            }
                                            append_fresh_security_audit_on_connection(
                                                connection,
                                                &refresh_reuse_audit_event(
                                                    &input,
                                                    refresh.token().expect("only a rotation or new-family collision compromises"),
                                                ),
                                            )
                                            .await?;
                                            return Ok(CommitTokenIssuanceResult::RotationConflict);
                                        }
                                    }
                                }
                                super::token_principals::ensure_subject_binding(connection, &input)
                                    .await?;
                                if let Some(source) = input.native_sso_source.as_ref() {
                                    fence_native_sso_source(connection, source, retired_native_source.as_ref()).await?;
                                }
                                append_fresh_security_audit_on_connection(
                                    connection,
                                    &token_issued_audit_event(&input),
                                )
                                .await?;
                                Ok(CommitTokenIssuanceResult::Committed)
                            },
                        )
                        .await;
                    guard.return_to_pool();
                    match transaction {
                        Ok(result) => Ok(result),
                        Err(CommitTransactionError::GrantExpired) => {
                            Ok(CommitTokenIssuanceResult::GrantExpired)
                        }
                        Err(CommitTransactionError::NativeSsoSourceUnavailable) => {
                            Ok(CommitTokenIssuanceResult::RefreshGrantUnavailable)
                        }
                        Err(CommitTransactionError::NativeSsoDependencyUnavailable) => {
                            Err(TokenPortError::Unavailable)
                        }
                        Err(CommitTransactionError::Repository(error)) => {
                            Err(map_repository_error(error))
                        }
                        Err(CommitTransactionError::Diesel(error)) => Err(map_diesel_error(error)),
                    }
                },
                &self.pool.runtime,
            );
            operation
                .join_next()
                .await
                .expect("issuance transaction task was registered")
                .map_err(|error| {
                    tracing::warn!(%error, "token issuance runtime ended before completion");
                    TokenPortError::Unavailable
                })?
        })
    }
    fn single_use_redemption<'a>(
        &'a self,
        tenant_id: Uuid,
        client_id: Uuid,
        grant_key: &'a str,
    ) -> TokenFuture<'a, Option<SingleUseRedemption>> {
        Box::pin(async move {
            let digest = blake3::hash(grant_key.as_bytes());
            let row = oauth_token_issuances::table
                .filter(oauth_token_issuances::tenant_id.eq(tenant_id))
                .filter(oauth_token_issuances::client_id.eq(client_id))
                .filter(
                    oauth_token_issuances::single_use_key_blake3.eq(digest.as_bytes().as_slice()),
                )
                // Expiry closes replay authority even while physical
                // reclamation has not visited this receipt. Keep the complete
                // safety horizon, not merely the access-token expiration.
                .filter(oauth_token_issuances::retain_until.gt(diesel::dsl::sql::<
                    sql_types::Timestamptz,
                >(
                    "CURRENT_TIMESTAMP"
                )))
                .select((
                    oauth_token_issuances::access_token_jti,
                    oauth_token_issuances::access_token_expires_at,
                    oauth_token_issuances::refresh_token_family_id,
                    oauth_token_issuances::authorization_code_holder,
                ))
                .first::<(
                    String,
                    jiff_diesel::Timestamp,
                    Option<Uuid>,
                    Option<serde_json::Value>,
                )>(&mut self.connection().await.map_err(map_repository_error)?)
                .await
                .optional()
                .map_err(map_diesel_error)?;
            row.map(
                |(access_token_jti, access_token_expires_at, refresh_token_family_id, holder)| {
                    let authorization_code_holder = holder
                        .map(|value| {
                            nazo_auth::AuthorizationCodeHolderEvidence::from_persisted(value)
                                .ok_or(TokenPortError::CorruptData)
                        })
                        .transpose()?;
                    Ok(SingleUseRedemption {
                        authorization_code_holder,
                        access_token_jti,
                        access_token_expires_at: access_token_expires_at.into(),
                        refresh_token_family_id,
                    })
                },
            )
            .transpose()
        })
    }

    fn userinfo_snapshot<'a>(
        &'a self,
        tenant_id: Uuid,
        verified_claims: &'a nazo_auth::Claims,
    ) -> TokenFuture<'a, Option<UserinfoSnapshot>> {
        Box::pin(async move {
            TokenIssuanceRepository::userinfo_snapshot(self, tenant_id, verified_claims)
                .await
                .map_err(map_repository_error)
        })
    }
    fn refresh_token<'a>(
        &'a self,
        tenant_id: Uuid,
        raw_token: &'a str,
    ) -> TokenFuture<'a, Option<RefreshToken>> {
        Box::pin(async move {
            self.tokens
                .by_raw_refresh_token(tenant_id, raw_token)
                .await
                .map_err(map_repository_error)
        })
    }
    fn refresh_token_snapshot<'a>(
        &'a self,
        tenant_id: Uuid,
        raw_token: &'a str,
        client_id: Uuid,
        retry_started_at: Timestamp,
        prepare_oidc_subject: bool,
    ) -> TokenFuture<'a, Option<nazo_auth::RefreshTokenSnapshot>> {
        Box::pin(async move {
            self.tokens
                .refresh_token_snapshot(
                    tenant_id,
                    raw_token,
                    client_id,
                    retry_started_at,
                    prepare_oidc_subject,
                )
                .await
                .map_err(map_repository_error)
                .map(|snapshot| {
                    snapshot.map(|snapshot| nazo_auth::RefreshTokenSnapshot {
                        presented: snapshot.presented,
                        successor: snapshot.successor.map_err(map_repository_error),
                        prepared_subject: snapshot.prepared_subject,
                    })
                })
        })
    }

    fn active_subject_claims<'a>(
        &'a self,
        tenant_id: Uuid,
        user_id: Uuid,
        token_subject: &'a str,
    ) -> TokenFuture<'a, Option<nazo_auth::PreparedTokenSubject>> {
        Box::pin(async move {
            let tenant_id = TenantId::new(tenant_id).map_err(|_| TokenPortError::CorruptData)?;
            let user_id = UserId::new(user_id).map_err(|_| TokenPortError::CorruptData)?;
            self.users
                .active_subject_claims_by_tenant_id(tenant_id, user_id, token_subject)
                .await
                .map(|snapshot| {
                    snapshot.map(|(claims, user_epoch, subject_bound)| {
                        nazo_auth::PreparedTokenSubject {
                            tenant_id: tenant_id.as_uuid(),
                            claims,
                            user_epoch,
                            token_subject: token_subject.to_owned(),
                            subject_bound,
                        }
                    })
                })
                .map_err(map_repository_error)
        })
    }
    fn active_subject_id(&self, tenant_id: Uuid, user_id: Uuid) -> TokenFuture<'_, Option<Uuid>> {
        Box::pin(async move {
            let tenant_id = TenantId::new(tenant_id).map_err(|_| TokenPortError::CorruptData)?;
            let user_id = UserId::new(user_id).map_err(|_| TokenPortError::CorruptData)?;
            self.users
                .is_active_by_tenant_id(tenant_id, user_id)
                .await
                .map(|active| active.then_some(user_id.as_uuid()))
                .map_err(map_repository_error)
        })
    }
    fn active_subject_id_by_access_token<'a>(
        &'a self,
        tenant_id: Uuid,
        jti: &'a str,
        subject: &'a str,
    ) -> TokenFuture<'a, Option<Uuid>> {
        Box::pin(async move {
            TokenIssuanceRepository::active_subject_id_by_access_token(
                self, tenant_id, jti, subject,
            )
            .await
            .map_err(map_repository_error)
        })
    }
    fn revoke_issued_tokens<'a>(
        &'a self,
        tenant_id: Uuid,
        client_id: Uuid,
        access_token_jti: &'a str,
        access_token_expires_at: Option<Timestamp>,
        refresh_token_family_id: Option<Uuid>,
    ) -> TokenFuture<'a, ()> {
        Box::pin(async move {
            self.authorization
                .revoke_issued_tokens(
                    tenant_id,
                    client_id,
                    access_token_jti,
                    access_token_expires_at,
                    refresh_token_family_id,
                )
                .await
                .map_err(map_repository_error)
        })
    }
    fn access_token_revoked<'a>(
        &'a self,
        tenant_id: Uuid,
        claims: &'a nazo_auth::Claims,
    ) -> TokenFuture<'a, bool> {
        Box::pin(async move {
            self.tokens
                .access_token_state_revoked_typed(super::tokens::TypedRevocationLookupKey {
                    tenant_id,
                    jti: &claims.jti,
                    client_id: &claims.client_id,
                    subject: &claims.sub,
                    user_id: claims.user_id.as_deref(),
                    subject_type: Some(&claims.subject_type),
                    client_epoch: claims.client_epoch,
                    user_epoch: claims.user_epoch,
                })
                .await
                .map_err(map_repository_error)
        })
    }
    fn refresh_family_active(
        &self,
        tenant_id: Uuid,
        family_id: Uuid,
        user_id: Uuid,
    ) -> TokenFuture<'_, bool> {
        Box::pin(async move {
            self.tokens
                .family_active(tenant_id, family_id, user_id)
                .await
                .map_err(map_repository_error)
        })
    }
    fn revoke_token_with_audit<'a>(
        &'a self,
        input: TokenRevocation<'a>,
        client_public_id: &'a str,
        source_ip_hash: &'a str,
    ) -> TokenFuture<'a, usize> {
        Box::pin(async move {
            self.tokens
                .revoke_for_client_with_audit(
                    input.tenant_id,
                    input.client_id,
                    input.raw_token,
                    input.access_token.as_ref(),
                    (client_public_id, source_ip_hash),
                )
                .await
                .map_err(map_repository_error)
        })
    }
}

fn map_diesel_error(error: diesel::result::Error) -> TokenPortError {
    match error {
        diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            _,
        ) => TokenPortError::Conflict,
        diesel::result::Error::NotFound => TokenPortError::CorruptData,
        _ => TokenPortError::Unexpected,
    }
}

#[cfg(test)]
#[path = "../../tests/unit/repositories/token_issuance.rs"]
mod tests;

use jiff_diesel::ToDiesel as _;
