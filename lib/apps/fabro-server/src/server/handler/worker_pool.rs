//! The worker pool's API: worker agents take runs, renew and end their
//! leases (operator credentials), and a run's worker reads the secrets it
//! would otherwise load from the server's storage (its worker token).
//! See `crate::worker_pool`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::Path;
use axum::routing::{get, post};
use fabro_static::EnvVars;
use fabro_types::settings::server::GithubIntegrationStrategy;
use fabro_vault::SecretEntry;
use serde::{Deserialize, Serialize};

use super::super::{
    ApiError, AppState, IntoResponse, Json, RequireWorkerRunScoped, RequiredUser, Response, Router,
    State, StatusCode,
};

/// The longest an `acquire` may wait for a run: under the client's default
/// 30 s request timeout.
const MAX_ACQUIRE_WAIT: Duration = Duration::from_secs(25);

pub(super) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/worker-pool", get(list))
        .route("/worker-pool/acquire", post(acquire))
        .route("/worker-pool/leases/{id}/heartbeat", post(heartbeat))
        .route("/worker-pool/leases/{id}/exit", post(exit))
        .route("/runs/{id}/worker-secrets", get(worker_secrets))
        .route("/runs/{id}/github-token", post(github_token))
}

#[derive(Deserialize)]
struct AcquireRequest {
    agent:     String,
    #[serde(default)]
    wait_secs: Option<u64>,
    /// Runs this agent holds a directory for: a run offered in resume mode
    /// goes to such an agent first, since its workspace is on that machine.
    #[serde(default)]
    resumable: Vec<String>,
}

#[derive(Serialize)]
struct AcquireResponse {
    assignment: Option<crate::worker_pool::Assignment>,
}

#[derive(Serialize)]
struct HeartbeatResponse {
    stop: bool,
}

#[derive(Deserialize)]
struct ExitRequest {
    code:   Option<i32>,
    detail: String,
}

#[derive(Serialize)]
struct WorkerSecretsResponse {
    entries: HashMap<String, SecretEntry>,
    github:  WorkerGithubSettings,
}

/// The server's GitHub integration as a worker resolves credentials from it:
/// a local worker reads it from the server's settings file.
#[derive(Serialize)]
struct WorkerGithubSettings {
    strategy: GithubIntegrationStrategy,
    app_id:   Option<String>,
    slug:     Option<String>,
}

#[derive(Deserialize)]
struct GithubTokenRequest {
    owner:        String,
    repositories: Vec<String>,
    permissions:  serde_json::Map<String, serde_json::Value>,
}

#[derive(Serialize)]
struct GithubTokenResponse {
    token:      String,
    expires_at: chrono::DateTime<chrono::Utc>,
}

fn pull_mode_off() -> Response {
    ApiError::new(
        StatusCode::CONFLICT,
        "This server runs its workers itself; start it with FABRO_WORKER_RUNTIME=pull to use worker agents.",
    )
    .into_response()
}

fn lease_gone(id: &str) -> Response {
    ApiError::not_found(format!("No live worker lease {id}: it ended or expired.")).into_response()
}

async fn list(RequiredUser(_user): RequiredUser, State(state): State<Arc<AppState>>) -> Response {
    let Some(pool) = state.worker_pool.as_ref() else {
        return pull_mode_off();
    };
    Json(pool.snapshot()).into_response()
}

async fn acquire(
    RequiredUser(_user): RequiredUser,
    State(state): State<Arc<AppState>>,
    Json(request): Json<AcquireRequest>,
) -> Response {
    let Some(pool) = state.worker_pool.as_ref() else {
        return pull_mode_off();
    };
    if request.agent.trim().is_empty() {
        return ApiError::bad_request("`agent` names the worker agent and must not be empty.")
            .into_response();
    }
    let wait = Duration::from_secs(request.wait_secs.unwrap_or(20)).min(MAX_ACQUIRE_WAIT);
    let assignment = pool
        .acquire(&request.agent, &request.resumable, wait)
        .await;
    Json(AcquireResponse { assignment }).into_response()
}

async fn heartbeat(
    RequiredUser(_user): RequiredUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    let Some(pool) = state.worker_pool.as_ref() else {
        return pull_mode_off();
    };
    match pool.heartbeat(&id) {
        Some(stop) => Json(HeartbeatResponse { stop }).into_response(),
        None => lease_gone(&id),
    }
}

async fn exit(
    RequiredUser(_user): RequiredUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(request): Json<ExitRequest>,
) -> Response {
    let Some(pool) = state.worker_pool.as_ref() else {
        return pull_mode_off();
    };
    if pool.finish(&id, request.code, request.detail) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        lease_gone(&id)
    }
}

/// The server's secrets, for a run's worker that cannot open the server's
/// storage. The same set a local worker loads from disk.
async fn worker_secrets(
    RequireWorkerRunScoped(_id): RequireWorkerRunScoped,
    State(state): State<Arc<AppState>>,
) -> Response {
    let settings = state.server_settings();
    let github = &settings.server.integrations.github;
    let github = WorkerGithubSettings {
        strategy: github.strategy,
        app_id:   github.app_id.clone(),
        slug:     github.slug.clone(),
    };
    match state.stores.vault.snapshot().await {
        Ok(snapshot) => Json(WorkerSecretsResponse {
            // The App's key stays here: a remote worker asks for tokens
            // (`github-token`) instead of minting them.
            entries: snapshot
                .entries()
                .iter()
                .filter(|(name, _)| name.as_str() != EnvVars::GITHUB_APP_PRIVATE_KEY)
                .map(|(name, entry)| (name.clone(), entry.clone()))
                .collect(),
            github,
        })
        .into_response(),
        Err(err) => {
            tracing::error!(error = ?err, "Reading the vault for a remote worker failed");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Reading worker secrets failed.",
            )
            .into_response()
        }
    }
}

/// A GitHub App installation token for a remote worker, minted here so the
/// App's key never leaves the server. Only while the run's lease is live,
/// only for the run's repositories, and only with permissions the run may
/// use; revoked when the lease ends.
async fn github_token(
    RequireWorkerRunScoped(run_id): RequireWorkerRunScoped,
    State(state): State<Arc<AppState>>,
    Json(request): Json<GithubTokenRequest>,
) -> Response {
    let Some(pool) = state.worker_pool.as_ref() else {
        return pull_mode_off();
    };
    let Some(lease_id) = pool.live_lease_for_run(&run_id) else {
        return ApiError::new(
            StatusCode::CONFLICT,
            "The run's worker lease has ended: no GitHub token for it.",
        )
        .into_response();
    };
    let projection = match state.load_run_projection(&run_id).await {
        Ok(projection) => projection,
        Err(err) => return err.into_response(),
    };
    if let Err(reason) = github_token_allowed(&projection.spec, &request) {
        tracing::warn!(run_id = %run_id, %reason, "Refused a worker's GitHub token request");
        return ApiError::new(StatusCode::FORBIDDEN, reason).into_response();
    }
    let settings = state.server_settings();
    let app = match state
        .github_credentials(&settings.server.integrations.github)
        .await
    {
        Ok(Some(fabro_github::GitHubCredentials::App(app))) => app,
        Ok(_) => {
            return ApiError::new(
                StatusCode::CONFLICT,
                "This server has no GitHub App to mint worker tokens with.",
            )
            .into_response();
        }
        Err(err) => {
            tracing::error!(error = %format!("{err:#}"), "Loading the GitHub App for a worker token failed");
            return ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Loading the GitHub App failed.",
            )
            .into_response();
        }
    };
    let client = match fabro_http::http_client() {
        Ok(client) => client,
        Err(err) => {
            tracing::error!(error = %err, "No HTTP client for a worker token");
            return ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Minting the token failed.",
            )
            .into_response();
        }
    };
    let permissions = serde_json::Value::Object(request.permissions.clone());
    match app
        .mint_installation_token_for_repositories(
            &client,
            &request.owner,
            &request.repositories,
            &fabro_github::github_api_base_url(),
            permissions.clone(),
            None,
        )
        .await
    {
        Ok(token) => {
            tracing::info!(
                run_id = %run_id,
                lease_id,
                owner = request.owner,
                repositories = ?request.repositories,
                permissions = %permissions,
                expires_at = %token.expires_at,
                "Minted a GitHub token for a remote worker"
            );
            pool.record_github_token(&lease_id, token.token.clone());
            Json(GithubTokenResponse {
                token:      token.token,
                expires_at: token.expires_at,
            })
            .into_response()
        }
        Err(err) => {
            let message = format!("Minting the GitHub token failed: {err:#}");
            tracing::warn!(run_id = %run_id, "{message}");
            ApiError::new(StatusCode::BAD_GATEWAY, message).into_response()
        }
    }
}

/// Permissions a run's worker may always ask for: cloning and pushing its run
/// branch, and opening its pull request.
const BASE_WORKER_PERMISSIONS: &[(&str, &str)] =
    &[("contents", "write"), ("pull_requests", "write")];

fn permission_rank(level: &str) -> u8 {
    match level {
        "read" => 1,
        "write" => 2,
        "admin" => 3,
        _ => u8::MAX,
    }
}

/// Whether `request` stays inside what the run may reach: its target
/// repository and declared additional repositories, with at most the base
/// worker permissions plus the run's declared GitHub permissions.
fn github_token_allowed(
    spec: &fabro_types::RunSpec,
    request: &GithubTokenRequest,
) -> Result<(), String> {
    let Some(fabro_types::RunTarget::Git(target)) = &spec.target else {
        return Err("The run has no GitHub target.".to_string());
    };
    let repository = target
        .clone()
        .validate()
        .map_err(|err| format!("The run's target is invalid: {err}"))?
        .repository()
        .clone();
    let integration = spec
        .settings
        .run
        .integrations
        .github
        .resolve_integration()
        .map_err(|err| format!("The run's GitHub settings are invalid: {err}"))?;
    let access = fabro_github::GitHubRepositoryAccess::new(
        Some(&repository.https_url()),
        &integration.additional_repositories,
        integration.permissions.clone(),
    )
    .map_err(|err| format!("The run's GitHub access is invalid: {err:#}"))?;
    let (owner, allowed_repositories) = match &access {
        Some(access) => (access.owner().to_string(), access.repository_names()),
        None => (repository.owner().to_string(), vec![
            repository.repo().to_string(),
        ]),
    };
    if !request.owner.eq_ignore_ascii_case(&owner) {
        return Err(format!("The run may only reach repositories of {owner}."));
    }
    if request.repositories.is_empty() {
        return Err("A token must name its repositories.".to_string());
    }
    for name in &request.repositories {
        if !allowed_repositories
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(name))
        {
            return Err(format!("The run may not reach {owner}/{name}."));
        }
    }
    for (key, level) in &request.permissions {
        let Some(level) = level.as_str() else {
            return Err(format!("Permission {key} must be a string level."));
        };
        let base = BASE_WORKER_PERMISSIONS
            .iter()
            .find(|(name, _)| *name == key)
            .map_or(0, |(_, allowed)| permission_rank(allowed));
        let declared = integration
            .permissions
            .get(key)
            .map_or(0, |allowed| permission_rank(allowed));
        let allowed = base.max(declared);
        if allowed == u8::MAX || permission_rank(level) > allowed {
            return Err(format!("The run may not have {key}: {level}."));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use fabro_types::settings::interp::InterpString;
    use fabro_types::{GitRunTarget, RunSpec, RunTarget, test_support};

    use super::{GithubTokenRequest, github_token_allowed};

    fn spec(permissions: &[(&str, &str)], additional: &[&str]) -> RunSpec {
        let mut spec = RunSpec {
            target: Some(RunTarget::Git(GitRunTarget {
                repo:   "acme/app".to_string(),
                branch: "main".to_string(),
                tag:    None,
                sha:    None,
            })),
            ..test_support::test_run_spec()
        };
        let github = &mut spec.settings.run.integrations.github;
        for (key, level) in permissions {
            github
                .permissions
                .insert((*key).to_string(), InterpString::parse(level));
        }
        for slug in additional {
            github.additional_repositories.insert(slug.parse().unwrap());
        }
        spec
    }

    fn request(owner: &str, repos: &[&str], permissions: &[(&str, &str)]) -> GithubTokenRequest {
        GithubTokenRequest {
            owner:        owner.to_string(),
            repositories: repos.iter().map(|repo| (*repo).to_string()).collect(),
            permissions:  permissions
                .iter()
                .map(|(key, level)| ((*key).to_string(), serde_json::json!(level)))
                .collect(),
        }
    }

    #[test]
    fn target_repository_gets_clone_push_and_pull_request_permissions() {
        let spec = spec(&[], &[]);
        for permissions in [
            [("contents", "read")].as_slice(),
            &[("contents", "write")],
            &[("pull_requests", "write")],
        ] {
            github_token_allowed(&spec, &request("acme", &["app"], permissions)).unwrap();
        }
    }

    #[test]
    fn other_repositories_and_owners_are_refused() {
        let spec = spec(&[], &[]);
        assert!(
            github_token_allowed(&spec, &request("acme", &["other"], &[("contents", "read")]))
                .is_err()
        );
        assert!(
            github_token_allowed(&spec, &request("evil", &["app"], &[("contents", "read")]))
                .is_err()
        );
        assert!(
            github_token_allowed(&spec, &request("acme", &[], &[("contents", "read")])).is_err()
        );
    }

    #[test]
    fn permissions_beyond_the_run_are_refused() {
        let spec = spec(&[], &[]);
        for permissions in [
            [("contents", "admin")].as_slice(),
            &[("administration", "write")],
            &[("issues", "read")],
            &[("workflows", "write")],
        ] {
            assert!(
                github_token_allowed(&spec, &request("acme", &["app"], permissions)).is_err(),
                "{permissions:?}"
            );
        }
    }

    #[test]
    fn declared_permissions_and_repositories_are_allowed() {
        let spec = spec(&[("issues", "write"), ("contents", "read")], &["acme/lib"]);
        github_token_allowed(
            &spec,
            &request("acme", &["app", "lib"], &[
                ("issues", "write"),
                ("contents", "read"),
            ]),
        )
        .unwrap();
        assert!(
            github_token_allowed(&spec, &request("acme", &["app"], &[("issues", "admin")]))
                .is_err()
        );
    }

    #[test]
    fn runs_without_a_github_target_get_nothing() {
        let spec = test_support::test_run_spec();
        assert!(
            github_token_allowed(&spec, &request("acme", &["app"], &[("contents", "read")]))
                .is_err()
        );
    }
}
