//! The pull worker runtime: a run's worker on another machine.
//!
//! With `FABRO_WORKER_RUNTIME=pull` the server starts no worker process.
//! [`PullWorkerRuntime::start`] offers the run's launch to the pool, and a
//! worker agent (`fabro worker-agent`, on any machine that can reach the
//! API) takes it with a long poll, runs `fabro __run-worker` itself, and
//! reports back:
//!
//! - `acquire` hands the agent the run id, the mode and the run's worker token,
//!   and makes the offer a **lease** held by that agent;
//! - `heartbeat` keeps the lease alive and answers whether the server wants the
//!   worker stopped;
//! - `exit` ends the lease with the worker's exit status.
//!
//! Everything else the worker does already goes over the API with its worker
//! token. The run's `wait` future resolves when the lease ends: on the
//! agent's `exit`, on the server's `force_stop`, or when no heartbeat arrives
//! for the lease's time to live. The last is how a lost machine (a preempted
//! Spot VM) frees its run: the server sees an abnormal worker exit, releases
//! the run's Petri lease, and a worker that comes back finds its writes
//! refused (`petri_stale_owner`). Its agent's next heartbeat gets `404` and
//! it stops the worker.
//!
//! The pool is in memory, and a server restart forgets its offers and
//! leases, but not the runs: a pull-mode server leaves its runs in flight
//! when it shuts down, and the next server offers each one again in resume
//! mode, as after a crash. A resume needs the workspace the run already has,
//! which lives on the machine of the agent that ran it, so each agent names
//! the runs it holds a directory for when it asks for work (`resumable`),
//! and a resume offer waits [`WorkerPool::resume_grace`] for that agent
//! before any agent may take it.

use std::collections::{HashMap, VecDeque};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use fabro_types::RunId;
use serde::Serialize;
use tokio::io::AsyncRead;
use tokio::sync::{Notify, oneshot};
use tracing::{info, warn};

use crate::worker_runtime::{
    StartedWorker, WorkerExit, WorkerLaunchSpec, WorkerRef, WorkerRuntime,
};

/// How long a lease lives without a heartbeat, unless
/// `FABRO_WORKER_LEASE_TTL_SECS` says otherwise.
pub(crate) const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(30);

/// What an agent receives when it takes a run.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Assignment {
    pub(crate) lease_id:                String,
    pub(crate) run_id:                  String,
    pub(crate) mode:                    String,
    pub(crate) worker_token:            String,
    pub(crate) heartbeat_interval_secs: u64,
}

pub(crate) struct WorkerPool {
    state:        Mutex<PoolState>,
    offered:      Notify,
    lease_ttl:    Duration,
    /// How long a resume offer waits for the agent that holds the run's
    /// workspace before any agent may take it.
    resume_grace: Duration,
}

/// The pool as the API lists it: who runs what, and what waits.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct PoolSnapshot {
    pub(crate) leases: Vec<LeaseInfo>,
    pub(crate) offers: Vec<OfferInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct LeaseInfo {
    pub(crate) lease_id:  String,
    pub(crate) run_id:    String,
    pub(crate) agent:     String,
    /// Seconds since the agent's last heartbeat.
    pub(crate) idle_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct OfferInfo {
    pub(crate) run_id:      String,
    pub(crate) mode:        String,
    pub(crate) queued_secs: u64,
}

#[derive(Default)]
struct PoolState {
    queue:  VecDeque<Offer>,
    leases: HashMap<String, Lease>,
}

struct Offer {
    lease_id:     String,
    run_id:       RunId,
    mode:         &'static str,
    worker_token: String,
    queued_at:    Instant,
    exit:         oneshot::Sender<WorkerExit>,
}

struct Lease {
    run_id:         RunId,
    agent:          String,
    last_seen:      Instant,
    stop_requested: bool,
    exit:           oneshot::Sender<WorkerExit>,
    /// GitHub installation tokens minted for this lease's worker, revoked
    /// when the lease ends.
    github_tokens:  Vec<String>,
}

impl WorkerPool {
    pub(crate) fn new(lease_ttl: Duration) -> Arc<Self> {
        let pool = Arc::new(Self {
            state: Mutex::default(),
            offered: Notify::new(),
            lease_ttl,
            resume_grace: lease_ttl * 2 + Duration::from_secs(30),
        });
        spawn_reaper(Arc::downgrade(&pool));
        pool
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PoolState> {
        self.state.lock().expect("worker pool lock poisoned")
    }

    /// Queue a run's launch for the next agent that asks.
    fn offer(&self, spec: WorkerLaunchSpec) -> (String, oneshot::Receiver<WorkerExit>) {
        let lease_id = ulid::Ulid::new().to_string();
        let (exit, wait) = oneshot::channel();
        info!(run_id = %spec.run_id, lease_id, "Run offered to the worker pool");
        self.lock().queue.push_back(Offer {
            lease_id: lease_id.clone(),
            run_id: spec.run_id,
            mode: spec.mode,
            worker_token: spec.worker_token,
            queued_at: Instant::now(),
            exit,
        });
        self.offered.notify_waiters();
        (lease_id, wait)
    }

    /// Take the oldest offer `agent` may take, waiting up to `wait` for one.
    /// `resumable` names the runs the agent holds a directory for: a resume
    /// offer goes to such an agent first.
    pub(crate) async fn acquire(
        &self,
        agent: &str,
        resumable: &[String],
        wait: Duration,
    ) -> Option<Assignment> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            // Register for the next offer before looking, so an offer made
            // between the look and the wait is not missed.
            let mut notified = pin!(self.offered.notified());
            notified.as_mut().enable();
            if let Some(assignment) = self.take(agent, resumable) {
                return Some(assignment);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return None;
            }
        }
    }

    fn take(&self, agent: &str, resumable: &[String]) -> Option<Assignment> {
        let mut state = self.lock();
        let at = state.queue.iter().position(|offer| {
            offer.mode != "resume"
                || offer.queued_at.elapsed() >= self.resume_grace
                || resumable.contains(&offer.run_id.to_string())
        })?;
        let offer = state.queue.remove(at)?;
        info!(run_id = %offer.run_id, lease_id = offer.lease_id, agent, "Worker agent took a run");
        let assignment = Assignment {
            lease_id:                offer.lease_id.clone(),
            run_id:                  offer.run_id.to_string(),
            mode:                    offer.mode.to_string(),
            worker_token:            offer.worker_token,
            heartbeat_interval_secs: (self.lease_ttl.as_secs() / 3).max(1),
        };
        state.leases.insert(offer.lease_id, Lease {
            run_id:         offer.run_id,
            agent:          agent.to_string(),
            last_seen:      Instant::now(),
            stop_requested: false,
            exit:           offer.exit,
            github_tokens:  Vec::new(),
        });
        Some(assignment)
    }

    /// Who runs what, and what waits for an agent.
    pub(crate) fn snapshot(&self) -> PoolSnapshot {
        let state = self.lock();
        let mut leases: Vec<LeaseInfo> = state
            .leases
            .iter()
            .map(|(id, lease)| LeaseInfo {
                lease_id:  id.clone(),
                run_id:    lease.run_id.to_string(),
                agent:     lease.agent.clone(),
                idle_secs: lease.last_seen.elapsed().as_secs(),
            })
            .collect();
        leases.sort_by(|a, b| a.lease_id.cmp(&b.lease_id));
        let offers = state
            .queue
            .iter()
            .map(|offer| OfferInfo {
                run_id:      offer.run_id.to_string(),
                mode:        offer.mode.to_string(),
                queued_secs: offer.queued_at.elapsed().as_secs(),
            })
            .collect();
        PoolSnapshot { leases, offers }
    }

    /// Renew a lease. `Some(stop)` says whether the server wants the worker
    /// stopped; `None` means the lease is gone and the worker must stop.
    pub(crate) fn heartbeat(&self, lease_id: &str) -> Option<bool> {
        let mut state = self.lock();
        let lease = state.leases.get_mut(lease_id)?;
        lease.last_seen = Instant::now();
        Some(lease.stop_requested)
    }

    /// End a lease with the worker's exit, as its agent reports it. `false`
    /// when the lease was already gone (expired or force-stopped).
    pub(crate) fn finish(&self, lease_id: &str, code: Option<i32>, detail: String) -> bool {
        self.end(lease_id, WorkerExit { code, detail })
    }

    /// The live lease that holds `run_id`, if an agent holds the run and its
    /// heartbeats are current.
    pub(crate) fn live_lease_for_run(&self, run_id: &RunId) -> Option<String> {
        let state = self.lock();
        state
            .leases
            .iter()
            .find(|(_, lease)| {
                lease.run_id == *run_id && lease.last_seen.elapsed() < self.lease_ttl
            })
            .map(|(id, _)| id.clone())
    }

    /// Note a GitHub token minted for `lease_id`'s worker, to revoke when the
    /// lease ends. If the lease has already ended, revoke it now.
    pub(crate) fn record_github_token(&self, lease_id: &str, token: String) {
        let mut state = self.lock();
        if let Some(lease) = state.leases.get_mut(lease_id) {
            lease.github_tokens.push(token);
        } else {
            drop(state);
            revoke_github_tokens(lease_id.to_string(), vec![token]);
        }
    }

    fn end(&self, lease_id: &str, exit: WorkerExit) -> bool {
        let sender = {
            let mut state = self.lock();
            if let Some(lease) = state.leases.remove(lease_id) {
                revoke_github_tokens(lease_id.to_string(), lease.github_tokens);
                Some(lease.exit)
            } else if let Some(at) = state.queue.iter().position(|o| o.lease_id == lease_id) {
                state.queue.remove(at).map(|offer| offer.exit)
            } else {
                None
            }
        };
        match sender {
            Some(sender) => {
                let _ = sender.send(exit);
                true
            }
            None => false,
        }
    }

    fn request_stop(&self, lease_id: &str) {
        let queued = {
            let mut state = self.lock();
            if let Some(lease) = state.leases.get_mut(lease_id) {
                lease.stop_requested = true;
                false
            } else {
                state.queue.iter().any(|o| o.lease_id == lease_id)
            }
        };
        if queued {
            self.end(lease_id, WorkerExit {
                code:   None,
                detail: "stopped before any worker agent took the run".to_string(),
            });
        }
    }

    fn is_live(&self, lease_id: &str) -> bool {
        let state = self.lock();
        state
            .leases
            .get(lease_id)
            .is_some_and(|lease| lease.last_seen.elapsed() < self.lease_ttl)
            || state.queue.iter().any(|o| o.lease_id == lease_id)
    }

    /// End every lease whose agent has gone quiet.
    fn reap(&self) {
        let expired: Vec<(String, Lease)> = {
            let mut state = self.lock();
            let ids: Vec<String> = state
                .leases
                .iter()
                .filter(|(_, lease)| lease.last_seen.elapsed() >= self.lease_ttl)
                .map(|(id, _)| id.clone())
                .collect();
            ids.into_iter()
                .filter_map(|id| state.leases.remove(&id).map(|lease| (id, lease)))
                .collect()
        };
        for (lease_id, lease) in expired {
            let detail = format!(
                "worker lost: agent {} sent no heartbeat for {}s",
                lease.agent,
                self.lease_ttl.as_secs()
            );
            warn!(run_id = %lease.run_id, lease_id, agent = lease.agent, "{detail}");
            revoke_github_tokens(lease_id.clone(), lease.github_tokens);
            let _ = lease.exit.send(WorkerExit { code: None, detail });
        }
    }
}

/// Revoke the GitHub tokens an ended lease's worker held, so a worker that
/// outlives its lease (a machine that comes back) cannot reach GitHub with
/// them. Best effort: a token that fails to revoke still expires within the
/// hour.
fn revoke_github_tokens(lease_id: String, tokens: Vec<String>) {
    if tokens.is_empty() {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        let client = match fabro_http::http_client() {
            Ok(client) => client,
            Err(err) => {
                warn!(lease_id, error = %err, "no HTTP client to revoke GitHub tokens");
                return;
            }
        };
        let base_url = fabro_github::github_api_base_url();
        let mut revoked = 0;
        for token in &tokens {
            match fabro_github::revoke_installation_token(&client, &base_url, token).await {
                Ok(()) => revoked += 1,
                Err(err) => {
                    warn!(lease_id, error = %err, "revoking a worker's GitHub token failed")
                }
            }
        }
        tracing::info!(
            lease_id,
            revoked,
            of = tokens.len(),
            "Revoked the ended lease's GitHub tokens"
        );
    });
}

fn spawn_reaper(pool: Weak<WorkerPool>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            let Some(pool) = pool.upgrade() else { break };
            pool.reap();
        }
    });
}

pub(crate) struct PullWorkerRuntime {
    pool: Arc<WorkerPool>,
}

impl PullWorkerRuntime {
    pub(crate) fn new(pool: Arc<WorkerPool>) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl WorkerRuntime for PullWorkerRuntime {
    async fn start(&self, spec: WorkerLaunchSpec) -> Result<StartedWorker> {
        let (lease_id, exit) = self.pool.offer(spec);
        // The worker's stderr stays on its agent's machine.
        let stderr: Pin<Box<dyn AsyncRead + Send + 'static>> = Box::pin(tokio::io::empty());
        Ok(StartedWorker {
            worker_ref: WorkerRef::Pull { lease_id },
            stderr,
            wait: Box::pin(async move { exit.await.context("the worker pool dropped the lease") }),
        })
    }

    async fn request_stop(&self, worker_ref: &WorkerRef) {
        if let WorkerRef::Pull { lease_id } = worker_ref {
            self.pool.request_stop(lease_id);
        }
    }

    async fn force_stop(&self, worker_ref: &WorkerRef) {
        if let WorkerRef::Pull { lease_id } = worker_ref {
            self.pool.end(lease_id, WorkerExit {
                code:   None,
                detail: "force-stopped by the server".to_string(),
            });
        }
    }

    async fn is_alive(&self, worker_ref: &WorkerRef) -> bool {
        match worker_ref {
            WorkerRef::Pull { lease_id } => self.pool.is_live(lease_id),
            WorkerRef::Local { .. } => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(run_id: RunId) -> WorkerLaunchSpec {
        WorkerLaunchSpec {
            executable: "fabro".into(),
            server_target: String::new(),
            storage_dir: "/nonexistent".into(),
            run_dir: "/nonexistent".into(),
            run_id,
            mode: "start",
            worker_token: "token".to_string(),
            log_destination: fabro_types::settings::server::LogDestination::File,
            fabro_log: None,
            active_config_path: "/nonexistent".into(),
            github_app_private_key: None,
            fabro_home: "/nonexistent".into(),
        }
    }

    #[tokio::test]
    async fn an_agent_takes_an_offer_and_its_exit_ends_the_wait() {
        let pool = WorkerPool::new(Duration::from_secs(30));
        let runtime = PullWorkerRuntime::new(Arc::clone(&pool));
        let run_id = RunId::new();
        let started = runtime.start(spec(run_id)).await.unwrap();
        let assignment = pool.acquire("a1", &[], Duration::from_secs(1)).await.unwrap();
        assert_eq!(assignment.run_id, run_id.to_string());
        assert_eq!(pool.heartbeat(&assignment.lease_id), Some(false));
        assert!(runtime.is_alive(&started.worker_ref).await);
        assert!(pool.finish(&assignment.lease_id, Some(0), "exit 0".to_string()));
        let exit = started.wait.await.unwrap();
        assert!(exit.succeeded());
        assert_eq!(pool.heartbeat(&assignment.lease_id), None);
    }

    #[tokio::test]
    async fn acquire_waits_for_an_offer_and_times_out_without_one() {
        let pool = WorkerPool::new(Duration::from_secs(30));
        assert!(
            pool.acquire("a1", &[], Duration::from_millis(50))
                .await
                .is_none()
        );
        let waiter = {
            let pool = Arc::clone(&pool);
            tokio::spawn(async move { pool.acquire("a1", &[], Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _offer = pool.offer(spec(RunId::new()));
        assert!(waiter.await.unwrap().is_some());
    }

    #[tokio::test]
    async fn a_quiet_lease_expires_and_ends_the_wait_abnormally() {
        let pool = WorkerPool::new(Duration::from_millis(200));
        let (_, wait) = pool.offer(spec(RunId::new()));
        let assignment = pool.acquire("a1", &[], Duration::from_secs(1)).await.unwrap();
        let exit = tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(exit.code, None);
        assert!(exit.detail.contains("no heartbeat"), "{}", exit.detail);
        assert_eq!(pool.heartbeat(&assignment.lease_id), None);
    }

    #[tokio::test]
    async fn a_stop_request_reaches_the_agent_or_cancels_a_queued_offer() {
        let pool = WorkerPool::new(Duration::from_secs(30));
        let runtime = PullWorkerRuntime::new(Arc::clone(&pool));
        let leased = runtime.start(spec(RunId::new())).await.unwrap();
        let assignment = pool.acquire("a1", &[], Duration::from_secs(1)).await.unwrap();
        runtime.request_stop(&leased.worker_ref).await;
        assert_eq!(pool.heartbeat(&assignment.lease_id), Some(true));

        let queued = runtime.start(spec(RunId::new())).await.unwrap();
        runtime.request_stop(&queued.worker_ref).await;
        let exit = queued.wait.await.unwrap();
        assert!(!exit.succeeded());
    }

    #[tokio::test]
    async fn a_resume_offer_waits_for_the_agent_that_holds_the_run() {
        let pool = WorkerPool::new(Duration::from_secs(30));
        let run_id = RunId::new();
        let mut resume = spec(run_id);
        resume.mode = "resume";
        let _resumed = pool.offer(resume);
        let fresh_id = RunId::new();
        let _fresh = pool.offer(spec(fresh_id));

        // Another agent passes over the resume offer and takes the next one.
        let other = pool
            .acquire("other", &[], Duration::from_millis(50))
            .await
            .unwrap();
        assert_eq!(other.run_id, fresh_id.to_string());
        assert!(
            pool.acquire("other", &[], Duration::from_millis(50))
                .await
                .is_none()
        );
        let snapshot = pool.snapshot();
        assert_eq!(snapshot.offers.len(), 1);
        assert_eq!(snapshot.leases[0].agent, "other");

        // The agent that holds the run's directory takes it.
        let holder = pool
            .acquire("holder", &[run_id.to_string()], Duration::from_millis(50))
            .await
            .unwrap();
        assert_eq!(holder.run_id, run_id.to_string());
        assert_eq!(holder.mode, "resume");
    }

    #[tokio::test]
    async fn a_resume_offer_nobody_holds_goes_to_any_agent_after_the_grace() {
        // A 10 ms lease makes the grace 20 ms + 30 s; shorten it directly.
        let pool = Arc::new(WorkerPool {
            state:        Mutex::default(),
            offered:      Notify::new(),
            lease_ttl:    Duration::from_secs(30),
            resume_grace: Duration::from_millis(100),
        });
        let mut resume = spec(RunId::new());
        resume.mode = "resume";
        let _offer = pool.offer(resume);
        assert!(
            pool.acquire("other", &[], Duration::from_millis(20))
                .await
                .is_none()
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            pool.acquire("other", &[], Duration::from_millis(20))
                .await
                .is_some()
        );
    }
}
