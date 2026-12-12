//! `fabro worker-agent`: run the workers of a server that runs none itself.
//!
//! The server (started with `FABRO_WORKER_RUNTIME=pull`) offers each run's
//! launch to its worker pool. This agent takes one with a long poll, starts
//! `fabro __run-worker` for it on this machine, renews the run's lease while
//! the worker lives, and reports the worker's exit. The worker reaches the
//! server only over its API: it gets no `--storage-dir`, so it reads its
//! secrets from the server with its run's worker token.
//!
//! The agent authenticates as an operator (`fabro auth login --server …`).
//! It runs up to `--capacity` workers at once. When the server answers a
//! heartbeat with `stop`, the worker gets `SIGTERM`; when the lease is gone
//! (the server lost patience with this machine, or force-stopped the run),
//! the worker is killed, since its writes are already refused.
//!
//! A server that restarts offers its runs again in resume mode. A resume
//! needs the workspace the run already has, which is on the machine that
//! ran it, so the agent names the runs it has a directory for and is not
//! working on now each time it asks for work, and the server hands each of
//! them back to it.

#![allow(
    clippy::print_stderr,
    reason = "A worker agent's progress lines on stderr are its operator-facing output."
)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use fabro_client::{Client, WorkerAssignment};
use fabro_static::EnvVars;
use tokio::process::Command;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::{fs, time};
use tracing::{info, warn};

use crate::args::WorkerAgentArgs;
use crate::command_context::CommandContext;

/// How long one `acquire` waits for a run before asking again.
const ACQUIRE_WAIT_SECS: u64 = 20;
/// The pause after the server cannot be reached.
const RETRY_PAUSE: Duration = Duration::from_secs(5);
/// The most runs an agent names as resumable in one request: the newest.
const MAX_RESUMABLE: usize = 200;

/// The runs this agent's workers are on now.
type ActiveRuns = Arc<Mutex<HashSet<String>>>;

pub(crate) async fn execute(args: &WorkerAgentArgs, base_ctx: &CommandContext) -> Result<()> {
    let server = args
        .target
        .server
        .clone()
        .context("`--server` (or FABRO_SERVER) names the server whose runs this agent takes")?;
    let ctx = base_ctx.with_target(&args.target)?;
    let client = ctx.server().await?;
    let name = match &args.name {
        Some(name) => name.clone(),
        None => hostname().await,
    };
    let dir = args.dir.clone();
    fs::create_dir_all(dir.join("runs"))
        .await
        .with_context(|| format!("creating {}", dir.display()))?;
    let exe = std::env::current_exe().context("reading this executable's path")?;
    let slots = Arc::new(Semaphore::new(args.capacity.max(1)));
    eprintln!(
        "Worker agent {name}: taking runs from {server}, up to {} at once (state in {})",
        args.capacity.max(1),
        dir.display()
    );

    let active: ActiveRuns = Arc::default();
    loop {
        let permit = Arc::clone(&slots).acquire_owned().await?;
        let resumable = resumable_runs(&dir, &active).await;
        match client
            .acquire_worker_run(&name, &resumable, ACQUIRE_WAIT_SECS)
            .await
        {
            Ok(Some(assignment)) => {
                eprintln!(
                    "Worker agent {name}: took run {} ({}), lease {}",
                    assignment.run_id, assignment.mode, assignment.lease_id
                );
                let job = Job {
                    client: client.clone_for_reuse(),
                    exe:    exe.clone(),
                    server: server.clone(),
                    dir:    dir.clone(),
                    name:   name.clone(),
                };
                active
                    .lock()
                    .expect("active runs lock poisoned")
                    .insert(assignment.run_id.clone());
                let active = Arc::clone(&active);
                tokio::spawn(async move {
                    let run_id = assignment.run_id.clone();
                    job.run(assignment, permit).await;
                    active
                        .lock()
                        .expect("active runs lock poisoned")
                        .remove(&run_id);
                });
            }
            Ok(None) => drop(permit),
            Err(err) => {
                warn!(error = %err, "Taking a run from the worker pool failed");
                eprintln!("Worker agent {name}: cannot take runs: {err:#}");
                drop(permit);
                time::sleep(RETRY_PAUSE).await;
            }
        }
    }
}

struct Job {
    client: Client,
    exe:    PathBuf,
    server: String,
    dir:    PathBuf,
    name:   String,
}

impl Job {
    async fn run(self, assignment: WorkerAssignment, _permit: OwnedSemaphorePermit) {
        let lease = assignment.lease_id.clone();
        let (code, detail) = match self.supervise(&assignment).await {
            Ok(Some((code, detail))) => (code, detail),
            Ok(None) => return, // the lease is gone: nothing to report to
            Err(err) => (
                None,
                format!(
                    "worker agent {} could not run the worker: {err:#}",
                    self.name
                ),
            ),
        };
        eprintln!(
            "Worker agent {}: run {} worker exited: {detail}",
            self.name, assignment.run_id
        );
        if let Err(err) = self.client.report_worker_exit(&lease, code, &detail).await {
            warn!(lease, error = %err, "Reporting a worker's exit failed");
        }
    }

    /// Run the worker to its end. `Ok(None)` when the lease ended first and
    /// the worker was killed.
    async fn supervise(
        &self,
        assignment: &WorkerAssignment,
    ) -> Result<Option<(Option<i32>, String)>> {
        let run_dir = self.dir.join("runs").join(&assignment.run_id);
        fs::create_dir_all(&run_dir).await?;
        let log_path = run_dir.join("worker.log");
        let log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .await
            .with_context(|| format!("opening {}", log_path.display()))?
            .into_std()
            .await;
        let mut cmd = worker_command(&self.exe, &self.server, &self.dir, &run_dir, assignment);
        cmd.stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log));
        let mut child = cmd.spawn().context("starting the run's worker")?;
        let pid = child.id().context("the worker reported no PID")?;
        info!(run_id = assignment.run_id, pid, "Worker started");

        let mut beat = time::interval(Duration::from_secs(
            assignment.heartbeat_interval_secs.max(1),
        ));
        let mut stopping = false;
        loop {
            tokio::select! {
                status = child.wait() => {
                    let status = status.context("waiting on the worker")?;
                    let detail = format!("{status} (log: {})", log_path.display());
                    return Ok(Some((status.code(), detail)));
                }
                _ = beat.tick() => {
                    match self.client.heartbeat_worker_lease(&assignment.lease_id).await {
                        Ok(Some(true)) if !stopping => {
                            eprintln!("Worker agent {}: server asked run {} to stop", self.name, assignment.run_id);
                            fabro_proc::sigterm_process_group(pid);
                            stopping = true;
                        }
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            eprintln!(
                                "Worker agent {}: lease of run {} is gone; killing its worker",
                                self.name, assignment.run_id
                            );
                            fabro_proc::sigkill_process_group(pid);
                            let _ = child.wait().await;
                            return Ok(None);
                        }
                        // A missed heartbeat is not fatal: the lease outlives
                        // a few, and the server decides when it has waited
                        // long enough.
                        Err(err) => warn!(error = %err, "Worker lease heartbeat failed"),
                    }
                }
            }
        }
    }
}

fn worker_command(
    exe: &Path,
    server: &str,
    dir: &Path,
    run_dir: &Path,
    assignment: &WorkerAssignment,
) -> Command {
    let mut cmd = Command::new(exe);
    cmd.arg("__run-worker")
        .arg("--server")
        .arg(server)
        .arg("--run-dir")
        .arg(run_dir)
        .arg("--run-id")
        .arg(&assignment.run_id)
        .arg("--mode")
        .arg(&assignment.mode)
        .arg("--fabro-home")
        .arg(dir.join("home"))
        .stdin(Stdio::null())
        .env(EnvVars::FABRO_WORKER_TOKEN, &assignment.worker_token);
    #[cfg(unix)]
    fabro_proc::pre_exec_setpgid(cmd.as_std_mut());
    cmd
}

/// The runs this agent has a directory for and no worker on: the ones it
/// can resume, newest first (run ids sort by time).
async fn resumable_runs(dir: &Path, active: &ActiveRuns) -> Vec<String> {
    let mut names = Vec::new();
    let Ok(mut entries) = fs::read_dir(dir.join("runs")).await else {
        return names;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        if let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }
    {
        let active = active.lock().expect("active runs lock poisoned");
        names.retain(|name| !active.contains(name));
    }
    names.sort_unstable_by(|a, b| b.cmp(a));
    names.truncate(MAX_RESUMABLE);
    names
}

async fn hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .await
        .map(|name| name.trim().to_string())
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "worker-agent".to_string())
}
