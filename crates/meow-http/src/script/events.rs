//! The VM stays on its original blocking thread. Tokio owns the sockets,
//! and only one completed event crosses into JS per turn.
use super::client::{Client, HttpOptions, Jar};
use super::host::{Reply, Session};
use super::{MAX_BODY, MAX_SCRIPT_TIMEOUT, SLOTS};
use anyhow::{ensure, Context, Result};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Semaphore, SemaphorePermit};
use tokio::task::JoinSet;

const MAX_TIMERS: usize = 64;

pub(super) struct Budget(Mutex<usize>);

impl Budget {
    // Count cumulative transfers, including completed replies waiting for JS.
    pub fn charge(&self, bytes: usize) -> Result<()> {
        let mut left = self.0.lock();
        *left = left.checked_sub(bytes).context("script HTTP byte limit")?;
        Ok(())
    }
}

type Completion = (u32, Option<(Value, Reply)>);

pub(super) struct Events {
    pub cancelled: watch::Receiver<()>,
    permit: Option<SemaphorePermit<'static>>,
    timers: BTreeSet<(Instant, u32)>,
    requests: JoinSet<Completion>,
    background: JoinSet<()>,
    concurrent: Arc<Semaphore>,
    budget: Arc<Budget>,
    client: Arc<Client>,
    jar: Arc<Jar>,
    ready: Option<Value>,
    done: bool,
}

impl Events {
    pub fn new(
        permit: SemaphorePermit<'static>,
        cancelled: watch::Receiver<()>,
        client: Arc<Client>,
    ) -> Self {
        Self {
            cancelled,
            client,
            jar: Arc::default(),
            permit: Some(permit),
            timers: BTreeSet::new(),
            requests: JoinSet::new(),
            background: JoinSet::new(),
            concurrent: Arc::new(Semaphore::new(4)),
            budget: Arc::new(Budget(Mutex::new(4 * MAX_BODY))),
            ready: None,
            done: false,
        }
    }

    pub fn complete(&mut self) {
        self.done = true;
        self.timers.clear();
        self.requests = JoinSet::new();
    }

    pub fn take(&mut self) -> Option<Value> {
        self.ready.take()
    }

    pub fn timer(&mut self, id: u32, delay: u64) -> Result<()> {
        ensure!(
            !self.done && self.timers.len() < MAX_TIMERS,
            "script timer limit"
        );
        let delay = Duration::from_millis(delay).min(MAX_SCRIPT_TIMEOUT);
        self.timers.insert((Instant::now() + delay, id));
        Ok(())
    }

    pub fn clear(&mut self, id: u32) {
        self.timers.retain(|(_, current)| *current != id);
    }

    pub fn submit(
        &mut self,
        id: Option<u32>,
        method: String,
        options: HttpOptions,
        deadline: Instant,
        bytes: usize,
    ) -> Result<()> {
        ensure!(!self.done, "script completed");
        self.budget.charge(bytes)?;
        let concurrent = Arc::clone(&self.concurrent);
        let budget = Arc::clone(&self.budget);
        let client = Arc::clone(&self.client);
        let jar = Arc::clone(&self.jar);
        let work = async move {
            let _permit = concurrent.acquire().await?;
            client
                .fetch(&method, options, deadline, &budget, &jar)
                .await
        };
        let mut cancelled = self.cancelled.clone();
        let request = async move {
            tokio::select! {
                biased;
                _ = cancelled.changed() => None,
                result = tokio::time::timeout_at(deadline.into(), work) => result.ok().and_then(Result::ok),
            }
        };
        if let Some(id) = id {
            self.requests.spawn(async move { (id, request.await) });
        } else {
            self.background.spawn(async move {
                let _ = request.await;
            });
        }
        Ok(())
    }

    async fn wait(&mut self) -> Result<Option<Completion>> {
        let timer = self.timers.first().copied();
        if timer.is_none() && self.requests.is_empty() {
            while self.background.join_next().await.is_some() {}
            return Ok(None);
        }
        tokio::select! {
            biased;
            _ = async {
                if let Some((when, _)) = timer {
                    tokio::time::sleep_until(when.into()).await;
                }
            }, if timer.is_some() => {
                let (_, id) = self.timers.pop_first().context("missing timer")?;
                Ok(Some((id, None)))
            }
            completion = self.requests.join_next(), if !self.requests.is_empty() => {
                Ok(Some(completion.context("missing request")??))
            }
        }
    }
}

impl Session {
    pub fn next_turn(&mut self) -> Result<bool> {
        let execution_left = self.remaining()?;
        let events = &mut self.events;
        if events.timers.is_empty() && events.requests.is_empty() && events.background.is_empty() {
            return Ok(false);
        }

        // Release only the execution permit. A separate permit bounds the
        // total number of resident runtimes, including suspended sessions.
        events.permit.take();
        let deadline = self.deadline;
        let mut cancelled = events.cancelled.clone();
        let event = tokio::runtime::Handle::current().block_on(async {
            let wait = async {
                let event = events.wait().await?;
                events.permit = Some(SLOTS.acquire().await?);
                Ok::<_, anyhow::Error>(event)
            };
            tokio::select! {
                biased;
                _ = cancelled.changed() => anyhow::bail!("script cancelled"),
                result = tokio::time::timeout_at(deadline.into(), wait) => result?,
            }
        })?;
        // Resume the unused portion, including after callback-free I/O.
        self.execution_deadline = deadline.min(Instant::now() + execution_left);
        self.remaining()?;
        let Some((id, response)) = event else {
            return Ok(false);
        };
        let (metadata, body) = response.unzip();
        self.pending = body;
        self.events.ready = Some(json!({"id":id, "response":metadata}));
        Ok(true)
    }
}
