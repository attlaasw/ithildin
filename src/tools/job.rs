//! A tool's background work: one run at a time, cancellable.
//!
//! Each run gets a number; messages carry it, and the tool ignores any from
//! a run that is no longer current (stopped, replaced, or finished). Async
//! tasks are aborted; blocking work (ICMP probing on a `spawn_blocking`
//! thread) can't be aborted, so it polls the run's cancel flag instead.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::task::JoinHandle;

/// Shared with blocking work: set when the run is stopped.
#[derive(Debug, Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    fn set(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub struct Job {
    run: u64,
    handle: Option<JoinHandle<()>>,
    cancel: Cancel,
}

impl Job {
    /// Stops any current run and starts a new one; `spawn` receives the run
    /// number and cancel flag and returns the task.
    pub fn start(&mut self, spawn: impl FnOnce(u64, Cancel) -> JoinHandle<()>) -> u64 {
        self.stop();
        self.run += 1;
        self.cancel = Cancel::default();
        self.handle = Some(spawn(self.run, self.cancel.clone()));
        self.run
    }

    pub fn stop(&mut self) {
        self.cancel.set();
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }

    pub fn running(&self) -> bool {
        self.handle.as_ref().is_some_and(|h| !h.is_finished())
    }

    /// True if `run` is the current run and still wanted.
    pub fn is_current(&self, run: u64) -> bool {
        run == self.run && self.handle.is_some()
    }

    /// Marks the current run as done (its task has sent its last message).
    pub fn finish(&mut self, run: u64) {
        if run == self.run {
            self.handle = None;
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.stop();
    }
}
