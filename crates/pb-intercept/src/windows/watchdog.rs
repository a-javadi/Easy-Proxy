//! Dedicated OS-thread watchdog for the Windows WinDivert packet workers (Section 8.9).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tracing::error;

pub struct WatchdogState {
    epoch: Instant,
    slots: Vec<AtomicU64>,
    tripped: AtomicBool,
    stop: AtomicBool,
}

impl WatchdogState {
    pub fn new(num_workers: usize) -> Self {
        Self {
            epoch: Instant::now(),
            slots: (0..num_workers.max(1)).map(|_| AtomicU64::new(0)).collect(),
            tripped: AtomicBool::new(false),
            stop: AtomicBool::new(false),
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    #[inline]
    pub fn mark_busy(&self, worker_idx: usize) {
        if let Some(slot) = self.slots.get(worker_idx) {
            slot.store(self.now_ms(), Ordering::Release);
        }
    }

    #[inline]
    pub fn mark_idle(&self, worker_idx: usize) {
        if let Some(slot) = self.slots.get(worker_idx) {
            slot.store(0, Ordering::Release);
        }
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::Acquire)
    }

    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }
}

pub struct WatchdogHandle {
    state: Arc<WatchdogState>,
    thread: Option<JoinHandle<()>>,
}

impl WatchdogHandle {
    pub fn spawn<F>(
        state: Arc<WatchdogState>,
        check_interval: Duration,
        stall_threshold: Duration,
        on_stall: F,
    ) -> std::io::Result<Self>
    where
        F: FnOnce(usize, u64) + Send + 'static,
    {
        let st = Arc::clone(&state);
        let threshold_ms = u64::try_from(stall_threshold.as_millis()).unwrap_or(2_000);

        let thread = thread::Builder::new()
            .name("pb-watchdog".into())
            .spawn(move || {
                let mut cb = Some(on_stall);
                while !st.stop.load(Ordering::Acquire) {
                    thread::sleep(check_interval);
                    if st.stop.load(Ordering::Acquire) {
                        break;
                    }
                    let now_ms = st.now_ms();
                    for (idx, slot) in st.slots.iter().enumerate() {
                        let started = slot.load(Ordering::Acquire);
                        if started != 0 && now_ms.saturating_sub(started) > threshold_ms {
                            let elapsed = now_ms.saturating_sub(started);
                            error!(
                                worker = idx,
                                stalled_ms = elapsed,
                                "WATCHDOG FIRED: packet worker stalled; releasing WinDivert handles"
                            );
                            st.tripped.store(true, Ordering::Release);
                            if let Some(f) = cb.take() {
                                f(idx, elapsed);
                            }
                            return;
                        }
                    }
                }
            })?;

        Ok(Self {
            state,
            thread: Some(thread),
        })
    }

    pub fn stop(mut self) {
        self.state.request_stop();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for WatchdogHandle {
    fn drop(&mut self) {
        self.state.request_stop();
    }
}
