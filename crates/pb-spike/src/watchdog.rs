//! Dedicated OS-thread watchdog that monitors packet workers and triggers
//! emergency WinDivert handle shutdown if any worker stalls.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tracing::{error, info};

/// Lock-free heartbeat state shared between packet workers and the watchdog thread.
pub struct WatchdogState {
    epoch: Instant,
    /// Per-worker `busy_since_ms` (0 means worker is idle / blocked in Recv).
    slots: Vec<AtomicU64>,
    tripped: AtomicBool,
    stop: AtomicBool,
}

impl WatchdogState {
    pub fn new(num_workers: usize) -> Self {
        let slots = (0..num_workers.max(1)).map(|_| AtomicU64::new(0)).collect();
        Self {
            epoch: Instant::now(),
            slots,
            tripped: AtomicBool::new(false),
            stop: AtomicBool::new(false),
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        // Never return 0 so 0 unambiguously means "idle".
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
    /// Spawns a dedicated OS thread (not a tokio task) checking workers every `check_interval`.
    /// If any worker remains busy longer than `stall_threshold`, invokes `on_stall` once.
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
            .name("approute-watchdog".into())
            .spawn(move || {
                let mut callback = Some(on_stall);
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
                            if let Some(cb) = callback.take() {
                                cb(idx, elapsed);
                            }
                            return;
                        }
                    }
                }
                info!("Watchdog thread exiting cleanly");
            })?;

        Ok(Self {
            state,
            thread: Some(thread),
        })
    }

    pub fn stop(mut self) {
        self.state.request_stop();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WatchdogHandle {
    fn drop(&mut self) {
        self.state.request_stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_fires_on_stalled_worker() {
        let state = Arc::new(WatchdogState::new(2));
        let fired = Arc::new(AtomicBool::new(false));
        let fired_clone = Arc::clone(&fired);

        let wd = WatchdogHandle::spawn(
            Arc::clone(&state),
            Duration::from_millis(20),
            Duration::from_millis(80),
            move |worker, _ms| {
                assert_eq!(worker, 1);
                fired_clone.store(true, Ordering::SeqCst);
            },
        )
        .unwrap();

        // Worker 0 is idle; worker 1 stays busy.
        state.mark_busy(1);
        thread::sleep(Duration::from_millis(200));

        assert!(fired.load(Ordering::SeqCst));
        assert!(state.is_tripped());
        wd.stop();
    }
}
