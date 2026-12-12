use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

/// Upper bound on burst/batch size (matches Go `stress.MaxBatch = 256`).
pub const MAX_BATCH: usize = 256;

/// Sub-threshold waits yield briefly instead of sleeping on a Condvar/futex,
/// avoiding Linux's default ~50us timer slack at high TPS.
const SPIN_WAIT_THRESHOLD: Duration = Duration::from_micros(150);

/// Sizes the token-bucket burst (and per-worker send batch) to ~10ms of traffic,
/// clamped to `[1, MAX_BATCH]`. Matches Go's `rateBurst`.
pub fn rate_burst(tps: u64) -> usize {
    (tps / 100).clamp(1, MAX_BATCH as u64) as usize
}

struct LimiterState {
    tokens: f64,
    last: Option<Instant>,
}

/// Shared token-bucket rate limiter supporting both synchronous OS threads
/// (UDP / fake-source hot loops) and async `tokio` tasks (TCP / DoT / DoH),
/// with immediate cancellation wakeup on Ctrl+C.
///
/// Mirrors `golang.org/x/time/rate.Limiter`'s reservation algorithm: callers
/// reserve `n` tokens under a brief mutex and sleep *outside* the lock.
pub struct RateLimiter {
    rate: f64,
    burst: usize,
    state: Mutex<LimiterState>,
    cancelled: AtomicBool,
    cancel_lock: Mutex<bool>,
    cancel_cvar: Condvar,
    cancel_notify: Notify,
}

impl RateLimiter {
    pub fn new(tps: u64, burst: usize) -> Self {
        let burst = burst.max(1);
        Self {
            rate: tps as f64,
            burst,
            state: Mutex::new(LimiterState {
                tokens: burst as f64,
                last: None,
            }),
            cancelled: AtomicBool::new(false),
            cancel_lock: Mutex::new(false),
            cancel_cvar: Condvar::new(),
            cancel_notify: Notify::new(),
        }
    }

    pub fn burst(&self) -> usize {
        self.burst
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Cancels all current and future `wait_n_*` calls immediately.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        {
            let mut g = self.cancel_lock.lock().unwrap();
            *g = true;
        }
        self.cancel_cvar.notify_all();
        self.cancel_notify.notify_waiters();
    }

    /// Reserves `n` tokens and returns how long the caller must wait before proceeding.
    fn reserve(&self, n: usize) -> Option<Duration> {
        if n == 0 {
            return Some(Duration::ZERO);
        }
        if self.rate <= 0.0 {
            // 0 TPS: allow only while tokens exist in initial burst, else block until cancel.
            let mut st = self.state.lock().unwrap();
            if st.tokens >= n as f64 {
                st.tokens -= n as f64;
                return Some(Duration::ZERO);
            }
            return None;
        }

        let now = Instant::now();
        let mut st = self.state.lock().unwrap();
        let last = *st.last.get_or_insert(now);
        let elapsed = now.saturating_duration_since(last).as_secs_f64();
        let replenished = (st.tokens + elapsed * self.rate).min(self.burst as f64);
        let remaining = replenished - (n as f64);
        st.tokens = remaining;
        st.last = Some(now);

        if remaining >= 0.0 {
            Some(Duration::ZERO)
        } else {
            let wait_secs = (-remaining) / self.rate;
            Some(Duration::from_secs_f64(wait_secs))
        }
    }

    /// Synchronous pacing for OS-thread workers. Returns `false` if cancelled.
    pub fn wait_n_sync(&self, n: usize) -> bool {
        if self.is_cancelled() {
            return false;
        }
        let wait = match self.reserve(n) {
            Some(d) if d.is_zero() => return true,
            Some(d) => d,
            None => {
                // Zero-rate limiter with no tokens: wait until cancelled.
                let mut g = self.cancel_lock.lock().unwrap();
                while !*g {
                    g = self.cancel_cvar.wait(g).unwrap();
                }
                return false;
            }
        };

        let deadline = Instant::now() + wait;
        if wait <= SPIN_WAIT_THRESHOLD {
            while Instant::now() < deadline {
                if self.is_cancelled() {
                    return false;
                }
                std::thread::yield_now();
            }
            return !self.is_cancelled();
        }

        let mut g = self.cancel_lock.lock().unwrap();
        while !*g {
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            let remaining = deadline - now;
            // Wake slightly early on high-TPS runs and finish the last few µs
            // without futex timer slack overshooting the deadline.
            if self.rate >= 10_000.0 && remaining <= SPIN_WAIT_THRESHOLD {
                drop(g);
                while Instant::now() < deadline {
                    if self.is_cancelled() {
                        return false;
                    }
                    std::thread::yield_now();
                }
                return !self.is_cancelled();
            }
            let sleep_for = if self.rate >= 10_000.0 {
                remaining.saturating_sub(Duration::from_micros(100))
            } else {
                remaining
            };
            if sleep_for.is_zero() {
                drop(g);
                while Instant::now() < deadline {
                    if self.is_cancelled() {
                        return false;
                    }
                    std::thread::yield_now();
                }
                return !self.is_cancelled();
            }
            let (guard, timeout_res) = self.cancel_cvar.wait_timeout(g, sleep_for).unwrap();
            g = guard;
            if timeout_res.timed_out() && !*g && Instant::now() >= deadline {
                return true;
            }
        }
        false
    }

    /// Asynchronous pacing for `tokio` tasks. Returns `false` if cancelled.
    pub async fn wait_n_async(&self, n: usize) -> bool {
        if self.is_cancelled() {
            return false;
        }
        let wait = match self.reserve(n) {
            Some(d) if d.is_zero() => return true,
            Some(d) => d,
            None => {
                while !self.is_cancelled() {
                    self.cancel_notify.notified().await;
                }
                return false;
            }
        };

        let notified = self.cancel_notify.notified();
        tokio::pin!(notified);
        // Re-check after creating the Notified future to avoid missed wakeups.
        if self.is_cancelled() {
            return false;
        }
        tokio::select! {
            biased;
            _ = &mut notified => !self.is_cancelled(),
            _ = tokio::time::sleep(wait) => !self.is_cancelled(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn test_rate_burst() {
        assert_eq!(rate_burst(0), 1);
        assert_eq!(rate_burst(3), 1);
        assert_eq!(rate_burst(100), 1);
        assert_eq!(rate_burst(3000), 30);
        assert_eq!(rate_burst(10_000), 100);
        assert_eq!(rate_burst(600_000), MAX_BATCH);
    }

    #[test]
    fn test_limiter_paces_and_cancels_promptly() {
        let lim = Arc::new(RateLimiter::new(100, 1));
        assert!(lim.wait_n_sync(1)); // consumes initial burst immediately
        let t0 = Instant::now();
        assert!(lim.wait_n_sync(1)); // ~10ms
        assert!(t0.elapsed() >= Duration::from_millis(5));

        // Very slow limiter cancelled from another thread wakes immediately.
        let slow = Arc::new(RateLimiter::new(1, 1));
        assert!(slow.wait_n_sync(1));
        let slow2 = Arc::clone(&slow);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            slow2.cancel();
        });
        let t1 = Instant::now();
        assert!(!slow.wait_n_sync(1));
        assert!(t1.elapsed() < Duration::from_millis(300));
    }

    #[test]
    fn test_limiter_high_tps_pacing_accuracy() {
        let target_tps = 10_000u64;
        let burst = rate_burst(target_tps); // 100
        let lim = RateLimiter::new(target_tps, burst);
        // Consume initial burst so we measure steady-state refill accuracy.
        assert!(lim.wait_n_sync(burst));
        let t0 = Instant::now();
        let mut sent = 0u64;
        for _ in 0..10 {
            assert!(lim.wait_n_sync(burst));
            sent += burst as u64;
        }
        let actual_tps = (sent as f64) / t0.elapsed().as_secs_f64();
        assert!(
            (9_000.0..=11_000.0).contains(&actual_tps),
            "steady-state TPS {actual_tps:.0} drifted too far from {target_tps}"
        );
    }
}
