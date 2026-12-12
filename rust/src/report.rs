use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

/// Final run status matching Go's numeric convention (`Finish < Timeout < Cancel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RunStatus {
    Finish = 0,
    Timeout = 1,
    Cancel = 2,
}

impl RunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Finish => "Finish",
            Self::Timeout => "Timeout",
            Self::Cancel => "Cancel",
        }
    }
}

/// Per-run atomic metrics and completion signal.
///
/// Unlike Go's package-level singleton `Result`/`DoneChan`, each run owns an
/// `Arc<StressReport>`, so tests can run concurrently in the same process.
pub struct StressReport {
    pub send_count: AtomicU64,
    pub recv_ans_count: AtomicU64,
    pub recv_no_ans_count: AtomicU64,
    pub timeout_count: AtomicU64,
    pub other_count: AtomicU64,
    pub stop_sock_count: AtomicU64,

    pub recv_last_time_ns: AtomicI64,
    pub send_last_time_ns: AtomicI64,

    done: AtomicBool,
    done_lock: Mutex<bool>,
    done_cvar: Condvar,
    done_notify: Notify,
}

impl Default for StressReport {
    fn default() -> Self {
        Self::new()
    }
}

impl StressReport {
    pub fn new() -> Self {
        Self {
            send_count: AtomicU64::new(0),
            recv_ans_count: AtomicU64::new(0),
            recv_no_ans_count: AtomicU64::new(0),
            timeout_count: AtomicU64::new(0),
            other_count: AtomicU64::new(0),
            stop_sock_count: AtomicU64::new(0),
            recv_last_time_ns: AtomicI64::new(0),
            send_last_time_ns: AtomicI64::new(0),
            done: AtomicBool::new(false),
            done_lock: Mutex::new(false),
            done_cvar: Condvar::new(),
            done_notify: Notify::new(),
        }
    }

    pub fn processed(&self) -> u64 {
        self.recv_ans_count.load(Ordering::Relaxed)
            + self.recv_no_ans_count.load(Ordering::Relaxed)
            + self.timeout_count.load(Ordering::Relaxed)
            + self.other_count.load(Ordering::Relaxed)
    }

    pub fn record_send_time(&self, start: Instant) {
        self.send_last_time_ns
            .store(start.elapsed().as_nanos() as i64, Ordering::Relaxed);
    }

    pub fn record_recv_time(&self, start: Instant) {
        self.recv_last_time_ns
            .store(start.elapsed().as_nanos() as i64, Ordering::Relaxed);
    }

    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    pub fn signal_done(&self) {
        if !self.done.swap(true, Ordering::AcqRel) {
            {
                let mut g = self.done_lock.lock().unwrap();
                *g = true;
            }
            self.done_cvar.notify_all();
            self.done_notify.notify_waiters();
        }
    }

    pub fn maybe_signal_done(&self, expected: u64) {
        if self.processed() >= expected {
            self.signal_done();
        }
    }

    pub fn wait_done_sync(&self) {
        if self.is_done() {
            return;
        }
        let mut g = self.done_lock.lock().unwrap();
        while !*g {
            g = self.done_cvar.wait(g).unwrap();
        }
    }

    /// Waits for `done` up to `timeout`. Returns `true` if `done` fired before timeout.
    pub fn wait_done_timeout_sync(&self, timeout: Duration) -> bool {
        if self.is_done() {
            return true;
        }
        let deadline = Instant::now() + timeout;
        let mut g = self.done_lock.lock().unwrap();
        while !*g {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, res) = self.done_cvar.wait_timeout(g, deadline - now).unwrap();
            g = guard;
            if res.timed_out() {
                return *g;
            }
        }
        true
    }

    pub async fn wait_done_async(&self) {
        if self.is_done() {
            return;
        }
        let notified = self.done_notify.notified();
        tokio::pin!(notified);
        if self.is_done() {
            return;
        }
        notified.await;
    }

    /// Idle watchdog (synchronous): returns `true` on idle timeout, `false` on `done`.
    pub fn watch_idle_sync(&self, idle: Duration) -> bool {
        let poll = idle
            .min(Duration::from_millis(100))
            .max(Duration::from_millis(1));
        let mut last = self.processed();
        let mut last_change = Instant::now();

        loop {
            if self.wait_done_timeout_sync(poll) {
                return false;
            }
            let p = self.processed();
            let now = Instant::now();
            if p != last {
                last = p;
                last_change = now;
            } else if now.saturating_duration_since(last_change) >= idle {
                return true;
            }
        }
    }

    /// Idle watchdog (async): returns `true` on idle timeout, `false` on `done`.
    pub async fn watch_idle_async(&self, idle: Duration) -> bool {
        let poll = idle
            .min(Duration::from_millis(100))
            .max(Duration::from_millis(1));
        let mut interval = tokio::time::interval(poll);
        interval.tick().await; // consume immediate first tick

        let mut last = self.processed();
        let mut last_change = Instant::now();

        loop {
            if self.is_done() {
                return false;
            }
            tokio::select! {
                biased;
                _ = self.wait_done_async() => return false,
                _ = interval.tick() => {
                    let p = self.processed();
                    let now = Instant::now();
                    if p != last {
                        last = p;
                        last_change = now;
                    } else if now.saturating_duration_since(last_change) >= idle {
                        return true;
                    }
                }
            }
        }
    }

    /// Formats the summary report identically to Go's `report()`.
    pub fn format_summary(
        &self,
        elapsed: Duration,
        concurrency: usize,
        status: RunStatus,
        send_only: bool,
    ) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "\nRun Time:\t {:.6}s", elapsed.as_secs_f64());
        let _ = writeln!(out, "Concurrency:\t {concurrency}");
        let _ = writeln!(out, "Status:\t\t {}", status.as_str());
        let _ = writeln!(
            out,
            "======================================================"
        );

        let send_count = self.send_count.load(Ordering::Relaxed);
        let send_last_secs =
            Duration::from_nanos(self.send_last_time_ns.load(Ordering::Relaxed).max(0) as u64)
                .as_secs_f64();
        let _ = writeln!(out, "Send:\t\t {send_count}");
        let _ = writeln!(out, "  LastTime:\t {:.6}s", send_last_secs);
        let _ = writeln!(
            out,
            "  AvgTime:\t {:.6}s",
            safe_div(send_last_secs, send_count as f64)
        );
        let _ = writeln!(
            out,
            "  Send TPS:\t {:.0}",
            safe_div(send_count as f64, send_last_secs)
        );

        if send_only {
            return out;
        }

        let ans = self.recv_ans_count.load(Ordering::Relaxed);
        let no_ans = self.recv_no_ans_count.load(Ordering::Relaxed);
        let recv_count = ans + no_ans;
        let recv_last_secs =
            Duration::from_nanos(self.recv_last_time_ns.load(Ordering::Relaxed).max(0) as u64)
                .as_secs_f64();
        let _ = writeln!(out, "Recv:\t\t {recv_count}");
        let _ = writeln!(out, "  LastTime:\t {:.6}s", recv_last_secs);
        let _ = writeln!(
            out,
            "  AvgTime:\t {:.6}s",
            safe_div(recv_last_secs, recv_count as f64)
        );
        let _ = writeln!(
            out,
            "  Recv TPS:\t {:.0}",
            safe_div(recv_count as f64, recv_last_secs)
        );
        let _ = writeln!(out, "  QType:");
        let _ = writeln!(out, "    Answer:\t {ans}");
        let _ = writeln!(out, "    NoAnswer:\t {no_ans}");
        let _ = writeln!(
            out,
            "    Timeout:\t {}",
            self.timeout_count.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "    Other:\t {}",
            self.other_count.load(Ordering::Relaxed)
        );
        out
    }
}

pub fn safe_div(a: f64, b: f64) -> f64 {
    let v = a / b;
    if v.is_finite() { v } else { 0.0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn test_safe_div_never_nan_or_inf() {
        assert_eq!(safe_div(0.0, 0.0), 0.0);
        assert_eq!(safe_div(10.0, 0.0), 0.0);
        assert_eq!(safe_div(10.0, 2.0), 5.0);
    }

    #[test]
    fn test_watch_idle_returns_false_on_done() {
        let rep = Arc::new(StressReport::new());
        let rep2 = Arc::clone(&rep);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            rep2.signal_done();
        });
        assert!(!rep.watch_idle_sync(Duration::from_secs(2)));
    }

    #[test]
    fn test_watch_idle_times_out_when_stalled() {
        let rep = StressReport::new();
        assert!(rep.watch_idle_sync(Duration::from_millis(50)));
    }
}
