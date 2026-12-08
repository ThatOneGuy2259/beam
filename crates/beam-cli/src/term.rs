//! Terminal output: sizes, a one-line progress display, and yes/no prompts.

use std::io::{BufRead, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 { format!("{n} B") } else { format!("{v:.1} {}", UNITS[u]) }
}

/// Only one progress line is drawn at a time; concurrent transfers go without.
static PROGRESS_SHOWN: AtomicBool = AtomicBool::new(false);

/// A progress line on stderr, redrawn until dropped. Draws nothing unless
/// stderr is a terminal.
pub struct Progress {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Progress {
    pub fn show(label: String, bytes: Arc<AtomicU64>, total: u64) -> Progress {
        let stop = Arc::new(AtomicBool::new(false));
        let mine = std::io::stderr().is_terminal() && !PROGRESS_SHOWN.swap(true, Ordering::AcqRel);
        let thread = mine.then(|| {
            let stop = stop.clone();
            thread::spawn(move || {
                let started = Instant::now();
                while !stop.load(Ordering::Acquire) {
                    let done = bytes.load(Ordering::Relaxed);
                    let pct = (done * 100).checked_div(total).unwrap_or(100);
                    let rate = done as f64 / started.elapsed().as_secs_f64().max(1e-3);
                    eprint!(
                        "\r\x1b[2K{label}  {pct:>3}%  {} of {}  {}/s",
                        human_bytes(done),
                        human_bytes(total),
                        human_bytes(rate as u64)
                    );
                    let _ = std::io::stderr().flush();
                    thread::sleep(Duration::from_millis(200));
                }
                clear_progress();
                PROGRESS_SHOWN.store(false, Ordering::Release);
            })
        });
        Progress { stop, thread }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Erases a progress line, if one is on screen.
pub fn clear_progress() {
    if std::io::stderr().is_terminal() {
        eprint!("\r\x1b[2K");
    }
}

/// Asks yes/no questions on stderr and reads answers from stdin, one question
/// at a time. No answer within `timeout`, or no stdin at all, counts as no.
#[derive(Clone)]
pub struct Prompter {
    /// Lines from stdin. The mutex also makes concurrent questions wait their turn.
    lines: Arc<Mutex<mpsc::Receiver<String>>>,
    timeout: Duration,
    /// Whether a person is typing the answers, as opposed to a script piping them in.
    interactive: bool,
}

impl Prompter {
    pub fn new(timeout: Duration) -> Prompter {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in std::io::stdin().lock().lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Prompter { lines: Arc::new(Mutex::new(rx)), timeout, interactive: std::io::stdin().is_terminal() }
    }

    pub fn ask(&self, question: &str) -> bool {
        let lines = self.lines.lock().unwrap();
        // A line someone typed before the question isn't an answer to it.
        // Piped answers are meant in order, so keep those.
        if self.interactive {
            while lines.try_recv().is_ok() {}
        }
        eprint!("{question} [y/N] ");
        let _ = std::io::stderr().flush();
        match lines.recv_timeout(self.timeout) {
            Ok(answer) => {
                if !self.interactive {
                    eprintln!("{answer}");
                }
                matches!(answer.trim().to_lowercase().as_str(), "y" | "yes")
            }
            Err(RecvTimeoutError::Timeout) => {
                eprintln!("\nNo answer, declined.");
                false
            }
            Err(RecvTimeoutError::Disconnected) => {
                eprintln!("\nNo input to answer from, declined. Use --accept-from to accept without asking.");
                false
            }
        }
    }
}
