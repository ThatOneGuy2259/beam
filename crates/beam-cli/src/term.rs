//! Terminal output: sizes, a one-line progress display, and yes/no prompts.

use std::io::{BufRead, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex};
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
/// at a time. No answer within `timeout` of asking, or no stdin at all, counts
/// as no. Time spent waiting for another question to finish counts too.
#[derive(Clone)]
pub struct Prompter {
    /// Lines from stdin.
    lines: Arc<Mutex<mpsc::Receiver<String>>>,
    /// Whether a question is on screen. Other questions wait their turn.
    asking: Arc<(Mutex<bool>, Condvar)>,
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
        Prompter::with_lines(rx, timeout, std::io::stdin().is_terminal())
    }

    fn with_lines(lines: mpsc::Receiver<String>, timeout: Duration, interactive: bool) -> Prompter {
        Prompter { lines: Arc::new(Mutex::new(lines)), asking: Arc::new((Mutex::new(false), Condvar::new())), timeout, interactive }
    }

    pub fn ask(&self, question: &str) -> bool {
        // The window starts when the question is asked, not when it is shown,
        // so a question still waiting its turn when the window ends is declined unseen.
        let deadline = Instant::now() + self.timeout;
        let (asking, turn) = &*self.asking;
        let (mut busy, wait) = turn.wait_timeout_while(asking.lock().unwrap(), self.timeout, |busy| *busy).unwrap();
        if wait.timed_out() {
            return false;
        }
        *busy = true;
        drop(busy);
        let answer = self.show(question, deadline.saturating_duration_since(Instant::now()));
        *asking.lock().unwrap() = false;
        turn.notify_all();
        answer
    }

    fn show(&self, question: &str, timeout: Duration) -> bool {
        let lines = self.lines.lock().unwrap();
        // A line someone typed before the question isn't an answer to it.
        // Piped answers are meant in order, so keep those.
        if self.interactive {
            while lines.try_recv().is_ok() {}
        }
        eprint!("{question} [y/N] ");
        let _ = std::io::stderr().flush();
        match lines.recv_timeout(timeout) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn questions_asked_together_are_all_declined_within_one_window() {
        let (_tx, rx) = mpsc::channel();
        let window = Duration::from_millis(500);
        let prompter = Prompter::with_lines(rx, window, false);
        let started = Instant::now();
        let asks: Vec<_> = (0..2)
            .map(|i| {
                let p = prompter.clone();
                thread::spawn(move || p.ask(&format!("Offer {i}. Accept?")))
            })
            .collect();
        for a in asks {
            assert!(!a.join().unwrap(), "an unanswered question counts as no");
        }
        let took = started.elapsed();
        assert!(took >= window && took < window * 3 / 2, "both declined after one window, took {took:?}");
    }

    #[test]
    fn piped_answers_answer_questions_in_order() {
        let (tx, rx) = mpsc::channel();
        let prompter = Prompter::with_lines(rx, Duration::from_millis(200), false);
        tx.send("y".to_string()).unwrap();
        tx.send("n".to_string()).unwrap();
        assert!(prompter.ask("First?"));
        assert!(!prompter.ask("Second?"));
        drop(tx);
        assert!(!prompter.ask("Third?"), "no more input counts as no");
    }
}
