use std::env;
use std::io::{self, IsTerminal};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

pub const RESET: &str = "\x1b[0m";
pub const BOLD: &str = "\x1b[1m";
pub const DIM: &str = "\x1b[2m";
pub const RED: &str = "\x1b[31m";
pub const GREEN: &str = "\x1b[32m";
pub const YELLOW: &str = "\x1b[33m";
pub const CYAN: &str = "\x1b[36m";
const CHECK: &str = "\x1b[1;36m";

pub fn stdout_enabled() -> bool {
    colors_enabled(io::stdout().is_terminal())
}

pub fn stderr_enabled() -> bool {
    colors_enabled(io::stderr().is_terminal())
}

fn colors_enabled(is_terminal: bool) -> bool {
    is_terminal && env::var_os("NO_COLOR").is_none()
}

pub fn paint(text: &str, color: &str, enabled: bool) -> String {
    if enabled {
        format!("{color}{text}{RESET}")
    } else {
        text.to_string()
    }
}

pub fn progress(message: impl AsRef<str>) {
    if stderr_enabled() {
        eprintln!(
            "{} {}",
            paint("check", CHECK, true),
            paint(message.as_ref(), DIM, true)
        );
    } else {
        eprintln!("check: {}", message.as_ref());
    }
}

pub fn with_heartbeat<T>(message: &str, operation: impl FnOnce() -> T) -> T {
    with_heartbeat_every(message, Duration::from_secs(5), operation)
}

#[derive(Default)]
pub struct Dots {
    printed: bool,
}

impl Dots {
    pub fn tick(&mut self) {
        eprint!(".");
        let _ = io::Write::flush(&mut io::stderr());
        self.printed = true;
    }
}

impl Drop for Dots {
    fn drop(&mut self) {
        if self.printed {
            eprintln!();
        }
    }
}

fn with_heartbeat_every<T>(message: &str, interval: Duration, operation: impl FnOnce() -> T) -> T {
    let (done_tx, done_rx) = mpsc::channel();
    let message = message.to_string();
    let heartbeat = thread::spawn(move || {
        let started = Instant::now();
        while let Err(RecvTimeoutError::Timeout) = done_rx.recv_timeout(interval) {
            let elapsed = started.elapsed().as_secs().max(1);
            progress(format!("{message} ({elapsed}s elapsed)"));
        }
    });

    let result = operation();
    let _ = done_tx.send(());
    let _ = heartbeat.join();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_returns_operation_result() {
        let result = with_heartbeat_every("test", Duration::from_millis(10), || {
            thread::sleep(Duration::from_millis(25));
            42
        });
        assert_eq!(result, 42);
    }
}
