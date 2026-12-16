use std::env;
use std::io::{self, IsTerminal};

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
