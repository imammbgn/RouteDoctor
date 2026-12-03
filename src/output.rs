use crate::cli::{Color, Role};
use std::io::{self, IsTerminal, Write};

#[derive(Clone, Copy)]
pub struct Output {
    pub color: Color,
}

impl Output {
    fn color_enabled(&self, terminal: bool) -> bool {
        self.color != Color::Never
            && std::env::var_os("NO_COLOR").is_none()
            && (self.color == Color::Always
                || (terminal && std::env::var("TERM").as_deref() != Ok("dumb") && enable_color()))
    }
    pub fn text(&self, accent: bool, line: impl AsRef<str>) {
        let mut out = io::stdout().lock();
        let _ = writeln!(
            out,
            "{}",
            paint(
                self.color_enabled(io::stdout().is_terminal()),
                accent,
                line.as_ref()
            )
        );
        let _ = out.flush();
    }
    pub fn status(&self, warning: bool, label: &str, detail: impl AsRef<str>) {
        let enabled = self.color_enabled(io::stdout().is_terminal());
        let mut out = io::stdout().lock();
        let _ = out.write_all(render(enabled, warning, label, detail.as_ref()).as_bytes());
        let _ = out.flush();
    }
    pub fn banner(&self, role: Option<Role>, version: &str) {
        if role == Some(Role::Pivot) || std::env::var("ROUTEDOCTOR_NO_BANNER").as_deref() == Ok("1")
        {
            return;
        }
        let enabled = self.color_enabled(io::stderr().is_terminal());
        let _ = crate::doctor_brand::print_banner(
            &mut io::stderr().lock(),
            &paint(enabled, false, "RouteDoctor"),
            &paint(enabled, false, version),
        );
    }
}

fn paint(color: bool, accent: bool, text: &str) -> String {
    let (prefix, reset) = if color {
        (if accent { "\x1b[33m" } else { "\x1b[34m" }, "\x1b[0m")
    } else {
        ("", "")
    };
    format!("{prefix}{text}{reset}")
}

fn render(color: bool, warning: bool, label: &str, detail: &str) -> String {
    let eol = if cfg!(windows) { "\r\n" } else { "\n" };
    let mut safe = String::new();
    for c in detail.chars() {
        if c.is_control() {
            safe.extend(c.escape_default());
        } else {
            safe.push(c);
        }
    }
    format!(
        "{}{eol}",
        paint(color, warning, &format!("[{label}] {safe}"))
    )
}

#[cfg(not(windows))]
fn enable_color() -> bool {
    true
}

#[cfg(windows)]
fn enable_color() -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(which: u32) -> *mut c_void;
        fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut c_void, mode: u32) -> i32;
    }
    // SAFETY: OS-owned stdout handle, valid local DWORD pointer, no retained pointers.
    unsafe {
        let handle = GetStdHandle(-11i32 as u32);
        let mut mode = 0;
        GetConsoleMode(handle, &mut mode) != 0
            && SetConsoleMode(handle, mode | 0x0001 | 0x0004) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plain_output_has_no_escape_codes() {
        assert!(!render(false, false, "READY", "ready").contains('\x1b'));
    }
    #[test]
    fn only_two_status_colors() {
        assert!(render(true, false, "READY", "ready").starts_with("\x1b[34m"));
        assert!(render(true, true, "ERROR", "failed").starts_with("\x1b[33m"));
        assert!(!crate::doctor_brand::ART.contains('\x1b'));
    }
    #[test]
    fn status_escapes_control_characters_without_changing_unicode() {
        let line = render(false, false, "pivot", "host\x1b[2J\n[OK] palsu café");
        assert!(line.contains("host\\u{1b}[2J\\n[OK] palsu café"));
        assert_eq!(line.lines().count(), 1);
        assert!(!line.contains('\x1b'));
    }
}
