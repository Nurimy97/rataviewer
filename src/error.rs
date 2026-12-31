use std::io::{self, IsTerminal, Write};
use std::path::Path;

pub(crate) struct AppError {
    message: String,
    reason: Option<String>,
    hint: Option<String>,
    usage: bool,
}

impl AppError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            reason: None,
            hint: None,
            usage: false,
        }
    }

    pub(crate) fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub(crate) fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub(crate) fn usage(mut self) -> Self {
        self.usage = true;
        self
    }
}

pub(crate) fn print_usage(out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "Usage:")?;
    writeln!(out, "  rataviewer <file.evtx>")?;
    writeln!(out, "  rataviewer <folder>")?;
    Ok(())
}

pub(crate) fn print_error(err: &AppError) {
    let color = io::stderr().is_terminal();
    let (red, bold, dim, yellow, reset) = if color {
        ("\x1b[1;31m", "\x1b[1m", "\x1b[2m", "\x1b[33m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };

    eprintln!("{red}error:{reset} {bold}{}{reset}", err.message);
    if let Some(reason) = &err.reason {
        eprintln!("  {dim}reason:{reset} {reason}");
    }
    if err.usage {
        eprintln!();
        let _ = print_usage(&mut io::stderr());
    }
    if let Some(hint) = &err.hint {
        eprintln!("\n{yellow}hint:{reset} {hint}");
    }
}

pub(crate) fn print_warning(message: &str) {
    if io::stderr().is_terminal() {
        eprintln!("\x1b[1;33mwarning:\x1b[0m {message}");
    } else {
        eprintln!("warning: {message}");
    }
}

pub(crate) fn terminal_error(err: io::Error) -> AppError {
    AppError::new("terminal interface error")
        .reason(err.to_string())
        .hint("make sure rataviewer is running in an interactive terminal.")
}

pub(crate) fn path_error(path: &Path, err: io::Error) -> AppError {
    match err.kind() {
        io::ErrorKind::NotFound => AppError::new(format!("path not found: `{}`", path.display()))
            .hint("check that the path exists and is spelled correctly."),
        io::ErrorKind::PermissionDenied => {
            AppError::new(format!("permission denied: `{}`", path.display()))
                .hint("check that you have read access to this path.")
        }
        _ => AppError::new(format!("could not access: `{}`", path.display()))
            .reason(err.to_string())
            .hint("check the path and try again."),
    }
}

pub(crate) fn evtx_error(path: &Path, err: impl ToString) -> AppError {
    AppError::new(format!("could not open EVTX file: `{}`", path.display()))
        .reason(err.to_string())
        .hint("make sure the file is a valid Windows Event Log (.evtx) and is readable.")
}
