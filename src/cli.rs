use std::fs;
use std::io;
use std::path::PathBuf;

use evtx::EvtxParser;

use crate::app::run;
use crate::error::{AppError, evtx_error, path_error, print_usage, print_warning, terminal_error};
use crate::loader::{LoadReport, collect_evtx_files, load_events};
use crate::ui::select_files;

pub(crate) fn print_help() {
    println!("rataviewer - browse Windows Event Log (.evtx) files in the terminal");
    println!();
    let _ = print_usage(&mut io::stdout());
    println!();
    println!("Arguments:");
    println!("  <file.evtx>  Open a single event log");
    println!("  <folder>     Scan a folder recursively and pick files to load");
    println!();
    println!("Options:");
    println!("  -h, --help     Show this help");
    println!("  -V, --version  Show the version");
    println!();
    println!("Actions:");
    println!("  Search  Free text, phrases, -Field, -Regex, -After/-Before and OR");
    println!("  Copy    Copy the selected event to the clipboard");
    println!("  Export  Write the filtered view to .csv, .jsonl or .xml");
    println!("  Export event  Write only the highlighted event");
    println!("  Pivot   Filter by a field value from the selected event");
    println!("  Help    Show the in-app key bindings");
    println!("  Close   Close the actions menu");
    println!("  Exit    Quit");
}

pub(crate) fn run_app() -> Result<(), AppError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => {
            return Err(AppError::new("missing input path")
                .usage()
                .hint("run `rataviewer --help` for all options."));
        }
        Some("-h" | "--help") => {
            print_help();
            return Ok(());
        }
        Some("-V" | "--version") => {
            println!("rataviewer {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => {}
    }

    let path = PathBuf::from(args.join(" "));
    let metadata = fs::metadata(&path).map_err(|err| path_error(&path, err))?;

    let files = if metadata.is_dir() {
        let files = collect_evtx_files(&path).map_err(|err| {
            AppError::new(format!("could not read folder: `{}`", path.display()))
                .reason(err.to_string())
                .hint("check that the folder exists and you have permission to read it.")
        })?;
        if files.is_empty() {
            return Err(AppError::new(format!(
                "no .evtx files found in `{}`",
                path.display()
            ))
            .hint("the folder is searched recursively; add Windows Event Log files ending in .evtx or pass one directly."));
        }
        let mut terminal = ratatui::try_init().map_err(terminal_error)?;
        let selection = select_files(&mut terminal, &path, &files);
        ratatui::restore();
        match selection.map_err(terminal_error)? {
            Some(files) => files,
            None => return Ok(()),
        }
    } else if metadata.is_file() {
        if metadata.len() == 0 {
            return Err(
                AppError::new(format!("file is empty: `{}`", path.display()))
                    .hint("check that the event log was exported completely."),
            );
        }
        let is_evtx = path
            .extension()
            .map(|ext| ext.eq_ignore_ascii_case("evtx"))
            .unwrap_or(false);
        if !is_evtx {
            return Err(
                AppError::new(format!("not an .evtx file: `{}`", path.display())).hint(
                    "pass a Windows Event Log file ending in .evtx, or a folder containing them.",
                ),
            );
        }
        if let Err(err) = EvtxParser::from_path(&path) {
            return Err(evtx_error(&path, err));
        }
        vec![path]
    } else {
        return Err(
            AppError::new(format!("unsupported path: `{}`", path.display()))
                .hint("pass an .evtx file or a folder containing .evtx files."),
        );
    };

    let mut terminal = ratatui::try_init().map_err(terminal_error)?;
    let (events, report) = match load_events(&mut terminal, &files) {
        Ok(result) => result,
        Err(err) => {
            ratatui::restore();
            return Err(err);
        }
    };
    let result = run(&mut terminal, events, report.clone());
    ratatui::restore();
    print_load_report(&report);
    result.map_err(terminal_error)
}

pub(crate) fn print_load_report(report: &LoadReport) {
    if !report.failed_files.is_empty() {
        let count = report.failed_files.len();
        let noun = if count == 1 { "file" } else { "files" };
        print_warning(&format!("skipped {count} {noun} that could not be read:"));
        for (path, reason) in &report.failed_files {
            eprintln!("  {}: {reason}", path.display());
        }
    }
    if report.skipped_records > 0 {
        let count = report.skipped_records;
        let noun = if count == 1 { "record" } else { "records" };
        print_warning(&format!("skipped {count} unreadable {noun}"));
    }
}
