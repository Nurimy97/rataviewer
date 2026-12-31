use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use evtx::{EVTX_CHUNK_SIZE, EVTX_FILE_HEADER_SIZE, EvtxParser};
use ratatui::DefaultTerminal;
use serde_json::Value;

use crate::error::{AppError, terminal_error};
use crate::model::{LogEvent, event_from_json, load_descriptions, sort_events};
use crate::ui::draw_loading;

pub(crate) fn chunk_count(path: &Path) -> u64 {
    fs::metadata(path)
        .map(|meta| {
            meta.len().saturating_sub(EVTX_FILE_HEADER_SIZE as u64) / EVTX_CHUNK_SIZE as u64
        })
        .unwrap_or(0)
}

#[derive(Clone, Default)]
pub(crate) struct LoadReport {
    pub(crate) skipped_records: usize,
    pub(crate) failed_files: Vec<(PathBuf, String)>,
    pub(crate) first_record_error: Option<(PathBuf, String)>,
}

impl LoadReport {
    fn record_error(&mut self, path: &Path, reason: String) {
        self.skipped_records += 1;
        if self.first_record_error.is_none() {
            self.first_record_error = Some((path.to_path_buf(), reason));
        }
    }
}

pub(crate) fn load_events(
    terminal: &mut DefaultTerminal,
    paths: &[PathBuf],
) -> Result<(Vec<LogEvent>, LoadReport), AppError> {
    let started = Instant::now();
    let total_chunks: u64 = paths.iter().map(|path| chunk_count(path)).sum();
    let mut done_chunks = 0u64;
    let mut events = Vec::new();
    let mut report = LoadReport::default();

    draw_loading(
        terminal,
        0,
        total_chunks,
        0,
        paths.first().map(PathBuf::as_path),
    )
    .map_err(terminal_error)?;
    let descriptions = load_descriptions();

    for path in paths {
        let mut parser = match EvtxParser::from_path(path) {
            Ok(parser) => parser,
            Err(err) => {
                report.failed_files.push((path.clone(), err.to_string()));
                draw_loading(
                    terminal,
                    done_chunks,
                    total_chunks,
                    events.len(),
                    Some(path),
                )
                .map_err(terminal_error)?;
                continue;
            }
        };

        for chunk in parser.chunks_json_bytes(false) {
            for item in &chunk.items {
                if let evtx::RenderedChunkItem::Failed(err) = item {
                    let reason = err.to_string();
                    report.record_error(path, reason);
                }
            }
            for (_, record) in chunk.records() {
                let data: Value = match serde_json::from_slice(record) {
                    Ok(data) => data,
                    Err(err) => {
                        report.record_error(path, err.to_string());
                        continue;
                    }
                };
                if let Some(event) = event_from_json(&data, &descriptions, &path.to_string_lossy())
                {
                    events.push(event);
                } else {
                    report.record_error(path, "unrecognized event structure".to_string());
                }
            }

            done_chunks += 1;
            draw_loading(
                terminal,
                done_chunks,
                total_chunks,
                events.len(),
                Some(path),
            )
            .map_err(terminal_error)?;
        }
    }

    if events.is_empty() {
        if let Some((path, reason)) = report.failed_files.first() {
            let message = if paths.len() == 1 {
                format!("could not open EVTX file: `{}`", path.display())
            } else {
                format!(
                    "could not read any events from {} selected {}",
                    paths.len(),
                    if paths.len() == 1 { "file" } else { "files" }
                )
            };
            return Err(AppError::new(message)
                .reason(reason.clone())
                .hint("the file may be corrupted or incomplete."));
        }
        if report.skipped_records > 0 {
            let reason = report
                .first_record_error
                .as_ref()
                .map(|(_, reason)| reason.clone())
                .unwrap_or_else(|| "no readable records".to_string());
            let location = report
                .first_record_error
                .as_ref()
                .map(|(path, _)| format!(" in `{}`", path.display()))
                .unwrap_or_default();
            return Err(AppError::new(format!("no readable events found{location}"))
                .reason(reason)
                .hint("the log may be corrupted or incomplete."));
        }
        return Err(AppError::new(format!(
            "no events found in `{}`",
            paths
                .first()
                .map(|path| path.display().to_string())
                .unwrap_or_default()
        ))
        .hint("the event log is valid but contains no records."));
    }

    sort_events(&mut events);

    let min_display = Duration::from_millis(300);
    if started.elapsed() < min_display {
        draw_loading(
            terminal,
            total_chunks,
            total_chunks,
            events.len(),
            paths.last().map(PathBuf::as_path),
        )
        .map_err(terminal_error)?;
        std::thread::sleep(min_display - started.elapsed());
    }

    Ok((events, report))
}

pub(crate) fn collect_evtx_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    collect_evtx_files_into(dir, &mut files)?;
    files.sort();
    Ok(files)
}

pub(crate) fn collect_evtx_files_into(dir: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_evtx_files_into(&path, files)?;
        } else if file_type.is_file()
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .map(|ext| ext.eq_ignore_ascii_case("evtx"))
                .unwrap_or(false)
        {
            files.push(path);
        }
    }
    Ok(())
}
