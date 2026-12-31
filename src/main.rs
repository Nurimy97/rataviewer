use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use evtx::{EVTX_CHUNK_SIZE, EVTX_FILE_HEADER_SIZE, EvtxParser};
use ratatui::{
    DefaultTerminal,
    crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    prelude::*,
    widgets::{
        Block, Clear, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Tabs, Wrap,
    },
};
use regex::{Regex, RegexBuilder};
use serde_json::Value;

type EventDescriptions = HashMap<String, HashMap<u32, (String, String)>>;

struct LogEvent {
    time: String,
    timestamp: i128,
    id: u32,
    level: Option<u32>,
    record_id: Option<String>,
    process_id: Option<String>,
    thread_id: Option<String>,
    version: Option<String>,
    task: Option<String>,
    opcode: Option<String>,
    keywords: Option<String>,
    activity_id: Option<String>,
    user_id: Option<String>,
    provider: String,
    provider_guid: Option<String>,
    computer: String,
    channel: String,
    source: String,
    fields: Vec<(String, String)>,
    description: Option<String>,
    short_description: Option<String>,
    search_text: String,
}

impl LogEvent {
    fn summary_spans(&self, available: usize) -> Vec<Span<'static>> {
        let stamp = self.time.get(0..19).unwrap_or(&self.time).replace('T', " ");
        let provider = short_provider(&self.provider);
        let mut spans = vec![
            Span::styled(stamp.clone(), Style::new().fg(Color::Gray)),
            Span::raw(" "),
            Span::styled(format!("{:>5}", self.id), Style::new().fg(Color::Yellow)),
            Span::raw(" "),
            Span::styled(provider.clone(), Style::new().fg(Color::Green)),
        ];
        if let Some(short) = &self.short_description {
            let used = stamp.chars().count() + 1 + 5 + 1 + provider.chars().count() + 1;
            let room = available.saturating_sub(used);
            if room >= 5 {
                let label = if short.chars().count() <= room {
                    short.clone()
                } else {
                    let mut cut: String = short.chars().take(room - 3).collect();
                    let trimmed = cut.trim_end().len();
                    cut.truncate(trimmed);
                    format!("{cut}...")
                };
                spans.push(Span::raw(" "));
                spans.push(Span::styled(label, Style::new().fg(Color::Gray)));
            }
        }
        spans
    }

    fn detail_lines(&self) -> Vec<Line<'static>> {
        let key_style = Style::new().bold().cyan();
        let mut lines = vec![
            Line::from(vec![
                Span::styled("Time     ", key_style),
                Span::styled(display_time(&self.time), Style::new().fg(Color::Gray)),
            ]),
            Line::from(vec![
                Span::styled("EventID  ", key_style),
                Span::styled(self.id.to_string(), Style::new().bold().yellow()),
            ]),
        ];

        if let Some(level) = self.level {
            lines.push(Line::from(vec![
                Span::styled("Level    ", key_style),
                Span::raw(format!("{} ({level})", level_name(level))),
            ]));
        }
        if let Some(record_id) = &self.record_id {
            lines.push(Line::from(vec![
                Span::styled("Record ID", key_style),
                Span::raw(format!(" {record_id}")),
            ]));
        }
        if self.process_id.is_some() || self.thread_id.is_some() {
            let mut parts = Vec::new();
            if let Some(pid) = &self.process_id {
                parts.push(format!("PID {pid}"));
            }
            if let Some(tid) = &self.thread_id {
                parts.push(format!("TID {tid}"));
            }
            lines.push(Line::from(vec![
                Span::styled("Process  ", key_style),
                Span::raw(parts.join("  ")),
            ]));
        }

        lines.push(Line::from(vec![
            Span::styled("Provider ", key_style),
            Span::styled(self.provider.clone(), Style::new().green()),
        ]));
        if let Some(guid) = &self.provider_guid {
            lines.push(Line::from(vec![
                Span::styled("Guid     ", key_style),
                Span::styled(guid.clone(), Style::new().fg(Color::Gray)),
            ]));
        }
        lines.push(Line::from(vec![
            Span::styled("Computer ", key_style),
            Span::raw(self.computer.clone()),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Channel  ", key_style),
            Span::raw(self.channel.clone()),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Source   ", key_style),
            Span::styled(self.source.clone(), Style::new().fg(Color::Gray)),
        ]));

        if let Some(description) = &self.description {
            lines.push(Line::from(vec![
                Span::styled("Summary  ", key_style),
                Span::raw(description.clone()),
            ]));
        }

        lines.push(Line::from(""));

        let width = self.fields.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
        for (name, value) in &self.fields {
            if name == "Hashes" {
                let parts: Vec<(&str, &str)> = value
                    .split(',')
                    .filter(|part| !part.trim().is_empty())
                    .map(|part| match part.split_once('=') {
                        Some((algo, hash)) => (algo.trim(), hash.trim()),
                        None => ("", part.trim()),
                    })
                    .collect();

                if !parts.is_empty() {
                    let algo_width = parts.iter().map(|(algo, _)| algo.len()).max().unwrap_or(0);

                    lines.push(Line::from(Span::styled(name.clone(), key_style)));

                    for (algo, hash) in &parts {
                        lines.push(Line::from(vec![
                            Span::raw("    "),
                            Span::styled(
                                format!("{:<algo_width$}  ", algo, algo_width = algo_width),
                                key_style,
                            ),
                            Span::styled(hash.to_string(), Style::new().green()),
                        ]));
                    }
                    continue;
                }
            }

            push_field_lines(&mut lines, name, value, width, key_style);
        }

        lines
    }

    fn clipboard_text(&self) -> String {
        let mut lines = vec![
            format!("Time: {}", display_time(&self.time)),
            format!("EventID: {}", self.id),
        ];
        if let Some(level) = self.level {
            lines.push(format!("Level: {} ({level})", level_name(level)));
        }
        if let Some(record_id) = &self.record_id {
            lines.push(format!("Record ID: {record_id}"));
        }
        lines.push(format!("Provider: {}", self.provider));
        if let Some(guid) = &self.provider_guid {
            lines.push(format!("Provider GUID: {guid}"));
        }
        if let Some(pid) = &self.process_id {
            lines.push(format!("Process ID: {pid}"));
        }
        if let Some(tid) = &self.thread_id {
            lines.push(format!("Thread ID: {tid}"));
        }
        lines.push(format!("Computer: {}", self.computer));
        lines.push(format!("Channel: {}", self.channel));
        lines.push(format!("Source: {}", self.source));
        if let Some(description) = &self.description {
            lines.push(format!("Summary: {description}"));
        }
        for (name, value) in &self.fields {
            lines.push(format!("{name}: {value}"));
        }
        lines.join("\n")
    }

    fn to_json_value(&self) -> Value {
        let mut fields = serde_json::Map::new();
        for (name, value) in &self.fields {
            fields.insert(name.clone(), Value::String(value.clone()));
        }
        let mut object = serde_json::Map::new();
        object.insert("time".to_string(), Value::String(display_time(&self.time)));
        object.insert("event_id".to_string(), Value::from(self.id));
        object.insert(
            "level".to_string(),
            self.level.map(Value::from).unwrap_or(Value::Null),
        );
        object.insert(
            "level_name".to_string(),
            self.level
                .map(|level| Value::String(level_name(level).to_string()))
                .unwrap_or(Value::Null),
        );
        object.insert(
            "record_id".to_string(),
            self.record_id
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        object.insert("provider".to_string(), Value::String(self.provider.clone()));
        object.insert(
            "provider_guid".to_string(),
            self.provider_guid
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        object.insert(
            "process_id".to_string(),
            self.process_id
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        object.insert(
            "thread_id".to_string(),
            self.thread_id
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        object.insert("computer".to_string(), Value::String(self.computer.clone()));
        object.insert("channel".to_string(), Value::String(self.channel.clone()));
        object.insert("source".to_string(), Value::String(self.source.clone()));
        object.insert(
            "summary".to_string(),
            self.description
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        object.insert("fields".to_string(), Value::Object(fields));
        Value::Object(object)
    }
}

fn push_field_lines(
    lines: &mut Vec<Line<'static>>,
    name: &str,
    value: &str,
    width: usize,
    key_style: Style,
) {
    let mut parts = value.split('\n');
    if let Some(first) = parts.next() {
        lines.push(Line::from(vec![
            Span::styled(format!("{:<width$}  ", name, width = width), key_style),
            Span::raw(first.trim_end_matches('\r').to_string()),
        ]));
    }
    let indent = " ".repeat(width + 2);
    for part in parts {
        lines.push(Line::from(Span::raw(format!(
            "{indent}{}",
            part.trim_end_matches('\r')
        ))));
    }
}

fn level_name(level: u32) -> &'static str {
    match level {
        0 => "Log Always",
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        4 => "Information",
        5 => "Verbose",
        _ => "Unknown",
    }
}

fn display_time(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let text = raw.replacen('T', " ", 1);
    if let Some(prefix) = text.strip_suffix('Z') {
        format!("{prefix} UTC")
    } else {
        text
    }
}

fn time_sort_key(raw: &str) -> i128 {
    let bytes = raw.as_bytes();
    if bytes.len() < 19 {
        return i128::MAX;
    }
    let number = |start: usize, end: usize| -> Option<i64> {
        std::str::from_utf8(&bytes[start..end]).ok()?.parse().ok()
    };
    let Some(year) = number(0, 4) else {
        return i128::MAX;
    };
    let Some(month) = number(5, 7) else {
        return i128::MAX;
    };
    let Some(day) = number(8, 10) else {
        return i128::MAX;
    };
    let Some(hour) = number(11, 13) else {
        return i128::MAX;
    };
    let Some(minute) = number(14, 16) else {
        return i128::MAX;
    };
    let Some(second) = number(17, 19) else {
        return i128::MAX;
    };

    let mut pos = 19;
    let mut nanos = 0i128;
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        let mut digits = 0;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && digits < 9 {
            nanos = nanos * 10 + i128::from(bytes[pos] - b'0');
            pos += 1;
            digits += 1;
        }
        while digits < 9 {
            nanos *= 10;
            digits += 1;
        }
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
    }

    let mut offset_seconds = 0i128;
    if pos < bytes.len() && (bytes[pos] == b'+' || bytes[pos] == b'-') {
        if pos + 5 < bytes.len() {
            if let (Ok(offset_hour), Ok(offset_minute)) = (
                std::str::from_utf8(&bytes[pos + 1..pos + 3])
                    .unwrap_or("")
                    .parse::<i64>(),
                std::str::from_utf8(&bytes[pos + 4..pos + 6])
                    .unwrap_or("")
                    .parse::<i64>(),
            ) {
                offset_seconds = i128::from(offset_hour * 3600 + offset_minute * 60);
                if bytes[pos] == b'+' {
                    offset_seconds = -offset_seconds;
                }
            }
        }
    }

    let days = days_from_civil(year, month as u32, day as u32);
    let seconds = i128::from(days) * 86_400
        + i128::from(hour) * 3_600
        + i128::from(minute) * 60
        + i128::from(second)
        + offset_seconds;
    seconds * 1_000_000_000 + nanos
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let shifted_month = (i64::from(month) + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn short_provider(provider: &str) -> String {
    let name = provider
        .strip_prefix("Microsoft-Windows-")
        .unwrap_or(provider);
    let alias = match name {
        "Service Control Manager" => "Service Control",
        "Windows Defender" => "Defender",
        "Windows Error Reporting" => "Error Reporting",
        "Windows Firewall With Advanced Security" => "Windows Firewall",
        _ => "",
    };
    let base = if alias.is_empty() {
        name.split('-').next().unwrap_or(name)
    } else {
        alias
    };
    if base.chars().count() > 18 {
        let mut cut: String = base.chars().take(15).collect();
        let trimmed = cut.trim_end().len();
        cut.truncate(trimmed);
        format!("{cut}...")
    } else {
        base.to_string()
    }
}

fn provider_key(provider: &str) -> String {
    provider
        .strip_prefix("Microsoft-Windows-")
        .unwrap_or(provider)
        .to_lowercase()
}

fn load_descriptions() -> EventDescriptions {
    let raw: HashMap<String, HashMap<String, (String, String)>> =
        serde_json::from_str(include_str!("../data/events.json")).unwrap_or_default();
    let mut descriptions: EventDescriptions = HashMap::new();
    for (provider, events) in raw {
        let entry = descriptions.entry(provider_key(&provider)).or_default();
        for (id, description) in events {
            if let Ok(id) = id.parse() {
                entry.insert(id, description);
            }
        }
    }
    descriptions
}

fn json_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn scalar_text(v: &Value) -> String {
    match v {
        Value::Object(map) => map.get("#text").map(scalar_text).unwrap_or_default(),
        other => json_string(other),
    }
}

fn chunk_count(path: &Path) -> u64 {
    fs::metadata(path)
        .map(|meta| {
            meta.len().saturating_sub(EVTX_FILE_HEADER_SIZE as u64) / EVTX_CHUNK_SIZE as u64
        })
        .unwrap_or(0)
}

fn draw_loading(
    terminal: &mut DefaultTerminal,
    done: u64,
    total: u64,
    loaded: usize,
    current: Option<&Path>,
) -> io::Result<()> {
    terminal.draw(|frame| {
        let area = frame.area();
        let width = area.width.min(60);
        let height = area.height.min(11);
        let rect = Rect {
            x: area.x + (area.width - width) / 2,
            y: area.y + (area.height - height) / 2,
            width,
            height,
        };

        let art = [
            (r"      (\_/)    ", ".------------------."),
            (r"     ( o.o )   ", "| [LOG] Event 4624 |"),
            (r"      > ^ <    ", "| [LOG] Event 1    |"),
            (r"     /     \   ", "| [LOG] Event 5145 |"),
            (r"    (       )  ", "| [LOG] Event ...  |"),
            (r"     `-----'   ", "'------------------'"),
        ];

        let mut lines: Vec<Line> = Vec::new();
        for (rat_part, log_part) in art {
            lines.push(Line::from(vec![
                Span::styled(rat_part, Style::new().yellow()),
                Span::styled(log_part, Style::new().cyan()),
            ]));
        }
        lines.push(Line::from(""));

        let bar_width = 40usize;
        let progress = if total == 0 { 0 } else { done.min(total) };
        let filled = if total == 0 {
            0
        } else {
            (progress * bar_width as u64 / total) as usize
        };
        let empty = bar_width.saturating_sub(filled);
        let percent = if total == 0 {
            0
        } else {
            progress * 100 / total
        };
        lines.push(Line::from(vec![
            Span::raw("["),
            Span::styled("#".repeat(filled), Style::new().green()),
            Span::styled("-".repeat(empty), Style::new().fg(Color::DarkGray)),
            Span::raw("] "),
            Span::styled(format!("{:>3}%", percent), Style::new().bold().yellow()),
        ]));

        let mut status = format!("{loaded} events loaded");
        if let Some(path) = current {
            if let Some(name) = path.file_name() {
                let name = name.to_string_lossy();
                let short: String = name.chars().take(24).collect();
                status.push_str("  |  ");
                status.push_str(&short);
            }
        }
        lines.push(Line::from(Span::styled(
            status,
            Style::new().fg(Color::Gray),
        )));

        let paragraph = Paragraph::new(lines).alignment(Alignment::Center).block(
            Block::bordered()
                .title(" Loading ")
                .title_style(Style::new().bold().cyan())
                .border_style(Style::new().fg(Color::DarkGray)),
        );

        frame.render_widget(paragraph, rect);
    })?;
    Ok(())
}

#[derive(Default)]
struct LoadReport {
    skipped_records: usize,
    failed_files: Vec<(PathBuf, String)>,
    first_record_error: Option<(PathBuf, String)>,
}

impl LoadReport {
    fn record_error(&mut self, path: &Path, reason: String) {
        self.skipped_records += 1;
        if self.first_record_error.is_none() {
            self.first_record_error = Some((path.to_path_buf(), reason));
        }
    }
}

fn load_events(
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

fn compare_events(left: &LogEvent, right: &LogEvent) -> Ordering {
    left.timestamp
        .cmp(&right.timestamp)
        .then_with(|| left.time.cmp(&right.time))
        .then_with(|| left.source.cmp(&right.source))
        .then_with(|| left.record_id.cmp(&right.record_id))
}

fn sort_events(events: &mut [LogEvent]) {
    events.sort_by(compare_events);
}

fn event_from_json(
    data: &Value,
    descriptions: &EventDescriptions,
    source: &str,
) -> Option<LogEvent> {
    let event = data.get("Event")?;
    let system = event.get("System")?;

    let event_time = system["TimeCreated"]["#attributes"]["SystemTime"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_default();

    let provider_attrs = &system["Provider"]["#attributes"];
    let provider = scalar_text(&provider_attrs["Name"]);
    let provider_guid = provider_attrs["Guid"].as_str().map(str::to_string);
    let id = scalar_text(&system["EventID"]).parse().unwrap_or(0);
    let level = scalar_text(&system["Level"]).parse::<u32>().ok();
    let record_id = non_empty(scalar_text(&system["EventRecordID"]));
    let execution = &system["Execution"]["#attributes"];
    let process_id = non_empty(scalar_text(&execution["ProcessID"]));
    let thread_id = non_empty(scalar_text(&execution["ThreadID"]));
    let version = non_empty(scalar_text(&system["Version"]));
    let task = non_empty(scalar_text(&system["Task"]));
    let opcode = non_empty(scalar_text(&system["Opcode"]));
    let keywords = non_empty(scalar_text(&system["Keywords"]));
    let activity_id = non_empty(scalar_text(
        &system["Correlation"]["#attributes"]["ActivityID"],
    ));
    let user_id = non_empty(scalar_text(&system["Security"]["#attributes"]["UserID"]));
    let (short_description, description) = match descriptions
        .get(&provider_key(&provider))
        .and_then(|events| events.get(&id))
    {
        Some((short, full)) => (Some(short.clone()), Some(full.clone())),
        None => (None, None),
    };

    let mut fields = Vec::new();
    if let Some(Value::Object(map)) = event.get("EventData") {
        for (name, value) in map {
            let text = scalar_text(value);
            if !name.starts_with('#') && !text.trim().is_empty() && text.trim() != "?" {
                push_unique_field(&mut fields, name.clone(), text);
            }
        }
    }
    if let Some(user_data) = event.get("UserData") {
        collect_user_fields(user_data, &mut fields);
    }

    let mut log_event = LogEvent {
        timestamp: time_sort_key(&event_time),
        time: event_time,
        id,
        level,
        record_id,
        process_id,
        thread_id,
        version,
        task,
        opcode,
        keywords,
        activity_id,
        user_id,
        provider,
        provider_guid,
        computer: scalar_text(&system["Computer"]),
        channel: scalar_text(&system["Channel"]),
        source: source.to_string(),
        fields,
        description,
        short_description,
        search_text: String::new(),
    };
    log_event.search_text = build_search_text(&log_event);
    Some(log_event)
}

fn non_empty(value: String) -> Option<String> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value)
    }
}

fn push_unique_field(fields: &mut Vec<(String, String)>, name: String, value: String) {
    if !fields.iter().any(|(existing, _)| existing == &name) {
        fields.push((name, value));
        return;
    }
    let mut index = 2;
    loop {
        let candidate = format!("UserData{index}.{name}");
        if !fields.iter().any(|(existing, _)| existing == &candidate) {
            fields.push((candidate, value));
            return;
        }
        index += 1;
    }
}

fn collect_user_fields(user_data: &Value, fields: &mut Vec<(String, String)>) {
    let Some(map) = user_data.as_object() else {
        return;
    };
    for (name, value) in map {
        if name.starts_with('#') || value.is_null() {
            continue;
        }
        if value.is_object() {
            collect_user_leaves(value, "", fields);
        } else {
            let text = scalar_text(value);
            if !text.trim().is_empty() && text.trim() != "?" {
                push_unique_field(fields, name.clone(), text);
            }
        }
    }
}

fn collect_user_leaves(value: &Value, prefix: &str, fields: &mut Vec<(String, String)>) {
    if let Some(map) = value.as_object() {
        for (name, child) in map {
            if name.starts_with('#') || child.is_null() {
                continue;
            }
            let full_name = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}.{name}")
            };
            if child.is_object() {
                collect_user_leaves(child, &full_name, fields);
            } else if let Some(items) = child.as_array() {
                for (index, item) in items.iter().enumerate() {
                    let item_name = format!("{full_name}[{index}]");
                    if item.is_object() {
                        collect_user_leaves(item, &item_name, fields);
                    } else {
                        let text = scalar_text(item);
                        if !text.trim().is_empty() && text.trim() != "?" {
                            push_unique_field(fields, item_name, text);
                        }
                    }
                }
            } else {
                let text = scalar_text(child);
                if !text.trim().is_empty() && text.trim() != "?" {
                    push_unique_field(fields, full_name, text);
                }
            }
        }
    }
}

fn build_search_text(event: &LogEvent) -> String {
    let mut text = String::new();
    let mut append = |value: &str| {
        text.push_str(&value.to_lowercase());
        text.push('\n');
    };
    append(&display_time(&event.time));
    append(&event.id.to_string());
    if let Some(level) = event.level {
        append(level_name(level));
    }
    append(&event.provider);
    append(
        event
            .provider
            .strip_prefix("Microsoft-Windows-")
            .unwrap_or(&event.provider),
    );
    if let Some(guid) = &event.provider_guid {
        append(guid);
    }
    append(&event.computer);
    append(&event.channel);
    append(&event.source);
    if let Some(description) = &event.description {
        append(description);
    }
    for (_, value) in &event.fields {
        append(value);
    }
    text
}

fn collect_evtx_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    collect_evtx_files_into(dir, &mut files)?;
    files.sort();
    Ok(files)
}

fn collect_evtx_files_into(dir: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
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

fn select_files(
    terminal: &mut DefaultTerminal,
    root: &Path,
    files: &[PathBuf],
) -> io::Result<Option<Vec<PathBuf>>> {
    let mut selected = vec![true; files.len()];
    let mut cursor = 0usize;
    let mut offset = 0usize;

    loop {
        terminal.draw(|frame| {
            let rows =
                Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).split(frame.area());

            let help = Paragraph::new(Line::from(vec![
                Span::styled(" Up/Down ", Style::new().cyan()),
                Span::raw("move  "),
                Span::styled("Space ", Style::new().cyan()),
                Span::raw("toggle  "),
                Span::styled("A ", Style::new().cyan()),
                Span::raw("all  "),
                Span::styled("Enter ", Style::new().cyan()),
                Span::raw("load  "),
                Span::styled("Esc ", Style::new().cyan()),
                Span::raw("cancel"),
            ]))
            .block(
                Block::bordered()
                    .title(" Select files ")
                    .title_style(Style::new().bold().cyan())
                    .border_style(Style::new().fg(Color::DarkGray)),
            );

            frame.render_widget(help, rows[0]);

            let visible = rows[1].height.saturating_sub(2).max(1) as usize;
            if cursor < offset {
                offset = cursor;
            }
            if cursor >= offset + visible {
                offset = cursor + 1 - visible;
            }

            let file_lines: Vec<Line> = files
                .iter()
                .enumerate()
                .map(|(i, path)| {
                    let is_cursor = i == cursor;
                    let marker = if is_cursor { "> " } else { "  " };
                    let check = if selected[i] { "[x] " } else { "[ ] " };
                    let name = path
                        .strip_prefix(root)
                        .unwrap_or(path)
                        .display()
                        .to_string();
                    let line = Line::from(vec![
                        Span::styled(
                            marker,
                            if is_cursor {
                                Style::new().bold().yellow()
                            } else {
                                Style::new()
                            },
                        ),
                        Span::styled(
                            check,
                            if selected[i] {
                                Style::new().green()
                            } else {
                                Style::new().fg(Color::DarkGray)
                            },
                        ),
                        Span::raw(name),
                    ]);
                    if is_cursor {
                        line.style(Style::new().bold().bg(Color::DarkGray))
                    } else {
                        line
                    }
                })
                .collect();

            let selected_count = selected.iter().filter(|&&is_selected| is_selected).count();
            let list = Paragraph::new(file_lines)
                .block(
                    Block::bordered()
                        .title(format!(
                            " {} files - {} selected ",
                            files.len(),
                            selected_count
                        ))
                        .title_style(Style::new().bold().yellow())
                        .border_style(Style::new().fg(Color::DarkGray)),
                )
                .scroll((offset as u16, 0));

            frame.render_widget(list, rows[1]);

            if files.len() > visible {
                let mut scrollbar_state =
                    ScrollbarState::new(files.len().saturating_sub(visible) + 1)
                        .position(offset)
                        .viewport_content_length(visible);

                let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                    .begin_style(Style::new().cyan())
                    .end_style(Style::new().cyan())
                    .thumb_style(Style::new().bold().cyan());

                let scrollbar_area = rows[1].inner(Margin {
                    vertical: 1,
                    horizontal: 0,
                });
                frame.render_stateful_widget(scrollbar, scrollbar_area, &mut scrollbar_state);
            }
        })?;

        if let Event::Key(key) = event::read()? {
            if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                continue;
            }
            match key.code {
                KeyCode::Esc => return Ok(None),
                KeyCode::Up | KeyCode::Char('k') => {
                    cursor = cursor.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    cursor = (cursor + 1).min(files.len().saturating_sub(1));
                }
                KeyCode::Char(' ') => {
                    selected[cursor] = !selected[cursor];
                }
                KeyCode::Char('a') | KeyCode::Char('A') => {
                    let all_selected = selected.iter().all(|&is_selected| is_selected);
                    for is_selected in &mut selected {
                        *is_selected = !all_selected;
                    }
                }
                KeyCode::Enter => {
                    let chosen: Vec<PathBuf> = files
                        .iter()
                        .zip(&selected)
                        .filter(|&(_, &is_selected)| is_selected)
                        .map(|(path, _)| path.clone())
                        .collect();
                    if !chosen.is_empty() {
                        return Ok(Some(chosen));
                    }
                }
                _ => {}
            }
        }
    }
}

struct QueryToken {
    text: String,
    quoted: bool,
}

#[derive(Clone)]
enum QueryTerm {
    Contains {
        needle: String,
        negate: bool,
    },
    Field {
        field: String,
        value: String,
        negate: bool,
    },
    Regex {
        regex: Option<Regex>,
        negate: bool,
    },
    TimeBound {
        after: bool,
        bound: Option<i128>,
        negate: bool,
    },
    Invalid {
        message: String,
    },
}

fn tokenize_query(query: &str) -> Vec<QueryToken> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut token_quoted = false;
    let mut quote: Option<char> = None;
    let mut chars = query.chars().peekable();

    while let Some(character) = chars.next() {
        if let Some(delimiter) = quote {
            if character == delimiter {
                quote = None;
            } else if character == '\\' && delimiter == '"' {
                if let Some(next) = chars.peek().copied() {
                    if next == '"' || next == '\\' {
                        current.push(next);
                        chars.next();
                    } else {
                        current.push(character);
                    }
                } else {
                    current.push(character);
                }
            } else {
                current.push(character);
            }
            started = true;
        } else if character == '"' || character == '\'' {
            quote = Some(character);
            started = true;
            token_quoted = true;
        } else if character.is_whitespace() {
            if started {
                tokens.push(QueryToken {
                    text: std::mem::take(&mut current),
                    quoted: token_quoted,
                });
                started = false;
                token_quoted = false;
            }
        } else {
            current.push(character);
            started = true;
        }
    }
    if started {
        tokens.push(QueryToken {
            text: current,
            quoted: token_quoted,
        });
    }
    tokens
}

fn parse_query(query: &str) -> Vec<Vec<QueryTerm>> {
    let tokens = tokenize_query(query);
    let mut groups: Vec<Vec<QueryTerm>> = vec![Vec::new()];
    let mut i = 0;

    while i < tokens.len() {
        let token = &tokens[i];
        if !token.quoted && token.text.eq_ignore_ascii_case("or") {
            if !groups.last().is_some_and(Vec::is_empty) {
                groups.push(Vec::new());
            }
            i += 1;
            continue;
        }

        if let Some(spec) = token.text.strip_prefix('-') {
            if spec.is_empty() {
                i += 1;
                continue;
            }
            let Some(value_token) = tokens.get(i + 1) else {
                groups
                    .last_mut()
                    .expect("query group")
                    .push(QueryTerm::Contains {
                        needle: token.text.to_lowercase(),
                        negate: false,
                    });
                break;
            };
            i += 2;
            let (field, negate) = match spec.strip_prefix('!') {
                Some(field) => (field, true),
                None => (spec, false),
            };
            let value = value_token.text.clone();
            let group = groups.last_mut().expect("query group");
            if field.eq_ignore_ascii_case("contains") {
                group.push(QueryTerm::Contains {
                    needle: value.to_lowercase(),
                    negate,
                });
            } else if field.eq_ignore_ascii_case("regex") {
                match RegexBuilder::new(&value).case_insensitive(true).build() {
                    Ok(regex) => group.push(QueryTerm::Regex {
                        regex: Some(regex),
                        negate,
                    }),
                    Err(err) => group.push(QueryTerm::Invalid {
                        message: format!("invalid regex: {err}"),
                    }),
                }
            } else if field.eq_ignore_ascii_case("after") || field.eq_ignore_ascii_case("before") {
                let after = field.eq_ignore_ascii_case("after");
                match parse_time_bound(&value, after) {
                    Some(bound) => group.push(QueryTerm::TimeBound {
                        after,
                        bound: Some(bound),
                        negate,
                    }),
                    None => group.push(QueryTerm::Invalid {
                        message: "invalid date; use YYYY-MM-DD or YYYY-MM-DD HH:MM:SS".to_string(),
                    }),
                }
            } else if !field.is_empty() && !value.is_empty() {
                group.push(QueryTerm::Field {
                    field: field.to_lowercase(),
                    value,
                    negate,
                });
            }
        } else if !token.text.is_empty() {
            groups
                .last_mut()
                .expect("query group")
                .push(QueryTerm::Contains {
                    needle: token.text.to_lowercase(),
                    negate: false,
                });
            i += 1;
        } else {
            i += 1;
        }
    }

    groups.retain(|group| !group.is_empty());
    groups
}

fn parse_time_bound(value: &str, after: bool) -> Option<i128> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    let date_only = text.len() == 10;
    let mut normalized = text.replace(' ', "T");
    if date_only {
        normalized.push_str(if after {
            "T00:00:00"
        } else {
            "T23:59:59.999999999"
        });
    }
    let bytes = normalized.as_bytes();
    if bytes.len() < 19
        || !bytes[0..4].iter().all(|byte| byte.is_ascii_digit())
        || bytes[4] != b'-'
        || !bytes[5..7].iter().all(|byte| byte.is_ascii_digit())
        || bytes[7] != b'-'
        || !bytes[8..10].iter().all(|byte| byte.is_ascii_digit())
        || bytes[10] != b'T'
        || !bytes[11..13].iter().all(|byte| byte.is_ascii_digit())
        || bytes[13] != b':'
        || !bytes[14..16].iter().all(|byte| byte.is_ascii_digit())
        || bytes[16] != b':'
        || !bytes[17..19].iter().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some(time_sort_key(&normalized))
}

fn event_matches_term(event: &LogEvent, term: &QueryTerm) -> bool {
    match term {
        QueryTerm::Invalid { .. } => false,
        QueryTerm::Contains { needle, negate } => {
            let matched = event.search_text.contains(needle);
            if *negate { !matched } else { matched }
        }
        QueryTerm::Field {
            field,
            value,
            negate,
        } => {
            let matched = event_matches_field(event, field, value);
            if *negate { !matched } else { matched }
        }
        QueryTerm::Regex { regex, negate } => {
            let matched = regex
                .as_ref()
                .map(|regex| regex.is_match(&event.search_text))
                .unwrap_or(false);
            if *negate { !matched } else { matched }
        }
        QueryTerm::TimeBound {
            after,
            bound,
            negate,
        } => {
            let matched = bound
                .map(|bound| {
                    if *after {
                        event.timestamp >= bound
                    } else {
                        event.timestamp <= bound
                    }
                })
                .unwrap_or(false);
            if *negate { !matched } else { matched }
        }
    }
}

fn event_matches_field(event: &LogEvent, field: &str, value: &str) -> bool {
    let needle = value.to_lowercase();
    if field != "contains"
        && event
            .fields
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(field))
    {
        return event.fields.iter().any(|(name, field_value)| {
            name.eq_ignore_ascii_case(field) && field_value.to_lowercase().contains(&needle)
        });
    }
    match field {
        "contains" => event.search_text.contains(&needle),
        "time" => {
            display_time(&event.time).to_lowercase().contains(&needle)
                || event_time_text(event).to_lowercase().contains(&needle)
        }
        "eventid" => match value.parse::<u32>() {
            Ok(id) => event.id == id,
            Err(_) => event.id.to_string().contains(&needle),
        },
        "level" => {
            level_name(event.level.unwrap_or(u32::MAX))
                .to_lowercase()
                .contains(&needle)
                || event
                    .level
                    .map(|level| level.to_string().contains(&needle))
                    .unwrap_or(false)
        }
        "record" | "recordid" => event
            .record_id
            .as_deref()
            .map(|record_id| record_id.contains(&needle))
            .unwrap_or(false),
        "processid" | "pid" => event
            .process_id
            .as_deref()
            .map(|pid| pid.contains(&needle))
            .unwrap_or(false),
        "threadid" | "tid" => event
            .thread_id
            .as_deref()
            .map(|tid| tid.contains(&needle))
            .unwrap_or(false),
        "provider" => {
            event.provider.to_lowercase().contains(&needle)
                || event
                    .provider
                    .strip_prefix("Microsoft-Windows-")
                    .unwrap_or(&event.provider)
                    .to_lowercase()
                    .contains(&needle)
        }
        "computer" => event.computer.to_lowercase().contains(&needle),
        "channel" => event.channel.to_lowercase().contains(&needle),
        "source" | "sourcefile" => event.source.to_lowercase().contains(&needle),
        "guid" => event
            .provider_guid
            .as_deref()
            .map(|guid| guid.to_lowercase().contains(&needle))
            .unwrap_or(false),
        _ => event.fields.iter().any(|(name, field_value)| {
            name.eq_ignore_ascii_case(field) && field_value.to_lowercase().contains(&needle)
        }),
    }
}

fn event_time_text(event: &LogEvent) -> String {
    let date = event.time.get(0..10).unwrap_or("");
    let clock = event.time.get(11..19).unwrap_or(&event.time);
    format!("{date} {clock}")
}

fn event_matches(event: &LogEvent, query: &[Vec<QueryTerm>]) -> bool {
    query
        .iter()
        .any(|group| group.iter().all(|term| event_matches_term(event, term)))
}

fn query_problem(parsed: &[Vec<QueryTerm>]) -> Option<String> {
    parsed.iter().flatten().find_map(|term| match term {
        QueryTerm::Invalid { message } => Some(message.clone()),
        _ => None,
    })
}

fn filter_parsed(events: &[LogEvent], parsed: &[Vec<QueryTerm>]) -> Vec<usize> {
    let mut visible: Vec<usize> = if parsed.is_empty() {
        (0..events.len()).collect()
    } else {
        events
            .iter()
            .enumerate()
            .filter(|(_, event)| event_matches(event, parsed))
            .map(|(index, _)| index)
            .collect()
    };
    visible.sort_by(|&left, &right| compare_events(&events[left], &events[right]));
    visible
}

#[cfg(test)]
fn filter_events(events: &[LogEvent], query: &str) -> Vec<usize> {
    let parsed = parse_query(query);
    filter_parsed(events, &parsed)
}

struct PivotChoice {
    field: String,
    label: String,
    value: String,
}

fn pivot_choices_for_event(event: &LogEvent) -> Vec<PivotChoice> {
    let mut choices = Vec::new();
    let mut add = |field: &str, label: &str, value: &str| {
        if !value.trim().is_empty() {
            choices.push(PivotChoice {
                field: field.to_string(),
                label: label.to_string(),
                value: value.to_string(),
            });
        }
    };
    add("EventID", "EventID", &event.id.to_string());
    if let Some(pid) = &event.process_id {
        add("PID", "PID (source)", pid);
    }
    if let Some(tid) = &event.thread_id {
        add("TID", "TID (source)", tid);
    }
    if let Some(record_id) = &event.record_id {
        add("RecordID", "Record ID", record_id);
    }
    if let Some(level) = event.level {
        add("Level", "Level", &level.to_string());
    }
    add("Provider", "Provider", &event.provider);
    add("Computer", "Computer", &event.computer);
    add("Channel", "Channel", &event.channel);
    add("SourceFile", "Source file", &event.source);

    for (name, value) in &event.fields {
        if !name.is_empty()
            && !name.starts_with('-')
            && !name.starts_with('!')
            && !name.chars().any(char::is_whitespace)
            && !value.contains(['\n', '\r'])
        {
            choices.push(PivotChoice {
                field: name.clone(),
                label: name.clone(),
                value: value.clone(),
            });
        }
    }
    choices
}

fn edit_input(key: &KeyEvent, text: &mut String, cursor: &mut usize) -> bool {
    if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
        return false;
    }
    match key.code {
        KeyCode::Backspace => {
            if *cursor == 0 {
                return false;
            }
            let previous = text[..*cursor]
                .char_indices()
                .next_back()
                .map(|(index, _)| index)
                .unwrap_or(0);
            text.remove(previous);
            *cursor = previous;
            true
        }
        KeyCode::Delete => {
            if *cursor >= text.len() {
                return false;
            }
            text.remove(*cursor);
            true
        }
        KeyCode::Char(character)
            if !key.modifiers.contains(KeyModifiers::CONTROL)
                && !key.modifiers.contains(KeyModifiers::ALT) =>
        {
            text.insert(*cursor, character);
            *cursor += character.len_utf8();
            true
        }
        KeyCode::Left => {
            *cursor = text[..*cursor]
                .char_indices()
                .next_back()
                .map(|(index, _)| index)
                .unwrap_or(0);
            false
        }
        KeyCode::Right => {
            if let Some(character) = text[*cursor..].chars().next() {
                *cursor += character.len_utf8();
            }
            false
        }
        KeyCode::Home => {
            *cursor = 0;
            false
        }
        KeyCode::End => {
            *cursor = text.len();
            false
        }
        _ => false,
    }
}

fn csv_cell(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn write_csv_row(writer: &mut impl Write, cells: &[String]) -> io::Result<()> {
    let line = cells
        .iter()
        .map(|cell| csv_cell(cell))
        .collect::<Vec<_>>()
        .join(",");
    writeln!(writer, "{line}")
}

fn xml_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            '\t' | '\n' | '\r' => escaped.push(character),
            '\u{0}'..='\u{8}' | '\u{B}' | '\u{C}' | '\u{E}'..='\u{1F}' => {
                escaped.push('\u{FFFD}');
            }
            '\u{FFFE}' | '\u{FFFF}' => escaped.push('\u{FFFD}'),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn write_xml_events(
    writer: &mut impl Write,
    events: &[LogEvent],
    visible: &[usize],
) -> io::Result<()> {
    writeln!(writer, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>")?;
    writeln!(writer, "<Events>")?;
    for &index in visible {
        let event = &events[index];
        writeln!(
            writer,
            "  <Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\" sourceFile=\"{}\">",
            xml_escape(&event.source)
        )?;
        writeln!(writer, "    <System>")?;
        match &event.provider_guid {
            Some(guid) => writeln!(
                writer,
                "      <Provider Name=\"{}\" Guid=\"{}\"/>",
                xml_escape(&event.provider),
                xml_escape(guid)
            )?,
            None => writeln!(
                writer,
                "      <Provider Name=\"{}\"/>",
                xml_escape(&event.provider)
            )?,
        }
        writeln!(writer, "      <EventID>{}</EventID>", event.id)?;
        if let Some(version) = &event.version {
            writeln!(writer, "      <Version>{}</Version>", xml_escape(version))?;
        }
        if let Some(level) = event.level {
            writeln!(writer, "      <Level>{level}</Level>")?;
        }
        if let Some(task) = &event.task {
            writeln!(writer, "      <Task>{}</Task>", xml_escape(task))?;
        }
        if let Some(opcode) = &event.opcode {
            writeln!(writer, "      <Opcode>{}</Opcode>", xml_escape(opcode))?;
        }
        if let Some(keywords) = &event.keywords {
            writeln!(
                writer,
                "      <Keywords>{}</Keywords>",
                xml_escape(keywords)
            )?;
        }
        writeln!(
            writer,
            "      <TimeCreated SystemTime=\"{}\"/>",
            xml_escape(&event.time)
        )?;
        if let Some(record_id) = &event.record_id {
            writeln!(
                writer,
                "      <EventRecordID>{}</EventRecordID>",
                xml_escape(record_id)
            )?;
        }
        match &event.activity_id {
            Some(activity_id) => writeln!(
                writer,
                "      <Correlation ActivityID=\"{}\"/>",
                xml_escape(activity_id)
            )?,
            None => writeln!(writer, "      <Correlation/>")?,
        }
        let mut execution_attrs = Vec::new();
        if let Some(process_id) = &event.process_id {
            execution_attrs.push(format!("ProcessID=\"{}\"", xml_escape(process_id)));
        }
        if let Some(thread_id) = &event.thread_id {
            execution_attrs.push(format!("ThreadID=\"{}\"", xml_escape(thread_id)));
        }
        if execution_attrs.is_empty() {
            writeln!(writer, "      <Execution/>")?;
        } else {
            writeln!(writer, "      <Execution {}/>", execution_attrs.join(" "))?;
        }
        writeln!(
            writer,
            "      <Channel>{}</Channel>",
            xml_escape(&event.channel)
        )?;
        writeln!(
            writer,
            "      <Computer>{}</Computer>",
            xml_escape(&event.computer)
        )?;
        if let Some(user_id) = &event.user_id {
            writeln!(
                writer,
                "      <Security UserID=\"{}\"/>",
                xml_escape(user_id)
            )?;
        }
        writeln!(writer, "    </System>")?;

        if event.fields.is_empty() {
            writeln!(writer, "    <EventData/>")?;
        } else {
            writeln!(writer, "    <EventData>")?;
            for (name, value) in &event.fields {
                writeln!(
                    writer,
                    "      <Data Name=\"{}\">{}</Data>",
                    xml_escape(name),
                    xml_escape(value)
                )?;
            }
            writeln!(writer, "    </EventData>")?;
        }
        if let Some(description) = &event.description {
            writeln!(writer, "    <RenderingInfo Culture=\"en-US\">")?;
            writeln!(
                writer,
                "      <Message>{}</Message>",
                xml_escape(description)
            )?;
            writeln!(writer, "    </RenderingInfo>")?;
        }
        writeln!(writer, "  </Event>")?;
    }
    writeln!(writer, "</Events>")
}

fn write_export(
    path: &Path,
    events: &[LogEvent],
    visible: &[usize],
    format: &str,
) -> Result<(), String> {
    let file = File::create(path)
        .map_err(|err| format!("could not create `{}`: {err}", path.display()))?;
    let mut writer = BufWriter::new(file);
    match format {
        "csv" => {
            let mut field_names = BTreeSet::new();
            for &index in visible {
                for (name, _) in &events[index].fields {
                    field_names.insert(name.clone());
                }
            }
            let field_names: Vec<String> = field_names.into_iter().collect();
            let mut header: Vec<String> = [
                "Time",
                "EventID",
                "Level",
                "RecordID",
                "Provider",
                "ProviderGUID",
                "Computer",
                "Channel",
                "Source",
                "ProcessID",
                "ThreadID",
                "Summary",
            ]
            .into_iter()
            .map(str::to_string)
            .collect();
            header.extend(field_names.iter().cloned());
            write_csv_row(&mut writer, &header)
                .map_err(|err| format!("could not write `{}`: {err}", path.display()))?;

            for &index in visible {
                let event = &events[index];
                let level = event
                    .level
                    .map(|level| format!("{} ({level})", level_name(level)))
                    .unwrap_or_default();
                let mut cells = vec![
                    display_time(&event.time),
                    event.id.to_string(),
                    level,
                    event.record_id.clone().unwrap_or_default(),
                    event.provider.clone(),
                    event.provider_guid.clone().unwrap_or_default(),
                    event.computer.clone(),
                    event.channel.clone(),
                    event.source.clone(),
                    event.process_id.clone().unwrap_or_default(),
                    event.thread_id.clone().unwrap_or_default(),
                    event.description.clone().unwrap_or_default(),
                ];
                for name in &field_names {
                    let value = event
                        .fields
                        .iter()
                        .find(|(field, _)| field == name)
                        .map(|(_, value)| value.clone())
                        .unwrap_or_default();
                    cells.push(value);
                }
                write_csv_row(&mut writer, &cells)
                    .map_err(|err| format!("could not write `{}`: {err}", path.display()))?;
            }
        }
        "jsonl" | "ndjson" => {
            for &index in visible {
                let value = events[index].to_json_value();
                let line = serde_json::to_string(&value)
                    .map_err(|err| format!("could not encode event: {err}"))?;
                writeln!(writer, "{line}")
                    .map_err(|err| format!("could not write `{}`: {err}", path.display()))?;
            }
        }
        "xml" => write_xml_events(&mut writer, events, visible)
            .map_err(|err| format!("could not write `{}`: {err}", path.display()))?,
        _ => return Err("use a .csv, .jsonl or .xml output path".to_string()),
    }
    writer
        .flush()
        .map_err(|err| format!("could not write `{}`: {err}", path.display()))
}

fn export_events(events: &[LogEvent], visible: &[usize], path: &Path) -> Result<usize, String> {
    if visible.is_empty() {
        return Err("no events match the current filter".to_string());
    }
    if path.as_os_str().to_string_lossy().trim().is_empty() {
        return Err("enter an output path".to_string());
    }
    let format = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_lowercase)
        .unwrap_or_default();
    if !matches!(format.as_str(), "csv" | "jsonl" | "ndjson" | "xml") {
        return Err("use a .csv, .jsonl or .xml output path".to_string());
    }
    if path.exists() {
        return Err(format!("file already exists: `{}`", path.display()));
    }
    if let Err(err) = write_export(path, events, visible, &format) {
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(visible.len())
}

struct AppError {
    message: String,
    reason: Option<String>,
    hint: Option<String>,
    usage: bool,
}

impl AppError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            reason: None,
            hint: None,
            usage: false,
        }
    }

    fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    fn usage(mut self) -> Self {
        self.usage = true;
        self
    }
}

fn print_usage(out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "Usage:")?;
    writeln!(out, "  rataviewer <file.evtx>")?;
    writeln!(out, "  rataviewer <folder>")?;
    Ok(())
}

fn print_help() {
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

fn print_error(err: &AppError) {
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

fn print_warning(message: &str) {
    if io::stderr().is_terminal() {
        eprintln!("\x1b[1;33mwarning:\x1b[0m {message}");
    } else {
        eprintln!("warning: {message}");
    }
}

fn terminal_error(err: io::Error) -> AppError {
    AppError::new("terminal interface error")
        .reason(err.to_string())
        .hint("make sure rataviewer is running in an interactive terminal.")
}

fn path_error(path: &Path, err: io::Error) -> AppError {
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

fn evtx_error(path: &Path, err: impl ToString) -> AppError {
    AppError::new(format!("could not open EVTX file: `{}`", path.display()))
        .reason(err.to_string())
        .hint("make sure the file is a valid Windows Event Log (.evtx) and is readable.")
}

fn main() -> ExitCode {
    match run_app() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            print_error(&err);
            ExitCode::FAILURE
        }
    }
}

fn run_app() -> Result<(), AppError> {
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
    let result = run(&mut terminal, events, &report);
    ratatui::restore();
    print_load_report(&report);
    result.map_err(terminal_error)
}

fn print_load_report(report: &LoadReport) {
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

fn run(
    terminal: &mut DefaultTerminal,
    events: Vec<LogEvent>,
    report: &LoadReport,
) -> io::Result<()> {
    let mut action_index = 0usize;
    let mut show_actions = false;
    let mut show_help = false;
    let mut copy_status: Option<String> = None;
    let mut clipboard = arboard::Clipboard::new().ok();
    let mut search_query = String::new();
    let mut search_cursor = 0usize;
    let mut search_focused = false;
    let mut selected_event = 0usize;
    let mut event_scroll = 0usize;
    let mut detail_scroll = 0u16;
    let mut detail_page = 1u16;
    let mut event_page = 1usize;
    let mut visible: Vec<usize> = Vec::new();
    let mut filter_dirty = true;
    let mut confirm_quit = false;
    let mut query_error: Option<String> = None;
    let mut export_focused = false;
    let mut export_single = false;
    let mut export_path = String::from("rataviewer-export.csv");
    let mut export_cursor = export_path.len();
    let mut export_error: Option<String> = None;
    let mut pivot_focused = false;
    let mut pivot_choices: Vec<PivotChoice> = Vec::new();
    let mut pivot_index = 0usize;
    let mut pivot_offset = 0usize;
    let mut pivot_page = 1usize;

    loop {
        if filter_dirty {
            let parsed = parse_query(&search_query);
            query_error = query_problem(&parsed);
            visible = filter_parsed(&events, &parsed);
            selected_event = 0;
            event_scroll = 0;
            detail_scroll = 0;
            filter_dirty = false;
        }
        if selected_event >= visible.len() {
            selected_event = visible.len().saturating_sub(1);
        }
        terminal.draw(|frame| {
            let show_search = search_focused || !search_query.is_empty();
            let rows = Layout::vertical([
                Constraint::Length(if show_search { 3 } else { 0 }),
                Constraint::Min(0),
                Constraint::Length(if show_actions {
                    if show_help { 11 } else { 3 }
                } else {
                    0
                }),
            ])
            .split(frame.area());

            let panes =
                Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)])
                    .split(rows[1]);

            let (actions_title, actions_style) = match &copy_status {
                Some(status) if status == "copied" || status.starts_with("exported ") => {
                    (format!(" Actions - {status} "), Style::new().bold().green())
                }
                Some(status) => (format!(" Actions - {status} "), Style::new().bold().red()),
                None => (" Actions ".to_string(), Style::new().bold().cyan()),
            };

            let tabs = Tabs::new(vec![
                "Search",
                "Copy",
                "Export",
                "Export event",
                "Pivot",
                "Help",
                "Close",
                "Exit",
            ])
            .block(
                Block::bordered()
                    .title(actions_title)
                    .title_style(actions_style)
                    .border_style(Style::new().fg(Color::DarkGray)),
            )
            .select(action_index)
            .highlight_style(Style::new().bold().cyan())
            .padding_left(" ");

            let search_title = match &query_error {
                Some(error) => format!(" Search - {} ", error.lines().next().unwrap_or(error)),
                None => " Search ".to_string(),
            };
            let searchbar = Paragraph::new(search_query.clone()).block(
                Block::bordered()
                    .title(search_title)
                    .title_style(if query_error.is_some() {
                        Style::new().bold().red()
                    } else {
                        Style::new().bold().cyan()
                    })
                    .border_style(if query_error.is_some() {
                        Style::new().red()
                    } else if search_focused {
                        Style::new().cyan()
                    } else {
                        Style::new().fg(Color::DarkGray)
                    }),
            );

            if show_search {
                frame.render_widget(searchbar, rows[0]);
            }
            if search_focused {
                let cursor_col = search_query[..search_cursor].chars().count() as u16;
                let x = rows[0].x + 1 + cursor_col.min(rows[0].width.saturating_sub(3));
                frame.set_cursor_position((x, rows[0].y + 1));
            }
            if show_actions {
                frame.render_widget(tabs, rows[2]);
                if show_help {
                    let inner = rows[2].inner(Margin {
                        vertical: 1,
                        horizontal: 0,
                    });
                    let help_area = Rect {
                        x: inner.x + 1,
                        y: inner.y + 1,
                        width: inner.width.saturating_sub(2),
                        height: inner.height.saturating_sub(1),
                    };
                    let key_style = Style::new().cyan();
                    let help_lines: Vec<Line> = vec![
                        Line::from(vec![
                            Span::styled("Up/Down or k/j    ", key_style),
                            Span::raw("select event"),
                        ]),
                        Line::from(vec![
                            Span::styled("PageUp/PageDown   ", key_style),
                            Span::raw("move by page"),
                        ]),
                        Line::from(vec![
                            Span::styled("Home/End          ", key_style),
                            Span::raw("first / last event"),
                        ]),
                        Line::from(vec![
                            Span::styled("Ctrl+PgUp/PgDn    ", key_style),
                            Span::raw("scroll details"),
                        ]),
                        Line::from(vec![
                            Span::styled("Enter             ", key_style),
                            Span::raw("open actions"),
                        ]),
                        Line::from(vec![
                            Span::styled("Left/Right        ", key_style),
                            Span::raw("choose action"),
                        ]),
                        Line::from(vec![
                            Span::styled("Esc               ", key_style),
                            Span::raw("close menu / quit"),
                        ]),
                    ];
                    frame.render_widget(Paragraph::new(help_lines), help_area);
                }
            }

            let event_height = panes[0].height.saturating_sub(2).max(1) as usize;
            event_page = event_height;
            if selected_event < event_scroll {
                event_scroll = selected_event;
            }
            if selected_event >= event_scroll + event_height {
                event_scroll = selected_event + 1 - event_height;
            }
            if event_scroll + event_height > visible.len() {
                event_scroll = visible.len().saturating_sub(event_height);
            }

            let event_lines: Vec<Line> = visible
                .iter()
                .enumerate()
                .skip(event_scroll)
                .take(event_height)
                .map(|(i, &event_index)| {
                    let event = &events[event_index];
                    let selected = i == selected_event;
                    let marker = if selected { "> " } else { "  " };
                    let mut spans = vec![Span::styled(
                        marker,
                        if selected {
                            Style::new().bold().yellow()
                        } else {
                            Style::new()
                        },
                    )];
                    let scrollbar = u16::from(visible.len() > event_height);
                    let width = panes[0].width.saturating_sub(4 + scrollbar) as usize;
                    spans.extend(event.summary_spans(width));
                    let line = Line::from(spans);
                    if selected {
                        line.style(Style::new().bold().bg(Color::DarkGray))
                    } else {
                        line
                    }
                })
                .collect();

            let mut events_title = format!(
                " Events {}/{} ",
                (selected_event + 1).min(visible.len()),
                visible.len()
            );
            if !report.failed_files.is_empty() {
                events_title.push_str(&format!("· {} failed ", report.failed_files.len()));
            }
            if report.skipped_records > 0 {
                events_title.push_str(&format!("· {} skipped ", report.skipped_records));
            }

            frame.render_widget(
                Paragraph::new(event_lines).block(
                    Block::bordered()
                        .title(events_title)
                        .title_style(Style::new().bold().yellow())
                        .border_style(Style::new().fg(Color::DarkGray)),
                ),
                panes[0],
            );

            if visible.len() > event_height {
                let mut scrollbar_state =
                    ScrollbarState::new(visible.len().saturating_sub(event_height) + 1)
                        .position(event_scroll)
                        .viewport_content_length(event_height);

                let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                    .begin_style(Style::new().cyan())
                    .end_style(Style::new().cyan())
                    .thumb_style(Style::new().bold().cyan());

                let scrollbar_area = panes[0].inner(Margin {
                    vertical: 1,
                    horizontal: 0,
                });
                frame.render_stateful_widget(scrollbar, scrollbar_area, &mut scrollbar_state);
            }

            let detail_lines = visible
                .get(selected_event)
                .and_then(|&event_index| events.get(event_index))
                .map(|event| event.detail_lines())
                .unwrap_or_else(|| {
                    let message = if events.is_empty() {
                        "no events loaded"
                    } else {
                        "no matching events"
                    };
                    vec![Line::from(message)]
                });

            let details = Paragraph::new(detail_lines)
                .wrap(Wrap { trim: false })
                .block(
                    Block::bordered()
                        .title(" Details ")
                        .title_style(Style::new().bold().cyan())
                        .border_style(Style::new().fg(Color::DarkGray)),
                );

            let inner_width = panes[1].width.saturating_sub(2);
            let inner_height = panes[1].height.saturating_sub(2).max(1);
            detail_page = inner_height;

            let content_lines = details.line_count(inner_width).saturating_sub(2);
            let max_scroll = content_lines
                .saturating_sub(inner_height as usize)
                .min(u16::MAX as usize) as u16;
            detail_scroll = detail_scroll.min(max_scroll);

            frame.render_widget(details.scroll((detail_scroll, 0)), panes[1]);

            if max_scroll > 0 {
                let mut scrollbar_state = ScrollbarState::new(max_scroll as usize + 1)
                    .position(detail_scroll as usize)
                    .viewport_content_length(inner_height as usize);

                let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                    .begin_style(Style::new().cyan())
                    .end_style(Style::new().cyan())
                    .thumb_style(Style::new().bold().cyan());

                let scrollbar_area = panes[1].inner(Margin {
                    vertical: 1,
                    horizontal: 0,
                });
                frame.render_stateful_widget(scrollbar, scrollbar_area, &mut scrollbar_state);
            }

            if confirm_quit {
                let area = frame.area();
                let width = area.width.min(44);
                let height = area.height.min(5);
                let popup = Rect {
                    x: area.x + (area.width - width) / 2,
                    y: area.y + (area.height - height) / 2,
                    width,
                    height,
                };
                frame.render_widget(Clear, popup);
                let prompt = Paragraph::new(vec![
                    Line::from("Quit rataviewer?"),
                    Line::from("Enter / y quit   Esc / n cancel"),
                ])
                .alignment(Alignment::Center)
                .block(
                    Block::bordered()
                        .title(" Confirm ")
                        .title_style(Style::new().bold().yellow())
                        .border_style(Style::new().yellow()),
                );
                frame.render_widget(prompt, popup);
            }

            if export_focused {
                let area = frame.area();
                let width = area.width.saturating_sub(4).min(80);
                let height = area.height.saturating_sub(2).min(8);
                let popup = Rect {
                    x: area.x + (area.width - width) / 2,
                    y: area.y + (area.height - height) / 2,
                    width,
                    height,
                };
                frame.render_widget(Clear, popup);
                let scope = if export_single {
                    let selected = visible
                        .get(selected_event)
                        .and_then(|&event_index| events.get(event_index));
                    match selected {
                        Some(event) => format!("Scope: selected event (EventID {})", event.id),
                        None => "Scope: selected event (none)".to_string(),
                    }
                } else {
                    format!("Scope: filtered view ({} events)", visible.len())
                };
                let mut lines = vec![
                    Line::from(scope),
                    Line::from(format!("Path: {export_path}")),
                    Line::from("Enter save   Esc cancel   (.csv, .jsonl or .xml)"),
                    Line::from(if export_single {
                        "Exports only the highlighted event; existing files are not overwritten."
                    } else {
                        "Exports the current filtered view; existing files are not overwritten."
                    }),
                ];
                if let Some(error) = &export_error {
                    lines.push(Line::from(Span::styled(error.clone(), Style::new().red())));
                }
                let title = if export_single {
                    " Export selected event "
                } else {
                    " Export filtered events "
                };
                let prompt = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
                    Block::bordered()
                        .title(title)
                        .title_style(Style::new().bold().green())
                        .border_style(Style::new().green()),
                );
                frame.render_widget(prompt, popup);
            }

            if pivot_focused {
                let area = frame.area();
                let width = area.width.saturating_sub(4).min(88);
                let height = area.height.saturating_sub(2).min(18);
                let popup = Rect {
                    x: area.x + (area.width - width) / 2,
                    y: area.y + (area.height - height) / 2,
                    width,
                    height,
                };
                frame.render_widget(Clear, popup);
                let list_height = height.saturating_sub(2).max(1) as usize;
                pivot_page = list_height;
                if pivot_index < pivot_offset {
                    pivot_offset = pivot_index;
                }
                if pivot_index >= pivot_offset + list_height {
                    pivot_offset = pivot_index + 1 - list_height;
                }
                let available = width.saturating_sub(5) as usize;
                let lines: Vec<Line> = pivot_choices
                    .iter()
                    .enumerate()
                    .skip(pivot_offset)
                    .take(list_height)
                    .map(|(index, choice)| {
                        let selected = index == pivot_index;
                        let marker = if selected { ">" } else { " " };
                        let text = format!(
                            "{}: {}",
                            choice.label,
                            choice.value.replace(['\n', '\r'], " ")
                        );
                        let label = if text.chars().count() > available {
                            let mut cut: String =
                                text.chars().take(available.saturating_sub(3)).collect();
                            cut.push_str("...");
                            cut
                        } else {
                            text
                        };
                        let line = Line::from(vec![
                            Span::styled(
                                format!("{marker} "),
                                if selected {
                                    Style::new().bold().yellow()
                                } else {
                                    Style::new()
                                },
                            ),
                            Span::raw(label),
                        ]);
                        if selected {
                            line.style(Style::new().bold().bg(Color::DarkGray))
                        } else {
                            line
                        }
                    })
                    .collect();
                let prompt = Paragraph::new(lines).block(
                    Block::bordered()
                        .title(format!(
                            " Pivot {}/{} - Enter apply, Esc cancel ",
                            (pivot_index + 1).min(pivot_choices.len()),
                            pivot_choices.len()
                        ))
                        .title_style(Style::new().bold().cyan())
                        .border_style(Style::new().cyan()),
                );
                frame.render_widget(prompt, popup);

                if pivot_choices.len() > list_height {
                    let mut scrollbar_state =
                        ScrollbarState::new(pivot_choices.len().saturating_sub(list_height) + 1)
                            .position(pivot_offset)
                            .viewport_content_length(list_height);
                    let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                        .begin_style(Style::new().cyan())
                        .end_style(Style::new().cyan())
                        .thumb_style(Style::new().bold().cyan());
                    let scrollbar_area = popup.inner(Margin {
                        vertical: 1,
                        horizontal: 0,
                    });
                    frame.render_stateful_widget(scrollbar, scrollbar_area, &mut scrollbar_state);
                }
            }
        })?;

        if let Event::Key(key) = event::read()? {
            if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                continue;
            }
            if confirm_quit {
                match key.code {
                    KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => return Ok(()),
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                        confirm_quit = false;
                    }
                    _ => {}
                }
                continue;
            }
            if export_focused {
                match key.code {
                    KeyCode::Esc => {
                        export_focused = false;
                        export_error = None;
                        show_actions = true;
                        copy_status = None;
                    }
                    KeyCode::Enter => {
                        let indices: Vec<usize> = if export_single {
                            visible.get(selected_event).copied().into_iter().collect()
                        } else {
                            visible.clone()
                        };
                        if indices.is_empty() {
                            export_error = Some(if export_single {
                                "no event selected".to_string()
                            } else {
                                "no events match the current filter".to_string()
                            });
                        } else {
                            match export_events(&events, &indices, Path::new(export_path.trim())) {
                                Ok(count) => {
                                    let noun = if count == 1 { "event" } else { "events" };
                                    export_focused = false;
                                    export_error = None;
                                    show_actions = true;
                                    copy_status = Some(format!("exported {count} {noun}"));
                                }
                                Err(err) => {
                                    export_error = Some(err);
                                }
                            }
                        }
                    }
                    _ => {
                        if edit_input(&key, &mut export_path, &mut export_cursor) {
                            export_error = None;
                        }
                    }
                }
                continue;
            }
            if pivot_focused {
                match key.code {
                    KeyCode::Esc => {
                        pivot_focused = false;
                        show_actions = true;
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        pivot_index = pivot_index.saturating_sub(1);
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        pivot_index = (pivot_index + 1).min(pivot_choices.len().saturating_sub(1));
                    }
                    KeyCode::PageUp => {
                        pivot_index = pivot_index.saturating_sub(pivot_page.max(1));
                    }
                    KeyCode::PageDown => {
                        let last = pivot_choices.len().saturating_sub(1);
                        pivot_index = (pivot_index + pivot_page.max(1)).min(last);
                    }
                    KeyCode::Home => pivot_index = 0,
                    KeyCode::End => pivot_index = pivot_choices.len().saturating_sub(1),
                    KeyCode::Enter => {
                        if let Some(choice) = pivot_choices.get(pivot_index) {
                            let escaped = choice.value.replace('\\', "\\\\").replace('"', "\\\"");
                            search_query = format!("-{} \"{escaped}\"", choice.field);
                            search_cursor = search_query.len();
                            filter_dirty = true;
                            pivot_focused = false;
                            copy_status = None;
                        }
                    }
                    _ => {}
                }
                continue;
            }
            if show_help {
                show_help = false;
                continue;
            }
            if search_focused {
                match key.code {
                    KeyCode::Esc | KeyCode::Enter => search_focused = false,
                    KeyCode::Backspace => {
                        if search_cursor > 0 {
                            let prev = search_query[..search_cursor]
                                .char_indices()
                                .next_back()
                                .map(|(i, _)| i)
                                .unwrap_or(0);
                            search_query.remove(prev);
                            search_cursor = prev;
                            filter_dirty = true;
                        }
                    }
                    KeyCode::Delete => {
                        if search_cursor < search_query.len() {
                            search_query.remove(search_cursor);
                            filter_dirty = true;
                        }
                    }
                    KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                        search_query.insert(search_cursor, c);
                        search_cursor += c.len_utf8();
                        filter_dirty = true;
                    }
                    KeyCode::Left => {
                        search_cursor = search_query[..search_cursor]
                            .char_indices()
                            .next_back()
                            .map(|(i, _)| i)
                            .unwrap_or(0);
                    }
                    KeyCode::Right => {
                        if let Some(c) = search_query[search_cursor..].chars().next() {
                            search_cursor += c.len_utf8();
                        }
                    }
                    KeyCode::Home => search_cursor = 0,
                    KeyCode::End => search_cursor = search_query.len(),
                    _ => {}
                }
                continue;
            }
            match key.code {
                KeyCode::Esc if show_actions => {
                    show_actions = false;
                    copy_status = None;
                }
                KeyCode::Esc => confirm_quit = true,
                KeyCode::Enter if show_actions => match action_index {
                    0 => {
                        show_actions = false;
                        show_help = false;
                        copy_status = None;
                        search_focused = true;
                        search_cursor = search_query.len();
                    }
                    1 => {
                        if let Some(event) = visible
                            .get(selected_event)
                            .and_then(|&event_index| events.get(event_index))
                        {
                            if clipboard.is_none() {
                                clipboard = arboard::Clipboard::new().ok();
                            }
                            let text = event.clipboard_text();
                            copy_status = match clipboard.as_mut() {
                                Some(clipboard) => match clipboard.set_text(text) {
                                    Ok(()) => Some("copied".to_string()),
                                    Err(e) => Some(format!("copy failed: {e}")),
                                },
                                None => Some("clipboard unavailable".to_string()),
                            };
                        }
                    }
                    2 => {
                        show_actions = false;
                        show_help = false;
                        export_focused = true;
                        export_single = false;
                        export_path = "rataviewer-export.csv".to_string();
                        export_cursor = export_path.len();
                        export_error = None;
                        copy_status = None;
                    }
                    3 => {
                        let selected_id = visible
                            .get(selected_event)
                            .and_then(|&event_index| events.get(event_index))
                            .map(|event| event.id);
                        if let Some(id) = selected_id {
                            show_actions = false;
                            show_help = false;
                            export_focused = true;
                            export_single = true;
                            export_path = format!("rataviewer-event-{id}.csv");
                            export_cursor = export_path.len();
                            export_error = None;
                            copy_status = None;
                        } else {
                            copy_status = Some("no event selected".to_string());
                        }
                    }
                    4 => {
                        let selected = visible
                            .get(selected_event)
                            .and_then(|&event_index| events.get(event_index));
                        if let Some(event) = selected {
                            pivot_choices = pivot_choices_for_event(event);
                            if pivot_choices.is_empty() {
                                copy_status = Some("no pivotable fields".to_string());
                            } else {
                                pivot_focused = true;
                                pivot_index = 0;
                                pivot_offset = 0;
                                show_actions = false;
                                show_help = false;
                                copy_status = None;
                            }
                        } else {
                            copy_status = Some("no event selected".to_string());
                        }
                    }
                    5 => {
                        show_help = !show_help;
                    }
                    6 => {
                        show_actions = false;
                        show_help = false;
                        copy_status = None;
                    }
                    _ => return Ok(()),
                },
                KeyCode::Enter => {
                    show_actions = true;
                    show_help = false;
                    action_index = 0;
                    copy_status = None;
                }
                KeyCode::Left | KeyCode::Char('h') if show_actions => {
                    action_index = (action_index + 7) % 8;
                    copy_status = None;
                }
                KeyCode::Right | KeyCode::Char('l') if show_actions => {
                    action_index = (action_index + 1) % 8;
                    copy_status = None;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    selected_event = selected_event.saturating_sub(1);
                    detail_scroll = 0;
                    copy_status = None;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let last = visible.len().saturating_sub(1);
                    selected_event = (selected_event + 1).min(last);
                    detail_scroll = 0;
                    copy_status = None;
                }
                KeyCode::PageDown if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    detail_scroll = detail_scroll.saturating_add(detail_page);
                }
                KeyCode::PageUp if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    detail_scroll = detail_scroll.saturating_sub(detail_page);
                }
                KeyCode::PageDown => {
                    let last = visible.len().saturating_sub(1);
                    let page = event_page.max(1);
                    selected_event = (selected_event + page).min(last);
                    detail_scroll = 0;
                    copy_status = None;
                }
                KeyCode::PageUp => {
                    let page = event_page.max(1);
                    selected_event = selected_event.saturating_sub(page);
                    detail_scroll = 0;
                    copy_status = None;
                }
                KeyCode::Home => {
                    selected_event = 0;
                    detail_scroll = 0;
                    copy_status = None;
                }
                KeyCode::End => {
                    selected_event = visible.len().saturating_sub(1);
                    detail_scroll = 0;
                    copy_status = None;
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event_json(id: u32, provider: &str, time: &str, user: &str, action: &str) -> Value {
        json!({
            "Event": {
                "System": {
                    "Provider": {"#attributes": {"Name": provider, "Guid": "{test-guid}"}},
                    "EventID": id,
                    "Level": 4,
                    "TimeCreated": {"#attributes": {"SystemTime": time}},
                    "EventRecordID": 1000 + id,
                    "Execution": {"#attributes": {"ProcessID": 1234, "ThreadID": 5678}},
                    "Computer": "HOST01",
                    "Channel": "Security"
                },
                "EventData": {"TargetUserName": user, "Action": action}
            }
        })
    }

    fn make_event(
        id: u32,
        provider: &str,
        time: &str,
        user: &str,
        description: &str,
        source: &str,
    ) -> LogEvent {
        let mut event = event_from_json(
            &event_json(id, provider, time, user, "test"),
            &HashMap::new(),
            source,
        )
        .unwrap();
        event.description = Some(description.to_string());
        event.search_text = build_search_text(&event);
        event
    }

    #[test]
    fn reads_event_data_and_user_data() {
        let data = json!({
            "Event": {
                "System": {
                    "Provider": {"#attributes": {"Name": "Microsoft-Windows-Eventlog"}},
                    "EventID": 1102,
                    "Level": 4,
                    "TimeCreated": {"#attributes": {"SystemTime": "2019-03-19T23:35:07.5242021Z"}},
                    "EventRecordID": 452811,
                    "Execution": {"#attributes": {"ProcessID": 812, "ThreadID": 3916}},
                    "Computer": "PC01.example.corp",
                    "Channel": "Security",
                    "Security": null
                },
                "UserData": {
                    "LogFileCleared": {
                        "#attributes": {"xmlns": "urn:test"},
                        "SubjectUserSid": "S-1-5-21-1",
                        "SubjectUserName": "user01",
                        "SubjectDomainName": "EXAMPLE",
                        "SubjectLogonId": "0x17dad",
                        "Details": {
                            "Reason": "audit",
                            "Items": ["a", "b"]
                        }
                    }
                }
            }
        });
        let event = event_from_json(&data, &HashMap::new(), "/logs/Security.evtx").unwrap();
        assert_eq!(event.time, "2019-03-19T23:35:07.5242021Z");
        assert_eq!(event.id, 1102);
        assert_eq!(event.level, Some(4));
        assert_eq!(event.record_id.as_deref(), Some("452811"));
        assert_eq!(event.process_id.as_deref(), Some("812"));
        assert_eq!(event.thread_id.as_deref(), Some("3916"));
        assert_eq!(event.fields.len(), 7);
        assert!(
            event
                .fields
                .iter()
                .any(|(name, value)| name == "SubjectUserName" && value == "user01")
        );
        assert!(
            event
                .fields
                .iter()
                .any(|(name, value)| name == "Details.Reason" && value == "audit")
        );
        assert!(
            event
                .fields
                .iter()
                .any(|(name, value)| name == "Details.Items[1]" && value == "b")
        );

        let copy = event.clipboard_text();
        assert!(copy.contains("Time: 2019-03-19 23:35:07.5242021 UTC"));
        assert!(copy.contains("Level: Information (4)"));
        assert!(copy.contains("Record ID: 452811"));
        assert!(copy.contains("Process ID: 812"));
        assert!(copy.contains("Thread ID: 3916"));
        assert!(copy.contains("Source: /logs/Security.evtx"));
        assert!(copy.contains("SubjectUserName: user01"));
        assert!(copy.contains("SubjectDomainName: EXAMPLE"));
    }

    #[test]
    fn keeps_user_data_when_names_collide() {
        let data = json!({
            "Event": {
                "System": {
                    "Provider": {"#attributes": {"Name": "Test-Provider"}},
                    "EventID": 1,
                    "TimeCreated": {"#attributes": {"SystemTime": "2021-01-01T00:00:00Z"}},
                    "Computer": "HOST01",
                    "Channel": "Test"
                },
                "EventData": {"SubjectUserName": "event-data-user"},
                "UserData": {
                    "Session": {
                        "SubjectUserName": "user-data-user",
                        "Address": "10.0.0.5"
                    }
                }
            }
        });
        let event = event_from_json(&data, &HashMap::new(), "sample.evtx").unwrap();
        assert!(
            event
                .fields
                .iter()
                .any(|(name, value)| name == "SubjectUserName" && value == "event-data-user")
        );
        assert!(event.fields.iter().any(|(name, value)| {
            name == "UserData2.SubjectUserName" && value == "user-data-user"
        }));
        assert!(
            event
                .fields
                .iter()
                .any(|(name, value)| name == "Address" && value == "10.0.0.5")
        );
    }

    #[test]
    fn sorts_by_full_timestamp() {
        let mut events = vec![
            make_event(
                3,
                "Test",
                "2021-01-01T00:00:01.200Z",
                "a",
                "third",
                "b.evtx",
            ),
            make_event(
                1,
                "Test",
                "2021-01-01T00:00:00.100Z",
                "a",
                "first",
                "a.evtx",
            ),
            make_event(
                2,
                "Test",
                "2021-01-01T00:00:00.900Z",
                "a",
                "second",
                "a.evtx",
            ),
        ];
        sort_events(&mut events);
        assert_eq!(
            events.iter().map(|event| event.id).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(
            time_sort_key("2021-01-01T02:00:00+02:00"),
            time_sort_key("2021-01-01T00:00:00Z")
        );
        assert!(
            time_sort_key("2021-01-01T00:00:00.0000001Z")
                < time_sort_key("2021-01-01T00:00:00.0000002Z")
        );
    }

    #[test]
    fn filtered_and_pivoted_views_are_resorted() {
        let events = vec![
            make_event(
                300,
                "Test",
                "2021-01-01T00:00:02Z",
                "alice",
                "third",
                "b.evtx",
            ),
            make_event(
                100,
                "Test",
                "2021-01-01T00:00:00Z",
                "alice",
                "first",
                "a.evtx",
            ),
            make_event(
                200,
                "Test",
                "2021-01-01T00:00:01Z",
                "alice",
                "second",
                "a.evtx",
            ),
        ];
        assert_eq!(filter_events(&events, "-Provider Test"), vec![1, 2, 0]);
        assert_eq!(
            filter_events(&events, "-TargetUserName \"alice\""),
            vec![1, 2, 0]
        );

        let mut with_unknown_time = vec![
            make_event(400, "Test", "", "alice", "unknown", "a.evtx"),
            make_event(
                401,
                "Test",
                "2021-01-01T00:00:03Z",
                "alice",
                "known",
                "a.evtx",
            ),
        ];
        sort_events(&mut with_unknown_time);
        assert_eq!(
            with_unknown_time
                .iter()
                .map(|event| event.id)
                .collect::<Vec<_>>(),
            vec![401, 400]
        );
    }

    #[test]
    fn searches_free_text_fields_and_or_groups() {
        let events = vec![
            make_event(
                4104,
                "Microsoft-Windows-PowerShell",
                "2021-01-01T00:00:00Z",
                "alice",
                "Script block logged",
                "PowerShell.evtx",
            ),
            make_event(
                4624,
                "Microsoft-Windows-Security-Auditing",
                "2021-01-01T00:00:01Z",
                "bob",
                "Logon success",
                "Security.evtx",
            ),
            make_event(
                1102,
                "Microsoft-Windows-Eventlog",
                "2021-01-01T00:00:02Z",
                "alice",
                "Log cleared",
                "Security.evtx",
            ),
        ];
        assert_eq!(filter_events(&events, "powershell"), vec![0]);
        assert_eq!(filter_events(&events, "alice"), vec![0, 2]);
        assert_eq!(filter_events(&events, "\"logon success\""), vec![1]);
        assert_eq!(filter_events(&events, "bob OR powershell"), vec![0, 1]);
        assert_eq!(filter_events(&events, "-EventID 4624"), vec![1]);
        assert_eq!(filter_events(&events, "-Provider PowerShell"), vec![0]);
        assert_eq!(filter_events(&events, "-TargetUserName bob"), vec![1]);
        assert_eq!(filter_events(&events, "alice -!EventID 4104"), vec![2]);
        assert_eq!(filter_events(&events, "-!Contains logon"), vec![0, 2]);
        assert_eq!(
            filter_events(&events, "-Contains \"logon success\""),
            vec![1]
        );
        assert_eq!(filter_events(&events, "-EventID"), Vec::<usize>::new());
        assert_eq!(filter_events(&events, "   "), vec![0, 1, 2]);
    }

    #[test]
    fn formats_multiline_fields_and_detail_metadata() {
        let mut event = make_event(
            4104,
            "Microsoft-Windows-PowerShell",
            "2021-01-01T00:00:00.1234567Z",
            "alice",
            "Script block logged",
            "/cases/host/PowerShell.evtx",
        );
        event.fields.push((
            "ScriptBlockText".to_string(),
            "line one\nline two".to_string(),
        ));
        let detail = event.detail_lines();
        let rendered: Vec<String> = detail
            .iter()
            .map(|line| {
                line.spans
                    .iter()
                    .map(|span| span.content.as_ref())
                    .collect()
            })
            .collect();
        assert!(
            rendered
                .iter()
                .any(|line| line == "Source   /cases/host/PowerShell.evtx")
        );
        assert!(
            rendered
                .iter()
                .any(|line| line.starts_with("Time     2021-01-01 00:00:00.1234567 UTC"))
        );
        let script_index = rendered
            .iter()
            .position(|line| line.starts_with("ScriptBlockText"))
            .unwrap();
        assert!(rendered[script_index].ends_with("line one"));
        assert_eq!(rendered[script_index + 1], "                 line two");

        let copy = event.clipboard_text();
        assert!(copy.contains("ScriptBlockText: line one\nline two"));
        assert!(copy.contains("Source: /cases/host/PowerShell.evtx"));
    }

    #[test]
    fn supports_regex_and_time_bounds() {
        let events = vec![
            make_event(
                1,
                "Test",
                "2021-01-01T00:00:00Z",
                "alice",
                "Script block logged",
                "a.evtx",
            ),
            make_event(
                2,
                "Test",
                "2021-01-01T00:00:01Z",
                "bob",
                "Logon success",
                "a.evtx",
            ),
            make_event(
                3,
                "Test",
                "2021-01-01T00:00:02Z",
                "alice",
                "Log cleared",
                "b.evtx",
            ),
        ];
        assert_eq!(
            filter_events(&events, "-Regex \"logon\\s+success\""),
            vec![1]
        );
        assert_eq!(filter_events(&events, "-!Regex \"logon|cleared\""), vec![0]);
        assert_eq!(filter_events(&events, "-Regex \"[\""), Vec::<usize>::new());
        assert!(query_problem(&parse_query("-Regex \"[\"")).is_some());

        assert_eq!(
            filter_events(&events, "-After \"2021-01-01 00:00:01\""),
            vec![1, 2]
        );
        assert_eq!(
            filter_events(&events, "-Before \"2021-01-01 00:00:01\""),
            vec![0, 1]
        );
        assert_eq!(
            filter_events(&events, "-After 2021-01-01 -Before 2021-01-01"),
            vec![0, 1, 2]
        );
        assert_eq!(
            filter_events(&events, "-After not-a-date"),
            Vec::<usize>::new()
        );
        assert!(query_problem(&parse_query("-After not-a-date")).is_some());
        assert_eq!(
            filter_events(&events, "-After 2021-01-01 OR -EventID 3"),
            vec![0, 1, 2]
        );
    }

    #[test]
    fn exports_filtered_events_to_csv_and_jsonl() {
        let mut first = make_event(
            4104,
            "Microsoft-Windows-PowerShell",
            "2021-01-01T00:00:00Z",
            "alice",
            "Script block, logged",
            "/cases/a.evtx",
        );
        first.fields.push((
            "ScriptBlockText".to_string(),
            "line one\nline two".to_string(),
        ));
        let events = vec![
            first,
            make_event(
                4624,
                "Microsoft-Windows-Security-Auditing",
                "2021-01-01T00:00:01Z",
                "bob",
                "Logon success",
                "/cases/b.evtx",
            ),
        ];
        let visible = vec![0usize];
        let directory = std::env::temp_dir();
        let stem = format!("rataviewer-export-test-{}", std::process::id());
        let csv_path = directory.join(format!("{stem}.csv"));
        let jsonl_path = directory.join(format!("{stem}.jsonl"));
        let _ = fs::remove_file(&csv_path);
        let _ = fs::remove_file(&jsonl_path);

        assert_eq!(export_events(&events, &visible, &csv_path).unwrap(), 1);
        let csv = fs::read_to_string(&csv_path).unwrap();
        let header = csv.lines().next().unwrap();
        assert!(header.starts_with("Time,EventID,Level,RecordID,Provider"));
        assert!(header.ends_with("Action,ScriptBlockText,TargetUserName"));
        assert!(csv.contains("\"Script block, logged\""));
        assert!(csv.contains("\"line one\nline two\""));
        assert!(export_events(&events, &visible, &csv_path).is_err());
        assert!(export_events(&events, &[], &csv_path).is_err());
        assert!(export_events(&events, &visible, &directory.join("out.txt")).is_err());

        assert_eq!(export_events(&events, &visible, &jsonl_path).unwrap(), 1);
        let jsonl = fs::read_to_string(&jsonl_path).unwrap();
        let record: Value = serde_json::from_str(jsonl.lines().next().unwrap()).unwrap();
        assert_eq!(record["event_id"], 4104);
        assert_eq!(record["source"], "/cases/a.evtx");
        assert_eq!(record["fields"]["ScriptBlockText"], "line one\nline two");
        assert_eq!(record["level_name"], "Information");

        let _ = fs::remove_file(&csv_path);
        let _ = fs::remove_file(&jsonl_path);
    }

    #[test]
    fn exports_xml_with_escaping_and_system_metadata() {
        let data = json!({
            "Event": {
                "System": {
                    "Provider": {"#attributes": {"Name": "Test & Co", "Guid": "{test-guid}"}},
                    "EventID": 4104,
                    "Version": 1,
                    "Level": 3,
                    "Task": 2,
                    "Opcode": 0,
                    "Keywords": "0x8020000000000000",
                    "TimeCreated": {"#attributes": {"SystemTime": "2021-01-01T00:00:00.1234567Z"}},
                    "EventRecordID": 55,
                    "Correlation": {"#attributes": {"ActivityID": "{activity-id}"}},
                    "Execution": {"#attributes": {"ProcessID": 123, "ThreadID": 456}},
                    "Channel": "Test/Operational",
                    "Computer": "HOST<1>",
                    "Security": {"#attributes": {"UserID": "S-1-5-21-1"}}
                },
                "EventData": {
                    "ScriptBlockText": "if (a < b && c > d) \"x\"\nnext",
                    "Quote": "it's"
                }
            }
        });
        let mut event = event_from_json(&data, &HashMap::new(), "/logs/a&b.evtx").unwrap();
        event.description = Some("Log & <clear>".to_string());
        event.search_text = build_search_text(&event);
        let events = vec![event];
        let path =
            std::env::temp_dir().join(format!("rataviewer-export-test-{}.xml", std::process::id()));
        let _ = fs::remove_file(&path);

        assert_eq!(export_events(&events, &[0], &path).unwrap(), 1);
        let xml = fs::read_to_string(&path).unwrap();
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Events>\n"));
        assert!(xml.ends_with("</Events>\n"));
        assert_eq!(xml.matches("<Event ").count(), 1);
        assert!(xml.contains("sourceFile=\"/logs/a&amp;b.evtx\""));
        assert!(xml.contains("<Provider Name=\"Test &amp; Co\" Guid=\"{test-guid}\"/>"));
        assert!(xml.contains("<EventID>4104</EventID>"));
        assert!(xml.contains("<Version>1</Version>"));
        assert!(xml.contains("<Level>3</Level>"));
        assert!(xml.contains("<Task>2</Task>"));
        assert!(xml.contains("<Opcode>0</Opcode>"));
        assert!(xml.contains("<Keywords>0x8020000000000000</Keywords>"));
        assert!(xml.contains("<EventRecordID>55</EventRecordID>"));
        assert!(xml.contains("<Correlation ActivityID=\"{activity-id}\"/>"));
        assert!(xml.contains("<Execution ProcessID=\"123\" ThreadID=\"456\"/>"));
        assert!(xml.contains("<Computer>HOST&lt;1&gt;</Computer>"));
        assert!(xml.contains("<Security UserID=\"S-1-5-21-1\"/>"));
        assert!(xml.contains(
            "<Data Name=\"ScriptBlockText\">if (a &lt; b &amp;&amp; c &gt; d) &quot;x&quot;\nnext</Data>"
        ));
        assert!(xml.contains("<Data Name=\"Quote\">it&apos;s</Data>"));
        assert!(xml.contains("<Message>Log &amp; &lt;clear&gt;</Message>"));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn edits_input_around_the_cursor() {
        let mut text = "abc".to_string();
        let mut cursor = 1;
        assert!(edit_input(
            &KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
            &mut text,
            &mut cursor
        ));
        assert_eq!(text, "axbc");
        assert_eq!(cursor, 2);
        edit_input(
            &KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE),
            &mut text,
            &mut cursor,
        );
        assert_eq!(text, "abc");
        edit_input(
            &KeyEvent::new(KeyCode::Char('z'), KeyModifiers::CONTROL),
            &mut text,
            &mut cursor,
        );
        assert_eq!(text, "abc");
        edit_input(
            &KeyEvent::new(KeyCode::End, KeyModifiers::NONE),
            &mut text,
            &mut cursor,
        );
        edit_input(
            &KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE),
            &mut text,
            &mut cursor,
        );
        assert_eq!(text, "ab");
        assert_eq!(cursor, 2);
    }

    #[test]
    fn pivot_includes_source_ids_and_prefers_event_fields() {
        let data = json!({
            "Event": {
                "System": {
                    "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
                    "EventID": 4624,
                    "Level": 4,
                    "TimeCreated": {"#attributes": {"SystemTime": "2021-01-01T00:00:00Z"}},
                    "EventRecordID": 99,
                    "Execution": {"#attributes": {"ProcessID": 644, "ThreadID": 696}},
                    "Computer": "HOST01",
                    "Channel": "Security"
                },
                "EventData": {
                    "ProcessId": "7280",
                    "ThreadId": "9999",
                    "Source": "field-source"
                }
            }
        });
        let event = event_from_json(&data, &HashMap::new(), "/cases/Security.evtx").unwrap();
        let choices = pivot_choices_for_event(&event);
        assert!(
            choices
                .iter()
                .any(|choice| choice.field == "PID" && choice.value == "644")
        );
        assert!(
            choices
                .iter()
                .any(|choice| choice.field == "TID" && choice.value == "696")
        );
        assert!(
            choices
                .iter()
                .any(|choice| choice.field == "EventID" && choice.value == "4624")
        );
        assert!(choices.iter().any(|choice| {
            choice.field == "SourceFile" && choice.value == "/cases/Security.evtx"
        }));
        assert!(
            choices
                .iter()
                .any(|choice| choice.field == "ProcessId" && choice.value == "7280")
        );

        let events = vec![event];
        assert_eq!(filter_events(&events, "-ProcessId 7280"), vec![0]);
        assert_eq!(filter_events(&events, "-ThreadId 9999"), vec![0]);
        assert_eq!(filter_events(&events, "-PID 644"), vec![0]);
        assert_eq!(filter_events(&events, "-TID 696"), vec![0]);
        assert_eq!(
            filter_events(&events, "-SourceFile \"Security.evtx\""),
            vec![0]
        );
        assert_eq!(filter_events(&events, "-Source \"field-source\""), vec![0]);
        assert_eq!(
            filter_events(&events, "-ProcessId 644"),
            Vec::<usize>::new()
        );
    }
}
