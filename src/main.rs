use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode};
use evtx::{EVTX_CHUNK_SIZE, EVTX_FILE_HEADER_SIZE, EvtxParser, ParserSettings};
use ratatui::{
    prelude::*,
    widgets::{Block, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Tabs, Wrap},
    DefaultTerminal,
};
use serde_json::Value;

struct LogEvent {
    time: String,
    id: u32,
    provider: String,
    provider_guid: Option<String>,
    computer: String,
    channel: String,
    fields: Vec<(String, String)>,
}

impl LogEvent {
    fn summary_spans(&self) -> Vec<Span<'static>> {
        let stamp = self.time.get(0..19).unwrap_or(&self.time).replace('T', " ");
        let provider = self
            .provider
            .strip_prefix("Microsoft-Windows-")
            .unwrap_or(&self.provider)
            .to_string();
        let mut spans = vec![
            Span::styled(stamp, Style::new().fg(Color::Gray)),
            Span::raw(" "),
            Span::styled(format!("{:>5}", self.id), Style::new().fg(Color::Yellow)),
            Span::raw(" "),
            Span::styled(provider, Style::new().fg(Color::Green)),
        ];
        if let Some(description) = event_description(self) {
            spans.push(Span::raw("  "));
            spans.push(Span::styled(
                description,
                Style::new().fg(Color::Gray),
            ));
        }
        spans
    }

    fn detail_lines(&self) -> Vec<Line<'static>> {
        let date = self.time.get(0..10).unwrap_or("");
        let clock = self.time.get(11..19).unwrap_or(&self.time);
        let provider = self
            .provider
            .strip_prefix("Microsoft-Windows-")
            .unwrap_or(&self.provider);

        let key_style = Style::new().bold().cyan();
        let mut lines = vec![
            Line::from(vec![
                Span::styled("Time     ", key_style),
                Span::styled(format!("{date} {clock}"), Style::new().fg(Color::Gray)),
            ]),
            Line::from(vec![
                Span::styled("EventID  ", key_style),
                Span::styled(self.id.to_string(), Style::new().bold().yellow()),
                Span::raw("  ("),
                Span::styled(provider.to_string(), Style::new().green()),
                Span::raw(")"),
            ]),
        ];

        if let Some(description) = event_description(self) {
            lines.push(Line::from(vec![
                Span::styled("Summary  ", key_style),
                Span::raw(description),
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

        if let Some(guid) = &self.provider_guid {
            lines.push(Line::from(vec![
                Span::styled("Guid     ", key_style),
                Span::styled(guid.clone(), Style::new().fg(Color::Gray)),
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
                    let algo_width = parts
                        .iter()
                        .map(|(algo, _)| algo.len())
                        .max()
                        .unwrap_or(0);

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

            lines.push(Line::from(vec![
                Span::styled(format!("{:<width$}  ", name, width = width), key_style),
                Span::raw(value.clone()),
            ]));
        }

        lines
    }

    fn clipboard_text(&self) -> String {
        let date = self.time.get(0..10).unwrap_or("");
        let clock = self.time.get(11..19).unwrap_or(&self.time);
        let mut lines = vec![
            format!("Time: {date} {clock}"),
            format!("EventID: {}", self.id),
        ];
        if let Some(description) = event_description(self) {
            lines.push(format!("Summary: {description}"));
        }
        lines.push(format!("Provider: {}", self.provider));
        if let Some(guid) = &self.provider_guid {
            lines.push(format!("Provider GUID: {guid}"));
        }
        lines.push(format!("Computer: {}", self.computer));
        lines.push(format!("Channel: {}", self.channel));
        for (name, value) in &self.fields {
            lines.push(format!("{name}: {value}"));
        }
        lines.join("\n")
    }
}

fn event_description(event: &LogEvent) -> Option<&'static str> {
    let provider = event
        .provider
        .strip_prefix("Microsoft-Windows-")
        .unwrap_or(&event.provider);

    match provider {
        "Sysmon" => match event.id {
            1 => Some("Process Create"),
            2 => Some("File creation time changed"),
            3 => Some("Network connection detected"),
            4 => Some("Sysmon service state changed"),
            5 => Some("Process terminated"),
            6 => Some("Driver loaded"),
            7 => Some("Image loaded"),
            8 => Some("CreateRemoteThread detected"),
            9 => Some("RawAccessRead detected"),
            10 => Some("ProcessAccess"),
            11 => Some("FileCreate"),
            12 => Some("RegistryEvent (Object create and delete)"),
            13 => Some("RegistryEvent (Value Set)"),
            14 => Some("RegistryEvent (Key and Value Rename)"),
            15 => Some("FileCreateStreamHash"),
            16 => Some("ServiceConfigurationChange"),
            17 => Some("PipeEvent (Pipe Created)"),
            18 => Some("PipeEvent (Pipe Connected)"),
            19 => Some("WmiEvent (WmiEventFilter activity detected)"),
            20 => Some("WmiEvent (WmiEventConsumer activity detected)"),
            21 => Some("WmiEvent (WmiEventConsumerToFilter activity detected)"),
            22 => Some("DNSEvent (DNS query)"),
            23 => Some("FileDelete (File Delete archived)"),
            24 => Some("ClipboardChange"),
            25 => Some("ProcessTampering"),
            26 => Some("FileDeleteDetected"),
            27 => Some("FileBlockExecutable"),
            28 => Some("FileBlockShredding"),
            29 => Some("FileExecutableDetected"),
            255 => Some("Sysmon error"),
            _ => None,
        },
        "Security-Auditing" | "Security" => match event.id {
            1102 => Some("The audit log was cleared"),
            4624 => Some("An account was successfully logged on"),
            4625 => Some("An account failed to log on"),
            4634 => Some("An account was logged off"),
            4647 => Some("User initiated logoff"),
            4648 => Some("A logon was attempted using explicit credentials"),
            4656 => Some("A handle to an object was requested"),
            4657 => Some("A registry value was modified"),
            4658 => Some("The handle to an object was closed"),
            4660 => Some("An object was deleted"),
            4661 => Some("A handle to an object was requested"),
            4662 => Some("An operation was performed on an object"),
            4663 => Some("An attempt was made to access an object"),
            4672 => Some("Special privileges assigned to new logon"),
            4673 => Some("A privileged service was called"),
            4674 => Some("An operation was attempted on a privileged object"),
            4688 => Some("A new process has been created"),
            4689 => Some("A process has exited"),
            4697 => Some("A service was installed in the system"),
            4698 => Some("A scheduled task was created"),
            4699 => Some("A scheduled task was deleted"),
            4700 => Some("A scheduled task was enabled"),
            4701 => Some("A scheduled task was disabled"),
            4702 => Some("A scheduled task was updated"),
            4719 => Some("System audit policy was changed"),
            4720 => Some("A user account was created"),
            4722 => Some("A user account was enabled"),
            4723 => Some("An attempt was made to change an account's password"),
            4724 => Some("An attempt was made to reset an account's password"),
            4725 => Some("A user account was disabled"),
            4726 => Some("A user account was deleted"),
            4728 => Some("A member was added to a security-enabled global group"),
            4732 => Some("A member was added to a security-enabled local group"),
            4738 => Some("A user account was changed"),
            4740 => Some("A user account was locked out"),
            4756 => Some("A member was added to a security-enabled universal group"),
            4767 => Some("A user account was unlocked"),
            4768 => Some("A Kerberos authentication ticket (TGT) was requested"),
            4769 => Some("A Kerberos service ticket was requested"),
            4771 => Some("Kerberos pre-authentication failed"),
            4776 => Some("The computer attempted to validate the credentials for an account"),
            4778 => Some("A session was reconnected to a Window Station"),
            4779 => Some("A session was disconnected from a Window Station"),
            4798 => Some("A user's local group membership was enumerated"),
            4799 => Some("A security-enabled local group membership was enumerated"),
            5140 => Some("A network share object was accessed"),
            5142 => Some("A network share object was added"),
            5143 => Some("A network share object was modified"),
            5144 => Some("A network share object was deleted"),
            5145 => Some("A network share object was checked for requested access"),
            5156 => Some("The Windows Filtering Platform has permitted a connection"),
            5157 => Some("The Windows Filtering Platform has blocked a connection"),
            5379 => Some("Credential Manager credentials were read"),
            _ => None,
        },
        "Service Control Manager" => match event.id {
            7036 => Some("The specified service entered the running or stopped state"),
            7040 => Some("The start type of the specified service was changed"),
            7045 => Some("A service was installed in the system"),
            _ => None,
        },
        "PowerShell" => match event.id {
            4103 => Some("Module logging"),
            4104 => Some("Script block logging"),
            _ => None,
        },
        "Windows Defender" => match event.id {
            1116 => Some("Malware or unwanted software was detected"),
            1117 => Some("Malware or unwanted software was remediated"),
            _ => None,
        },
        _ => None,
    }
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
        let percent = if total == 0 { 0 } else { progress * 100 / total };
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

fn load_events(
    terminal: &mut DefaultTerminal,
    paths: &[PathBuf],
) -> io::Result<Vec<LogEvent>> {
    let started = Instant::now();
    let settings = Arc::new(ParserSettings::default());
    let total_chunks: u64 = paths.iter().map(|path| chunk_count(path)).sum();
    let mut done_chunks = 0u64;
    let mut events = Vec::new();

    draw_loading(
        terminal,
        0,
        total_chunks,
        0,
        paths.first().map(PathBuf::as_path),
    )?;

    for path in paths {
        let mut parser = EvtxParser::from_path(path).map_err(|e| {
            io::Error::other(format!("cannot open {}: {e}", path.display()))
        })?;

        for chunk in parser.chunks() {
            let mut chunk_data = match chunk {
                Ok(chunk) => chunk,
                Err(e) => {
                    eprintln!("skipping bad chunk: {e}");
                    done_chunks += 1;
                    draw_loading(terminal, done_chunks, total_chunks, events.len(), Some(path))?;
                    continue;
                }
            };

            let mut chunk = match chunk_data.parse(Arc::clone(&settings)) {
                Ok(chunk) => chunk,
                Err(e) => {
                    eprintln!("skipping bad chunk: {e}");
                    done_chunks += 1;
                    draw_loading(terminal, done_chunks, total_chunks, events.len(), Some(path))?;
                    continue;
                }
            };

            for record in chunk.iter() {
                let record = match record {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("skipping bad record: {e}");
                        continue;
                    }
                };
                let record = match record.into_json_value() {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("skipping bad record: {e}");
                        continue;
                    }
                };

                let event = &record.data["Event"];
                let system = &event["System"];

                let event_time = system["TimeCreated"]["#attributes"]["SystemTime"]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| record.timestamp.to_string());

                let provider_attrs = &system["Provider"]["#attributes"];
                let provider = scalar_text(&provider_attrs["Name"]);
                let provider_guid = provider_attrs["Guid"].as_str().map(str::to_string);

                let mut fields = Vec::new();
                if let Some(Value::Object(map)) = event.get("EventData") {
                    for (name, value) in map {
                        let text = scalar_text(value);
                        if text.trim() != "?" {
                            fields.push((name.clone(), text));
                        }
                    }
                }

                events.push(LogEvent {
                    time: event_time,
                    id: scalar_text(&system["EventID"]).parse().unwrap_or(0),
                    provider,
                    provider_guid,
                    computer: scalar_text(&system["Computer"]),
                    channel: scalar_text(&system["Channel"]),
                    fields,
                });
            }

            done_chunks += 1;
            draw_loading(terminal, done_chunks, total_chunks, events.len(), Some(path))?;
        }
    }

    let min_display = Duration::from_millis(300);
    if started.elapsed() < min_display {
        draw_loading(
            terminal,
            total_chunks,
            total_chunks,
            events.len(),
            paths.last().map(PathBuf::as_path),
        )?;
        std::thread::sleep(min_display - started.elapsed());
    }

    Ok(events)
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
            let rows = Layout::vertical([Constraint::Length(3), Constraint::Min(0)])
                .split(frame.area());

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

fn parse_query(query: &str) -> Vec<(String, String)> {
    let mut filters = Vec::new();
    let chars: Vec<char> = query.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        if chars[i] != '-' {
            i += 1;
            continue;
        }
        i += 1;

        let name_start = i;
        while i < chars.len() && !chars[i].is_whitespace() {
            i += 1;
        }
        let name: String = chars[name_start..i].iter().collect();
        if name.is_empty() {
            continue;
        }

        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }

        let value = if chars[i] == '"' || chars[i] == '\'' {
            let quote = chars[i];
            i += 1;
            let value_start = i;
            while i < chars.len() && chars[i] != quote {
                i += 1;
            }
            let value: String = chars[value_start..i].iter().collect();
            if i < chars.len() {
                i += 1;
            }
            value
        } else {
            let value_start = i;
            while i < chars.len() && !chars[i].is_whitespace() {
                i += 1;
            }
            chars[value_start..i].iter().collect()
        };

        if !value.is_empty() {
            filters.push((name, value));
        }
    }

    filters
}

fn event_time_text(event: &LogEvent) -> String {
    let date = event.time.get(0..10).unwrap_or("");
    let clock = event.time.get(11..19).unwrap_or(&event.time);
    format!("{date} {clock}")
}

fn event_matches(event: &LogEvent, field: &str, value: &str) -> bool {
    let (negate, field) = match field.strip_prefix('!') {
        Some(field) => (true, field),
        None => (false, field),
    };
    let field = field.to_lowercase();
    let needle = value.to_lowercase();

    let matched = if field == "contains" {
        event_contains(event, &needle)
    } else {
        match field.as_str() {
            "time" => event_time_text(event).to_lowercase().contains(&needle),
            "eventid" => match value.parse::<u32>() {
                Ok(id) => event.id == id,
                Err(_) => event.id.to_string().contains(&needle),
            },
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
            "guid" => event
                .provider_guid
                .as_deref()
                .map(|guid| guid.to_lowercase().contains(&needle))
                .unwrap_or(false),
            _ => event.fields.iter().any(|(name, field_value)| {
                name.eq_ignore_ascii_case(field.as_str())
                    && field_value.to_lowercase().contains(&needle)
            }),
        }
    };

    if negate {
        !matched
    } else {
        matched
    }
}

fn event_contains(event: &LogEvent, needle: &str) -> bool {
    if event_time_text(event).to_lowercase().contains(needle) {
        return true;
    }
    if event.id.to_string().contains(needle) {
        return true;
    }
    if event.provider.to_lowercase().contains(needle) {
        return true;
    }
    if let Some(guid) = &event.provider_guid {
        if guid.to_lowercase().contains(needle) {
            return true;
        }
    }
    if event.computer.to_lowercase().contains(needle) {
        return true;
    }
    if event.channel.to_lowercase().contains(needle) {
        return true;
    }
    event
        .fields
        .iter()
        .any(|(_, field_value)| field_value.to_lowercase().contains(needle))
}

fn filter_events(events: &[LogEvent], query: &str) -> Vec<usize> {
    let filters = parse_query(query);
    if filters.is_empty() {
        return (0..events.len()).collect();
    }
    events
        .iter()
        .enumerate()
        .filter(|(_, event)| {
            filters
                .iter()
                .all(|(field, value)| event_matches(event, field, value))
        })
        .map(|(index, _)| index)
        .collect()
}

fn main() -> io::Result<()> {
    let path = PathBuf::from(std::env::args().skip(1).collect::<Vec<_>>().join(" "));

    let files = if path.is_dir() {
        let files = collect_evtx_files(&path)?;
        if files.is_empty() {
            return Err(io::Error::other(format!(
                "no .evtx files found in {}",
                path.display()
            )));
        }
        let mut terminal = ratatui::try_init()?;
        let selection = select_files(&mut terminal, &path, &files);
        ratatui::restore();
        match selection? {
            Some(files) => files,
            None => return Ok(()),
        }
    } else {
        vec![path]
    };

    let mut terminal = ratatui::try_init()?;
    let events = match load_events(&mut terminal, &files) {
        Ok(events) => events,
        Err(err) => {
            ratatui::restore();
            return Err(err);
        }
    };
    let result = run(&mut terminal, events);
    ratatui::restore();
    result
}

fn run(terminal: &mut DefaultTerminal, events: Vec<LogEvent>) -> io::Result<()> {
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

    loop {
        let visible = filter_events(&events, &search_query);
        if selected_event >= visible.len() {
            selected_event = visible.len().saturating_sub(1);
        }
        terminal.draw(|frame| {
            let show_search = search_focused || !search_query.is_empty();
            let rows = Layout::vertical([
                Constraint::Length(if show_search { 3 } else { 0 }),
                Constraint::Min(0),
                Constraint::Length(if show_actions {
                    if show_help { 8 } else { 3 }
                } else {
                    0
                }),
            ])
            .split(frame.area());

            let panes = Layout::horizontal([
                Constraint::Percentage(50),
                Constraint::Percentage(50),
            ])
            .split(rows[1]);

            let (actions_title, actions_style) = match &copy_status {
                Some(status) if status == "copied" => (
                    format!(" Actions - {status} "),
                    Style::new().bold().green(),
                ),
                Some(status) => (
                    format!(" Actions - {status} "),
                    Style::new().bold().red(),
                ),
                None => (" Actions ".to_string(), Style::new().bold().cyan()),
            };

            let tabs = Tabs::new(vec!["Search", "Copy", "Help", "Close", "Exit"])
                .block(
                    Block::bordered()
                        .title(actions_title)
                        .title_style(actions_style)
                        .border_style(Style::new().fg(Color::DarkGray)),
                )
                .select(action_index)
                .highlight_style(Style::new().bold().cyan())
                .padding_left(" ");

            let searchbar = Paragraph::new(search_query.clone()).block(
                Block::bordered()
                    .title(" Search ")
                    .title_style(Style::new().bold().cyan())
                    .border_style(if search_focused {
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
                let x = rows[0].x
                    + 1
                    + cursor_col.min(rows[0].width.saturating_sub(3));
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
                    spans.extend(event.summary_spans());
                    let line = Line::from(spans);
                    if selected {
                        line.style(Style::new().bold().bg(Color::DarkGray))
                    } else {
                        line
                    }
                })
                .collect();

            frame.render_widget(
                Paragraph::new(event_lines).block(
                    Block::bordered()
                        .title(format!(
                            " Events {}/{} ",
                            (selected_event + 1).min(visible.len()),
                            visible.len()
                        ))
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
                .unwrap_or_else(|| vec![Line::from("no events loaded")]);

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
        })?;

        if let Event::Key(key) = event::read()? {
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
                        }
                    }
                    KeyCode::Delete => {
                        if search_cursor < search_query.len() {
                            search_query.remove(search_cursor);
                        }
                    }
                    KeyCode::Char(c) => {
                        search_query.insert(search_cursor, c);
                        search_cursor += c.len_utf8();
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
                KeyCode::Esc => return Ok(()),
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
                        show_help = !show_help;
                    }
                    3 => {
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
                    action_index = action_index.saturating_sub(1);
                    copy_status = None;
                }
                KeyCode::Right | KeyCode::Char('l') if show_actions => {
                    action_index = (action_index + 1).min(4);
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
                KeyCode::PageDown => {
                    detail_scroll = detail_scroll.saturating_add(detail_page);
                }
                KeyCode::PageUp => {
                    detail_scroll = detail_scroll.saturating_sub(detail_page);
                }
                _ => {}
            }
        }
    }
}
