use std::io;

use crossterm::event::{self, Event, KeyCode};
use evtx::EvtxParser;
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
    fn summary(&self) -> String {
        let stamp = self.time.get(0..19).unwrap_or(&self.time).replace('T', " ");
        let provider = self
            .provider
            .strip_prefix("Microsoft-Windows-")
            .unwrap_or(&self.provider);
        format!("{stamp} {:>5} {provider}", self.id)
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
                Span::raw(format!("{date} {clock}")),
            ]),
            Line::from(vec![
                Span::styled("EventID  ", key_style),
                Span::raw(format!("{}  ({provider})", self.id)),
            ]),
            Line::from(vec![
                Span::styled("Computer ", key_style),
                Span::raw(self.computer.clone()),
            ]),
            Line::from(vec![
                Span::styled("Channel  ", key_style),
                Span::raw(self.channel.clone()),
            ]),
        ];

        if let Some(guid) = &self.provider_guid {
            lines.push(Line::from(vec![
                Span::styled("Guid     ", key_style),
                Span::raw(guid.clone()),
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
                            Span::raw(hash.to_string()),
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

fn load_events(path: &str) -> io::Result<Vec<LogEvent>> {
    let mut parser = EvtxParser::from_path(path)
        .map_err(|e| io::Error::other(format!("cannot open {path}: {e}")))?;

    let mut events = Vec::new();

    for record in parser.records_json_value() {
        let record = match record {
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
                fields.push((name.clone(), scalar_text(value)));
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

    Ok(events)
}

fn main() -> io::Result<()> {
    let path = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    let events = load_events(&path)?;

    let mut terminal = ratatui::try_init()?;
    let result = run(&mut terminal, events);
    ratatui::restore();
    result
}

fn run(terminal: &mut DefaultTerminal, events: Vec<LogEvent>) -> io::Result<()> {
    let tab = 0usize;
    let mut selected_event = 0usize;
    let mut detail_scroll = 0u16;
    let mut detail_page = 1u16;

    loop {
        terminal.draw(|frame| {
            let rows = Layout::vertical([
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Min(0),
            ])
            .split(frame.area());

            let panes = Layout::horizontal([
                Constraint::Percentage(40),
                Constraint::Percentage(60),
            ])
            .split(rows[2]);

            let tabs = Tabs::new(vec!["File", "Options", "Exit"])
                .block(Block::bordered().title(" Options "))
                .select(tab)
                .highlight_style(Style::new().bold().cyan())
                .padding_left(" ");

            let searchbar = Paragraph::new("").block(Block::bordered().title(" Search "));

            frame.render_widget(tabs, rows[0]);
            frame.render_widget(searchbar, rows[1]);

            let event_lines: Vec<Line> = events
                .iter()
                .enumerate()
                .map(|(i, event)| {
                    let marker = if i == selected_event { "> " } else { "  " };
                    let style = if i == selected_event {
                        Style::new().bold().bg(Color::DarkGray)
                    } else {
                        Style::new()
                    };
                    Line::styled(format!("{marker}{}", event.summary()), style)
                })
                .collect();

            frame.render_widget(
                Paragraph::new(event_lines).block(Block::bordered().title(" Events ")),
                panes[0],
            );

            let detail_lines = events
                .get(selected_event)
                .map(|event| event.detail_lines())
                .unwrap_or_else(|| vec![Line::from("no events loaded")]);

            let details = Paragraph::new(detail_lines)
                .wrap(Wrap { trim: false })
                .block(Block::bordered().title(" Details "));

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
            match key.code {
                KeyCode::Esc => return Ok(()),
                KeyCode::Up | KeyCode::Char('k') => {
                    selected_event = selected_event.saturating_sub(1);
                    detail_scroll = 0;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let last = events.len().saturating_sub(1);
                    selected_event = (selected_event + 1).min(last);
                    detail_scroll = 0;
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
