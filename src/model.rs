use std::cmp::Ordering;
use std::collections::HashMap;

use ratatui::prelude::*;
use serde_json::Value;

pub(crate) type EventDescriptions = HashMap<String, HashMap<u32, (String, String)>>;

pub(crate) struct LogEvent {
    pub(crate) time: String,
    pub(crate) timestamp: i128,
    pub(crate) id: u32,
    pub(crate) level: Option<u32>,
    pub(crate) record_id: Option<String>,
    pub(crate) process_id: Option<String>,
    pub(crate) thread_id: Option<String>,
    pub(crate) version: Option<String>,
    pub(crate) task: Option<String>,
    pub(crate) opcode: Option<String>,
    pub(crate) keywords: Option<String>,
    pub(crate) activity_id: Option<String>,
    pub(crate) user_id: Option<String>,
    pub(crate) provider: String,
    pub(crate) provider_guid: Option<String>,
    pub(crate) computer: String,
    pub(crate) channel: String,
    pub(crate) source: String,
    pub(crate) fields: Vec<(String, String)>,
    pub(crate) description: Option<String>,
    pub(crate) short_description: Option<String>,
    pub(crate) search_text: String,
}

impl LogEvent {
    pub(crate) fn summary_spans(&self, available: usize) -> Vec<Span<'static>> {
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

    pub(crate) fn detail_lines(&self) -> Vec<Line<'static>> {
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

    pub(crate) fn clipboard_text(&self) -> String {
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

    pub(crate) fn to_json_value(&self) -> Value {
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

pub(crate) fn push_field_lines(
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

pub(crate) fn level_name(level: u32) -> &'static str {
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

pub(crate) fn display_time(raw: &str) -> String {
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

pub(crate) fn time_sort_key(raw: &str) -> i128 {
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
    if pos + 5 < bytes.len() && matches!(bytes[pos], b'+' | b'-') {
        let parsed = (
            std::str::from_utf8(&bytes[pos + 1..pos + 3])
                .unwrap_or("")
                .parse::<i64>(),
            std::str::from_utf8(&bytes[pos + 4..pos + 6])
                .unwrap_or("")
                .parse::<i64>(),
        );
        if let (Ok(offset_hour), Ok(offset_minute)) = parsed {
            let offset = i128::from(offset_hour * 3600 + offset_minute * 60);
            offset_seconds = if bytes[pos] == b'+' { -offset } else { offset };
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

pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let shifted_month = (i64::from(month) + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

pub(crate) fn short_provider(provider: &str) -> String {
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

pub(crate) fn provider_key(provider: &str) -> String {
    provider
        .strip_prefix("Microsoft-Windows-")
        .unwrap_or(provider)
        .to_lowercase()
}

pub(crate) fn load_descriptions() -> EventDescriptions {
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

pub(crate) fn json_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

pub(crate) fn scalar_text(v: &Value) -> String {
    match v {
        Value::Object(map) => map.get("#text").map(scalar_text).unwrap_or_default(),
        other => json_string(other),
    }
}

pub(crate) fn compare_events(left: &LogEvent, right: &LogEvent) -> Ordering {
    left.timestamp
        .cmp(&right.timestamp)
        .then_with(|| left.time.cmp(&right.time))
        .then_with(|| left.source.cmp(&right.source))
        .then_with(|| left.record_id.cmp(&right.record_id))
}

pub(crate) fn sort_events(events: &mut [LogEvent]) {
    events.sort_by(compare_events);
}

pub(crate) fn event_from_json(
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

pub(crate) fn non_empty(value: String) -> Option<String> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value)
    }
}

pub(crate) fn push_unique_field(fields: &mut Vec<(String, String)>, name: String, value: String) {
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

pub(crate) fn collect_user_fields(user_data: &Value, fields: &mut Vec<(String, String)>) {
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

pub(crate) fn collect_user_leaves(value: &Value, prefix: &str, fields: &mut Vec<(String, String)>) {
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

pub(crate) fn build_search_text(event: &LogEvent) -> String {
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
