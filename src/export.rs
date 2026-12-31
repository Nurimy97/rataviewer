use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::Path;

use crate::model::{LogEvent, display_time, level_name};

pub(crate) fn csv_cell(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

pub(crate) fn write_csv_row(writer: &mut impl Write, cells: &[String]) -> io::Result<()> {
    let line = cells
        .iter()
        .map(|cell| csv_cell(cell))
        .collect::<Vec<_>>()
        .join(",");
    writeln!(writer, "{line}")
}

pub(crate) fn xml_escape(value: &str) -> String {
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

pub(crate) fn write_xml_events(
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

pub(crate) fn write_export(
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
            let column_by_name: HashMap<&str, usize> = field_names
                .iter()
                .enumerate()
                .map(|(column, name)| (name.as_str(), column))
                .collect();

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
                cells.resize(12 + field_names.len(), String::new());
                for (name, value) in &event.fields {
                    if let Some(&column) = column_by_name.get(name.as_str()) {
                        cells[12 + column] = value.clone();
                    }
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

pub(crate) fn export_events(
    events: &[LogEvent],
    visible: &[usize],
    path: &Path,
) -> Result<usize, String> {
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
