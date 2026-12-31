use std::collections::HashMap;
use std::fs;

use ratatui::{
    Terminal,
    backend::TestBackend,
    crossterm::event::{KeyCode, KeyEvent, KeyModifiers},
};
use serde_json::{Value, json};

use crate::app::{App, KeyOutcome, edit_input};
use crate::export::export_events;
use crate::loader::LoadReport;
use crate::model::*;
use crate::query::*;
use crate::ui::render_app;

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
    assert!(
        event.fields.iter().any(|(name, value)| {
            name == "UserData2.SubjectUserName" && value == "user-data-user"
        })
    );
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
    assert!(
        choices.iter().any(|choice| {
            choice.field == "SourceFile" && choice.value == "/cases/Security.evtx"
        })
    );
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

fn press(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn render_lines(app: &mut App, width: u16, height: u16) -> Vec<String> {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).unwrap();
    app.apply_filter();
    terminal.draw(|frame| render_app(app, frame)).unwrap();
    let buffer = terminal.backend().buffer();
    let row_width = buffer.area.width as usize;
    buffer
        .content()
        .chunks(row_width)
        .map(|row| row.iter().map(|cell| cell.symbol()).collect())
        .collect()
}

fn sample_app() -> App {
    let events = vec![
        make_event(
            4104,
            "Microsoft-Windows-PowerShell",
            "2021-01-01T00:00:00Z",
            "alice",
            "Script block logged",
            "a.evtx",
        ),
        make_event(
            4624,
            "Microsoft-Windows-Security-Auditing",
            "2021-01-01T00:00:01Z",
            "bob",
            "Logon success",
            "a.evtx",
        ),
        make_event(
            1102,
            "Microsoft-Windows-Eventlog",
            "2021-01-01T00:00:02Z",
            "alice",
            "Log cleared",
            "b.evtx",
        ),
    ];
    App::new(events, LoadReport::default())
}

#[test]
fn renders_app_actions_export_popup_and_quit_confirm() {
    let mut app = sample_app();
    let lines = render_lines(&mut app, 160, 28);
    assert!(lines.iter().any(|line| line.contains("Events 1/3")));
    assert!(lines.iter().any(|line| line.contains("Details")));

    assert_eq!(app.handle_key(press(KeyCode::Enter)), KeyOutcome::Continue);
    let lines = render_lines(&mut app, 160, 28);
    let actions = lines.join("\n");
    for label in [
        "Search",
        "Copy",
        "Export",
        "Export event",
        "Pivot",
        "Help",
        "Close",
        "Exit",
    ] {
        assert!(actions.contains(label), "missing action {label}");
    }

    for _ in 0..3 {
        app.handle_key(press(KeyCode::Right));
    }
    assert_eq!(app.action_index, 3);
    app.handle_key(press(KeyCode::Enter));
    let lines = render_lines(&mut app, 160, 28);
    let rendered = lines.join("\n");
    assert!(rendered.contains("Export selected event"));
    assert!(rendered.contains("rataviewer-event-4104.csv"));

    app.handle_key(press(KeyCode::Esc));
    assert!(app.show_actions);
    app.handle_key(press(KeyCode::Esc));
    assert!(!app.show_actions);
    app.handle_key(press(KeyCode::Esc));
    assert!(app.confirm_quit);
    let lines = render_lines(&mut app, 160, 28);
    assert!(lines.iter().any(|line| line.contains("Quit rataviewer?")));

    app.handle_key(press(KeyCode::Char('n')));
    assert!(!app.confirm_quit);
    app.handle_key(press(KeyCode::Esc));
    assert_eq!(app.handle_key(press(KeyCode::Char('y'))), KeyOutcome::Quit);
}

#[test]
fn handles_navigation_search_and_pivot_through_app_state() {
    let mut app = sample_app();
    render_lines(&mut app, 160, 28);
    assert_eq!(app.selected_event, 0);

    app.handle_key(press(KeyCode::Down));
    assert_eq!(app.selected_event, 1);
    app.handle_key(press(KeyCode::End));
    assert_eq!(app.selected_event, 2);
    app.handle_key(press(KeyCode::Home));
    assert_eq!(app.selected_event, 0);
    app.handle_key(press(KeyCode::PageDown));
    assert_eq!(app.selected_event, 2);
    app.handle_key(press(KeyCode::Home));

    app.handle_key(press(KeyCode::Enter));
    app.handle_key(press(KeyCode::Enter));
    for character in "alice".chars() {
        app.handle_key(press(KeyCode::Char(character)));
    }
    assert!(app.filter_dirty);
    app.handle_key(press(KeyCode::Enter));
    render_lines(&mut app, 160, 28);
    assert_eq!(app.visible.len(), 2);
    assert!(
        app.visible
            .iter()
            .all(|&index| app.events[index].id != 4624)
    );

    app.search_query.clear();
    app.search_cursor = 0;
    app.filter_dirty = true;
    render_lines(&mut app, 160, 28);
    assert_eq!(app.visible.len(), 3);

    app.handle_key(press(KeyCode::Enter));
    for _ in 0..4 {
        app.handle_key(press(KeyCode::Right));
    }
    assert_eq!(app.action_index, 4);
    app.handle_key(press(KeyCode::Enter));
    assert!(app.pivot_focused);
    let pivot_index = app
        .pivot_choices
        .iter()
        .position(|choice| choice.field == "TargetUserName")
        .unwrap();
    app.pivot_index = pivot_index;
    app.handle_key(press(KeyCode::Enter));
    assert_eq!(app.search_query, "-TargetUserName \"alice\"");
    render_lines(&mut app, 160, 28);
    assert_eq!(app.visible.len(), 2);
}

#[test]
fn caches_details_until_event_or_width_changes() {
    let mut app = sample_app();
    render_lines(&mut app, 160, 28);
    assert_eq!(app.detail_cache.generation, 1);
    assert!(!app.detail_cache.lines.is_empty());

    render_lines(&mut app, 160, 28);
    assert_eq!(app.detail_cache.generation, 1);

    app.handle_key(press(KeyCode::Down));
    render_lines(&mut app, 160, 28);
    assert_eq!(app.detail_cache.generation, 2);

    render_lines(&mut app, 150, 28);
    assert_eq!(app.detail_cache.generation, 3);
}
