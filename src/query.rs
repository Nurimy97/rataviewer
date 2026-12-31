use regex::{Regex, RegexBuilder};

use crate::model::{LogEvent, compare_events, display_time, level_name, time_sort_key};

pub(crate) struct QueryToken {
    text: String,
    quoted: bool,
}

#[derive(Clone)]
pub(crate) enum QueryTerm {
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

pub(crate) fn tokenize_query(query: &str) -> Vec<QueryToken> {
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

pub(crate) fn parse_query(query: &str) -> Vec<Vec<QueryTerm>> {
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

pub(crate) fn parse_time_bound(value: &str, after: bool) -> Option<i128> {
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

pub(crate) fn event_matches_term(event: &LogEvent, term: &QueryTerm) -> bool {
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

pub(crate) fn event_matches_field(event: &LogEvent, field: &str, value: &str) -> bool {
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

pub(crate) fn event_time_text(event: &LogEvent) -> String {
    let date = event.time.get(0..10).unwrap_or("");
    let clock = event.time.get(11..19).unwrap_or(&event.time);
    format!("{date} {clock}")
}

pub(crate) fn event_matches(event: &LogEvent, query: &[Vec<QueryTerm>]) -> bool {
    query
        .iter()
        .any(|group| group.iter().all(|term| event_matches_term(event, term)))
}

pub(crate) fn query_problem(parsed: &[Vec<QueryTerm>]) -> Option<String> {
    parsed.iter().flatten().find_map(|term| match term {
        QueryTerm::Invalid { message } => Some(message.clone()),
        _ => None,
    })
}

pub(crate) fn filter_parsed(events: &[LogEvent], parsed: &[Vec<QueryTerm>]) -> Vec<usize> {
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
pub(crate) fn filter_events(events: &[LogEvent], query: &str) -> Vec<usize> {
    let parsed = parse_query(query);
    filter_parsed(events, &parsed)
}

pub(crate) struct PivotChoice {
    pub(crate) field: String,
    pub(crate) label: String,
    pub(crate) value: String,
}

pub(crate) fn pivot_choices_for_event(event: &LogEvent) -> Vec<PivotChoice> {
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
