use std::io;
use std::path::Path;

use ratatui::{
    DefaultTerminal,
    crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
};

use crate::export::export_events;
use crate::loader::LoadReport;
use crate::model::LogEvent;
use crate::query::{
    PivotChoice, filter_parsed, parse_query, pivot_choices_for_event, query_problem,
};
use crate::ui::{DetailCache, render_app};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyOutcome {
    Continue,
    Quit,
}

pub(crate) struct App {
    pub(crate) events: Vec<LogEvent>,
    pub(crate) report: LoadReport,
    pub(crate) action_index: usize,
    pub(crate) show_actions: bool,
    pub(crate) show_help: bool,
    pub(crate) copy_status: Option<String>,
    clipboard: Option<arboard::Clipboard>,
    pub(crate) search_query: String,
    pub(crate) search_cursor: usize,
    pub(crate) search_focused: bool,
    pub(crate) selected_event: usize,
    pub(crate) event_scroll: usize,
    pub(crate) detail_scroll: u16,
    pub(crate) detail_page: u16,
    pub(crate) event_page: usize,
    pub(crate) visible: Vec<usize>,
    pub(crate) filter_dirty: bool,
    pub(crate) confirm_quit: bool,
    pub(crate) query_error: Option<String>,
    pub(crate) export_focused: bool,
    pub(crate) export_single: bool,
    pub(crate) export_path: String,
    pub(crate) export_cursor: usize,
    pub(crate) export_error: Option<String>,
    pub(crate) pivot_focused: bool,
    pub(crate) pivot_choices: Vec<PivotChoice>,
    pub(crate) pivot_index: usize,
    pub(crate) pivot_offset: usize,
    pub(crate) pivot_page: usize,
    pub(crate) detail_cache: DetailCache,
}

impl App {
    pub(crate) fn new(events: Vec<LogEvent>, report: LoadReport) -> Self {
        let export_path = String::from("rataviewer-export.csv");
        let export_cursor = export_path.len();
        Self {
            events,
            report,
            action_index: 0,
            show_actions: false,
            show_help: false,
            copy_status: None,
            clipboard: arboard::Clipboard::new().ok(),
            search_query: String::new(),
            search_cursor: 0,
            search_focused: false,
            selected_event: 0,
            event_scroll: 0,
            detail_scroll: 0,
            detail_page: 1,
            event_page: 1,
            visible: Vec::new(),
            filter_dirty: true,
            confirm_quit: false,
            query_error: None,
            export_focused: false,
            export_single: false,
            export_path,
            export_cursor,
            export_error: None,
            pivot_focused: false,
            pivot_choices: Vec::new(),
            pivot_index: 0,
            pivot_offset: 0,
            pivot_page: 1,
            detail_cache: DetailCache::default(),
        }
    }

    pub(crate) fn apply_filter(&mut self) {
        if self.filter_dirty {
            let parsed = parse_query(&self.search_query);
            self.query_error = query_problem(&parsed);
            self.visible = filter_parsed(&self.events, &parsed);
            self.selected_event = 0;
            self.event_scroll = 0;
            self.detail_scroll = 0;
            self.filter_dirty = false;
        }
        if self.selected_event >= self.visible.len() {
            self.selected_event = self.visible.len().saturating_sub(1);
        }
    }

    pub(crate) fn handle_key(&mut self, key: KeyEvent) -> KeyOutcome {
        if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
            return KeyOutcome::Continue;
        }
        if self.confirm_quit {
            match key.code {
                KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
                    return KeyOutcome::Quit;
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.confirm_quit = false;
                }
                _ => {}
            }
            return KeyOutcome::Continue;
        }
        if self.export_focused {
            match key.code {
                KeyCode::Esc => {
                    self.export_focused = false;
                    self.export_error = None;
                    self.show_actions = true;
                    self.copy_status = None;
                }
                KeyCode::Enter => {
                    let indices: Vec<usize> = if self.export_single {
                        self.visible
                            .get(self.selected_event)
                            .copied()
                            .into_iter()
                            .collect()
                    } else {
                        self.visible.clone()
                    };
                    if indices.is_empty() {
                        self.export_error = Some(if self.export_single {
                            "no event selected".to_string()
                        } else {
                            "no events match the current filter".to_string()
                        });
                    } else {
                        match export_events(
                            &self.events,
                            &indices,
                            Path::new(self.export_path.trim()),
                        ) {
                            Ok(count) => {
                                let noun = if count == 1 { "event" } else { "events" };
                                self.export_focused = false;
                                self.export_error = None;
                                self.show_actions = true;
                                self.copy_status = Some(format!("exported {count} {noun}"));
                            }
                            Err(err) => {
                                self.export_error = Some(err);
                            }
                        }
                    }
                }
                _ => {
                    if edit_input(&key, &mut self.export_path, &mut self.export_cursor) {
                        self.export_error = None;
                    }
                }
            }
            return KeyOutcome::Continue;
        }
        if self.pivot_focused {
            match key.code {
                KeyCode::Esc => {
                    self.pivot_focused = false;
                    self.show_actions = true;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.pivot_index = self.pivot_index.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.pivot_index =
                        (self.pivot_index + 1).min(self.pivot_choices.len().saturating_sub(1));
                }
                KeyCode::PageUp => {
                    self.pivot_index = self.pivot_index.saturating_sub(self.pivot_page.max(1));
                }
                KeyCode::PageDown => {
                    let last = self.pivot_choices.len().saturating_sub(1);
                    self.pivot_index = (self.pivot_index + self.pivot_page.max(1)).min(last);
                }
                KeyCode::Home => self.pivot_index = 0,
                KeyCode::End => self.pivot_index = self.pivot_choices.len().saturating_sub(1),
                KeyCode::Enter => {
                    if let Some(choice) = self.pivot_choices.get(self.pivot_index) {
                        let escaped = choice.value.replace('\\', "\\\\").replace('"', "\\\"");
                        self.search_query = format!("-{} \"{escaped}\"", choice.field);
                        self.search_cursor = self.search_query.len();
                        self.filter_dirty = true;
                        self.pivot_focused = false;
                        self.copy_status = None;
                    }
                }
                _ => {}
            }
            return KeyOutcome::Continue;
        }
        if self.show_help {
            self.show_help = false;
            return KeyOutcome::Continue;
        }
        if self.search_focused {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => self.search_focused = false,
                KeyCode::Backspace => {
                    if self.search_cursor > 0 {
                        let prev = self.search_query[..self.search_cursor]
                            .char_indices()
                            .next_back()
                            .map(|(i, _)| i)
                            .unwrap_or(0);
                        self.search_query.remove(prev);
                        self.search_cursor = prev;
                        self.filter_dirty = true;
                    }
                }
                KeyCode::Delete => {
                    if self.search_cursor < self.search_query.len() {
                        self.search_query.remove(self.search_cursor);
                        self.filter_dirty = true;
                    }
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.search_query.insert(self.search_cursor, c);
                    self.search_cursor += c.len_utf8();
                    self.filter_dirty = true;
                }
                KeyCode::Left => {
                    self.search_cursor = self.search_query[..self.search_cursor]
                        .char_indices()
                        .next_back()
                        .map(|(i, _)| i)
                        .unwrap_or(0);
                }
                KeyCode::Right => {
                    if let Some(c) = self.search_query[self.search_cursor..].chars().next() {
                        self.search_cursor += c.len_utf8();
                    }
                }
                KeyCode::Home => self.search_cursor = 0,
                KeyCode::End => self.search_cursor = self.search_query.len(),
                _ => {}
            }
            return KeyOutcome::Continue;
        }
        match key.code {
            KeyCode::Esc if self.show_actions => {
                self.show_actions = false;
                self.copy_status = None;
            }
            KeyCode::Esc => self.confirm_quit = true,
            KeyCode::Enter if self.show_actions => match self.action_index {
                0 => {
                    self.show_actions = false;
                    self.show_help = false;
                    self.copy_status = None;
                    self.search_focused = true;
                    self.search_cursor = self.search_query.len();
                }
                1 => {
                    let text = self
                        .visible
                        .get(self.selected_event)
                        .and_then(|&event_index| self.events.get(event_index))
                        .map(|event| event.clipboard_text());
                    if let Some(text) = text {
                        if self.clipboard.is_none() {
                            self.clipboard = arboard::Clipboard::new().ok();
                        }
                        self.copy_status = match self.clipboard.as_mut() {
                            Some(clipboard) => match clipboard.set_text(text) {
                                Ok(()) => Some("copied".to_string()),
                                Err(e) => Some(format!("copy failed: {e}")),
                            },
                            None => Some("clipboard unavailable".to_string()),
                        };
                    }
                }
                2 => {
                    self.show_actions = false;
                    self.show_help = false;
                    self.export_focused = true;
                    self.export_single = false;
                    self.export_path = "rataviewer-export.csv".to_string();
                    self.export_cursor = self.export_path.len();
                    self.export_error = None;
                    self.copy_status = None;
                }
                3 => {
                    let selected_id = self
                        .visible
                        .get(self.selected_event)
                        .and_then(|&event_index| self.events.get(event_index))
                        .map(|event| event.id);
                    if let Some(id) = selected_id {
                        self.show_actions = false;
                        self.show_help = false;
                        self.export_focused = true;
                        self.export_single = true;
                        self.export_path = format!("rataviewer-event-{id}.csv");
                        self.export_cursor = self.export_path.len();
                        self.export_error = None;
                        self.copy_status = None;
                    } else {
                        self.copy_status = Some("no event selected".to_string());
                    }
                }
                4 => {
                    let selected = self
                        .visible
                        .get(self.selected_event)
                        .and_then(|&event_index| self.events.get(event_index));
                    if let Some(event) = selected {
                        self.pivot_choices = pivot_choices_for_event(event);
                        if self.pivot_choices.is_empty() {
                            self.copy_status = Some("no pivotable fields".to_string());
                        } else {
                            self.pivot_focused = true;
                            self.pivot_index = 0;
                            self.pivot_offset = 0;
                            self.show_actions = false;
                            self.show_help = false;
                            self.copy_status = None;
                        }
                    } else {
                        self.copy_status = Some("no event selected".to_string());
                    }
                }
                5 => {
                    self.show_help = !self.show_help;
                }
                6 => {
                    self.show_actions = false;
                    self.show_help = false;
                    self.copy_status = None;
                }
                _ => return KeyOutcome::Quit,
            },
            KeyCode::Enter => {
                self.show_actions = true;
                self.show_help = false;
                self.action_index = 0;
                self.copy_status = None;
            }
            KeyCode::Left | KeyCode::Char('h') if self.show_actions => {
                self.action_index = (self.action_index + 7) % 8;
                self.copy_status = None;
            }
            KeyCode::Right | KeyCode::Char('l') if self.show_actions => {
                self.action_index = (self.action_index + 1) % 8;
                self.copy_status = None;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected_event = self.selected_event.saturating_sub(1);
                self.detail_scroll = 0;
                self.copy_status = None;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                let last = self.visible.len().saturating_sub(1);
                self.selected_event = (self.selected_event + 1).min(last);
                self.detail_scroll = 0;
                self.copy_status = None;
            }
            KeyCode::PageDown if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.detail_scroll = self.detail_scroll.saturating_add(self.detail_page);
            }
            KeyCode::PageUp if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.detail_scroll = self.detail_scroll.saturating_sub(self.detail_page);
            }
            KeyCode::PageDown => {
                let last = self.visible.len().saturating_sub(1);
                let page = self.event_page.max(1);
                self.selected_event = (self.selected_event + page).min(last);
                self.detail_scroll = 0;
                self.copy_status = None;
            }
            KeyCode::PageUp => {
                let page = self.event_page.max(1);
                self.selected_event = self.selected_event.saturating_sub(page);
                self.detail_scroll = 0;
                self.copy_status = None;
            }
            KeyCode::Home => {
                self.selected_event = 0;
                self.detail_scroll = 0;
                self.copy_status = None;
            }
            KeyCode::End => {
                self.selected_event = self.visible.len().saturating_sub(1);
                self.detail_scroll = 0;
                self.copy_status = None;
            }
            _ => {}
        }
        KeyOutcome::Continue
    }
}

pub(crate) fn run(
    terminal: &mut DefaultTerminal,
    events: Vec<LogEvent>,
    report: LoadReport,
) -> io::Result<()> {
    let mut app = App::new(events, report);
    loop {
        app.apply_filter();
        terminal.draw(|frame| render_app(&mut app, frame))?;
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if app.handle_key(key) == KeyOutcome::Quit {
            return Ok(());
        }
    }
}

pub(crate) fn edit_input(key: &KeyEvent, text: &mut String, cursor: &mut usize) -> bool {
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
