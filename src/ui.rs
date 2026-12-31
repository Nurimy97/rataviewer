use std::io;
use std::path::{Path, PathBuf};

use crate::app::App;
use crate::model::LogEvent;

use ratatui::{
    DefaultTerminal,
    crossterm::event::{self, Event, KeyCode, KeyEventKind},
    prelude::*,
    widgets::{
        Block, Clear, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Tabs, Wrap,
    },
};

pub(crate) fn draw_loading(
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
        let filled = (progress * bar_width as u64)
            .checked_div(total)
            .unwrap_or(0) as usize;
        let empty = bar_width.saturating_sub(filled);
        let percent = (progress * 100).checked_div(total).unwrap_or(0);
        lines.push(Line::from(vec![
            Span::raw("["),
            Span::styled("#".repeat(filled), Style::new().green()),
            Span::styled("-".repeat(empty), Style::new().fg(Color::DarkGray)),
            Span::raw("] "),
            Span::styled(format!("{:>3}%", percent), Style::new().bold().yellow()),
        ]));

        let mut status = format!("{loaded} events loaded");
        if let Some(name) = current.and_then(Path::file_name) {
            let name = name.to_string_lossy();
            let short: String = name.chars().take(24).collect();
            status.push_str("  |  ");
            status.push_str(&short);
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

pub(crate) fn select_files(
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
                    selected.fill(!all_selected);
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

pub(crate) fn render_app(app: &mut App, frame: &mut Frame) {
    let show_search = app.search_focused || !app.search_query.is_empty();
    let rows = Layout::vertical([
        Constraint::Length(if show_search { 3 } else { 0 }),
        Constraint::Min(0),
        Constraint::Length(if app.show_actions {
            if app.show_help { 11 } else { 3 }
        } else {
            0
        }),
    ])
    .split(frame.area());

    let panes =
        Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)]).split(rows[1]);

    let (actions_title, actions_style) = match &app.copy_status {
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
    .select(app.action_index)
    .highlight_style(Style::new().bold().cyan())
    .padding_left(" ");

    let search_title = match &app.query_error {
        Some(error) => format!(" Search - {} ", error.lines().next().unwrap_or(error)),
        None => " Search ".to_string(),
    };
    let searchbar = Paragraph::new(app.search_query.clone()).block(
        Block::bordered()
            .title(search_title)
            .title_style(if app.query_error.is_some() {
                Style::new().bold().red()
            } else {
                Style::new().bold().cyan()
            })
            .border_style(if app.query_error.is_some() {
                Style::new().red()
            } else if app.search_focused {
                Style::new().cyan()
            } else {
                Style::new().fg(Color::DarkGray)
            }),
    );

    if show_search {
        frame.render_widget(searchbar, rows[0]);
    }
    if app.search_focused {
        let cursor_col = app.search_query[..app.search_cursor].chars().count() as u16;
        let x = rows[0].x + 1 + cursor_col.min(rows[0].width.saturating_sub(3));
        frame.set_cursor_position((x, rows[0].y + 1));
    }
    if app.show_actions {
        frame.render_widget(tabs, rows[2]);
        if app.show_help {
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
    app.event_page = event_height;
    if app.selected_event < app.event_scroll {
        app.event_scroll = app.selected_event;
    }
    if app.selected_event >= app.event_scroll + event_height {
        app.event_scroll = app.selected_event + 1 - event_height;
    }
    if app.event_scroll + event_height > app.visible.len() {
        app.event_scroll = app.visible.len().saturating_sub(event_height);
    }

    let event_lines: Vec<Line> = app
        .visible
        .iter()
        .enumerate()
        .skip(app.event_scroll)
        .take(event_height)
        .map(|(i, &event_index)| {
            let event = &app.events[event_index];
            let selected = i == app.selected_event;
            let marker = if selected { "> " } else { "  " };
            let mut spans = vec![Span::styled(
                marker,
                if selected {
                    Style::new().bold().yellow()
                } else {
                    Style::new()
                },
            )];
            let scrollbar = u16::from(app.visible.len() > event_height);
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
        (app.selected_event + 1).min(app.visible.len()),
        app.visible.len()
    );
    if !app.report.failed_files.is_empty() {
        events_title.push_str(&format!("· {} failed ", app.report.failed_files.len()));
    }
    if app.report.skipped_records > 0 {
        events_title.push_str(&format!("· {} skipped ", app.report.skipped_records));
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

    if app.visible.len() > event_height {
        let mut scrollbar_state =
            ScrollbarState::new(app.visible.len().saturating_sub(event_height) + 1)
                .position(app.event_scroll)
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

    let selected_index = app.visible.get(app.selected_event).copied();
    let inner_width = panes[1].width.saturating_sub(2);
    let inner_height = panes[1].height.saturating_sub(2).max(1);
    app.detail_page = inner_height;
    app.detail_cache
        .update(selected_index, inner_width, &app.events);

    let details = Paragraph::new(app.detail_cache.lines.clone())
        .wrap(Wrap { trim: false })
        .block(
            Block::bordered()
                .title(" Details ")
                .title_style(Style::new().bold().cyan())
                .border_style(Style::new().fg(Color::DarkGray)),
        );

    let content_lines = app.detail_cache.content_lines;
    let max_scroll = content_lines
        .saturating_sub(inner_height as usize)
        .min(u16::MAX as usize) as u16;
    app.detail_scroll = app.detail_scroll.min(max_scroll);

    frame.render_widget(details.scroll((app.detail_scroll, 0)), panes[1]);

    if max_scroll > 0 {
        let mut scrollbar_state = ScrollbarState::new(max_scroll as usize + 1)
            .position(app.detail_scroll as usize)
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

    if app.confirm_quit {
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

    if app.export_focused {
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
        let scope = if app.export_single {
            let selected = app
                .visible
                .get(app.selected_event)
                .and_then(|&event_index| app.events.get(event_index));
            match selected {
                Some(event) => format!("Scope: selected event (EventID {})", event.id),
                None => "Scope: selected event (none)".to_string(),
            }
        } else {
            format!("Scope: filtered view ({} events)", app.visible.len())
        };
        let mut lines = vec![
            Line::from(scope),
            Line::from(format!("Path: {}", app.export_path)),
            Line::from("Enter save   Esc cancel   (.csv, .jsonl or .xml)"),
            Line::from(if app.export_single {
                "Exports only the highlighted event; existing files are not overwritten."
            } else {
                "Exports the current filtered view; existing files are not overwritten."
            }),
        ];
        if let Some(error) = &app.export_error {
            lines.push(Line::from(Span::styled(error.clone(), Style::new().red())));
        }
        let title = if app.export_single {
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

    if app.pivot_focused {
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
        app.pivot_page = list_height;
        if app.pivot_index < app.pivot_offset {
            app.pivot_offset = app.pivot_index;
        }
        if app.pivot_index >= app.pivot_offset + list_height {
            app.pivot_offset = app.pivot_index + 1 - list_height;
        }
        let available = width.saturating_sub(5) as usize;
        let lines: Vec<Line> = app
            .pivot_choices
            .iter()
            .enumerate()
            .skip(app.pivot_offset)
            .take(list_height)
            .map(|(index, choice)| {
                let selected = index == app.pivot_index;
                let marker = if selected { ">" } else { " " };
                let text = format!(
                    "{}: {}",
                    choice.label,
                    choice.value.replace(['\n', '\r'], " ")
                );
                let label = if text.chars().count() > available {
                    let mut cut: String = text.chars().take(available.saturating_sub(3)).collect();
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
                    (app.pivot_index + 1).min(app.pivot_choices.len()),
                    app.pivot_choices.len()
                ))
                .title_style(Style::new().bold().cyan())
                .border_style(Style::new().cyan()),
        );
        frame.render_widget(prompt, popup);

        if app.pivot_choices.len() > list_height {
            let mut scrollbar_state =
                ScrollbarState::new(app.pivot_choices.len().saturating_sub(list_height) + 1)
                    .position(app.pivot_offset)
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
}

#[derive(Default)]
pub(crate) struct DetailCache {
    pub(crate) event_index: Option<usize>,
    pub(crate) width: u16,
    pub(crate) lines: Vec<Line<'static>>,
    pub(crate) content_lines: usize,
    pub(crate) generation: u64,
}

impl DetailCache {
    pub(crate) fn update(&mut self, event_index: Option<usize>, width: u16, events: &[LogEvent]) {
        if self.event_index == event_index && self.width == width {
            return;
        }
        self.event_index = event_index;
        self.width = width;
        self.lines = match event_index.and_then(|index| events.get(index)) {
            Some(event) => event.detail_lines(),
            None => {
                let message = if events.is_empty() {
                    "no events loaded"
                } else {
                    "no matching events"
                };
                vec![Line::from(message)]
            }
        };
        self.content_lines = Paragraph::new(self.lines.clone())
            .wrap(Wrap { trim: false })
            .line_count(width)
            .saturating_sub(2);
        self.generation += 1;
    }
}
