# rataviewer

A terminal UI for browsing Windows Event Log (`.evtx`) files, written in Rust with [ratatui](https://ratatui.rs/).

## Features

- Load a single `.evtx` file or select files recursively from a folder.
- Browse events by timestamp, Event ID, and provider.
- Inspect event headers and ordered `EventData` fields in a scrollable details pane.
- Filter events with field filters and full-text search.
- Display `Hashes` values one algorithm per line.
- Copy the selected event to the clipboard.
- Track loading progress by file chunk.

## Usage

```sh
cargo run --release -- path/to/file.evtx
cargo run --release -- path/to/folder
```

When given a folder, rataviewer scans it recursively for `.evtx` files and opens a file selector. Selected files are loaded into a single event list.

Requires Rust 1.85 or newer (2024 edition).

## Search

Focus the Search bar from the Actions bar, then type a query. Filters use `-Field "value"` and can be combined with AND.

| Filter | Matches |
| --- | --- |
| `-EventID "4624"` | Event ID (exact number) |
| `-Time "20:33:00"` | Displayed event time |
| `-Provider "Sysmon"` | Provider name |
| `-Computer "HOST"` | Computer name |
| `-Channel "Security"` | Channel name |
| `-Guid "{...}"` | Provider GUID |
| `-Field "value"` | EventData field by name, for example `-Image "cmd.exe"` |
| `-Contains "text"` | All header and EventData values |

Text filters are case-insensitive substring matches. `-EventID` is exact when the value is numeric. Quotes are optional for values without spaces.

Examples:

```text
-EventID "1" -Contains "powershell"
-Image "cmd.exe" -Time "20:33:00"
-Computer "MSEDGEWIN10" -Channel "Sysmon"
```

## Keys

### Main view

| Key | Action |
| --- | --- |
| Up / k | Previous event |
| Down / j | Next event |
| PageUp | Scroll details up |
| PageDown | Scroll details down |
| Enter | Open Actions |
| Esc | Close search or Actions, otherwise quit |

### Actions

| Key | Action |
| --- | --- |
| Left / h | Previous action |
| Right / l | Next action |
| Enter | Run selected action |
| Esc | Close Actions |

Available actions:

- **Search** focuses the top Search bar.
- **Copy** copies the selected event to the clipboard.
- **Help** shows the controls in the Actions bar; any key closes it.
- **Close** closes the Actions bar.
- **Exit** quits the application.

### Search

| Key | Action |
| --- | --- |
| Characters | Insert at cursor |
| Left / Right | Move cursor |
| Home / End | Start / end of input |
| Backspace | Delete character before cursor |
| Delete | Delete character after cursor |
| Enter / Esc | Leave search |

The Search bar stays visible while the query is not empty.

### File selection

| Key | Action |
| --- | --- |
| Up / k | Previous file |
| Down / j | Next file |
| Space | Toggle file |
| A | Toggle all files |
| Enter | Load selected files |
| Esc | Cancel |

## Demo

### Events and details

![Events and details](gifs/events.gif)

### Search

![Search](gifs/search.gif)

### Actions

![Actions](gifs/actions.gif)

### Folder selection

![Folder selection](gifs/folder.gif)
