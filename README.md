# rataviewer

[![CI](https://github.com/Nurimy97/rataviewer/actions/workflows/ci.yml/badge.svg)](https://github.com/Nurimy97/rataviewer/actions/workflows/ci.yml)

A terminal UI for browsing Windows Event Log (`.evtx`) files, written in Rust with [ratatui](https://ratatui.rs/).

## Usage

```sh
cargo install --path .
rataviewer path/to/file.evtx
rataviewer path/to/folder
```

Requires Rust 1.89 or newer (2024 edition).

## Overview

![Events and details](gifs/events.gif)

Events from all selected files are merged into one chronological timeline, with compact provider names and short descriptions in the list. Browse with Up/Down or k/j, move by page with PageUp/PageDown, or jump with Home/End. Details keeps the full UTC timestamp, Level, EventRecordID, process/thread IDs, source file, description, EventData and UserData. Scroll longer entries with Ctrl+PageUp/Ctrl+PageDown. Esc asks before quitting.

![Search](gifs/search.gif)

Open Actions with Enter and choose Search. Plain words search every visible field, so `powershell` works directly. Quoted phrases, `-Field "value"`, `-!Field "value"`, `-Regex "pattern"`, `-After` and `-Before` are supported. Combine terms with AND or `OR`; for example `"logon success" -After 2021-04-20 -!Provider Sysmon` or `-EventID 4104 OR -Regex "mimikatz|lsass"`.

![Actions](gifs/actions.gif)

Actions contains Search, Copy, Export, Export event, Pivot, Help, Close and Exit. **Export** writes the current filtered view; **Export event** writes only the highlighted event. Both support `.csv`, `.jsonl` and `.xml`, and existing files are never overwritten. **Pivot** filters by a field value from the selected event, including its source PID, TID, provider and event fields. Help shows the in-app shortcuts.

![Folder selection](gifs/folder.gif)

Pass a folder to scan it recursively and select which `.evtx` files to load. A damaged file or unreadable record is skipped and counted instead of aborting the whole load; the Events title shows the count and the skipped files are listed after exit.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

[MIT](LICENSE). Event description data attribution is in [data/NOTICE.md](data/NOTICE.md).
