# rataviewer

A terminal UI for browsing Windows Event Log (`.evtx`) files, written in Rust with [ratatui](https://ratatui.rs/).

## Usage

```sh
cargo run --release -- path/to/file.evtx
cargo run --release -- path/to/folder
```

Requires Rust 1.85 or newer (2024 edition).

## Overview

![Events and details](gifs/events.gif)

Browse events with Up/Down or k/j, inspect their fields in Details, and scroll longer entries with PageUp/PageDown.

![Search](gifs/search.gif)

Open Actions with Enter, choose Search, and filter with `-Field "value"` filters such as `-EventID "1" -Contains "powershell"`. Prefix a filter with `!` to exclude matches, for example `-!Provider "Sysmon"` or `-!Contains "keyword"`.

![Actions](gifs/actions.gif)

Use Actions to focus Search, copy the selected event to the clipboard, view Help, close the menu, or exit.

![Folder selection](gifs/folder.gif)

Pass a folder to scan it recursively and select which `.evtx` files to load.

## License

[MIT](LICENSE). Event description data attribution is in [data/NOTICE.md](data/NOTICE.md).
