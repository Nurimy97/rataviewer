# rataviewer

TUI viewer for Windows Event Log (`.evtx`) files, written in Rust with ratatui.

## Usage

```sh
cargo run --release -- path/to/file.evtx
cargo run --release -- path/to/folder
```

Passing a folder lets you select which `.evtx` files to load, including files in subfolders.

Requires a Rust toolchain with 2024 edition support.

## Keys

### Main view

| Key | Action |
| --- | --- |
| Up / k | Previous event |
| Down / j | Next event |
| PageUp | Scroll details up |
| PageDown | Scroll details down |
| Enter | Open actions |
| Esc | Close search or actions, otherwise quit |

### Actions

| Key | Action |
| --- | --- |
| Left / h | Previous action |
| Right / l | Next action |
| Enter | Run action |
| Esc | Close actions |

Actions: Search, Copy, Help, Close, Exit.

Help closes on any key.

### Search

| Key | Action |
| --- | --- |
| Enter / Esc | Leave search |
| Left / Right | Move cursor |
| Home / End | Start / end of input |
| Backspace / Delete | Delete before / after cursor |

Filters use `-Field "value"`, for example `-EventID "1" -Contains "powershell"`.

### File selection

| Key | Action |
| --- | --- |
| Up / k | Previous file |
| Down / j | Next file |
| Space | Toggle file |
| A | Toggle all files |
| Enter | Load selected files |
| Esc | Cancel |

## Gifs

### Events and details

![Events and details](gifs/events.gif)

### Search

![Search](gifs/search.gif)

### Actions

![Actions](gifs/actions.gif)

### Folder selection

![Folder selection](gifs/folder.gif)
