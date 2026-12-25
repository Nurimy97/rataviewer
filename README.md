# rataviewer

TUI viewer for Windows Event Log (`.evtx`) files, written in Rust with ratatui.

## Usage

```sh
cargo run --release --bin rataviewer -- path/to/file.evtx
```

Requires a Rust toolchain with 2024 edition support.

## Keys

| Key | Action |
| --- | --- |
| Up / k | Previous event |
| Down / j | Next event |
| PageUp | Scroll details up |
| PageDown | Scroll details down |
| Esc | Quit |
