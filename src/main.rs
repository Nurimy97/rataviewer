mod app;
mod cli;
mod error;
mod export;
mod loader;
mod model;
mod query;
mod ui;

#[cfg(test)]
mod tests;

use std::process::ExitCode;

fn main() -> ExitCode {
    match cli::run_app() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error::print_error(&err);
            ExitCode::FAILURE
        }
    }
}
