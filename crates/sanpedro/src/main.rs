use sanpedro::cli::parse_cli;
use sanpedro::commands::dispatch;
use std::process::ExitCode;

fn main() -> ExitCode {
    let command = parse_cli();
    match dispatch(command) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}
