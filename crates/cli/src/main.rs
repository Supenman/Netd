use std::process::ExitCode;

use netd_protocol::{Command, PIPE_PATH, Request, Response, request};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(arg) = args.next() else {
        eprintln!("Usage: netd-cli <start|stop|status|recover|diagnostics>");
        return ExitCode::from(2);
    };
    if args.next().is_some() {
        eprintln!("Usage: netd-cli <start|stop|status|recover|diagnostics>");
        return ExitCode::from(2);
    }
    if arg == "--help" || arg == "-h" {
        println!("Usage: netd-cli <start|stop|status|recover|diagnostics>");
        return ExitCode::SUCCESS;
    }
    let Ok(command) = arg.to_string_lossy().parse::<Command>() else {
        eprintln!("Usage: netd-cli <start|stop|status|recover|diagnostics>");
        return ExitCode::from(2);
    };

    match request(PIPE_PATH, &Request { command }).await {
        Ok(Response::Ok { phase }) => {
            println!("{phase}");
            ExitCode::SUCCESS
        }
        Ok(Response::Diagnostics { diagnostics }) => {
            match serde_json::to_string_pretty(&diagnostics) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("netd-cli: format diagnostics failed: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Response::Error { message }) => {
            eprintln!("netd-cli: {message}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("netd-cli: IPC request to Netd failed: {error}");
            ExitCode::FAILURE
        }
    }
}
