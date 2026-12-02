mod mcp;

use std::process::ExitCode;

use netd_protocol::{Command, PIPE_PATH, Request, Response, request};
use serde_json::json;

const USAGE: &str = "Usage: netd-cli [--json] <start|stop|status|recover|diagnostics|connections|logs> | netd-cli mcp";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.len() == 1 && args[0] == "mcp" {
        return match mcp::serve_stdio().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("netd-cli mcp: {error}");
                ExitCode::FAILURE
            }
        };
    }

    let (json_mode, cmd_arg) = match args.as_slice() {
        [flag, cmd] if flag == "--json" => (true, cmd.as_str()),
        [cmd, flag] if flag == "--json" => (true, cmd.as_str()),
        [cmd] => (false, cmd.as_str()),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    let Ok(command) = cmd_arg.parse::<Command>() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };

    match request(PIPE_PATH, &Request { command }).await {
        Ok(response) if json_mode => {
            match serde_json::to_string_pretty(&response) {
                Ok(text) => println!("{text}"),
                Err(error) => {
                    eprintln!("netd-cli: format response failed: {error}");
                    return ExitCode::FAILURE;
                }
            }
            match response {
                Response::Error { .. } => ExitCode::FAILURE,
                _ => ExitCode::SUCCESS,
            }
        }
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
        Ok(Response::Connections { connections }) => {
            match serde_json::to_string_pretty(&connections) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("netd-cli: format connections failed: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Response::Logs { entries }) => {
            match serde_json::to_string_pretty(&entries) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("netd-cli: format logs failed: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Response::Error { message }) => {
            eprintln!("netd-cli: {message}");
            ExitCode::FAILURE
        }
        Err(error) => {
            if json_mode {
                println!(
                    "{}",
                    json!({ "result": "error", "message": format!("IPC request to Netd failed: {error}") })
                );
            } else {
                eprintln!("netd-cli: IPC request to Netd failed: {error}");
            }
            ExitCode::FAILURE
        }
    }
}
