use std::io;
use std::process::ExitCode;
use std::time::Duration;

use netd_protocol::{Command, PIPE_PATH, Phase, Request, Response, request};
use netd_sysproxy::{
    DEFAULT_BYPASS, ProxyState, RestoreOutcome, SysProxyBackend, SysProxyJournal, WindowsSysProxy,
    default_journal_path,
};

const USAGE: &str = "Usage: netd-sysproxy <status|enable <server> [--bypass <list>]|disable|recover|watch <server> [--bypass <list>]|uwp <status|exempt|restore>>";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("netd-sysproxy: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: &[String]) -> io::Result<()> {
    match args.first().map(String::as_str) {
        Some("--help" | "-h") => {
            println!("{USAGE}");
            Ok(())
        }
        Some("status") if args.len() == 1 => {
            let mut backend = WindowsSysProxy::new();
            let journal = SysProxyJournal::open(default_journal_path()?)?;
            let state = backend.read()?;
            let output = serde_json::json!({
                "journal_active": journal.is_active(),
                "enabled": state.enabled,
                "server": state.server,
                "bypass": state.bypass,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&output).map_err(io::Error::other)?
            );
            Ok(())
        }
        Some("enable") => {
            let target = parse_target(&args[1..])?;
            let mut backend = WindowsSysProxy::new();
            let mut journal = SysProxyJournal::open(default_journal_path()?)?;
            journal.apply(&mut backend, target)?;
            println!("enabled");
            Ok(())
        }
        Some("disable" | "recover") if args.len() == 1 => {
            let mut backend = WindowsSysProxy::new();
            let mut journal = SysProxyJournal::open(default_journal_path()?)?;
            let outcome = journal.restore(&mut backend)?;
            println!("{outcome:?}");
            Ok(())
        }
        Some("watch") => {
            let target = parse_target(&args[1..])?;
            watch_with_netd(target).await
        }
        Some("uwp") if args.len() == 2 => {
            let path = netd_sysproxy::uwp::default_uwp_journal_path()?;
            let result = match args[1].as_str() {
                "status" => netd_sysproxy::uwp::status(&path)?,
                "exempt" => netd_sysproxy::uwp::exempt_all(&path)?,
                "restore" => netd_sysproxy::uwp::restore(&path)?,
                _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&result).map_err(io::Error::other)?
            );
            Ok(())
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    }
}

fn parse_target(args: &[String]) -> io::Result<ProxyState> {
    let Some(server) = args.first() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE));
    };
    let bypass = match &args[1..] {
        [] => DEFAULT_BYPASS.to_owned(),
        [flag, list] if flag == "--bypass" => list.clone(),
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    };
    Ok(ProxyState {
        enabled: true,
        server: Some(server.clone()),
        bypass: Some(bypass),
    })
}

async fn watch_with_netd(target: ProxyState) -> io::Result<()> {
    let journal_path = default_journal_path()?;
    let mut backend = WindowsSysProxy::new();
    // Self-heal any leftover state from a previous crash before enabling.
    {
        let mut journal = SysProxyJournal::open(&journal_path)?;
        if journal.is_active() {
            let _ = journal.restore(&mut backend)?;
        }
    }

    let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
    let mut ctrl_close = tokio::signal::windows::ctrl_close()?;
    let mut ctrl_logoff = tokio::signal::windows::ctrl_logoff()?;
    let mut ctrl_shutdown = tokio::signal::windows::ctrl_shutdown()?;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut consecutive_failures: u8 = 0;
    loop {
        tokio::select! {
            _ = ctrl_c.recv() => break,
            _ = ctrl_close.recv() => break,
            _ = ctrl_logoff.recv() => break,
            _ = ctrl_shutdown.recv() => break,
            _ = tick.tick() => {
                match query_netd_phase().await {
                    Ok(Phase::Active) => {
                        consecutive_failures = 0;
                        if let Ok(mut journal) = SysProxyJournal::open(&journal_path) {
                            if !journal.is_active() {
                                let _ = journal.apply(&mut backend, target.clone());
                            }
                        }
                    }
                    Ok(_) => {
                        consecutive_failures = 0;
                        if let Ok(mut journal) = SysProxyJournal::open(&journal_path) {
                            if journal.is_active() {
                                let _ = journal.restore(&mut backend);
                            }
                        }
                    }
                    Err(_) => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        if consecutive_failures >= 3 {
                            if let Ok(mut journal) = SysProxyJournal::open(&journal_path) {
                                if journal.is_active() {
                                    let _ = journal.restore(&mut backend);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut journal = SysProxyJournal::open(&journal_path)?;
    let outcome = journal.restore(&mut backend)?;
    if outcome != RestoreOutcome::AlreadyIdle {
        println!("{outcome:?}");
    }
    Ok(())
}

async fn query_netd_phase() -> io::Result<Phase> {
    match request(
        PIPE_PATH,
        &Request {
            command: Command::Status,
        },
    )
    .await?
    {
        Response::Ok { phase } => Ok(phase),
        Response::Diagnostics { diagnostics } => Ok(diagnostics.phase),
        Response::Connections { .. }
        | Response::ConnectionsKilled { .. }
        | Response::Logs { .. } => Ok(Phase::Active),
        Response::Error { message } => Err(io::Error::other(message)),
    }
}
