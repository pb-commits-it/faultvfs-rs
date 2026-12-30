#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use faultvfs::{Error, FtraceDocument, ReplayLimits};

struct CliArgs {
    path: String,
    json: bool,
    expect_hash: Option<u64>,
    verify_runs: usize,
    limits: ReplayLimits,
}

fn usage() -> &'static str {
    "Usage: faultvfs-replay <path> [--json] [--expect-hash <hex>] [--verify-runs <N>] [--max-virtual-bytes <u64>]"
}

fn parse_hex_u64(raw: &str) -> Result<u64, String> {
    let hex = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid hex u64 `{raw}`"));
    }
    u64::from_str_radix(hex, 16).map_err(|e| format!("invalid hex u64 `{raw}`: {e}"))
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliArgs, String> {
    let mut it = args.into_iter().skip(1);
    let mut path: Option<String> = None;
    let mut json = false;
    let mut expect_hash: Option<u64> = None;
    let mut verify_runs: usize = 1;
    let mut limits = ReplayLimits::untrusted_default();

    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--expect-hash" => {
                let raw = it
                    .next()
                    .ok_or_else(|| String::from("--expect-hash requires a hex argument"))?;
                expect_hash = Some(parse_hex_u64(&raw)?);
            }
            "--verify-runs" => {
                let raw = it
                    .next()
                    .ok_or_else(|| String::from("--verify-runs requires an integer argument"))?;
                let n: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid --verify-runs value `{raw}`"))?;
                if n == 0 {
                    return Err(String::from("--verify-runs must be >= 1"));
                }
                verify_runs = n;
            }
            "--max-virtual-bytes" => {
                let raw = it
                    .next()
                    .ok_or_else(|| String::from("--max-virtual-bytes requires a u64 argument"))?;
                let cap: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --max-virtual-bytes value `{raw}`"))?;
                limits = if cap == 0 {
                    ReplayLimits::unlimited()
                } else {
                    ReplayLimits {
                        max_virtual_bytes: Some(cap),
                    }
                };
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option `{flag}`"));
            }
            positional => {
                if path.is_some() {
                    return Err(format!(
                        "unexpected extra positional argument `{positional}`"
                    ));
                }
                path = Some(positional.to_owned());
            }
        }
    }

    let path = path.ok_or_else(|| String::from("missing <path> argument"))?;
    Ok(CliArgs {
        path,
        json,
        expect_hash,
        verify_runs,
        limits,
    })
}

fn main() -> ExitCode {
    let args = match parse_args(env::args()) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("error: {msg}\n{}", usage());
            return ExitCode::from(2);
        }
    };

    let doc = match FtraceDocument::read_file(&args.path) {
        Ok(d) => d,
        Err(Error::ReplayFailed(msg)) => {
            eprintln!("replay error: {msg}");
            return ExitCode::from(4);
        }
        Err(err) => {
            eprintln!("trace read/decode error: {err}");
            return ExitCode::from(3);
        }
    };

    let mut first_outcome = None;
    for run in 0..args.verify_runs {
        match doc.replay_exact_with_limits(args.limits) {
            Ok(outcome) => {
                if let Some((want_pre, want_post)) = first_outcome
                    .as_ref()
                    .map(|o: &faultvfs::ReplayOutcome| (o.pre_state_hash, o.state_hash))
                {
                    if outcome.pre_state_hash != want_pre || outcome.state_hash != want_post {
                        eprintln!(
                            "nondeterminism detected on run {}: expected 0x{want_post:016x}, got 0x{:016x}",
                            run + 1,
                            outcome.state_hash
                        );
                        return ExitCode::from(4);
                    }
                } else {
                    first_outcome = Some(outcome);
                }
            }
            Err(Error::ReplayFailed(msg)) => {
                eprintln!("replay failed: {msg}");
                return ExitCode::from(4);
            }
            Err(err) => {
                eprintln!("trace error during replay: {err}");
                return ExitCode::from(3);
            }
        }
    }

    let outcome = first_outcome.expect("verify_runs >= 1");
    if let Some(want) = args.expect_hash {
        if outcome.state_hash != want {
            eprintln!(
                "state_hash mismatch: expected 0x{want:016x}, got 0x{:016x}",
                outcome.state_hash
            );
            return ExitCode::from(4);
        }
    }

    if args.json {
        println!(
            "{{\"status\":\"ok\",\"ops\":{},\"runs\":{},\"pre_state_hash\":\"0x{:016x}\",\"state_hash\":\"0x{:016x}\",\"landed_sector_ops\":{},\"reverted_dentries\":{}}}",
            outcome.op_count,
            args.verify_runs,
            outcome.pre_state_hash,
            outcome.state_hash,
            outcome.receipt.landed_sector_ops,
            outcome.receipt.reverted_dentries
        );
    } else {
        println!(
            "ok ops={} runs={} pre_state_hash=0x{:016x} state_hash=0x{:016x} landed_sector_ops={} reverted_dentries={}",
            outcome.op_count,
            args.verify_runs,
            outcome.pre_state_hash,
            outcome.state_hash,
            outcome.receipt.landed_sector_ops,
            outcome.receipt.reverted_dentries
        );
    }
    ExitCode::SUCCESS
}
