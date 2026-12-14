//! `crate-seal` command line interface.

use crate_seal::{peek, seal, unseal, SealOptions, UnsealOptions};
use colored::Colorize;
use std::path::Path;

fn main() {
    if let Err(e) = run() {
        eprintln!("{} {e}", "error:".red().bold());
        std::process::exit(1);
    }
}

type OptMap = std::collections::HashMap<String, String>;

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
        print_help();
        return Ok(());
    }

    match args[0].as_str() {
        "seal" => cmd_seal(&args[1..]),
        "unseal" | "open" => cmd_unseal(&args[1..]),
        "peek" => cmd_peek(&args[1..]),
        "version" | "--version" => {
            println!("crate-seal {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        other => {
            eprintln!("unknown command: {other}\n");
            print_help();
            Ok(())
        }
    }
}

fn print_help() {
    let bin = "crate-seal";
    let help = format!(
        r#"{bin} — seal a directory into one password-protected file

USAGE:
  {bin} <command> [options]

COMMANDS:
  seal      Seal a directory into a .seal file
  unseal    Unseal a .seal file back into a directory
  peek      List the files inside a .seal file (decrypts, does not write)

OPTIONS (seal):
  -o, --output <path>     Output file [default: <dir>.seal]
  -p, --password <pw>     Password (or set CRATE_SEAL_PASSWORD)
      --scrypt <N,r,p>    scrypt cost, e.g. 16384,8,1

OPTIONS (unseal / peek):
  -o, --output <path>     Destination directory [unseal]
  -p, --password <pw>     Password (or set CRATE_SEAL_PASSWORD)
      --force             Replace the destination if it already has files

GLOBAL:
  -h, --help              Show this help
      --version           Show version

ENVIRONMENT:
  CRATE_SEAL_PASSWORD     Used when -p is not given
"#
    );
    println!("{}", help.cyan());
}

/// Parse `--flag value` / `-f value` / `--flag` argument lists.
fn parse_opts(args: &[String], flags: &[&str], bool_flags: &[&str]) -> (OptMap, Vec<String>) {
    let mut map: OptMap = std::collections::HashMap::new();
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if bool_flags.contains(&a.as_str()) {
            map.insert(a.trim_start_matches(['-', ' ']).to_string(), "true".to_string());
            i += 1;
        } else if flags.contains(&a.as_str()) {
            if i + 1 >= args.len() {
                eprintln!("missing value for {a}");
                std::process::exit(2);
            }
            let key = a.trim_start_matches(['-', ' ']).to_string();
            map.insert(key, args[i + 1].clone());
            i += 2;
        } else {
            pos.push(a.clone());
            i += 1;
        }
    }
    (map, pos)
}

fn get_opt(map: &OptMap, long: &str, short: &str) -> Option<String> {
    map.get(long).cloned().or_else(|| map.get(short).cloned())
}

fn password_from(map: &OptMap) -> Option<String> {
    get_opt(map, "password", "p").or_else(|| {
        std::env::var("CRATE_SEAL_PASSWORD").ok().filter(|s| !s.is_empty())
    })
}

fn cmd_seal(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let (map, pos) = parse_opts(
        args,
        &["--output", "-o", "--password", "-p", "--scrypt"],
        &[],
    );
    let from = pos.first().cloned().ok_or("missing <from> directory")?;
    let out = get_opt(&map, "output", "o").unwrap_or_else(|| format!("{from}.seal"));
    let pw = password_from(&map).ok_or("no password (use -p or set CRATE_SEAL_PASSWORD)")?;
    let scrypt = map.get("scrypt").and_then(|s| parse_scrypt(s));

    let n = seal(
        Path::new(&from),
        Path::new(&out),
        SealOptions {
            password: Some(pw),
            scrypt,
        },
    )?;
    println!("{} {} → {} ({} bytes)", "sealed".green().bold(), from, out, n);
    Ok(())
}

fn cmd_unseal(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let (map, pos) = parse_opts(
        args,
        &["--output", "-o", "--password", "-p"],
        &["--force"],
    );
    let file = pos.first().cloned().ok_or("missing <file>")?;
    let into = get_opt(&map, "output", "o").ok_or("missing -o <into>")?;
    let pw = password_from(&map).ok_or("no password (use -p or set CRATE_SEAL_PASSWORD)")?;

    let n = unseal(
        Path::new(&file),
        Path::new(&into),
        UnsealOptions {
            password: Some(pw),
            force: map.contains_key("force"),
        },
    )?;
    println!("{} {} → {} ({} files)", "unsealed".green().bold(), file, into, n);
    Ok(())
}

fn cmd_peek(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let (map, pos) = parse_opts(args, &["--password", "-p"], &[]);
    let file = pos.first().cloned().ok_or("missing <file>")?;
    let pw = password_from(&map).ok_or("no password (use -p or set CRATE_SEAL_PASSWORD)")?;

    let entries = peek(Path::new(&file), &pw)?;
    if entries.is_empty() {
        println!("(empty)");
        return Ok(());
    }
    for e in entries {
        println!("  {e}");
    }
    Ok(())
}

fn parse_scrypt(s: &str) -> Option<crate_seal::ScryptCost> {
    let parts: Vec<&str> = s.split(',').map(|x| x.trim()).collect();
    if parts.len() != 3 {
        eprintln!("--scrypt expects N,r,p (got {s:?})");
        return None;
    }
    let n: u32 = parts[0].parse().ok()?;
    let r: u32 = parts[1].parse().ok()?;
    let p: u32 = parts[2].parse().ok()?;
    let cost = crate_seal::ScryptCost { n, r, p };
    if cost.validate().is_err() {
        eprintln!("invalid scrypt cost {s:?}");
        return None;
    }
    Some(cost)
}
