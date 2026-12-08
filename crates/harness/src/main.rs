//! Command-line front end for the rules pipeline.
//!
//! ```text
//! oxblood-harness check  --candidate FILE --live DIR [--goodware DIR] [--malicious DIR]
//!                        [--report FILE] [--markdown FILE]
//! oxblood-harness bundle --live DIR [--candidate FILE] --out FILE
//! ```
//!
//! `check` exits 1 when the verdict is FAIL. `bundle` exits 1 when the
//! combined ruleset does not compile.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::{env, fs, process};

use oxblood_harness::{Inputs, Status, bundle, check, read_rules_dir};

const USAGE: &str = "usage:
  oxblood-harness check  --candidate FILE --live DIR [--goodware DIR] [--malicious DIR] [--report FILE] [--markdown FILE]
  oxblood-harness bundle --live DIR [--candidate FILE] --out FILE";

fn main() {
    match run() {
        Ok(code) => process::exit(code),
        Err(e) => {
            eprintln!("error: {e}");
            process::exit(2);
        }
    }
}

fn run() -> Result<i32, Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let command = args.next().ok_or(USAGE)?;
    let mut flags: HashMap<String, String> = HashMap::new();
    while let Some(flag) = args.next() {
        let name = flag.strip_prefix("--").ok_or(USAGE)?;
        flags.insert(name.to_owned(), args.next().ok_or(USAGE)?);
    }
    let path = |name: &str| flags.get(name).map(PathBuf::from);
    let live = read_rules_dir(&path("live").ok_or(USAGE)?)?;

    match command.as_str() {
        "check" => {
            let candidate = fs::read_to_string(path("candidate").ok_or(USAGE)?)?;
            let report = check(&Inputs {
                candidate,
                live,
                goodware: path("goodware"),
                malicious: path("malicious"),
            })?;
            let markdown = report.to_markdown();
            if let Some(out) = path("report") {
                write(&out, &serde_json::to_string_pretty(&report)?)?;
            }
            if let Some(out) = path("markdown") {
                write(&out, &markdown)?;
            }
            println!("{markdown}");
            Ok(i32::from(report.verdict == Status::Fail))
        }
        "bundle" => {
            let candidate = match path("candidate") {
                Some(p) => fs::read_to_string(p)?,
                None => String::new(),
            };
            match bundle(&[&live, &candidate]) {
                Ok(ruleset) => {
                    write(&path("out").ok_or(USAGE)?, &ruleset)?;
                    Ok(0)
                }
                Err(e) => {
                    eprintln!("ruleset does not compile:\n{e}");
                    Ok(1)
                }
            }
        }
        _ => Err(USAGE.into()),
    }
}

fn write(path: &Path, contents: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)
}
