//! Compile a rule file and report which of the given files it matches.
//!
//! ```text
//! cargo run -p oxblood-analyzer --example rulecheck -- rule.yar samples/*
//! ```

use std::{env, fs, process};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((rule_path, files)) = args.split_first() else {
        eprintln!("usage: rulecheck <rule.yar> <file>...");
        process::exit(2);
    };
    let source = fs::read_to_string(rule_path).unwrap_or_else(|e| {
        eprintln!("error: {rule_path}: {e}");
        process::exit(1);
    });
    let rules = yara_x::compile(source.as_str()).unwrap_or_else(|e| {
        eprintln!("compile error:\n{e}");
        process::exit(1);
    });
    let mut scanner = yara_x::Scanner::new(&rules);
    for file in files {
        let data = fs::read(file).unwrap_or_else(|e| {
            eprintln!("error: {file}: {e}");
            process::exit(1);
        });
        let hit = scanner
            .scan(&data)
            .is_ok_and(|results| results.matching_rules().len() > 0);
        println!("{}  {file}", if hit { "MATCH" } else { "-----" });
    }
}
