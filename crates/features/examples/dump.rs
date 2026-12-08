//! Print the extracted features of a file as JSON.
//!
//! ```text
//! cargo run -p oxblood-features --example dump -- sample.exe
//! ```

use std::{env, fs, process};

fn main() {
    let Some(path) = env::args().nth(1) else {
        eprintln!("usage: dump <file>");
        process::exit(2);
    };
    let data = fs::read(&path).unwrap_or_else(|e| {
        eprintln!("error: {path}: {e}");
        process::exit(1);
    });
    let features = oxblood_features::extract(&data);
    println!(
        "{}",
        serde_json::to_string_pretty(&features).expect("features serialise")
    );
}
