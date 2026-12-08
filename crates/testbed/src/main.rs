//! Write the synthetic families (and optionally an EICAR test file) to disk.
//!
//! ```text
//! oxblood-testbed <out_dir> [--variants N] [--eicar]
//! ```
//!
//! Prints `sha256  filename` for each file, the same format as `sha256sum`.

use std::path::{Path, PathBuf};
use std::{env, fs, io, process};

use oxblood_testbed::{FAMILIES, build};
use sha2::{Digest, Sha256};

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut out_dir: Option<PathBuf> = None;
    let mut variants: u32 = 3;
    let mut eicar = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--variants" => variants = args.next().ok_or("--variants needs a number")?.parse()?,
            "--eicar" => eicar = true,
            "-h" | "--help" => {
                println!("usage: oxblood-testbed <out_dir> [--variants N] [--eicar]");
                return Ok(());
            }
            other if out_dir.is_none() && !other.starts_with('-') => {
                out_dir = Some(PathBuf::from(other));
            }
            other => return Err(format!("unexpected argument: {other}").into()),
        }
    }
    let out_dir = out_dir.ok_or("usage: oxblood-testbed <out_dir> [--variants N] [--eicar]")?;
    fs::create_dir_all(&out_dir)?;

    for family in FAMILIES {
        for variant in 0..variants {
            let name = format!("{}-{variant:02}.exe", family.name);
            write(&out_dir, &name, &build(family, variant))?;
        }
    }
    if eicar {
        // Assembled here so the literal signature never sits in the repo.
        let mut bytes = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$".to_vec();
        bytes.extend_from_slice(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        write(&out_dir, "eicar.com", &bytes)?;
    }
    Ok(())
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    fs::write(dir.join(name), bytes)?;
    println!("{}  {name}", hex::encode(Sha256::digest(bytes)));
    Ok(())
}
