//! Static feature extraction for Oxblood.
//!
//! Everything here is pure parsing over a byte slice. Nothing is executed, and
//! nothing touches the network or filesystem. The input is assumed hostile:
//! every collection is capped and a parse failure is reported, never panicked
//! on.
//!
//! The output ([`Features`]) is what the drafter sends to the LLM. Sample
//! bytes never leave this crate's caller.

use std::collections::HashSet;

use goblin::pe::PE;
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Caps on extracted data. Defaults keep a serialized [`Features`] far below
/// the 400 KB `DynamoDB` item limit.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Shortest run of printable characters that counts as a string.
    pub min_string_len: usize,
    /// Longer strings are cut to this many characters.
    pub max_string_len: usize,
    /// Most strings kept after ranking.
    pub max_strings: usize,
    /// Most unique strings considered before ranking (bounds memory).
    pub max_candidate_strings: usize,
    /// Most sections recorded.
    pub max_sections: usize,
    /// Most imported DLLs recorded.
    pub max_import_dlls: usize,
    /// Most functions recorded per imported DLL.
    pub max_functions_per_dll: usize,
    /// Most exports recorded.
    pub max_exports: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            min_string_len: 6,
            max_string_len: 160,
            max_strings: 150,
            max_candidate_strings: 50_000,
            max_sections: 32,
            max_import_dlls: 48,
            max_functions_per_dll: 48,
            max_exports: 64,
        }
    }
}

/// Coarse container type, decided from magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileType {
    Pe,
    Elf,
    Other,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Import {
    pub dll: String,
    pub functions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeFeatures {
    pub machine: String,
    pub is_64: bool,
    pub is_dll: bool,
    /// `TimeDateStamp` from the COFF header (seconds since the Unix epoch).
    pub timestamp: u32,
    pub entry_point: u64,
    pub image_base: u64,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
    pub exports: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Features {
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub size: u64,
    pub file_type: FileType,
    /// Shannon entropy of the whole file, 0.0 to 8.0 bits per byte.
    pub entropy: f64,
    /// Ranked, deduplicated ASCII and UTF-16LE strings.
    pub strings: Vec<String>,
    /// True when more strings were found than `max_strings`.
    pub strings_truncated: bool,
    /// Present when the file parsed as a PE.
    pub pe: Option<PeFeatures>,
    /// Set when the file claims to be a PE (`MZ`) but does not parse.
    pub parse_error: Option<String>,
}

impl Features {
    /// A file that carries the PE magic but could not be parsed.
    #[must_use]
    pub fn is_malformed(&self) -> bool {
        self.parse_error.is_some()
    }
}

/// Extract features with the default [`Limits`].
#[must_use]
pub fn extract(data: &[u8]) -> Features {
    extract_with(data, &Limits::default())
}

/// Extract features from `data`. Never panics on malformed input.
#[must_use]
pub fn extract_with(data: &[u8], limits: &Limits) -> Features {
    let file_type = sniff(data);
    let (pe, parse_error) = if file_type == FileType::Pe {
        match PE::parse(data) {
            Ok(pe) => (Some(pe_features(&pe, data, limits)), None),
            Err(e) => (None, Some(truncate(&e.to_string(), 200))),
        }
    } else {
        (None, None)
    };
    let (strings, strings_truncated) = strings(data, limits);

    Features {
        sha256: hex::encode(Sha256::digest(data)),
        sha1: hex::encode(Sha1::digest(data)),
        md5: hex::encode(Md5::digest(data)),
        size: data.len() as u64,
        file_type,
        entropy: entropy(data),
        strings,
        strings_truncated,
        pe,
        parse_error,
    }
}

fn sniff(data: &[u8]) -> FileType {
    if data.starts_with(b"MZ") {
        FileType::Pe
    } else if data.starts_with(b"\x7fELF") {
        FileType::Elf
    } else {
        FileType::Other
    }
}

/// Shannon entropy in bits per byte, rounded to three decimals.
#[must_use]
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[usize::from(b)] += 1;
    }
    #[allow(clippy::cast_precision_loss)]
    let total = data.len() as f64;
    let bits: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            #[allow(clippy::cast_precision_loss)]
            let p = c as f64 / total;
            -p * p.log2()
        })
        .sum();
    (bits * 1000.0).round() / 1000.0
}

fn pe_features(pe: &PE<'_>, data: &[u8], limits: &Limits) -> PeFeatures {
    let sections = pe
        .sections
        .iter()
        .take(limits.max_sections)
        .map(|s| {
            let start = s.pointer_to_raw_data as usize;
            let end = start.saturating_add(s.size_of_raw_data as usize);
            // A hostile header can point anywhere; clamp to the file.
            let body = data.get(start..end.min(data.len())).unwrap_or(&[]);
            Section {
                name: clean(&String::from_utf8_lossy(&s.name), 16),
                virtual_size: s.virtual_size,
                raw_size: s.size_of_raw_data,
                entropy: entropy(body),
            }
        })
        .collect();

    let mut imports: Vec<Import> = Vec::new();
    for imp in &pe.imports {
        let dll = clean(&imp.dll.to_ascii_lowercase(), 64);
        let idx = if let Some(i) = imports.iter().position(|i| i.dll == dll) {
            i
        } else {
            if imports.len() >= limits.max_import_dlls {
                continue;
            }
            imports.push(Import {
                dll,
                functions: Vec::new(),
            });
            imports.len() - 1
        };
        let functions = &mut imports[idx].functions;
        if functions.len() < limits.max_functions_per_dll {
            functions.push(clean(&imp.name, 96));
        }
    }

    let exports = pe
        .exports
        .iter()
        .filter_map(|e| e.name)
        .take(limits.max_exports)
        .map(|n| clean(n, 96))
        .collect();

    let coff = &pe.header.coff_header;
    PeFeatures {
        machine: machine_name(coff.machine),
        is_64: pe.is_64,
        is_dll: pe.is_lib,
        timestamp: coff.time_date_stamp,
        entry_point: u64::from(pe.entry),
        image_base: pe.image_base,
        sections,
        imports,
        exports,
    }
}

fn machine_name(machine: u16) -> String {
    match machine {
        0x014c => "x86".to_owned(),
        0x8664 => "x86_64".to_owned(),
        0x01c4 => "arm".to_owned(),
        0xaa64 => "arm64".to_owned(),
        other => format!("0x{other:04x}"),
    }
}

/// Keep printable ASCII only and cap the length. Names in a PE are attacker
/// controlled, and they end up in an LLM prompt and a Discord message.
fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn truncate(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn printable(b: u8) -> bool {
    b.is_ascii_graphic() || b == b' '
}

/// Extract ASCII and UTF-16LE strings, dedupe, rank, and cap.
fn strings(data: &[u8], limits: &Limits) -> (Vec<String>, bool) {
    let mut seen: HashSet<String> = HashSet::new();
    let mut found: Vec<String> = Vec::new();
    let mut push = |raw: &[u8]| {
        if raw.len() < limits.min_string_len || found.len() >= limits.max_candidate_strings {
            return;
        }
        let s: String = raw
            .iter()
            .take(limits.max_string_len)
            .map(|&b| char::from(b))
            .collect();
        let s = s.trim().to_owned();
        if s.len() >= limits.min_string_len && seen.insert(s.clone()) {
            found.push(s);
        }
    };

    // ASCII runs.
    let mut start = None;
    for (i, &b) in data.iter().enumerate() {
        match (printable(b), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                push(&data[s..i]);
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        push(&data[s..]);
    }

    // UTF-16LE runs: printable byte followed by a zero byte.
    let mut run: Vec<u8> = Vec::new();
    let mut i = 0;
    while i + 1 < data.len() {
        if printable(data[i]) && data[i + 1] == 0 {
            run.push(data[i]);
            i += 2;
        } else {
            push(&run);
            run.clear();
            i += 1;
        }
    }
    push(&run);

    let total = found.len();
    // Stable sort: the most indicator-like strings first, file order otherwise.
    found.sort_by_key(|s| std::cmp::Reverse(score(s)));
    found.truncate(limits.max_strings);
    (found, total > limits.max_strings)
}

/// Rough "would an analyst care" score. Higher sorts first.
fn score(s: &str) -> u8 {
    let lower = s.to_ascii_lowercase();
    let mut score = 0;
    if lower.contains("://") {
        score += 4;
    }
    if [".invalid", ".com", ".net", ".org", ".ru", ".onion"]
        .iter()
        .any(|tld| lower.contains(tld))
    {
        score += 3;
    }
    if lower.contains('\\') || lower.starts_with("hkey_") || lower.contains("software\\") {
        score += 2;
    }
    if [".exe", ".dll", ".pdb", ".bat", ".ps1", ".vbs", ".tmp"]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        score += 2;
    }
    if [
        "mutex",
        "password",
        "cmd",
        "powershell",
        "user-agent",
        "%s",
        "%d",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        score += 2;
    }
    if s.len() >= 12 {
        score += 1;
    }
    score
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_of_empty_input() {
        let f = extract(b"");
        assert_eq!(
            f.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(f.md5, "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(f.sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(f.size, 0);
        assert_eq!(f.file_type, FileType::Other);
        assert_eq!(f.strings, Vec::<String>::new());
        assert!(!f.is_malformed());
    }

    #[test]
    fn entropy_bounds() {
        assert!(entropy(&[0u8; 4096]).abs() < f64::EPSILON);
        let all: Vec<u8> = (0..=255u8).cycle().take(256 * 16).collect();
        assert!((entropy(&all) - 8.0).abs() < 0.001);
    }

    #[test]
    fn ascii_and_utf16_strings() {
        let mut data = b"\x00\x01short\x00http://c2.example.invalid/gate.php\x00\xff".to_vec();
        for b in b"WideMarkerString" {
            data.extend_from_slice(&[*b, 0]);
        }
        data.extend_from_slice(&[0xff, 0xfe]);
        let f = extract(&data);
        assert!(f.strings.iter().any(|s| s == "WideMarkerString"));
        // URL outranks everything else.
        assert_eq!(f.strings[0], "http://c2.example.invalid/gate.php");
        // Below min length.
        assert!(!f.strings.iter().any(|s| s == "short"));
    }

    #[test]
    fn strings_are_capped_and_deduped() {
        let limits = Limits {
            max_strings: 5,
            ..Limits::default()
        };
        let mut data = Vec::new();
        for i in 0..50 {
            data.extend_from_slice(format!("unique-string-{i:03}\0").as_bytes());
            data.extend_from_slice(b"repeated-string\0");
        }
        let f = extract_with(&data, &limits);
        assert_eq!(f.strings.len(), 5);
        assert!(f.strings_truncated);
        let unique: HashSet<_> = f.strings.iter().collect();
        assert_eq!(unique.len(), 5);
    }

    #[test]
    fn long_strings_are_truncated() {
        let data = vec![b'A'; 10_000];
        let f = extract(&data);
        assert_eq!(f.strings.len(), 1);
        assert_eq!(f.strings[0].len(), Limits::default().max_string_len);
    }

    #[test]
    fn truncated_pe_is_malformed_not_a_panic() {
        let f = extract(b"MZ\x90\x00garbage that is definitely not a PE header");
        assert_eq!(f.file_type, FileType::Pe);
        assert!(f.pe.is_none());
        assert!(f.is_malformed());
    }

    #[test]
    fn elf_is_recognised_but_not_parsed() {
        let f = extract(b"\x7fELF\x02\x01\x01\x00");
        assert_eq!(f.file_type, FileType::Elf);
        assert!(f.pe.is_none());
        assert!(!f.is_malformed());
    }

    #[test]
    fn hostile_names_are_sanitised() {
        assert_eq!(clean("ke\x1brn\nel32.dll\0\0", 64), "kernel32.dll");
        assert_eq!(clean(&"A".repeat(500), 16).len(), 16);
    }

    #[test]
    fn features_round_trip_through_json() {
        let f = extract(b"MZ not really a pe, but has a string-in-it");
        let json = serde_json::to_string(&f).unwrap();
        let back: Features = serde_json::from_str(&json).unwrap();
        assert_eq!(f, back);
    }
}
