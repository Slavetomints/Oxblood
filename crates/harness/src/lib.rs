//! The gauntlet a candidate rule runs before a human is asked to approve it.
//!
//! A candidate is LLM output derived from a hostile file, so it is treated as
//! untrusted code. [`check`] runs two groups of checks:
//!
//! * **Safety gate**: compiles alone and with the live set, defines exactly one
//!   rule, no `include`, allowlisted modules only, required metadata present,
//!   no unbounded regular expressions.
//! * **Tests**: zero hits on goodware (hard fail), a hit on the sample it was
//!   drafted from, and warnings for rules that are too broad or too slow.

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;
use sha2::{Digest, Sha256};
use yara_x::{Compiler, MetaValue, Rules, Scanner};

/// Modules a candidate may import.
pub const ALLOWED_MODULES: &[&str] = &["pe", "math"];
/// Metadata every candidate must carry.
pub const REQUIRED_META: &[&str] = &["author", "description", "date", "sha256", "ai_generated"];
/// Files larger than this are skipped when scanning a corpus.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// A candidate matching more than this share of the malicious corpus is
/// probably keyed on something generic.
const BROAD_MATCH_RATIO: f64 = 0.5;
/// Average scan time per file above which a rule is flagged as slow.
const SLOW_SCAN: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub rule: String,
    pub sha256: String,
    pub verdict: Status,
    pub checks: Vec<Check>,
    pub goodware_files: usize,
    pub malicious_files: usize,
    pub malicious_hits: usize,
}

impl Report {
    fn new() -> Self {
        Self {
            rule: String::new(),
            sha256: String::new(),
            verdict: Status::Pass,
            checks: Vec::new(),
            goodware_files: 0,
            malicious_files: 0,
            malicious_hits: 0,
        }
    }

    fn add(&mut self, name: &'static str, status: Status, detail: impl Into<String>) {
        self.verdict = self.verdict.max(status);
        self.checks.push(Check {
            name,
            status,
            detail: detail.into(),
        });
    }

    /// Markdown for a PR comment and the pipeline summary.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = format!(
            "### Oxblood rule test: {:?}\n\nRule `{}`\n\n| Check | Result | Detail |\n| --- | --- | --- |\n",
            self.verdict,
            if self.rule.is_empty() {
                "?"
            } else {
                &self.rule
            },
        );
        for c in &self.checks {
            let detail = c.detail.replace('|', "\\|").replace('\n', " ");
            let _ = writeln!(out, "| {} | {:?} | {detail} |", c.name, c.status);
        }
        let _ = write!(
            out,
            "\nScanned {} goodware and {} malicious-side files.\n",
            self.goodware_files, self.malicious_files
        );
        out
    }
}

/// Inputs to [`check`].
#[derive(Debug, Clone)]
pub struct Inputs {
    /// Candidate rule source.
    pub candidate: String,
    /// Concatenated source of every live rule.
    pub live: String,
    /// Directory of known-clean files. Any hit fails the rule.
    pub goodware: Option<PathBuf>,
    /// Directory of malicious-side files (uploaded samples, testbed families).
    pub malicious: Option<PathBuf>,
}

/// Run the whole gauntlet. Never panics on a bad rule; problems land in the
/// report.
///
/// # Errors
///
/// Only on I/O failure reading a corpus directory.
pub fn check(inputs: &Inputs) -> io::Result<Report> {
    let mut report = Report::new();

    // ---- safety gate
    let rules = match compile(&[&inputs.candidate]) {
        Ok(rules) => rules,
        Err(e) => {
            report.add("compile", Status::Fail, first_line(&e));
            return Ok(report);
        }
    };
    report.add("compile", Status::Pass, "compiles on its own");

    match compile(&[&inputs.live, &inputs.candidate]) {
        Ok(_) => report.add("compile with live set", Status::Pass, "no conflicts"),
        Err(e) => report.add("compile with live set", Status::Fail, first_line(&e)),
    }

    let count = rules.iter().len();
    if count == 1 {
        report.add("single rule", Status::Pass, "defines exactly one rule");
    } else {
        report.add(
            "single rule",
            Status::Fail,
            format!("defines {count} rules"),
        );
    }

    let forbidden: Vec<&str> = rules
        .imports()
        .filter(|m| !ALLOWED_MODULES.contains(m))
        .collect();
    if forbidden.is_empty() {
        report.add("modules", Status::Pass, "only allowlisted modules");
    } else {
        report.add(
            "modules",
            Status::Fail,
            format!("not allowed: {}", forbidden.join(", ")),
        );
    }

    let mut missing: Vec<&str> = REQUIRED_META.to_vec();
    if let Some(rule) = rules.iter().next() {
        rule.identifier().clone_into(&mut report.rule);
        for (key, value) in rule.metadata() {
            missing.retain(|m| *m != key);
            if let ("sha256", MetaValue::String(s)) = (key, value) {
                report.sha256 = s.to_ascii_lowercase();
            }
        }
    }
    if missing.is_empty() {
        report.add("metadata", Status::Pass, "required keys present");
    } else {
        report.add(
            "metadata",
            Status::Fail,
            format!("missing: {}", missing.join(", ")),
        );
    }

    match unbounded_regex(&inputs.candidate) {
        None => report.add("regex", Status::Pass, "no unbounded repetition"),
        Some(found) => report.add(
            "regex",
            Status::Fail,
            format!("unbounded repetition: {found}"),
        ),
    }

    corpus_tests(&rules, inputs, &mut report)?;
    Ok(report)
}

/// True and false positive tests against the corpora.
fn corpus_tests(rules: &Rules, inputs: &Inputs, report: &mut Report) -> io::Result<()> {
    if let Some(dir) = &inputs.goodware {
        let scan = scan_dir(rules, dir)?;
        report.goodware_files = scan.files;
        if scan.files == 0 {
            report.add("false positives", Status::Warn, "goodware corpus is empty");
        } else if scan.hits.is_empty() {
            report.add(
                "false positives",
                Status::Pass,
                format!("0 of {} goodware files", scan.files),
            );
        } else {
            let names = scan
                .hits
                .iter()
                .take(5)
                .map(|h| h.name.as_str())
                .collect::<Vec<_>>();
            report.add(
                "false positives",
                Status::Fail,
                format!("{} goodware hits: {}", scan.hits.len(), names.join(", ")),
            );
        }
    }

    if let Some(dir) = &inputs.malicious {
        let scan = scan_dir(rules, dir)?;
        report.malicious_files = scan.files;
        report.malicious_hits = scan.hits.len();

        if report.sha256.is_empty() {
            report.add(
                "true positive",
                Status::Warn,
                "rule has no sha256 to test against",
            );
        } else if scan.hits.iter().any(|h| h.sha256 == report.sha256) {
            report.add(
                "true positive",
                Status::Pass,
                "matches the sample it was drafted from",
            );
        } else if scan.hashes.contains(&report.sha256) {
            report.add(
                "true positive",
                Status::Fail,
                "does not match the sample it was drafted from",
            );
        } else {
            report.add(
                "true positive",
                Status::Warn,
                "origin sample is not in the corpus",
            );
        }

        #[allow(clippy::cast_precision_loss)]
        let ratio = scan.hits.len() as f64 / scan.files.max(1) as f64;
        let detail = format!(
            "matches {} of {} malicious-side files",
            scan.hits.len(),
            scan.files
        );
        if scan.files >= 4 && ratio > BROAD_MATCH_RATIO {
            report.add(
                "specificity",
                Status::Warn,
                format!("{detail}; may be keyed on something generic"),
            );
        } else {
            report.add("specificity", Status::Pass, detail);
        }

        let per_file = scan.elapsed / u32::try_from(scan.files.max(1)).unwrap_or(u32::MAX);
        if per_file > SLOW_SCAN {
            report.add(
                "performance",
                Status::Warn,
                format!("{per_file:?} per file"),
            );
        } else {
            report.add(
                "performance",
                Status::Pass,
                format!("{per_file:?} per file"),
            );
        }
    }
    Ok(())
}

/// Concatenate rule sources into one ruleset and prove it compiles.
///
/// # Errors
///
/// Returns the compiler's message if the combined ruleset does not compile.
pub fn bundle(sources: &[&str]) -> Result<String, String> {
    compile(sources)?;
    let mut out = String::new();
    for source in sources.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        out.push_str(source);
        out.push_str("\n\n");
    }
    Ok(out)
}

/// Read every `*.yar` file in `dir` (sorted, non-recursive) into one string.
///
/// # Errors
///
/// On I/O failure. A missing directory is an empty ruleset.
pub fn read_rules_dir(dir: &Path) -> io::Result<String> {
    let mut paths: Vec<PathBuf> = match fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "yar"))
            .collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    paths.sort();
    let mut out = String::new();
    for path in paths {
        out.push_str(&fs::read_to_string(path)?);
        out.push('\n');
    }
    Ok(out)
}

/// Compile sources with `include` disabled, so a rule cannot read the build
/// host's filesystem.
fn compile(sources: &[&str]) -> Result<Rules, String> {
    let mut compiler = Compiler::new();
    compiler.enable_includes(false);
    for source in sources {
        compiler.add_source(*source).map_err(|e| e.to_string())?;
    }
    Ok(compiler.build())
}

/// Find a regex literal with unbounded repetition (`*`, `+`, `{n,}`). These
/// are the usual cause of pathological scan times. Deliberately strict: a
/// candidate that needs one can be rewritten with a bounded jump.
fn unbounded_regex(source: &str) -> Option<String> {
    for line in source.lines() {
        let Some((_, rhs)) = line.split_once('=') else {
            continue;
        };
        let rhs = rhs.trim_start();
        if !rhs.starts_with('/') || rhs.starts_with("//") {
            continue;
        }
        let body = &rhs[1..];
        let mut prev = '\0';
        for (i, c) in body.char_indices() {
            if c == '/' && prev != '\\' {
                break;
            }
            let unbounded = prev != '\\'
                && (c == '*'
                    || c == '+'
                    || (c == '{'
                        && body[i..]
                            .split_once('}')
                            .is_some_and(|(q, _)| q.ends_with(','))));
            if unbounded {
                return Some(rhs.chars().take(60).collect());
            }
            prev = if prev == '\\' && c == '\\' { '\0' } else { c };
        }
    }
    None
}

struct Hit {
    name: String,
    sha256: String,
}

struct DirScan {
    files: usize,
    hits: Vec<Hit>,
    hashes: Vec<String>,
    elapsed: Duration,
}

fn scan_dir(rules: &Rules, dir: &Path) -> io::Result<DirScan> {
    let mut files = Vec::new();
    walk(dir, &mut files)?;
    files.sort();

    let mut scanner = Scanner::new(rules);
    scanner.set_timeout(Duration::from_secs(30));
    let mut out = DirScan {
        files: 0,
        hits: Vec::new(),
        hashes: Vec::new(),
        elapsed: Duration::ZERO,
    };
    for path in files {
        let data = fs::read(&path)?;
        let sha256 = hex::encode(Sha256::digest(&data));
        let start = Instant::now();
        // A scan error (timeout) counts as a hit: fail closed.
        let hit = scanner
            .scan(&data)
            .map_or(true, |results| results.matching_rules().len() > 0);
        out.elapsed += start.elapsed();
        out.files += 1;
        if hit {
            out.hits.push(Hit {
                name: path
                    .strip_prefix(dir)
                    .unwrap_or(&path)
                    .display()
                    .to_string(),
                sha256: sha256.clone(),
            });
        }
        out.hashes.push(sha256);
    }
    Ok(out)
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_dir() {
            walk(&entry.path(), out)?;
        } else if meta.is_file() && meta.len() <= MAX_FILE_BYTES {
            out.push(entry.path());
        }
    }
    Ok(())
}

fn first_line(message: &str) -> String {
    message
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .take(200)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxblood_testbed::{FAMILIES, build};

    struct Corpus {
        root: PathBuf,
        sha256: String,
    }

    impl Corpus {
        /// Two variants of every family as "malicious", and some text files
        /// as "goodware".
        fn new(tag: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("oxblood-harness-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("malicious")).unwrap();
            fs::create_dir_all(root.join("goodware")).unwrap();
            for family in FAMILIES {
                for variant in 0..2 {
                    let name = format!("{}-{variant}.exe", family.name);
                    fs::write(root.join("malicious").join(name), build(family, variant)).unwrap();
                }
            }
            fs::write(
                root.join("goodware/readme.txt"),
                "an ordinary file about herons",
            )
            .unwrap();
            fs::write(
                root.join("goodware/tool.bin"),
                b"MZ\x90\x00 This program cannot be run in DOS mode",
            )
            .unwrap();
            let sha256 = hex::encode(Sha256::digest(build(&FAMILIES[1], 0)));
            Self { root, sha256 }
        }

        fn inputs(&self, candidate: &str) -> Inputs {
            Inputs {
                candidate: candidate.to_owned(),
                live: "rule Existing { condition: false }".to_owned(),
                goodware: Some(self.root.join("goodware")),
                malicious: Some(self.root.join("malicious")),
            }
        }

        fn rule(&self, strings: &str, condition: &str) -> String {
            format!(
                "rule CandidateVelvetHeron {{\n  meta:\n    author = \"oxblood-drafter\"\n    description = \"test\"\n    date = \"2026-12-07\"\n    sha256 = \"{}\"\n    ai_generated = \"true\"\n  strings:\n{strings}\n  condition:\n    {condition}\n}}\n",
                self.sha256
            )
        }
    }

    impl Drop for Corpus {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn status(report: &Report, name: &str) -> Status {
        report
            .checks
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("no check named {name}: {report:?}"))
            .status
    }

    #[test]
    fn a_good_family_rule_passes() {
        let corpus = Corpus::new("good");
        let rule = corpus.rule(
            "    $a = \"VelvetHeron::Beacon\"\n    $b = \"heron-pipe-7c21\"",
            "uint16(0) == 0x5A4D and all of them",
        );
        let report = check(&corpus.inputs(&rule)).unwrap();
        assert_eq!(report.verdict, Status::Pass, "{}", report.to_markdown());
        assert_eq!(report.rule, "CandidateVelvetHeron");
        assert_eq!(report.malicious_hits, 2, "both variants, no other family");
    }

    #[test]
    fn a_goodware_hit_is_a_hard_fail() {
        let corpus = Corpus::new("fp");
        let rule = corpus.rule("    $a = \"heron\"", "$a");
        let report = check(&corpus.inputs(&rule)).unwrap();
        assert_eq!(status(&report, "false positives"), Status::Fail);
        assert_eq!(report.verdict, Status::Fail);
    }

    #[test]
    fn missing_the_origin_sample_fails() {
        let corpus = Corpus::new("tp");
        let rule = corpus.rule("    $a = \"AshenMoth stealer build\"", "$a");
        let report = check(&corpus.inputs(&rule)).unwrap();
        assert_eq!(status(&report, "true positive"), Status::Fail);
    }

    #[test]
    fn an_overly_broad_rule_warns() {
        let corpus = Corpus::new("broad");
        let rule = corpus.rule("    $a = \"ExitProcess\"", "$a");
        let report = check(&corpus.inputs(&rule)).unwrap();
        assert_eq!(status(&report, "specificity"), Status::Warn);
        assert_eq!(report.verdict, Status::Warn);
    }

    #[test]
    fn the_safety_gate_rejects_hostile_rules() {
        let corpus = Corpus::new("gate");
        let good = corpus.rule("    $a = \"VelvetHeron::Beacon\"", "$a");

        let include = format!("include \"/etc/passwd\"\n{good}");
        assert_eq!(
            status(&check(&corpus.inputs(&include)).unwrap(), "compile"),
            Status::Fail
        );

        let module = format!("import \"console\"\n{good}");
        assert_eq!(
            status(&check(&corpus.inputs(&module)).unwrap(), "modules"),
            Status::Fail
        );

        let two = format!("{good}\nrule Extra {{ condition: true }}");
        assert_eq!(
            status(&check(&corpus.inputs(&two)).unwrap(), "single rule"),
            Status::Fail
        );

        let bare = "rule CandidateBare { condition: false }";
        assert_eq!(
            status(&check(&corpus.inputs(bare)).unwrap(), "metadata"),
            Status::Fail
        );

        let regex = corpus.rule("    $a = /Velvet.*Beacon/", "$a");
        assert_eq!(
            status(&check(&corpus.inputs(&regex)).unwrap(), "regex"),
            Status::Fail
        );

        let collision = good.replace("CandidateVelvetHeron", "Existing");
        assert_eq!(
            status(
                &check(&corpus.inputs(&collision)).unwrap(),
                "compile with live set"
            ),
            Status::Fail
        );
    }

    #[test]
    fn regex_scan_allows_bounded_and_escaped_forms() {
        assert!(unbounded_regex("$a = /ab{2,8}c\\*d/").is_none());
        assert!(unbounded_regex("$a = \"not a regex .* at all\"").is_none());
        assert!(unbounded_regex("$a = /ab{3,}/").is_some());
        assert!(unbounded_regex("$a = /a+b/ nocase").is_some());
    }

    #[test]
    fn bundle_joins_sources_and_refuses_broken_ones() {
        let out = bundle(&[
            "rule A { condition: true }",
            "",
            "rule B { condition: false }",
        ])
        .unwrap();
        assert!(out.contains("rule A") && out.contains("rule B"));
        assert!(bundle(&["rule A { condition: true }", "rule A { condition: true }"]).is_err());
    }

    #[test]
    fn markdown_report_has_a_row_per_check() {
        let corpus = Corpus::new("md");
        let report =
            check(&corpus.inputs(&corpus.rule("    $a = \"VelvetHeron::Beacon\"", "$a"))).unwrap();
        let md = report.to_markdown();
        assert!(md.contains("| false positives | Pass |"), "{md}");
        assert_eq!(md.matches("\n| ").count(), report.checks.len() + 2);
    }
}
