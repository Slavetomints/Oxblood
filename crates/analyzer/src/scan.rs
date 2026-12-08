//! YARA-X compile and scan. Pure functions, no AWS, so they are unit tested.

use std::time::Duration;

use yara_x::{Rules, Scanner};

/// Hard stop for one scan. A pathological rule or sample must not eat the
/// whole Lambda timeout.
const SCAN_TIMEOUT: Duration = Duration::from_secs(20);

/// Outcome recorded in `DynamoDB`. The drafter wakes on `Unmatched`, the
/// notifier on `Matched`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Matched,
    Unmatched,
    Malformed,
    TooLarge,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "MATCHED",
            Self::Unmatched => "UNMATCHED",
            Self::Malformed => "MALFORMED",
            Self::TooLarge => "TOO_LARGE",
        }
    }

    /// A rule hit wins. Otherwise a broken PE is `Malformed` (not worth
    /// drafting a rule from), and anything else is `Unmatched`.
    pub fn decide(matches: &[String], malformed: bool) -> Self {
        if !matches.is_empty() {
            Self::Matched
        } else if malformed {
            Self::Malformed
        } else {
            Self::Unmatched
        }
    }
}

/// Compile ruleset source. An empty source is valid and matches nothing.
pub fn compile(source: &str) -> Result<Rules, String> {
    yara_x::compile(source).map_err(|e| e.to_string())
}

/// Scan `data` and return the identifiers of every matching rule, sorted.
pub fn scan(rules: &Rules, data: &[u8]) -> Result<Vec<String>, String> {
    let mut scanner = Scanner::new(rules);
    scanner.set_timeout(SCAN_TIMEOUT);
    let results = scanner.scan(data).map_err(|e| e.to_string())?;
    let mut matches: Vec<String> = results
        .matching_rules()
        .map(|r| r.identifier().to_owned())
        .collect();
    matches.sort();
    Ok(matches)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str = r#"
        rule Test_Eicar {
            strings:
                $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
            condition:
                $a
        }
    "#;

    /// Built at test time so the literal signature never sits in the repo.
    fn eicar() -> Vec<u8> {
        let mut v = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$".to_vec();
        v.extend_from_slice(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        v
    }

    #[test]
    fn eicar_matches() {
        let rules = compile(RULE).unwrap();
        let matches = scan(&rules, &eicar()).unwrap();
        assert_eq!(matches, ["Test_Eicar"]);
        assert_eq!(Status::decide(&matches, false), Status::Matched);
    }

    #[test]
    fn benign_data_is_unmatched() {
        let rules = compile(RULE).unwrap();
        let matches = scan(&rules, b"nothing to see here").unwrap();
        assert_eq!(matches, Vec::<String>::new());
        assert_eq!(Status::decide(&matches, false), Status::Unmatched);
    }

    #[test]
    fn empty_ruleset_compiles_and_matches_nothing() {
        let rules = compile("").unwrap();
        assert_eq!(scan(&rules, &eicar()).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn broken_ruleset_is_an_error() {
        assert!(compile("rule nope { condition: ").is_err());
    }

    #[test]
    fn match_beats_malformed() {
        assert_eq!(Status::decide(&["r".to_owned()], true), Status::Matched);
        assert_eq!(Status::decide(&[], true), Status::Malformed);
    }
}
