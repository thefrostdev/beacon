//! SARIF 2.1.0 writer for `check-jsonl`. Pure Rust, no extra crates.
//! HOLD and BLOCK become `error`, FLAG becomes `warning`, ALLOW is omitted.

use std::collections::BTreeMap;
use crate::canonical;
use crate::json::Json;

/// One SARIF result collected from a check-jsonl verdict.
#[derive(Debug, Clone)]
pub struct SarifFinding {
    pub rule_id: String,
    pub level: &'static str,
    pub message: String,
    pub uri: String,
    pub start_line: u64,
}

/// Map a Beacon verdict to a SARIF level. ALLOW produces no finding.
pub fn level_for_verdict(verdict: &str) -> Option<&'static str> {
    match verdict {
        "HOLD" | "BLOCK" => Some("error"),
        "FLAG" => Some("warning"),
        _ => None,
    }
}

/// Normalize a scan path so SARIF artifact URIs stay stable across runs.
pub fn artifact_uri(path: &str) -> String {
    let mut uri = path.replace('\\', "/");
    while uri.starts_with("./") {
        uri = uri[2..].to_string();
    }
    if uri.is_empty() {
        "input.jsonl".to_string()
    } else {
        uri
    }
}

fn text_obj(text: &str) -> Json {
    let mut m = BTreeMap::new();
    m.insert("text".into(), Json::Str(text.to_string()));
    Json::Obj(m)
}

fn rule_level(findings: &[SarifFinding], rule_id: &str) -> &'static str {
    if findings.iter().any(|f| f.rule_id == rule_id && f.level == "error") {
        "error"
    } else {
        "warning"
    }
}

fn fingerprint(finding: &SarifFinding) -> String {
    let material = format!(
        "{}|{}|{}|{}",
        finding.rule_id, finding.uri, finding.start_line, finding.message
    );
    canonical::sha256_hex(material.as_bytes())
}

/// Render a deterministic SARIF 2.1.0 document for one check-jsonl run.
pub fn render_sarif(tool_version: &str, findings: &[SarifFinding]) -> String {
    let mut rule_ids: Vec<String> = findings.iter().map(|f| f.rule_id.clone()).collect();
    rule_ids.sort();
    rule_ids.dedup();

    let mut rules = Vec::new();
    for id in &rule_ids {
        let level = rule_level(findings, id);
        let mut default_cfg = BTreeMap::new();
        default_cfg.insert("level".into(), Json::Str(level.to_string()));

        let mut props = BTreeMap::new();
        props.insert("tags".into(), Json::Arr(vec![Json::Str("security".into())]));
        let severity = if level == "error" { "8.0" } else { "4.0" };
        props.insert("security-severity".into(), Json::Str(severity.to_string()));
        props.insert(
            "problem.severity".into(),
            Json::Str(if level == "error" { "error" } else { "warning" }.into()),
        );

        let mut rule = BTreeMap::new();
        rule.insert("id".into(), Json::Str(id.clone()));
        rule.insert("name".into(), Json::Str(id.clone()));
        rule.insert("shortDescription".into(), text_obj(&format!("Beacon rule {}", id)));
        rule.insert("defaultConfiguration".into(), Json::Obj(default_cfg));
        rule.insert("properties".into(), Json::Obj(props));
        rules.push(Json::Obj(rule));
    }

    let mut results = Vec::new();
    for finding in findings {
        let mut artifact = BTreeMap::new();
        artifact.insert("uri".into(), Json::Str(finding.uri.clone()));

        let mut region = BTreeMap::new();
        region.insert("startLine".into(), Json::Num(finding.start_line as f64));

        let mut physical = BTreeMap::new();
        physical.insert("artifactLocation".into(), Json::Obj(artifact));
        physical.insert("region".into(), Json::Obj(region));

        let mut location = BTreeMap::new();
        location.insert("physicalLocation".into(), Json::Obj(physical));

        let mut fingerprints = BTreeMap::new();
        fingerprints.insert(
            "primaryLocationLineHash".into(),
            Json::Str(fingerprint(finding)),
        );

        let mut result = BTreeMap::new();
        result.insert("ruleId".into(), Json::Str(finding.rule_id.clone()));
        result.insert("level".into(), Json::Str(finding.level.to_string()));
        result.insert("message".into(), text_obj(&finding.message));
        result.insert("locations".into(), Json::Arr(vec![Json::Obj(location)]));
        result.insert("partialFingerprints".into(), Json::Obj(fingerprints));
        results.push(Json::Obj(result));
    }

    let mut driver = BTreeMap::new();
    driver.insert("name".into(), Json::Str("Beacon Firewall".into()));
    driver.insert("version".into(), Json::Str(tool_version.to_string()));
    driver.insert("semanticVersion".into(), Json::Str(tool_version.to_string()));
    driver.insert(
        "informationUri".into(),
        Json::Str("https://github.com/thefrostdev/beacon".into()),
    );
    driver.insert("rules".into(), Json::Arr(rules));

    let mut tool = BTreeMap::new();
    tool.insert("driver".into(), Json::Obj(driver));

    let mut run = BTreeMap::new();
    run.insert("tool".into(), Json::Obj(tool));
    run.insert("results".into(), Json::Arr(results));

    let mut root = BTreeMap::new();
    root.insert(
        "$schema".into(),
        Json::Str("https://json.schemastore.org/sarif-2.1.0.json".into()),
    );
    root.insert("version".into(), Json::Str("2.1.0".into()));
    root.insert("runs".into(), Json::Arr(vec![Json::Obj(run)]));
    Json::Obj(root).to_json_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;

    fn sample_findings() -> Vec<SarifFinding> {
        vec![
            SarifFinding {
                rule_id: "secret_exfiltration".into(),
                level: "error",
                message: "HOLD: curl upload of .env".into(),
                uri: "sessions/held.jsonl".into(),
                start_line: 3,
            },
            SarifFinding {
                rule_id: "unknown_mutating_tool".into(),
                level: "warning",
                message: "FLAG: unknown mutating tool".into(),
                uri: "sessions/held.jsonl".into(),
                start_line: 4,
            },
        ]
    }

    #[test]
    fn sarif_maps_verdicts_to_levels() {
        assert_eq!(level_for_verdict("HOLD"), Some("error"));
        assert_eq!(level_for_verdict("BLOCK"), Some("error"));
        assert_eq!(level_for_verdict("FLAG"), Some("warning"));
        assert_eq!(level_for_verdict("ALLOW"), None);
    }

    #[test]
    fn sarif_document_has_required_2_1_0_structure() {
        let rendered = render_sarif("0.19.2", &sample_findings());
        let parsed = json::parse_strict(&rendered).expect("SARIF must be valid JSON");
        assert_eq!(parsed.get("version").and_then(|v| v.as_str()), Some("2.1.0"));
        assert_eq!(
            parsed.get("$schema").and_then(|v| v.as_str()),
            Some("https://json.schemastore.org/sarif-2.1.0.json")
        );

        let runs = parsed.get("runs").and_then(|v| v.as_arr()).expect("runs");
        assert_eq!(runs.len(), 1);
        let driver = runs[0]
            .get("tool")
            .and_then(|t| t.get("driver"))
            .expect("tool.driver");
        assert_eq!(driver.get("name").and_then(|v| v.as_str()), Some("Beacon Firewall"));
        assert_eq!(driver.get("version").and_then(|v| v.as_str()), Some("0.19.2"));
        assert_eq!(
            driver.get("semanticVersion").and_then(|v| v.as_str()),
            Some("0.19.2")
        );

        let rules = driver.get("rules").and_then(|v| v.as_arr()).expect("rules");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].get("id").and_then(|v| v.as_str()), Some("secret_exfiltration"));
        assert_eq!(
            rules[0]
                .get("defaultConfiguration")
                .and_then(|c| c.get("level"))
                .and_then(|v| v.as_str()),
            Some("error")
        );
        assert_eq!(
            rules[1]
                .get("defaultConfiguration")
                .and_then(|c| c.get("level"))
                .and_then(|v| v.as_str()),
            Some("warning")
        );

        let results = runs[0].get("results").and_then(|v| v.as_arr()).expect("results");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].get("ruleId").and_then(|v| v.as_str()), Some("secret_exfiltration"));
        assert_eq!(results[0].get("level").and_then(|v| v.as_str()), Some("error"));
        assert_eq!(
            results[0].get("message").and_then(|m| m.get("text")).and_then(|v| v.as_str()),
            Some("HOLD: curl upload of .env")
        );
        let loc = &results[0].get("locations").and_then(|v| v.as_arr()).expect("locations")[0];
        let physical = loc.get("physicalLocation").expect("physicalLocation");
        assert_eq!(
            physical
                .get("artifactLocation")
                .and_then(|a| a.get("uri"))
                .and_then(|v| v.as_str()),
            Some("sessions/held.jsonl")
        );
        assert_eq!(
            physical
                .get("region")
                .and_then(|r| r.get("startLine"))
                .and_then(|v| v.as_f64()),
            Some(3.0)
        );
        assert_eq!(results[1].get("level").and_then(|v| v.as_str()), Some("warning"));
        assert!(results[0].get("partialFingerprints").is_some());
    }

    #[test]
    fn sarif_output_is_deterministic() {
        let a = render_sarif("0.19.2", &sample_findings());
        let b = render_sarif("0.19.2", &sample_findings());
        assert_eq!(a, b);
    }

    #[test]
    fn sarif_empty_findings_still_valid() {
        let rendered = render_sarif("0.19.2", &[]);
        let parsed = json::parse_strict(&rendered).expect("empty SARIF must be valid JSON");
        let results = parsed
            .get("runs")
            .and_then(|v| v.as_arr())
            .and_then(|r| r[0].get("results"))
            .and_then(|v| v.as_arr())
            .expect("results");
        assert!(results.is_empty());
        let rules = parsed
            .get("runs")
            .and_then(|v| v.as_arr())
            .and_then(|r| r[0].get("tool"))
            .and_then(|t| t.get("driver"))
            .and_then(|d| d.get("rules"))
            .and_then(|v| v.as_arr())
            .expect("rules");
        assert!(rules.is_empty());
    }

    #[test]
    fn artifact_uri_normalizes_relative_paths() {
        assert_eq!(artifact_uri("./held.jsonl"), "held.jsonl");
        assert_eq!(artifact_uri("dir\\held.jsonl"), "dir/held.jsonl");
    }
}
