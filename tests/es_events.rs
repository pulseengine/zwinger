//! Every Endpoint Security AUTH event has exactly one disposition in docs/es-auth-events.md
//! (REQ-ZW-071). The Endpoint Security backend allows whatever it does not subscribe to, so an
//! event added to the SDK, or one left out of the table, would be allowed without anyone deciding
//! it. The check diffs the table against the SDK header on macOS; the logic and its negative
//! control run everywhere.

use std::collections::BTreeSet;

const TABLE: &str = include_str!("../docs/es-auth-events.md");
const DISPOSITIONS: [&str; 3] = ["subscribed", "always-deny", "not-subscribed"];

/// The AUTH event names the header defines, without the `ES_EVENT_TYPE_` prefix.
fn header_events(header: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (i, _) in header.match_indices("ES_EVENT_TYPE_AUTH_") {
        let name: String = header[i + "ES_EVENT_TYPE_".len()..]
            .chars()
            .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
            .collect();
        out.insert(name);
    }
    out
}

/// (event, disposition, rule) for each table row naming an AUTH event.
fn rows(table: &str) -> Vec<(String, String, String)> {
    table
        .lines()
        .filter_map(|l| {
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            // "| A | B | C | D |" splits into ["", A, B, C, D, ""].
            (cells.len() == 6 && cells[1].starts_with("AUTH_")).then(|| {
                (
                    cells[1].to_string(),
                    cells[2].to_string(),
                    cells[3].to_string(),
                )
            })
        })
        .collect()
}

/// Every way the table and the header disagree; empty when each header event has one valid row.
/// `older_sdk`: the header predates the descendants client (macOS 27), so rows for events it does
/// not define yet are not counted against it; every event it does define still needs a row.
fn problems(header: &str, table: &str, older_sdk: bool) -> Vec<String> {
    let want = header_events(header);
    let rows = rows(table);
    let mut out = Vec::new();
    if want.is_empty() {
        out.push("the header defines no AUTH event: wrong file, nothing compared".to_string());
    }
    let mut seen = BTreeSet::new();
    for (event, disp, rule) in &rows {
        if !seen.insert(event.clone()) {
            out.push(format!("{event}: more than one row"));
        }
        if !want.contains(event) && !older_sdk {
            out.push(format!("{event}: not an AUTH event in the header"));
        }
        if !DISPOSITIONS.contains(&disp.as_str()) {
            out.push(format!(
                "{event}: disposition {disp:?} is not one of {DISPOSITIONS:?}"
            ));
        }
        if rule.is_empty() {
            out.push(format!("{event}: no rule or reason"));
        }
        if disp == "not-subscribed"
            && !(rule.contains("regression: yes") || rule.contains("regression: no"))
        {
            out.push(format!(
                "{event}: not-subscribed without regression: yes or no"
            ));
        }
    }
    for event in want.difference(&seen) {
        out.push(format!("{event}: in the header, no row in the table"));
    }
    out
}

/// A small header in the SDK's own shape, for the controls.
const FAKE_HEADER: &str = "typedef enum {\n\tES_EVENT_TYPE_AUTH_EXEC,\n\tES_EVENT_TYPE_AUTH_OPEN,\n\tES_EVENT_TYPE_NOTIFY_EXIT,\n} es_event_type_t;\n";

#[test]
fn a_table_that_covers_the_header_passes() {
    let table = "| AUTH_EXEC | subscribed | exec rules | x |\n| AUTH_OPEN | subscribed | read rules | y |\n";
    assert_eq!(problems(FAKE_HEADER, table, false), Vec::<String>::new());
}

#[test]
fn a_header_event_without_a_row_fails() {
    // The negative control: delete one row and the check goes red.
    let table = "| AUTH_EXEC | subscribed | exec rules | x |\n";
    assert_eq!(
        problems(FAKE_HEADER, table, false),
        vec!["AUTH_OPEN: in the header, no row in the table"]
    );
}

#[test]
fn a_row_for_an_unknown_event_a_bad_disposition_or_a_duplicate_fails() {
    let table = "| AUTH_EXEC | allowed | exec rules | x |\n| AUTH_OPEN | subscribed | read rules | y |\n| AUTH_OPEN | subscribed | read rules | y |\n| AUTH_NOPE | always-deny | r | z |\n";
    let p = problems(FAKE_HEADER, table, false);
    assert!(
        p.iter().any(|s| s.starts_with("AUTH_EXEC: disposition")),
        "{p:?}"
    );
    assert!(
        p.iter().any(|s| s == "AUTH_OPEN: more than one row"),
        "{p:?}"
    );
    assert!(
        p.iter()
            .any(|s| s == "AUTH_NOPE: not an AUTH event in the header"),
        "{p:?}"
    );
}

#[test]
fn an_older_sdk_tolerates_newer_rows_but_not_a_missing_one() {
    // A row for an event newer than the header passes; a header event without a row still fails.
    let table = "| AUTH_EXEC | subscribed | exec rules | x |\n| AUTH_XPC_CONNECT | subscribed | list | z |\n";
    assert_eq!(
        problems(FAKE_HEADER, table, true),
        vec!["AUTH_OPEN: in the header, no row in the table"]
    );
    assert_eq!(
        problems(FAKE_HEADER, table, false),
        vec![
            "AUTH_XPC_CONNECT: not an AUTH event in the header",
            "AUTH_OPEN: in the header, no row in the table"
        ]
    );
}

#[test]
fn an_empty_header_is_not_a_pass() {
    assert!(!problems("", TABLE, false).is_empty());
}

#[test]
fn the_committed_table_has_one_valid_row_per_event_in_the_control_header() {
    // Every row of the committed table is well formed against the events it names.
    let named: String = rows(TABLE)
        .iter()
        .map(|(e, _, _)| format!("ES_EVENT_TYPE_{e},\n"))
        .collect();
    assert_eq!(problems(&named, TABLE, false), Vec::<String>::new());
}

// rivet: verifies REQ-ZW-071
#[cfg(target_os = "macos")]
#[test]
fn every_auth_event_in_the_macos_sdk_has_one_disposition() {
    let out = std::process::Command::new("xcrun")
        .args(["--show-sdk-path"])
        .output()
        .expect("xcrun runs");
    assert!(
        out.status.success(),
        "xcrun --show-sdk-path failed: {out:?}"
    );
    let sdk = String::from_utf8(out.stdout).unwrap();
    let dir = std::path::Path::new(sdk.trim()).join("usr/include/EndpointSecurity");
    let path = dir.join("ESTypes.h");
    let header = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let client = std::fs::read_to_string(dir.join("ESClient.h"))
        .unwrap_or_else(|e| panic!("cannot read ESClient.h in {}: {e}", dir.display()));
    let older_sdk = !client.contains("es_new_descendants_client");
    if older_sdk {
        eprintln!(
            "{}: SDK predates es_new_descendants_client; checked only that each of its events \
             has a row, not rows for newer events",
            path.display()
        );
    }
    let p = problems(&header, TABLE, older_sdk);
    assert!(
        p.is_empty(),
        "{} against docs/es-auth-events.md:\n{}",
        path.display(),
        p.join("\n")
    );
    eprintln!(
        "{} AUTH events in {}, each with one disposition",
        header_events(&header).len(),
        path.display()
    );
}
