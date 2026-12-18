//! Built-in profile presets (REQ-ZW-030). `zwinger init --preset NAME --var key=value ...`
//! fills a preset's `{{key}}` placeholders and writes a profile; the rendered text must parse
//! as a profile before anything is written. Presets are compiled in, so a deployment renders
//! from zwinger's own source rather than a hand-copied template.

use std::path::Path;

/// Name and text of each preset.
pub const PRESETS: [(&str, &str); 4] = [
    ("agent-linux", include_str!("../profiles/agent-linux.yaml")),
    ("agent-macos", include_str!("../profiles/agent-macos.yaml")),
    (
        "github-runner",
        include_str!("../profiles/github-runner.yaml"),
    ),
    ("tenant", include_str!("../profiles/tenant.yaml")),
];

/// The preset's text, or a refusal that lists the presets.
pub fn get(name: &str) -> Result<&'static str, String> {
    PRESETS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, t)| *t)
        .ok_or_else(|| format!("no preset {name:?}; presets: {}", names().join(", ")))
}

pub fn names() -> Vec<&'static str> {
    PRESETS.iter().map(|(n, _)| *n).collect()
}

pub use crate::template::{parse_var, placeholders};

/// Variables of the presets that may be left out, and what they are then. Only `--preset` and
/// `init` fill them in: a template file states every value it is given.
const DEFAULTS: [(&str, &str); 2] = [("cargo_home", "~/.cargo"), ("rustup_home", "~/.rustup")];

/// `vars`, plus the default of each variable `text` has and `vars` leaves out.
fn with_defaults(text: &str, vars: &[(String, String)]) -> Vec<(String, String)> {
    let has = placeholders(text);
    let mut out = vars.to_vec();
    for (k, v) in DEFAULTS {
        if has.contains(k) && !vars.iter().any(|(given, _)| given == k) {
            out.push((k.to_string(), v.to_string()));
        }
    }
    out
}

/// Fill every placeholder of preset `name` from `vars` (crate::template's slot rules) and
/// return the preset's text with the values in it, comments kept. The text is what `init`
/// writes; it must parse to the same profile as the slot-checked rendering, or it is refused.
pub fn render(name: &str, vars: &[(String, String)]) -> Result<String, String> {
    let text = get(name)?;
    let vars = &with_defaults(text, vars);
    let source = format!("preset {name}");
    let checked = crate::template::render(&source, text, vars)?;
    let checked =
        crate::profile::Profile::parse(Path::new(name), &checked).map_err(|e| e.to_string())?;
    let mut out = text.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{{{k}}}}}"), v);
    }
    let written =
        crate::profile::Profile::parse(Path::new(name), &out).map_err(|e| e.to_string())?;
    if written != checked {
        return Err(format!(
            "preset {name}: the written text and the checked rendering differ; refusing"
        ));
    }
    Ok(out)
}

/// The profile text `run` and `check` confine with for preset `name`: the slot-checked
/// rendering (crate::template).
pub fn rendered(name: &str, vars: &[(String, String)]) -> Result<String, String> {
    let text = get(name)?;
    let vars = with_defaults(text, vars);
    crate::template::render(&format!("preset {name}"), text, &vars)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(k: &str, val: &str) -> (String, String) {
        (k.into(), val.into())
    }

    // rivet: verifies REQ-ZW-030
    #[test]
    fn every_preset_names_its_variables_and_refuses_until_filled() {
        assert_eq!(
            names(),
            ["agent-linux", "agent-macos", "github-runner", "tenant"]
        );
        for (name, text) in PRESETS {
            let needed = placeholders(text);
            assert!(!needed.is_empty(), "{name}");
            let e = render(name, &[]).unwrap_err();
            assert!(e.starts_with(&format!("preset {name} needs --var ")), "{e}");
        }
        assert_eq!(
            placeholders(get("agent-macos").unwrap()),
            ["cargo_home", "proxy_port", "repo", "rustup_home", "state"]
                .map(String::from)
                .into()
        );
        assert_eq!(
            placeholders(get("github-runner").unwrap()),
            ["home"].map(String::from).into()
        );
    }

    // rivet: verifies REQ-ZW-030
    #[test]
    fn rendering_fills_every_placeholder_and_parses() {
        let out = render(
            "agent-linux",
            &[
                v("repo", "/home/me/git/demo"),
                v("state", "/home/me/.agent"),
            ],
        )
        .unwrap();
        assert!(!out.contains("{{"), "{out}");
        assert!(out.contains("\"/home/me/git/demo\""), "{out}");
        let out = render("github-runner", &[v("home", "/var/lib/runners/r1")]).unwrap();
        assert!(out.contains("\"/var/lib/runners/r1/_work\""), "{out}");
        let out = render(
            "agent-macos",
            &[
                v("repo", "/Users/me/git/demo"),
                v("state", "/Users/me/.agent"),
                v("proxy_port", "3128"),
            ],
        )
        .unwrap();
        assert!(out.contains("allow_loopback_ports: [3128]"), "{out}");
        // The toolchain homes default to the usual places and can be named.
        assert!(out.contains("- \"~/.cargo/bin\""), "{out}");
        assert!(out.contains("- \"~/.rustup\""), "{out}");
        let out = render(
            "agent-macos",
            &[
                v("repo", "/Users/me/git/demo"),
                v("state", "/Users/me/.agent"),
                v("proxy_port", "3128"),
                v("cargo_home", "/Volumes/x/.cargo"),
                v("rustup_home", "/Volumes/x/.rustup"),
            ],
        )
        .unwrap();
        for p in [".cargo/bin", ".cargo/credentials.toml", ".rustup"] {
            assert!(out.contains(&format!("- \"/Volumes/x/{p}\"")), "{out}");
        }
        assert!(
            !out.contains("\"~/.cargo") && !out.contains("\"~/.rustup"),
            "{out}"
        );
        let out = render("tenant", &[v("binary", "/opt/tenants/a/bin/a")]).unwrap();
        let p = crate::profile::Profile::parse(std::path::Path::new("t.yaml"), &out).unwrap();
        assert_eq!(p.read, [std::path::PathBuf::from("/opt/tenants/a/bin/a")]);
        assert_eq!(p.signals, crate::profile::Signals::OwnProcess);
        assert_eq!(p.network.mode, crate::profile::NetworkMode::None);
        assert!(
            p.write.is_empty() && p.write_if_present.is_empty() && p.unix_socket_dirs.is_empty()
        );
    }

    // rivet: verifies REQ-ZW-030
    #[test]
    fn bad_variables_are_refused() {
        let r = |vars: &[(String, String)]| render("github-runner", vars).unwrap_err();
        assert!(r(&[v("hom", "/x")]).starts_with("preset github-runner has no variable \"hom\""));
        assert!(r(&[v("home", "/x"), v("home", "/y")]).contains("given twice"));
        assert!(r(&[v("home", "")]).contains("is empty"));
        // Breaking out of the quoted string would add a grant.
        assert!(r(&[v("home", "/x\", \"/")]).contains("'\"' is not allowed"));
        assert!(r(&[v("home", "/x\n")]).contains("is not allowed"));
        // A value that renders but does not make a valid profile.
        assert!(r(&[v("home", "relative")]).contains("path slot"));
        let e = render(
            "agent-macos",
            &[v("repo", "/r"), v("state", "/s"), v("proxy_port", "http")],
        )
        .unwrap_err();
        assert!(e.contains("takes a port"), "{e}");
        assert!(
            get("nope")
                .unwrap_err()
                .contains("presets: agent-linux, agent-macos")
        );
        assert!(parse_var("noequals").is_err());
        assert!(parse_var("=x").is_err());
        assert_eq!(parse_var("k=a=b").unwrap(), v("k", "a=b"));
    }
}
