//! Profile templates: `{{key}}` placeholders filled from `--var key=value` (REQ-ZW-030,
//! REQ-ZW-061, DD-ZW-039). A variable fills a slot the template already has and never adds a grant.
//!
//! A placeholder may stand only at the start of a path entry (`read`, `write`, `list`, the
//! `*_if_present` lists, `unix_socket_dirs`, `deny_read`, `deny_write`, `noexec`, `protect`),
//! as a whole `network.allow` host, or as a whole `network.allow_loopback_ports` port. The
//! template is parsed first, with each placeholder as an inert token, and every value is put
//! into the parsed tree as one scalar, so no value can add an entry or a key whatever it holds.
//! Each value is then checked for its slot: a path is absolute (or `~/...`) with no `.` or `..`
//! segment; a host is an exact name; a port is a number. A granting path slot that ends up as
//! `/` (any granting slot), or, in a write, list or socket-directory slot, as the home directory
//! or a directory holding a path the template denies or protects, is refused: such a value
//! widens the template rather than filling it. Placeholders in comments are ignored.

use crate::profile::{expand_home, normalize, within};
use rivet_yaml::{Mapping, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

/// The token a placeholder becomes while the template is parsed. Keys are `[a-z0-9_]`, so a
/// token is a plain YAML scalar in every position a placeholder may stand.
const TOKEN: &str = "zwinger_template_var__";

/// Path lists that grant access.
const GRANT_PATHS: [&str; 6] = [
    "read",
    "write",
    "read_if_present",
    "write_if_present",
    "list",
    "unix_socket_dirs",
];
/// Path lists that grant writes or listings: a value there may not be the home directory or
/// hold a denied or protected path.
const WIDE_PATHS: [&str; 4] = ["write", "write_if_present", "list", "unix_socket_dirs"];
/// Path lists that take access away.
const DENY_PATHS: [&str; 4] = ["deny_read", "deny_write", "noexec", "protect"];

/// What a slot takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    /// The start of a path entry in the named list.
    Path(&'static str),
    Host,
    Port,
}

/// The `{{name}}` placeholders in `text`, comments included, sorted.
pub fn placeholders(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut rest = text;
    while let Some(i) = rest.find("{{") {
        rest = &rest[i + 2..];
        match rest.find("}}") {
            Some(j) => {
                out.insert(rest[..j].to_string());
                rest = &rest[j + 2..];
            }
            None => break,
        }
    }
    out
}

/// Whether `text` is a template: it names a placeholder.
pub fn is_template(text: &str) -> bool {
    !placeholders(text).is_empty()
}

fn key_ok(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 64
        && k.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A value may hold only characters that cannot end a quoted YAML string or start new
/// structure: letters, digits, space and `. _ - / ~ + @ :`. Values go into the parsed tree, so
/// this is a second line; it also keeps `init`'s written text, which is substituted as text, to
/// the same values.
pub fn check_value(key: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("--var {key}= is empty; give a value"));
    }
    match value
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || " ._-/~+@:".contains(*c)))
    {
        Some(c) => Err(format!(
            "--var {key}: {c:?} is not allowed in a value (letters, digits, space and . _ - / ~ + @ : are)"
        )),
        None => Ok(()),
    }
}

/// Parse `key=value` arguments of `--var`.
pub fn parse_var(arg: &str) -> Result<(String, String), String> {
    match arg.split_once('=') {
        Some((k, v)) if !k.is_empty() => Ok((k.to_string(), v.to_string())),
        _ => Err(format!("--var {arg:?}: expected key=value")),
    }
}

/// The template `text` (from `source`) with every placeholder filled from `vars`, as profile
/// text ready for `Profile::parse`. Refuses a placeholder outside a slot, an unknown, missing or
/// repeated variable, and a value its slot does not take or that would widen the template.
pub fn render(source: &str, text: &str, vars: &[(String, String)]) -> Result<String, String> {
    crate::profile::within_bounds(text)?;
    let named = placeholders(text);
    for k in &named {
        if !key_ok(k) {
            return Err(format!(
                "{source}: placeholder {{{{{k}}}}} is not a variable name (a-z, 0-9 and _); \
                 refusing"
            ));
        }
    }
    if text.contains(TOKEN) {
        return Err(format!("{source}: the text {TOKEN} is reserved; refusing"));
    }
    let mut given = BTreeMap::new();
    for (k, v) in vars {
        if !named.contains(k) {
            let list = named.iter().cloned().collect::<Vec<_>>().join(", ");
            return Err(if list.is_empty() {
                format!("{source} has no variables, so --var {k} fills nothing; refusing")
            } else {
                format!("{source} has no variable {k:?}; its variables: {list}")
            });
        }
        if given.insert(k.as_str(), v.as_str()).is_some() {
            return Err(format!("--var {k} is given twice; keep one"));
        }
        check_value(k, v)?;
    }
    let missing: Vec<String> = named
        .iter()
        .filter(|k| !given.contains_key(k.as_str()))
        .map(|k| format!("--var {k}=..."))
        .collect();
    if !missing.is_empty() {
        return Err(format!("{source} needs {}", missing.join(" ")));
    }
    let mut tokened = text.to_string();
    for k in &named {
        tokened = tokened.replace(&format!("{{{{{k}}}}}"), &format!("{TOKEN}{k}"));
    }
    let mut tree: Value =
        rivet_yaml::from_str(&tokened).map_err(|e| format!("{source}: {e}; refusing"))?;
    let Value::Mapping(top) = &mut tree else {
        return Err(format!("{source}: a profile is a mapping; refusing"));
    };
    let literal_denials = literal_denials(top)?;
    fill_top(source, top, &given, &literal_denials)?;
    rivet_yaml::to_string(&tree).map_err(|e| format!("{source}: {e}; refusing"))
}

/// The denied and protected paths the template states without a placeholder, expanded and
/// normalized: what a widening value would contain.
fn literal_denials(top: &Mapping) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for field in DENY_PATHS {
        if let Some(Value::Sequence(items)) = top.get(field) {
            for item in items {
                if let Value::String(s) = item
                    && !s.contains(TOKEN)
                {
                    out.push(normalize(&expand_home(Path::new(s))?));
                }
            }
        }
    }
    Ok(out)
}

/// The variable a scalar names, when the scalar is exactly one token, or starts with one.
fn token_in(s: &str) -> Option<(&str, &str)> {
    let rest = s.strip_prefix(TOKEN)?;
    let end = rest
        .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
        .unwrap_or(rest.len());
    Some((&rest[..end], &rest[end..]))
}

fn misplaced(source: &str, at: &str) -> String {
    format!(
        "{source}: a placeholder in {at} is not a slot; a variable may start a path entry, or be \
         a whole network.allow host or allow_loopback_ports port; refusing"
    )
}

/// Refuse a token anywhere in `v` (a key or value outside every slot).
fn no_token(source: &str, at: &str, v: &Value) -> Result<(), String> {
    match v {
        Value::String(s) if s.contains(TOKEN) => Err(misplaced(source, at)),
        Value::Sequence(items) => items.iter().try_for_each(|i| no_token(source, at, i)),
        Value::Mapping(m) => m.iter().try_for_each(|(k, v)| {
            no_token(source, at, k)?;
            no_token(source, at, v)
        }),
        Value::Tagged(t) => no_token(source, at, &t.value),
        _ => Ok(()),
    }
}

fn fill_top(
    source: &str,
    top: &mut Mapping,
    given: &BTreeMap<&str, &str>,
    denials: &[PathBuf],
) -> Result<(), String> {
    for (k, v) in top.iter_mut() {
        no_token(source, "a key", k)?;
        let key = k.as_str().unwrap_or("");
        let path_field = GRANT_PATHS
            .iter()
            .chain(DENY_PATHS.iter())
            .find(|f| **f == key);
        match (path_field, key, v) {
            (Some(field), _, Value::Sequence(items)) => {
                for item in items.iter_mut() {
                    fill(source, Slot::Path(field), item, given, denials)?;
                }
            }
            (None, "network", Value::Mapping(net)) => {
                for (nk, nv) in net.iter_mut() {
                    no_token(source, "a key", nk)?;
                    let slot = match nk.as_str() {
                        Some("allow") => Some(Slot::Host),
                        Some("allow_loopback_ports") => Some(Slot::Port),
                        _ => None,
                    };
                    match (slot, nv) {
                        (Some(slot), Value::Sequence(items)) => {
                            for item in items.iter_mut() {
                                fill(source, slot, item, given, denials)?;
                            }
                        }
                        (_, nv) => {
                            let at = format!("network.{}", nk.as_str().unwrap_or("?"));
                            no_token(source, &at, nv)?;
                        }
                    }
                }
            }
            (_, key, v) => no_token(source, key, v)?,
        }
    }
    Ok(())
}

/// Fill one list item of `slot`, if it holds a placeholder.
fn fill(
    source: &str,
    slot: Slot,
    item: &mut Value,
    given: &BTreeMap<&str, &str>,
    denials: &[PathBuf],
) -> Result<(), String> {
    let at = match slot {
        Slot::Path(f) => f.to_string(),
        Slot::Host => "network.allow".into(),
        Slot::Port => "network.allow_loopback_ports".into(),
    };
    let Value::String(s) = &*item else {
        return no_token(source, &at, item);
    };
    if !s.contains(TOKEN) {
        return Ok(());
    }
    let Some((key, tail)) = token_in(s) else {
        return Err(misplaced(
            source,
            &format!("{at} (not at the start of the entry)"),
        ));
    };
    if tail.contains(TOKEN) {
        return Err(misplaced(
            source,
            &format!("{at} (a second placeholder in one entry)"),
        ));
    }
    let value = given
        .get(key)
        .ok_or_else(|| format!("{source}: variable {key} has no value; refusing"))?;
    match slot {
        Slot::Path(field) => {
            let path = check_path(key, value)?;
            let entry = format!("{}{tail}", path.display());
            let full = normalize(&expand_home(Path::new(&entry))?);
            check_widening(key, field, &full, denials)?;
            *item = Value::String(entry);
        }
        Slot::Host => {
            if !tail.is_empty() || !crate::proxy::host_ok(value) {
                return Err(format!(
                    "--var {key}={value}: network.allow takes an exact host name (no wildcard, \
                     port or address); refusing"
                ));
            }
            *item = Value::String((*value).to_string());
        }
        Slot::Port => {
            let port = match (tail.is_empty(), value.parse::<u16>()) {
                (true, Ok(p)) if p != 0 => p,
                _ => {
                    return Err(format!(
                        "--var {key}={value}: allow_loopback_ports takes a port, 1 to 65535; \
                         refusing"
                    ));
                }
            };
            *item = Value::from(port);
        }
    }
    Ok(())
}

/// A path value: absolute or `~/...`, with no `.` or `..` segment and no empty one.
fn check_path(key: &str, value: &str) -> Result<PathBuf, String> {
    let p = Path::new(value);
    let rooted = value.starts_with('/') || value.starts_with("~/");
    let clean = !value.contains("//")
        && p.components().all(|c| {
            matches!(c, Component::RootDir | Component::Normal(_))
                && c.as_os_str() != "."
                && c.as_os_str() != ".."
        })
        && !value.split('/').any(|s| s == "." || s == "..");
    if !rooted || !clean {
        return Err(format!(
            "--var {key}={value}: a path slot takes an absolute path or ~/..., with no . or .. \
             segment; refusing"
        ));
    }
    Ok(p.to_path_buf())
}

/// `p` with the longest existing prefix resolved (symlinks followed) and the rest kept, so a
/// value that reaches / or the home directory through a link is judged where it leads.
fn resolve_existing(p: &Path) -> PathBuf {
    let mut head = p.to_path_buf();
    let mut tail = Vec::new();
    loop {
        if let Ok(r) = head.canonicalize() {
            let mut out = r;
            for c in tail.iter().rev() {
                out.push(c);
            }
            return normalize(&out);
        }
        match (head.file_name().map(|n| n.to_owned()), head.parent()) {
            (Some(n), Some(parent)) => {
                tail.push(n);
                head = parent.to_path_buf();
            }
            _ => return p.to_path_buf(),
        }
    }
}

/// Refuse a filled path that widens the template: judged as written and as resolved.
fn check_widening(key: &str, field: &str, full: &Path, denials: &[PathBuf]) -> Result<(), String> {
    if DENY_PATHS.contains(&field) {
        return Ok(());
    }
    let resolved = resolve_existing(full);
    let shown = |p: &Path| {
        if p == full {
            full.display().to_string()
        } else {
            format!("{} (resolves to {})", full.display(), p.display())
        }
    };
    let widens = |what: String| {
        Err(format!(
            "--var {key}: {field} entry {what}; a variable fills a slot, it does not widen the \
             profile; refusing"
        ))
    };
    for p in [full, resolved.as_path()] {
        if p == Path::new("/") {
            return widens(format!("{} is the whole file system", shown(p)));
        }
    }
    if !WIDE_PATHS.contains(&field) {
        return Ok(());
    }
    let home = normalize(&expand_home(Path::new("~/"))?);
    let homes = [home.clone(), resolve_existing(&home)];
    let denied: Vec<PathBuf> = denials
        .iter()
        .flat_map(|d| [d.clone(), resolve_existing(d)])
        .collect();
    for p in [full, resolved.as_path()] {
        if let Some(h) = homes.iter().find(|h| within(h, p)) {
            return widens(if h.as_path() == p {
                format!("{} is the home directory", shown(p))
            } else {
                format!("{} holds the home directory {}", shown(p), h.display())
            });
        }
        if let Some(d) = denied.iter().find(|d| within(d, p)) {
            return widens(format!(
                "{} holds {}, which the profile denies or protects",
                shown(p),
                d.display()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Profile;

    fn v(k: &str, val: &str) -> (String, String) {
        (k.to_string(), val.to_string())
    }

    const T: &str = "name: \"t\"\n# a comment naming {{repo}} is ignored\nread:\n  - \"/usr\"\n\
        write:\n  - \"{{repo}}\"\n  - \"{{repo}}/.cache\"\ndeny_read:\n  - \"~/.ssh\"\n  - \"{{repo}}/.env\"\n\
        network:\n  allow:\n    - \"{{host}}\"\n";

    fn ok(vars: &[(String, String)]) -> Profile {
        let text = render("t", T, vars).unwrap();
        Profile::parse(Path::new("t"), &text).unwrap()
    }

    fn refused(text: &str, vars: &[(String, String)]) -> String {
        render("t", text, vars).unwrap_err()
    }

    #[test]
    fn values_fill_their_slots() {
        let p = ok(&[v("repo", "/work/r"), v("host", "api.example.com")]);
        assert_eq!(
            p.write,
            vec![PathBuf::from("/work/r"), PathBuf::from("/work/r/.cache")]
        );
        assert!(p.deny_read.contains(&PathBuf::from("/work/r/.env")));
        assert_eq!(p.network.allow, vec!["api.example.com".to_string()]);
    }

    #[test]
    fn a_port_slot_takes_a_number() {
        let t = "name: \"t\"\nnetwork:\n  allow_loopback_ports: [{{port}}]\n";
        let text = render("t", t, &[v("port", "3128")]).unwrap();
        let p = Profile::parse(Path::new("t"), &text).unwrap();
        assert_eq!(p.network.allow_loopback_ports, vec![3128]);
        for bad in ["0", "70000", "31 28", "x"] {
            assert!(
                refused(t, &[v("port", bad)]).contains("takes a port"),
                "{bad}"
            );
        }
    }

    // Planted controls: each tries to widen the template and must be refused.
    // rivet: verifies REQ-ZW-061
    #[test]
    fn a_value_cannot_add_an_entry_or_a_key() {
        for bad in ["/w\", \"/", "/w\n- /", "/w]\nwrite: [/", "/w # x"] {
            let e = refused(T, &[v("repo", bad), v("host", "h.example")]);
            assert!(
                e.contains("is not allowed in a value") || e.contains("path slot"),
                "{bad:?}: {e}"
            );
        }
    }

    // rivet: verifies REQ-ZW-061
    #[test]
    fn a_value_cannot_be_the_root_or_the_home_directory() {
        let e = refused(T, &[v("repo", "/"), v("host", "h.example")]);
        assert!(e.contains("whole file system"), "{e}");
        // ~ itself is not a path value; ~/ and the home's own path are refused as home.
        assert!(refused(T, &[v("repo", "~"), v("host", "h.example")]).contains("path slot"));
        let home = expand_home(Path::new("~/")).unwrap();
        let e = refused(
            T,
            &[
                v("repo", &home.display().to_string()),
                v("host", "h.example"),
            ],
        );
        assert!(
            e.contains("home directory") || e.contains("denies or protects"),
            "{e}"
        );
    }

    // rivet: verifies REQ-ZW-061
    #[test]
    fn a_write_value_cannot_hold_the_home_directory_even_without_a_denial() {
        let t = "name: \"t\"\nwrite:\n  - \"{{repo}}\"\n";
        let home = expand_home(Path::new("~/")).unwrap();
        let parent = home.parent().unwrap().display().to_string();
        let e = refused(t, &[v("repo", &parent)]);
        assert!(
            e.contains("holds the home directory") || e.contains("whole file system"),
            "{e}"
        );
    }

    // rivet: verifies REQ-ZW-061
    #[test]
    fn a_value_is_judged_where_its_symlinks_lead() {
        let dir = std::env::temp_dir().join(format!("zwinger-tpl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let to_root = dir.join("root");
        let to_home = dir.join("home");
        std::os::unix::fs::symlink("/", &to_root).unwrap();
        std::os::unix::fs::symlink(expand_home(Path::new("~/")).unwrap(), &to_home).unwrap();
        let t = "name: \"t\"\nread:\n  - \"{{r}}\"\nwrite:\n  - \"{{w}}\"\n";
        let ok_dir = dir.display().to_string();
        let e1 = refused(t, &[v("r", to_root.to_str().unwrap()), v("w", &ok_dir)]);
        let e2 = refused(t, &[v("r", "/usr"), v("w", to_home.to_str().unwrap())]);
        // Through a link to / to the home's parent: judged where it leads.
        let home_parent = expand_home(Path::new("~/"))
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let via = format!("{}{}", to_root.display(), home_parent.display());
        let e3 = refused(t, &[v("r", "/usr"), v("w", &via)]);
        // Below a link into home, a new directory: inside home, so not a widening.
        let below = format!("{}/zwinger-new/dir", to_home.display());
        let inside = render("t", t, &[v("r", "/usr"), v("w", &below)]);
        let fine = render("t", t, &[v("r", "/usr"), v("w", &ok_dir)]);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            e1.contains("whole file system") && e1.contains("resolves to"),
            "{e1}"
        );
        assert!(
            e2.contains("home directory") && e2.contains("resolves to"),
            "{e2}"
        );
        assert!(e3.contains("resolves to"), "{e3}");
        assert!(inside.is_ok(), "{inside:?}");
        assert!(fine.is_ok(), "{fine:?}");
    }

    #[test]
    fn a_write_value_cannot_hold_a_denied_path() {
        let t = "name: \"t\"\nwrite:\n  - \"{{repo}}\"\ndeny_read:\n  - \"/srv/zw/private\"\n\
                 protect:\n  - \"/srv/zp/config\"\n";
        let e = refused(t, &[v("repo", "/srv/zw")]);
        assert!(e.contains("holds /srv/zw/private"), "{e}");
        let e = refused(t, &[v("repo", "/srv")]);
        assert!(e.contains("denies or protects"), "{e}");
        let e = refused(t, &[v("repo", "/srv/zp")]);
        assert!(e.contains("holds /srv/zp/config"), "{e}");
        assert!(render("t", t, &[v("repo", "/srv/zw/public")]).is_ok());
    }

    #[test]
    fn dot_segments_and_relative_paths_are_refused() {
        for bad in ["/w/../etc", "/w/./x", "w", "./w", "/w//x", "~user/x"] {
            let e = refused(T, &[v("repo", bad), v("host", "h.example")]);
            assert!(e.contains("path slot"), "{bad}: {e}");
        }
    }

    #[test]
    fn a_host_value_is_an_exact_name() {
        for bad in ["*.example.com", "10.0.0.1", "h.example:8443", "h example"] {
            let e = refused(T, &[v("repo", "/w"), v("host", bad)]);
            assert!(
                e.contains("exact host name") || e.contains("not allowed"),
                "{bad}: {e}"
            );
        }
    }

    // rivet: verifies REQ-ZW-061
    #[test]
    fn a_placeholder_outside_a_slot_is_refused() {
        for t in [
            "name: \"{{n}}\"\n",
            "name: \"t\"\nnetwork:\n  mode: \"{{n}}\"\n",
            "name: \"t\"\nnetwork:\n  unix_sockets: \"{{n}}\"\n",
            "name: \"t\"\nenv_keep:\n  - \"{{n}}\"\n",
            "name: \"t\"\nwrite:\n  - \"/w/{{n}}\"\n",
            "name: \"t\"\nwrite:\n  - \"{{n}}/{{n}}\"\n",
            "name: \"t\"\n{{n}}:\n  - \"/w\"\n",
            "name: \"t\"\nnetwork:\n  allow:\n    - \"{{n}}.example.com\"\n",
        ] {
            let e = refused(t, &[v("n", "/w")]);
            assert!(
                e.contains("is not a slot") || e.contains("exact host"),
                "{t}: {e}"
            );
        }
    }

    #[test]
    fn unknown_missing_and_repeated_variables_are_refused() {
        let all = [v("repo", "/w"), v("host", "h.example")];
        assert!(refused(T, &all[..1]).contains("needs --var host=..."));
        let mut extra = all.to_vec();
        extra.push(v("other", "/x"));
        assert!(refused(T, &extra).contains("has no variable \"other\""));
        let mut twice = all.to_vec();
        twice.push(v("repo", "/y"));
        assert!(refused(T, &twice).contains("given twice"));
        assert!(refused("name: \"t\"\n", &all[..1]).contains("has no variables"));
    }

    #[test]
    fn values_yaml_would_read_as_other_types_stay_strings() {
        for h in ["true", "null", "yes", "on", "1e3", "0x10", "012"] {
            let p = ok(&[v("repo", "/work/r"), v("host", h)]);
            assert_eq!(p.network.allow, vec![h.to_string()], "{h}");
        }
    }

    #[test]
    fn a_profile_without_placeholders_is_unchanged() {
        let t = "name: \"t\"\nread:\n  - \"/usr\"\n";
        let text = render("t", t, &[]).unwrap();
        assert_eq!(
            Profile::parse(Path::new("t"), &text).unwrap(),
            Profile::parse(Path::new("t"), t).unwrap()
        );
    }
}
