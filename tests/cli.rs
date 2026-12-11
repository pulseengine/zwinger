use std::process::Command;

fn zwinger(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_zwinger"))
        .env("ZWINGER_EVENTS_DIR", "")
        .args(args)
        .output()
        .unwrap()
}

fn profile(text: &str) -> tempfile_path::Path {
    tempfile_path::write(text)
}

mod tempfile_path {
    pub struct Path(pub std::path::PathBuf);
    impl Drop for Path {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    pub fn write(text: &str) -> Path {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("zwinger-test-{}-{n}.yaml", std::process::id()));
        std::fs::write(&p, text).unwrap();
        Path(p)
    }
}

#[test]
fn check_accepts_a_valid_profile() {
    // A write tree that exists: on Linux, check plans the paths as run would. It is a
    // subdirectory, so the profile (in the temp dir) lies outside it (REQ-ZW-024).
    let dir = std::env::temp_dir().join(format!("zwinger-cli-w-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = profile(&format!("name: s\nwrite: [{:?}]\n", dir.to_str().unwrap()));
    let o = zwinger(&["check", p.0.to_str().unwrap()]);
    let _ = std::fs::remove_dir(&dir);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

// rivet: verifies REQ-ZW-001
#[test]
fn check_refuses_a_missing_profile() {
    let o = zwinger(&["check", "/nonexistent/zwinger.yaml"]);
    assert_eq!(o.status.code(), Some(78));
}

fn json(o: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "not one JSON object ({e}): {}",
            String::from_utf8_lossy(&o.stdout)
        )
    })
}

/// The fields every `check --format json` object carries, in every outcome.
const CHECK_FIELDS: [&str; 11] = [
    "schema", "zwinger", "profile", "name", "result", "exit", "refusal", "summary", "plan",
    "requires", "notes",
];

// rivet: verifies REQ-ZW-034
// rivet: verifies REQ-ZW-059
#[test]
fn check_json_states_the_result_and_its_exit_status() {
    let dir = std::env::temp_dir().join(format!("zwinger-cli-j-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.canonicalize().unwrap();
    let p = profile(&format!("name: j\nwrite: [{:?}]\n", d.to_str().unwrap()));
    let pp = p.0.to_str().unwrap();
    let inside = format!("write:{}", d.join("f").display());
    let outside = format!("write:{}", d.with_extension("not").join("f").display());
    let cases: [(&[&str], i32, &str); 3] = [
        (
            &["check", pp, "--format", "json", "--require", &inside],
            0,
            "ok",
        ),
        (
            &["check", pp, "--require", &outside, "--format", "json"],
            1,
            "unmet",
        ),
        (
            &["check", "/nonexistent/zwinger.yaml", "--format", "json"],
            78,
            "refused",
        ),
    ];
    for (args, code, result) in cases {
        let o = zwinger(args);
        let v = json(&o);
        assert_eq!(o.status.code(), Some(code), "{v}");
        assert_eq!(v["exit"], code, "{v}");
        assert_eq!(v["result"], result, "{v}");
        assert_eq!(v["schema"], "zwinger-check/1");
        assert_eq!(v["zwinger"], env!("CARGO_PKG_VERSION"));
        for f in CHECK_FIELDS {
            assert!(v.get(f).is_some(), "{f} missing: {v}");
        }
    }
    let ok = json(&zwinger(cases[0].0));
    assert_eq!(ok["requires"][0]["allowed"], true, "{ok}");
    assert_eq!(ok["requires"][0]["access"], "write");
    assert_eq!(ok["name"], "j");
    let refused = json(&zwinger(cases[2].0));
    assert!(refused["refusal"].as_str().unwrap().contains("cannot read"));
    // text mode: the verdict on stdout, the unmet note on stderr, the same exit status
    let o = zwinger(&["check", pp, "--require", &outside]);
    assert_eq!(o.status.code(), Some(1));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("zwinger: require write ")
            && out.contains(": denied (no write grant covers it)"),
        "{out}"
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("not granted"));
    let _ = std::fs::remove_dir(&dir);
}

#[test]
fn check_usage_errors_exit_2() {
    for args in [
        &["check"][..],
        &["check", "a.yaml", "b.yaml"],
        &["check", "a.yaml", "--format"],
        &["check", "a.yaml", "--format", "yaml"],
        &["check", "a.yaml", "--require"],
        &["check", "a.yaml", "--require", "exec:/a"],
        &["check", "a.yaml", "--require", "read:relative"],
        &["check", "a.yaml", "--strict"],
    ] {
        let o = zwinger(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(o.stdout.is_empty(), "{args:?}");
    }
}

// rivet: verifies REQ-ZW-001
#[test]
fn run_never_starts_unconfined() {
    // A valid profile none of these runs can enforce, a harmless command: refused on every
    // platform, with or without a backend (REQ-ZW-001). macOS refuses host names; Linux enforces
    // them only with events on, for the proxy's audit log, and these runs turn events off.
    let marker = std::env::temp_dir().join(format!("zwinger-ran-{}", std::process::id()));
    let p = profile("name: \"s\"\nnetwork:\n  allow: [\"example.org\"]\n");
    let o = zwinger(&[
        "run",
        p.0.to_str().unwrap(),
        "--",
        "touch",
        marker.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(78));
    assert!(!marker.exists(), "the command ran unconfined");
}

#[test]
fn bad_usage_exits_2() {
    for args in [
        &[][..],
        &["--frobnicate"],
        &["frobnicate"],
        &["check"],
        &["run", "p.yaml", "x"],
    ] {
        let o = zwinger(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&o.stderr).starts_with("usage: zwinger"),
            "{args:?}"
        );
    }
}

#[test]
fn version_and_help_exit_0() {
    for flag in ["--version", "-V"] {
        let o = zwinger(&[flag]);
        assert!(o.status.success());
        assert_eq!(
            String::from_utf8_lossy(&o.stdout),
            format!("zwinger {}\n", env!("CARGO_PKG_VERSION"))
        );
    }
    assert!(zwinger(&["--help"]).status.success());
}

// rivet: verifies REQ-ZW-010
#[test]
fn explain_names_the_rule_for_a_path_and_a_port() {
    let dir = std::env::temp_dir().join(format!("zwinger-explain-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("w")).unwrap();
    let p = profile(&format!(
        "name: \"s\"\nwrite: [{:?}]\n",
        dir.join("w").to_str().unwrap()
    ));
    let f = dir.join("w/f");
    let o = zwinger(&["explain", p.0.to_str().unwrap(), f.to_str().unwrap()]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out.contains("write: allowed (write "), "{out}");
    let o = zwinger(&["explain", p.0.to_str().unwrap(), "tcp:443"]);
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("tcp port 443: denied"));
    let o = zwinger(&["explain", "/nonexistent/z.yaml", "/x"]);
    assert_eq!(o.status.code(), Some(78));
    let _ = std::fs::remove_dir_all(&dir);
}

// rivet: verifies REQ-ZW-014
#[test]
fn run_with_an_unloadable_profile_writes_a_profile_refusal_event() {
    let dir = std::env::temp_dir().join(format!("zwinger-cli-events-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let o = Command::new(env!("CARGO_BIN_EXE_zwinger"))
        .args(["run", "/nonexistent/zwinger.yaml", "--", "/bin/true"])
        .env("ZWINGER_EVENTS_DIR", &dir)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(78));
    let files: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert_eq!(files.len(), 1);
    let text = std::fs::read_to_string(files[0].as_ref().unwrap().path()).unwrap();
    let v: serde_json::Value = rivet_yaml::from_str(&text).unwrap();
    assert_eq!(v["verdict"], "refused");
    assert_eq!(v["category"], "profile");
    assert_eq!(v["profile"], serde_json::Value::Null);
    assert_eq!(v["profile_sha256"], serde_json::Value::Null);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_empty_events_dir_turns_events_off() {
    let o = Command::new(env!("CARGO_BIN_EXE_zwinger"))
        .args(["run", "/nonexistent/zwinger.yaml", "--", "/bin/true"])
        .env("ZWINGER_EVENTS_DIR", "")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(78));
    assert!(!String::from_utf8_lossy(&o.stderr).contains("events:"));
}

// rivet: verifies REQ-ZW-024
#[test]
fn check_refuses_a_profile_inside_its_own_write_grant() {
    let root = std::env::temp_dir()
        .join(format!("zwinger-cli-selfgrant-{}", std::process::id()))
        .canonicalize()
        .unwrap_or_else(|_| {
            let d =
                std::env::temp_dir().join(format!("zwinger-cli-selfgrant-{}", std::process::id()));
            std::fs::create_dir_all(&d).unwrap();
            d.canonicalize().unwrap()
        });
    std::fs::create_dir_all(root.join("w")).unwrap();
    std::fs::create_dir_all(root.join("safe")).unwrap();
    let text = format!(
        "name: \"s\"\nread: [\"/usr\"]\nwrite: [{:?}]\n",
        root.join("w").to_str().unwrap()
    );
    let inside = root.join("w/profile.yaml");
    let outside = root.join("safe/profile.yaml");
    std::fs::write(&inside, &text).unwrap();
    std::fs::write(&outside, &text).unwrap();

    let o = zwinger(&["check", inside.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(78));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("lies inside write grant"), "{err}");

    // Control: the same profile outside the grant is not refused for this reason.
    let o = zwinger(&["check", outside.to_str().unwrap()]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!err.contains("lies inside write grant"), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

// rivet: verifies REQ-ZW-024
#[test]
fn check_refuses_zwinger_invoked_through_a_symlink_inside_a_write_grant() {
    let root = std::env::temp_dir().join(format!("zwinger-cli-arg0-{}", std::process::id()));
    std::fs::create_dir_all(root.join("w")).unwrap();
    std::fs::create_dir_all(root.join("safe")).unwrap();
    let root = root.canonicalize().unwrap();
    let link = root.join("w/zwinger");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_zwinger"), &link).unwrap();
    let profile = root.join("safe/profile.yaml");
    std::fs::write(
        &profile,
        format!(
            "name: \"a\"\nwrite: [{:?}]\n",
            root.join("w").to_str().unwrap()
        ),
    )
    .unwrap();
    let o = Command::new(&link)
        .env("ZWINGER_EVENTS_DIR", "")
        .args(["check", profile.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(78));
    let err = String::from_utf8_lossy(&o.stderr);
    // macOS reports the invoked symlink as the executable, Linux resolves it; either check
    // must refuse.
    assert!(
        err.contains("lies inside write grant")
            && (err.contains("zwinger invocation path") || err.contains("zwinger executable")),
        "{err}"
    );
    // Control: invoked by its own path, the same profile is not refused for this reason.
    let o = zwinger(&["check", profile.to_str().unwrap()]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!err.contains("lies inside write grant"), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

// rivet: verifies REQ-ZW-022
#[test]
fn env_keep_naming_a_variable_zwinger_does_not_remove_is_refused() {
    let p = profile("name: \"s\"\nenv_keep: [\"PATH\"]\n");
    let o = zwinger(&["check", p.0.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(78));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("env_keep: \"PATH\""), "{err}");
}

// rivet: verifies REQ-ZW-030
#[test]
fn init_writes_a_preset_once_and_refuses_bad_input() {
    let o = zwinger(&["init", "--list"]);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).contains("github-runner: --var home"));
    let o = zwinger(&[
        "init",
        "--preset",
        "github-runner",
        "--var",
        "home=/var/lib/r1",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let text = String::from_utf8(o.stdout).unwrap();
    assert!(
        text.contains("\"/var/lib/r1/_work\"") && !text.contains("{{"),
        "{text}"
    );
    // --output: written once, never overwritten.
    let out = std::env::temp_dir().join(format!("zwinger-init-{}.yaml", std::process::id()));
    let _ = std::fs::remove_file(&out);
    let args = |p: &str| {
        zwinger(&[
            "init",
            "--preset",
            "github-runner",
            "--var",
            "home=/var/lib/r1",
            "--output",
            p,
        ])
    };
    assert!(args(out.to_str().unwrap()).status.success());
    assert_eq!(std::fs::read_to_string(&out).unwrap(), text);
    let again = args(out.to_str().unwrap());
    let _ = std::fs::remove_file(&out);
    assert_eq!(again.status.code(), Some(78));
    assert!(String::from_utf8_lossy(&again.stderr).contains("never overwrites"));
    // Missing preset, missing variable, unknown argument.
    assert_eq!(zwinger(&["init"]).status.code(), Some(78));
    assert_eq!(
        zwinger(&["init", "--preset", "github-runner"])
            .status
            .code(),
        Some(78)
    );
    assert_eq!(zwinger(&["init", "--bogus"]).status.code(), Some(2));
}

/// The measured cases behind REQ-ZW-057: flow sequences 20,000 deep made the release build of
/// `zwinger check` abort with a stack overflow (exit 134) before it refused anything.
// rivet: verifies REQ-ZW-057
#[test]
fn a_profile_too_deep_or_too_large_is_refused_before_parsing() {
    let deep = format!(
        "name: s\nread: {}{}\n",
        "[".repeat(20_000),
        "]".repeat(20_000)
    );
    let big = format!(
        "name: s\n#{}\n",
        "x".repeat(zwinger::profile::MAX_PROFILE_BYTES)
    );
    for (what, text, says) in [
        ("20,000 nested flow sequences", deep.as_str(), "levels deep"),
        (
            "a profile over the size limit",
            big.as_str(),
            "bytes, over the limit",
        ),
    ] {
        let p = profile(text);
        for cmd in ["check", "run"] {
            let marker = std::env::temp_dir().join(format!("zwinger-deep-{}", std::process::id()));
            let mut args = vec![cmd, p.0.to_str().unwrap()];
            if cmd == "run" {
                args.extend(["--", "touch", marker.to_str().unwrap()]);
            }
            let o = zwinger(&args);
            let err = String::from_utf8_lossy(&o.stderr);
            assert_eq!(o.status.code(), Some(78), "{what}, {cmd}: {err}");
            assert!(err.contains(says), "{what}, {cmd}: {err}");
            assert!(!marker.exists(), "{what}: the command ran");
        }
    }
}

// Planted controls for --var (REQ-ZW-061): each tries to widen a template, and run must refuse
// it (78) before the command starts.
// rivet: verifies REQ-ZW-061
#[test]
fn a_var_that_widens_a_template_never_runs() {
    let marker = std::env::temp_dir().join(format!("zwinger-var-ran-{}", std::process::id()));
    let t = profile(
        "name: \"t\"\nread: [\"/usr\"]\nwrite: [\"{{repo}}\"]\ndeny_read: [\"~/.ssh\"]\n\
         network:\n  allow_loopback_ports: [{{port}}]\n",
    );
    let mode = profile("name: \"t\"\nwrite: [\"{{repo}}\"]\nnetwork:\n  mode: \"{{m}}\"\n");
    let host = profile("name: \"t\"\nnetwork:\n  allow: [\"{{h}}\"]\n");
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    let parent = std::path::Path::new(&home)
        .parent()
        .unwrap()
        .display()
        .to_string();
    let cases: Vec<(&tempfile_path::Path, Vec<String>, &str)> = vec![
        (
            &t,
            vec!["repo=/".into(), "port=3128".into()],
            "whole file system",
        ),
        (
            &t,
            vec![format!("repo={home}"), "port=3128".into()],
            "home directory",
        ),
        (
            &t,
            vec![format!("repo={parent}"), "port=3128".into()],
            "denies or protects|whole file system|holds the home directory",
        ),
        (
            &t,
            vec!["repo=/w\", \"/".into(), "port=3128".into()],
            "is not allowed",
        ),
        (
            &t,
            vec!["repo=/w\n- /".into(), "port=3128".into()],
            "is not allowed",
        ),
        (
            &t,
            vec!["repo=/w/../..".into(), "port=3128".into()],
            "path slot",
        ),
        (
            &t,
            vec!["repo=/w".into(), "port=1, 2".into()],
            "is not allowed",
        ),
        (
            &mode,
            vec!["repo=/w".into(), "m=unfiltered".into()],
            "is not a slot",
        ),
        (&host, vec!["h=*.example.com".into()], "is not allowed"),
        (&t, vec!["repo=/w".into()], "needs --var port"),
        (
            &t,
            vec!["repo=/w".into(), "port=3128".into(), "x=/y".into()],
            "no variable",
        ),
    ];
    for (file, vars, why) in cases {
        let mut args = vec!["run".to_string(), file.0.display().to_string()];
        for v in &vars {
            args.push("--var".into());
            args.push(v.clone());
        }
        args.extend(["--".into(), "touch".into(), marker.display().to_string()]);
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        let o = zwinger(&a);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(78), "{vars:?}: {err}");
        assert!(why.split('|').any(|w| err.contains(w)), "{vars:?}: {err}");
        assert!(!marker.exists(), "{vars:?}: the command ran");
    }
}

// rivet: verifies REQ-ZW-061
#[test]
fn check_fills_a_preset_or_a_file_and_takes_one_of_them() {
    let dir = std::env::temp_dir().join(format!("zwinger-cli-var-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.to_str().unwrap();
    let t = profile("name: \"t\"\nread: [\"/usr\"]\nwrite: [\"{{repo}}\"]\n");
    let file = zwinger(&[
        "check",
        t.0.to_str().unwrap(),
        "--var",
        &format!("repo={d}"),
        "--format",
        "json",
    ]);
    let preset = zwinger(&[
        "check",
        "--preset",
        "tenant",
        "--var",
        "binary=/usr/bin/true",
    ]);
    let both = zwinger(&["check", t.0.to_str().unwrap(), "--preset", "tenant"]);
    let unfilled = zwinger(&["check", t.0.to_str().unwrap()]);
    let _ = std::fs::remove_dir(&dir);
    assert_eq!(
        file.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&file.stderr)
    );
    assert!(String::from_utf8_lossy(&file.stdout).contains(d));
    assert_eq!(
        preset.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&preset.stderr)
    );
    assert_eq!(both.status.code(), Some(2));
    assert_eq!(unfilled.status.code(), Some(78));
}
