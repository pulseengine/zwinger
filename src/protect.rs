//! `protect:` (REQ-ZW-039): paths inside a write tree that the session may read but not
//! write, rename, remove or hard-link out of. One example is `.git/hooks` and `.git/config`
//! in the repository an agent works in, which the user's unconfined `git` later runs.
//!
//! Protecting the path alone is not enough. If the session could rename a directory above
//! it, say `.git`, it could move the protected tree aside and put its own in its place. So
//! every directory between the write root and the protected path is pinned as well: it may
//! not be renamed or removed, and so is the write root itself.
//!
//! This module only plans. The backends enforce the plan: Seatbelt path rules on macOS, and
//! read-only bind mounts in a private mount namespace on Linux.

use std::path::{Path, PathBuf};

/// One `protect:` entry, resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    /// As the profile states it.
    pub stated: PathBuf,
    /// The existing object it names.
    pub resolved: PathBuf,
    /// The outermost resolved write root that contains it.
    pub root: PathBuf,
    /// The directories strictly between `root` and `resolved`, outermost first. None of them
    /// may be renamed or removed.
    pub pinned: Vec<PathBuf>,
}

/// Plan every `protect:` entry against the resolved write grants, given as (stated,
/// resolved) pairs.
///
/// An entry is refused when:
/// - it does not exist, because a mount needs an existing object and a missing path would be
///   created by the session as it pleases;
/// - it lies in no write tree, where it is read-only already;
/// - it is a write root itself (then remove it from `write`);
/// - it reaches its object through a symlink inside the write tree, which the session could
///   point elsewhere.
pub fn plan(protect: &[PathBuf], writes: &[(PathBuf, PathBuf)]) -> Result<Vec<Protected>, String> {
    let planned = protect
        .iter()
        .map(|p| plan_one(p, writes))
        .collect::<Result<Vec<_>, _>>()?;
    for pr in &planned {
        no_way_around(pr, &planned, writes)?;
    }
    Ok(planned)
}

/// Both backends protect paths, the kernel's mount or Seatbelt's rule, not inodes. So a
/// protected tree is refused when it already holds a way around that:
/// - a regular file with another hard link, writable through that other name;
/// - a symlink resolving into a write tree outside every protected path, whose target the
///   session could change or redirect, while the user's tools follow it (see check_link).
fn no_way_around(
    pr: &Protected,
    all: &[Protected],
    writes: &[(PathBuf, PathBuf)],
) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let mut todo = vec![pr.resolved.clone()];
    while let Some(p) = todo.pop() {
        let m =
            std::fs::symlink_metadata(&p).map_err(|e| format!("protect: {}: {e}", p.display()))?;
        let ft = m.file_type();
        if ft.is_symlink() {
            check_link(&p, pr, all, writes)?;
        } else if ft.is_dir() {
            let entries =
                std::fs::read_dir(&p).map_err(|e| format!("protect: {}: {e}", p.display()))?;
            for e in entries {
                todo.push(
                    e.map_err(|e| format!("protect: {}: {e}", p.display()))?
                        .path(),
                );
            }
        } else if ft.is_file() && m.nlink() > 1 {
            return Err(format!(
                "protect: {} holds {} with {} hard links; the other names would stay \
                 writable, so remove them first",
                pr.stated.display(),
                p.display(),
                m.nlink()
            ));
        }
    }
    Ok(())
}

fn plan_one(stated: &Path, writes: &[(PathBuf, PathBuf)]) -> Result<Protected, String> {
    let resolved = stated.canonicalize().map_err(|e| {
        format!(
            "protect: {}: {e}; zwinger protects existing paths only, so create it first or \
             remove it from protect",
            stated.display()
        )
    })?;
    // The outermost write root that contains it: a directory above an inner root is
    // writable through the outer one, so it has to be pinned too.
    let (root_stated, root) = writes
        .iter()
        .filter(|(_, r)| resolved.starts_with(r))
        .min_by_key(|(_, r)| r.components().count())
        .ok_or_else(|| {
            format!(
                "protect: {} lies in no write tree, where it is read-only already; refusing a \
                 rule that says nothing",
                stated.display()
            )
        })?;
    if &resolved == root {
        return Err(format!(
            "protect: {} is a write root; remove it from write instead",
            stated.display()
        ));
    }
    // No symlink between the root and the object: the path the user's tools follow must be
    // the one that is protected.
    let rel = stated.strip_prefix(root_stated).map_err(|_| {
        format!(
            "protect: {} is not stated under its write grant {}; name it by that path",
            stated.display(),
            root_stated.display()
        )
    })?;
    if root.join(rel) != resolved {
        return Err(format!(
            "protect: {} reaches {} through a symlink inside the write tree, which the session \
             could point elsewhere; name the target, or remove the link",
            stated.display(),
            resolved.display()
        ));
    }
    // The root as well: on macOS a write grant's subpath rule covers the root's own node, so
    // with a second write grant elsewhere the session could move the root into it.
    let mut pinned: Vec<PathBuf> = resolved
        .ancestors()
        .skip(1)
        .take_while(|a| a.starts_with(root))
        .map(Path::to_path_buf)
        .collect();
    pinned.reverse();
    Ok(Protected {
        stated: stated.to_path_buf(),
        resolved,
        root: root.clone(),
        pinned,
    })
}

/// A symlink inside a protected tree is kept only when nothing the session can change decides
/// where it leads. It is resolved one step at a time, following every symlink met on the way
/// (at most `MAX_HOPS`), and refused, with the reason, when:
/// - a link's target has `.` or `..`, which a rename could redirect;
/// - a step is a symlink in a write tree outside every protected path;
/// - the path stops existing where the session could create the missing part;
/// - it ends in a write tree outside every protected path.
fn check_link(
    link: &Path,
    pr: &Protected,
    all: &[Protected],
    writes: &[(PathBuf, PathBuf)],
) -> Result<(), String> {
    use std::path::Component;
    const MAX_HOPS: usize = 40;
    fn refused<T>(pr: &Protected, link: &Path, why: String) -> Result<T, String> {
        Err(format!(
            "protect: {} holds the symlink {}, whose target {why}; remove the link or protect \
             what it reaches",
            pr.stated.display(),
            link.display()
        ))
    }
    let refuse = |why: String| refused::<()>(pr, link, why);
    let changeable = |q: &Path| {
        writes.iter().any(|(_, w)| q.starts_with(w))
            && !all.iter().any(|o| q.starts_with(&o.resolved))
    };
    // A link's target, absolute, refused when it has `.` or `..`.
    let target_of = |l: &Path| -> Result<PathBuf, String> {
        let t = std::fs::read_link(l).map_err(|e| format!("protect: {}: {e}", l.display()))?;
        let abs = match l.parent() {
            Some(dir) if t.is_relative() => dir.join(&t),
            _ => t.clone(),
        };
        if abs
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return refused(
                pr,
                link,
                format!(
                    "goes through {} with . or .., which a rename could redirect",
                    l.display()
                ),
            );
        }
        Ok(abs)
    };
    let mut path = target_of(link)?;
    let mut hops = 1;
    // Each pass walks `path` from the root. A symlink restarts the walk at its target with the
    // rest appended, so every prefix walked before it is a real directory and the lexical
    // prefix is where it really is.
    'walk: loop {
        let comps: Vec<Component> = path.components().collect();
        let mut q = PathBuf::new();
        for (i, c) in comps.iter().enumerate() {
            q.push(c);
            match std::fs::symlink_metadata(&q) {
                Ok(m) if m.file_type().is_symlink() => {
                    if changeable(&q) {
                        return refuse(format!(
                            "passes through the symlink {} in the write tree",
                            q.display()
                        ));
                    }
                    hops += 1;
                    if hops > MAX_HOPS {
                        return refuse(format!("follows more than {MAX_HOPS} symlinks"));
                    }
                    let mut next = target_of(&q)?;
                    for rest in &comps[i + 1..] {
                        next.push(rest);
                    }
                    path = next;
                    continue 'walk;
                }
                Ok(_) => {}
                Err(_) => {
                    return if changeable(&q) {
                        refuse(format!(
                            "reaches {}, which does not exist yet and the session could create",
                            q.display()
                        ))
                    } else {
                        Ok(())
                    };
                }
            }
        }
        return if changeable(&path) {
            refuse(format!(
                "ends at {}, in the write tree outside every protected path",
                path.display()
            ))
        } else {
            Ok(())
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tree() -> Dir {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!(
            "zwinger-protect-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(d.join("w/repo/.git/hooks")).unwrap();
        std::fs::write(d.join("w/repo/.git/config"), "").unwrap();
        std::fs::create_dir_all(d.join("r")).unwrap();
        Dir(d.canonicalize().unwrap())
    }

    fn writes(d: &Dir) -> Vec<(PathBuf, PathBuf)> {
        vec![(d.0.join("w"), d.0.join("w"))]
    }

    // rivet: verifies REQ-ZW-039
    #[test]
    fn every_directory_between_the_root_and_the_path_is_pinned() {
        let d = tree();
        let p = plan(&[d.0.join("w/repo/.git/hooks")], &writes(&d)).unwrap();
        assert_eq!(p[0].root, d.0.join("w"));
        assert_eq!(
            p[0].pinned,
            vec![d.0.join("w"), d.0.join("w/repo"), d.0.join("w/repo/.git")]
        );
        let direct = plan(&[d.0.join("w/repo")], &writes(&d)).unwrap();
        assert_eq!(
            direct[0].pinned,
            vec![d.0.join("w")],
            "the root is pinned too"
        );
    }

    #[test]
    fn the_outermost_write_root_decides_what_is_pinned() {
        let d = tree();
        let mut w = writes(&d);
        w.push((d.0.join("w/repo"), d.0.join("w/repo")));
        let p = plan(&[d.0.join("w/repo/.git/config")], &w).unwrap();
        assert_eq!(p[0].root, d.0.join("w"));
        assert_eq!(
            p[0].pinned,
            vec![d.0.join("w"), d.0.join("w/repo"), d.0.join("w/repo/.git")]
        );
    }

    #[test]
    fn refusals_name_the_reason() {
        let d = tree();
        let w = writes(&d);
        let err = |p: &str| plan(&[d.0.join(p)], &w).unwrap_err();
        assert!(err("w/repo/.envrc").contains("existing paths only"));
        assert!(err("r").contains("lies in no write tree"));
        assert!(err("w").contains("is a write root"));
        std::os::unix::fs::symlink(d.0.join("w/repo/.git"), d.0.join("w/g")).unwrap();
        assert!(err("w/g/hooks").contains("through a symlink"));
    }

    // rivet: verifies REQ-ZW-039
    #[test]
    fn a_second_hard_link_or_a_link_into_the_write_tree_is_refused() {
        let d = tree();
        let w = writes(&d);
        let hooks = d.0.join("w/repo/.git/hooks");
        let ok = |p: &Path| plan(&[p.to_path_buf()], &w);
        // Control: a plain file and a link to a read-only place are fine.
        std::fs::write(hooks.join("pre-commit"), "").unwrap();
        std::os::unix::fs::symlink(d.0.join("r"), hooks.join("ro")).unwrap();
        assert!(ok(&hooks).is_ok());
        // A hard link elsewhere in the write tree.
        std::fs::hard_link(hooks.join("pre-commit"), d.0.join("w/alias")).unwrap();
        assert!(ok(&hooks).unwrap_err().contains("hard links"));
        std::fs::remove_file(d.0.join("w/alias")).unwrap();
        assert!(ok(&hooks).is_ok());
        // A link into the write tree, including one whose target does not exist yet.
        std::os::unix::fs::symlink(d.0.join("w/later"), hooks.join("post-commit")).unwrap();
        assert!(ok(&hooks).unwrap_err().contains("the session could create"));
        // Unless the target is protected too.
        std::fs::remove_file(hooks.join("post-commit")).unwrap();
        std::os::unix::fs::symlink(d.0.join("w/repo/.git/config"), hooks.join("cfg")).unwrap();
        let both = [hooks.clone(), d.0.join("w/repo/.git/config")];
        assert!(plan(&both, &w).is_ok());
        assert!(
            ok(&hooks)
                .unwrap_err()
                .contains("outside every protected path")
        );
        std::fs::remove_file(hooks.join("cfg")).unwrap();
        assert!(ok(&hooks).is_ok());
        // A `..` in the target, even one that lands somewhere read-only today.
        std::os::unix::fs::symlink("../../../../r", hooks.join("up")).unwrap();
        assert!(ok(&hooks).unwrap_err().contains(". or .."));
        std::fs::remove_file(hooks.join("up")).unwrap();
        // A chain through a symlink the session could repoint, though it reaches r today.
        std::os::unix::fs::symlink(d.0.join("r"), d.0.join("w/hop")).unwrap();
        std::os::unix::fs::symlink(d.0.join("w/hop"), hooks.join("via")).unwrap();
        assert!(
            ok(&hooks)
                .unwrap_err()
                .contains("passes through the symlink")
        );
        std::fs::remove_file(hooks.join("via")).unwrap();
        // Through a symlink the session cannot change, to a place it could create.
        std::os::unix::fs::symlink(d.0.join("w/missing"), d.0.join("r/hop")).unwrap();
        std::os::unix::fs::symlink(d.0.join("r/hop"), hooks.join("indirect")).unwrap();
        assert!(ok(&hooks).unwrap_err().contains("the session could create"));
    }
}
