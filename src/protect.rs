//! `protect:` (REQ-ZW-039): paths inside a write tree that the session may read but not
//! write, rename, remove or hard-link out of. One example is `.git/hooks` and `.git/config`
//! in the repository an agent works in, which the user's unconfined `git` later runs.
//!
//! Protecting the path alone is not enough. If the session could rename a directory above
//! it, say `.git`, it could move the protected tree aside and put its own in its place. So
//! every directory between the write root and the protected path is pinned as well: it may
//! not be renamed or removed. The write root itself cannot be renamed, because its parent
//! lies outside the write grants.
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
    protect.iter().map(|p| plan_one(p, writes)).collect()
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
    let mut pinned: Vec<PathBuf> = resolved
        .ancestors()
        .skip(1)
        .take_while(|a| a != root)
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
            vec![d.0.join("w/repo"), d.0.join("w/repo/.git")]
        );
        let direct = plan(&[d.0.join("w/repo")], &writes(&d)).unwrap();
        assert!(direct[0].pinned.is_empty());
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
            vec![d.0.join("w/repo"), d.0.join("w/repo/.git")]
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
}
