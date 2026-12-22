//! Where a build may take crates from: crates.io only. Shared by the server's
//! release builds and `gshank check`'s sandbox.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// The only package sources a release may use: crates.io, by either protocol.
pub const CRATES_IO: [&str; 2] = ["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"];

/// Every `source` in `Cargo.lock`, read as TOML the way cargo reads it (so no quoting or
/// escape spells a git source past it), must be crates.io (the fetch user can read
/// other projects' private mirrors through a `git+file://` source).
pub fn check_lock_sources(lock: &str) -> Result<()> {
    if lock.trim().is_empty() {
        return Ok(());
    }
    let v: toml::Value = toml::from_str(lock).context("Cargo.lock is not valid TOML")?;
    let mut tables: Vec<&toml::Value> = v.get("package").and_then(|p| p.as_array()).map(|a| a.iter().collect()).unwrap_or_default();
    if let Some(u) = v.get("patch").and_then(|p| p.get("unused")).and_then(|u| u.as_array()) {
        tables.extend(u.iter());
    }
    for t in tables {
        if let Some(src) = t.get("source")
            && !is_crates_io(src.as_str())
        {
            let name = t.get("name").and_then(|n| n.as_str()).unwrap_or("(unnamed)");
            bail!("Cargo.lock: {name} comes from {src}: Greenshank builds take crates from crates.io only, so this is refused");
        }
    }
    Ok(())
}

/// Whether a dependency's `source` value is crates.io (by either protocol); `None` (a path
/// dependency or a non-string source) is not a crates.io source.
fn is_crates_io(source: Option<&str>) -> bool {
    source.is_some_and(|s| CRATES_IO.contains(&s))
}

/// Every package in the dependency graph (the fetch step's `cargo metadata` output)
/// must have its manifest in the exported source or the server's vendor folder (how
/// the vendored crates.io crates appear): a path dependency or `[patch]` anywhere else
/// would make the fetch step read — and the release ship — code from outside the repo.
/// `inside_vendor`: where a sandbox saw `vendor` (`gshank check`'s fixed inside path); the
/// graph's paths under it are read as the same paths under `vendor`.
pub fn check_manifest_paths(json: &[u8], src: &Path, vendor: &Path, inside_vendor: Option<&Path>) -> Result<()> {
    let v: serde_json::Value = serde_json::from_slice(json).context("not a dependency graph")?;
    let src = &std::fs::canonicalize(src).with_context(|| format!("source folder {}", src.display()))?;
    // No vendor folder when the project has no crates.io dependencies.
    let vendor = &std::fs::canonicalize(vendor).unwrap_or_else(|_| vendor.to_path_buf());
    let Some(pkgs) = v.get("packages").and_then(|p| p.as_array()) else {
        bail!("the dependency graph has no packages");
    };
    for p in pkgs {
        let name = p.get("name").and_then(|n| n.as_str()).unwrap_or("(unnamed)");
        if let Some(src) = p.get("source").filter(|s| !s.is_null())
            && !is_crates_io(src.as_str())
        {
            bail!("dependency {name} comes from {src}: Greenshank builds take crates from crates.io only, so this is refused");
        }
        let Some(mp) = p.get("manifest_path").and_then(|m| m.as_str()) else {
            bail!("dependency {name} has no manifest path in the graph");
        };
        let mp = match inside_vendor.and_then(|iv| Path::new(mp).strip_prefix(iv).ok()) {
            Some(rest) => vendor.join(rest),
            None => PathBuf::from(mp),
        };
        // Resolved, so a committed symlink or `..` inside the source cannot point outside it.
        let path = std::fs::canonicalize(&mp).with_context(|| format!("dependency {name}: cannot resolve {}", mp.display()))?;
        if !path.starts_with(src) && !path.starts_with(vendor) {
            bail!("dependency {name} comes from {}, outside the source and vendor folders: a path dependency or [patch] outside the repo is refused", mp.display());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(pkgs: &[(&str, Option<&str>, &str)]) -> Vec<u8> {
        let p: Vec<serde_json::Value> = pkgs.iter().map(|(n, s, m)| serde_json::json!({ "name": n, "source": s, "manifest_path": m })).collect();
        serde_json::json!({ "packages": p }).to_string().into_bytes()
    }

    #[test]
    fn manifests_must_sit_in_the_source_or_vendor_folder() {
        let t = tempfile::tempdir().unwrap();
        let (src, vendor, outside) = (t.path().join("src"), t.path().join("vendor"), t.path().join("outside"));
        for d in [&src, &vendor.join("dep"), &outside] {
            std::fs::create_dir_all(d).unwrap();
        }
        for f in [src.join("Cargo.toml"), vendor.join("dep/Cargo.toml"), outside.join("Cargo.toml")] {
            std::fs::write(f, "").unwrap();
        }
        let s = |p: &Path| p.join("Cargo.toml").display().to_string();
        let io = Some(CRATES_IO[0]);
        assert!(check_manifest_paths(&graph(&[("me", None, &s(&src)), ("dep", io, &s(&vendor.join("dep")))]), &src, &vendor, None).is_ok());
        let e = check_manifest_paths(&graph(&[("evil", None, &s(&outside))]), &src, &vendor, None).unwrap_err().to_string();
        assert!(e.contains("outside the source and vendor"), "{e}");
        let e = check_manifest_paths(&graph(&[("g", Some("git+https://x/y"), &s(&src))]), &src, &vendor, None).unwrap_err().to_string();
        assert!(e.contains("crates.io only"), "{e}");
    }

    #[test]
    fn a_sandboxs_inside_vendor_path_is_read_as_the_real_vendor_folder() {
        let t = tempfile::tempdir().unwrap();
        let (src, vendor) = (t.path().join("src"), t.path().join("vendor"));
        std::fs::create_dir_all(vendor.join("dep")).unwrap();
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(vendor.join("dep/Cargo.toml"), "").unwrap();
        let inside = Path::new("/run/gshank/vendor");
        let g = graph(&[("dep", Some(CRATES_IO[0]), "/run/gshank/vendor/dep/Cargo.toml")]);
        assert!(check_manifest_paths(&g, &src, &vendor, Some(inside)).is_ok());
        assert!(check_manifest_paths(&g, &src, &vendor, None).is_err(), "without the mapping the inside path doesn't exist outside");
        // `..` under the inside path still resolves outside and is refused.
        std::fs::create_dir_all(t.path().join("outside")).unwrap();
        std::fs::write(t.path().join("outside/Cargo.toml"), "").unwrap();
        let g = graph(&[("dep", Some(CRATES_IO[0]), "/run/gshank/vendor/../outside/Cargo.toml")]);
        let e = check_manifest_paths(&g, &src, &vendor, Some(inside)).unwrap_err().to_string();
        assert!(e.contains("outside the source and vendor"), "{e}");
    }
}
