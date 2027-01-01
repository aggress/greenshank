// ops/reader.rs is ops-only code: the public tree leaves the ops/ folder out, and without the
// file the `gshank_reader` cfg that wires it in is off. A tree has the file or not for good, so
// only this script's own changes rerun it.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(gshank_reader)");
    println!("cargo::rerun-if-changed=build.rs");
    if std::path::Path::new("ops/reader.rs").exists() {
        println!("cargo::rustc-cfg=gshank_reader");
    }
}
