//! Puts the icon, manifest and version details into the Windows program.

fn main() {
    println!("cargo:rerun-if-changed=res");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // The version and full paths, as the copy is compiled from elsewhere.
    let version = env!("CARGO_PKG_VERSION");
    let res = format!("{}/res/", env!("CARGO_MANIFEST_DIR")).replace('\\', "/");
    let rc = std::fs::read_to_string("res/app.rc")
        .expect("cannot read res/app.rc")
        .replace("@VERSION@", version)
        .replace("@NUMBERS@", &format!("{},0", version.replace('.', ",")))
        .replace("@RES@", &res);
    let out = format!(
        "{}/app.rc",
        std::env::var("OUT_DIR").expect("cargo sets OUT_DIR")
    );
    std::fs::write(&out, rc).expect("cannot write app.rc");
    embed_resource::compile(&out, embed_resource::NONE)
        .manifest_required()
        .expect("cannot compile res/app.rc (needs rc.exe or llvm-rc)");
}
