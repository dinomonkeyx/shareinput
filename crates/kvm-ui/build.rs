// Embeds Windows PE VersionInfo metadata ("shareinput" by "dinomonkeyx (Chiranjeeb Das)")
// when cross-compiling or building natively for Windows using `llvm-rc`.

fn main() {
    println!("cargo:rerun-if-changed=resources/shareinput.rc");
    println!("cargo:rerun-if-changed=../../assets/shareinput.ico");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let out_dir = match std::env::var("OUT_DIR") {
        Ok(d) => d,
        Err(_) => return,
    };
    let rc_path = std::path::Path::new("resources/shareinput.rc");
    let ico_path = std::path::Path::new("../../assets/shareinput.ico");
    if !rc_path.exists() {
        return;
    }
    let out_dir_path = std::path::Path::new(&out_dir);
    let res_path = out_dir_path.join("shareinput.res");
    let rc_in = if ico_path.exists() {
        let _ = std::fs::copy(ico_path, out_dir_path.join("shareinput.ico"));
        let staged_rc = out_dir_path.join("shareinput.rc");
        if std::fs::copy(rc_path, &staged_rc).is_ok() {
            staged_rc
        } else {
            rc_path.to_path_buf()
        }
    } else {
        rc_path.to_path_buf()
    };

    // Try `llvm-rc` first (available on Linux cross-builds), then `rc.exe` (MSVC).
    let status = std::process::Command::new("llvm-rc")
        .args(["/I"])
        .arg(out_dir_path)
        .args(["/FO"])
        .arg(&res_path)
        .arg(&rc_in)
        .status()
        .or_else(|_| {
            std::process::Command::new("rc.exe")
                .args(["/i"])
                .arg(out_dir_path)
                .args(["/fo"])
                .arg(&res_path)
                .arg(&rc_in)
                .status()
        });

    if let Ok(s) = status
        && s.success()
        && res_path.exists()
    {
        println!("cargo:rustc-link-arg-bins={}", res_path.display());
    } else {
        println!("cargo:warning=could not compile resources/shareinput.rc (install llvm-rc or rc.exe for PE metadata)");
    }
}
