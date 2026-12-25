//! Pure-Rust developer tools for **shareinput** by dinomonkeyx (Chiranjeeb Das).
//!
//! Usage:
//! - `shareinput-tools sign-pe [exe1.exe ...]` — Authenticode SHA-256 PE signer (replaces Python)
//! - `shareinput-tools gen-icons`               — generates SVG, PNG, and multi-size Windows ICO

mod icon_gen;
mod pe_sign;

use std::path::PathBuf;

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = repo_root();
    let res = match args.first().map(String::as_str) {
        Some("sign-pe") => pe_sign::run_cli(&root, &args[1..]),
        Some("gen-icons") => icon_gen::generate_all(&root),
        _ => Err(
            "usage:\n  shareinput-tools sign-pe [exe1.exe ...]\n  shareinput-tools gen-icons"
                .to_owned(),
        ),
    };
    if let Err(err) = res {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
