fn main() {
    let target = std::env::var("TARGET").unwrap_or_default();
    println!("cargo:rustc-env=FW_TARGET={target}");
    println!("cargo:rerun-if-changed=link/thumb-bigram.ld");
}
