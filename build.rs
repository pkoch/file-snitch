use std::env;

fn main() {
    println!("cargo:rerun-if-changed=c");
    println!("cargo:rerun-if-changed=VERSION");
    println!(
        "cargo:rustc-env=FSN_VERSION={}",
        include_str!("VERSION").trim()
    );
    for name in ["FILE_SNITCH_FUSE_INCLUDE_DIR", "FILE_SNITCH_FUSE_LIB_DIR"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let mut shim = cc::Build::new();
    shim.file("c/libfuse_shim.c")
        .std("c11")
        .define("_FILE_OFFSET_BITS", "64");
    let mac = env::var("CARGO_CFG_TARGET_OS").unwrap() == "macos";
    let name = if mac { "fuse" } else { "fuse3" };
    if mac && let Ok(dir) = env::var("FILE_SNITCH_FUSE_INCLUDE_DIR") {
        shim.include(dir);
        if let Ok(lib) = env::var("FILE_SNITCH_FUSE_LIB_DIR") {
            println!("cargo:rustc-link-search=native={lib}");
        }
        println!("cargo:rustc-link-lib={name}");
    } else {
        let lib = pkg_config::probe_library(name)
            .expect("install FUSE development headers and pkg-config");
        shim.includes(lib.include_paths);
    }
    shim.compile("file_snitch_fuse");
}
