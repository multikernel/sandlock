fn main() {
    // include/sandlock.h is generated from this crate's #[no_mangle] exports
    // by cbindgen, not produced here: the build does not run cbindgen so a
    // plain `cargo build` needs no extra tooling. Regenerate the header with
    // the command in cbindgen.toml after changing the C ABI; CI checks that the
    // committed header matches a fresh generation.
    // Run `make ffi` then find the .so in target/release/.
    let major = env!("CARGO_PKG_VERSION_MAJOR");
    // Cargo treats 0.x minors as incompatible, so the soname must too.
    let abi = if major == "0" {
        format!("0.{}", env!("CARGO_PKG_VERSION_MINOR"))
    } else {
        major.to_string()
    };
    let soname = format!("libsandlock_ffi.so.{abi}");
    println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,{soname}");
    println!("cargo:rustc-env=SANDLOCK_FFI_SONAME={soname}");
}
