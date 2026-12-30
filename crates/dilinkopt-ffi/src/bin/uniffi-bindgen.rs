//! Native UniFFI 0.33 Kotlin/Swift binding generator CLI for `dilinkopt-ffi`.

#[cfg(not(target_os = "android"))]
fn main() {
    uniffi::uniffi_bindgen_main();
}

#[cfg(target_os = "android")]
fn main() {}
