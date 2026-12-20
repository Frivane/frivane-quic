fn main() {
    // The pinned sys crate exports the headers matching its prefixed symbols.
    let include = std::env::var_os("DEP_AWS_LC_0_44_0_INCLUDE")
        .expect("AWS-LC headers must match the pinned aws-lc-sys dependency");
    println!("cargo:rerun-if-changed=src/config/aes.cc");
    cc::Build::new()
        .cpp(true)
        .std("c++17")
        .include(include)
        .file("src/config/aes.cc")
        .compile("frivane_quic_aes");
}
