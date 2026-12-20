use std::process::Command;

const MARK: &str = "FRIVANE_QUIC_TEST_NO_AES";

/// True in the child. The parent reruns `test` (its full harness name) with
/// AES disabled through AWS-LC's CPU-capability variables and asserts that
/// exactly that one test passed there.
pub(crate) fn rerun_without_aes(test: &str) -> bool {
    if std::env::var_os(MARK).is_some() {
        // SAFETY: a plain query of AWS-LC's CPU capabilities.
        let aes = unsafe { aws_lc_sys::EVP_has_aes_hardware() };
        assert_eq!(aes, 0, "OPENSSL_ia32cap/OPENSSL_armcap did not disable AES");
        return true;
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(MARK, "1")
        // x86: CPUID.1:ECX bit 25 (AES-NI) is bit 57 of the first value.
        .env("OPENSSL_ia32cap", "~0x200000000000000")
        // ARM and AArch64: ARMV8_AES in openssl/arm_arch.h.
        .env("OPENSSL_armcap", "~0x4")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "child without AES failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    false
}

#[test]
fn aes_first_and_ech_stay_consistent() {
    if !rerun_without_aes("first_flight_tests::no_aes::aes_first_and_ech_stay_consistent") {
        return;
    }
    let bytes = super::client_hello_bytes("example.invalid");
    let hello = super::parse(&bytes).unwrap();
    assert_eq!(hello.real_cipher_suites(), [0x1301, 0x1302, 0x1303]);
    let ech = super::extension_body(&bytes, 0xfe0d).unwrap();
    assert_eq!(&ech[3..5], &[0, 1]);
}
