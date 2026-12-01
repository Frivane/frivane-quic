//! The `Trust::Verifier` certificate callback and client identity loading.

use std::ffi::c_uint;


const ALERT_BAD_CERTIFICATE: u8 = 42;
const ALERT_INTERNAL_ERROR: u8 = 80;

/// AWS-LC custom-verify callback. The verifier and name come from the
/// session state; a session without them, or whose state is already entered,
/// is refused, never trusted.
pub(crate) unsafe extern "C" fn verify_peer(
    ssl: *mut aws_lc_sys::SSL,
    out_alert: *mut u8,
) -> c_uint {
    let invalid = aws_lc_sys::ssl_verify_result_t_ssl_verify_invalid;
    // SAFETY: AWS-LC calls this hook on a live `ssl` from inside an SSL call
    // made by the holder of the owning `Ssl`. The verifier is cloned out, so
    // application code runs after the state entry has ended.
    let Some((verifier, name)) =
        super::ex_data::with_state(ssl, |state| state.peer_verifier.clone()).flatten()
    else {
        *out_alert = ALERT_INTERNAL_ERROR;
        return invalid;
    };
    let stack = aws_lc_sys::SSL_get0_peer_certificates(ssl);
    let count = if stack.is_null() {
        0
    } else {
        aws_lc_sys::OPENSSL_sk_num(stack.cast())
    };
    let mut chain = Vec::with_capacity(count);
    for i in 0..count {
        let buffer =
            aws_lc_sys::OPENSSL_sk_value(stack.cast(), i).cast::<aws_lc_sys::CRYPTO_BUFFER>();
        if buffer.is_null() {
            *out_alert = ALERT_BAD_CERTIFICATE;
            return invalid;
        }
        chain.push(std::slice::from_raw_parts(
            aws_lc_sys::CRYPTO_BUFFER_data(buffer),
            aws_lc_sys::CRYPTO_BUFFER_len(buffer),
        ));
    }
    if chain.is_empty() {
        *out_alert = ALERT_BAD_CERTIFICATE;
        return invalid;
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        verifier.verify(&chain, &name)
    })) {
        Ok(Ok(())) => aws_lc_sys::ssl_verify_result_t_ssl_verify_ok,
        Ok(Err(alert)) => {
            *out_alert = alert;
            invalid
        }
        Err(_) => {
            *out_alert = ALERT_INTERNAL_ERROR;
            invalid
        }
    }
}

