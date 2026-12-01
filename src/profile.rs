//! Validated QUIC profile data.
use crate::Error;
use serde::Deserialize;
use std::sync::{Arc, OnceLock};

/// An immutable, validated first-flight recipe. Parsing does not attest a browser capture.
#[derive(Clone, Debug)]
pub struct Profile(pub(crate) Arc<ChromeProfile>);
impl Profile {
    /// The bundled Chrome 157 recipe; this is a versioned snapshot, not current Chrome.
    pub fn chrome() -> Self {
        Self(Arc::new(chrome_stable().clone()))
    }
    /// Parse a complete QUIC-only TOML recipe. Unknown fields and unsupported settings fail.
    pub fn from_toml(text: &str) -> Result<Self, Error> {
        if text.len() > 16_384 {
            return Err(Error::Profile("profile exceeds size limit"));
        }
        // Bound nesting before invoking the TOML parser.
        let mut depth = 0usize;
        for byte in text.bytes() {
            match byte {
                b'[' | b'{' => {
                    depth += 1;
                    if depth > 8 {
                        return Err(Error::Profile("profile nesting exceeds limit"));
                    }
                }
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        let profile: ChromeProfile =
            toml::from_str(text).map_err(|_| Error::Profile("invalid profile schema"))?;
        profile.validate()?;
        Ok(Self(Arc::new(profile)))
    }
    /// Browser version recorded in this recipe; not a compatibility guarantee.
    pub fn browser_version(&self) -> &str {
        &self.0.measured_chrome
    }
}

pub(crate) fn chrome_stable() -> &'static ChromeProfile {
    static PROFILE: OnceLock<ChromeProfile> = OnceLock::new();
    PROFILE.get_or_init(|| {
        Profile::from_toml(include_str!("../profiles/chrome-157.toml"))
            .expect("bundled profile is valid")
            .0
            .as_ref()
            .clone()
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChromeProfile {
    pub schema: u32,
    pub measured_chrome: String,
    pub measured_on: String,
    pub tls: TlsProfile,
    pub quic: QuicProfile,
}
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TlsProfile {
    pub opaque_extensions: Vec<OpaqueExtension>,
}
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OpaqueExtension {
    pub id: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QuicProfile {
    pub grease: bool,
    pub permute_extensions: bool,
    pub ech_grease: bool,
    pub ocsp_stapling: bool,
    pub signed_cert_timestamps: bool,
    pub alps_new_codepoint: bool,
    pub tls13_ciphers: Vec<String>,
    pub groups: Vec<String>,
    pub signature_algorithms: Vec<u16>,
    pub cert_compression: Vec<String>,
    pub alpn: Vec<String>,
    pub transport: QuicTransport,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct QuicTransport {
    pub initial_mtu: u16,
    pub initial_rtt_ms: u64,
    pub initial_destination_connection_id_length: u8,
    #[serde(default)]
    pub apply: bool,
    #[serde(default)]
    pub initial_max_data: Option<u64>,
    #[serde(default)]
    pub initial_max_stream_data: Option<u64>,
    #[serde(default)]
    pub initial_max_streams_bidi: Option<u64>,
    #[serde(default)]
    pub initial_max_streams_uni: Option<u64>,
    #[serde(default)]
    pub max_idle_timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_ack_delay_ms: Option<u64>,
    /// Explicit, content-addressed endpoint and extra-parameter recipe for
    /// future profiles. The checked-in Chrome 157 text predates these fields;
    /// only those exact legacy bytes receive its measured recipe below.
    #[serde(default)]
    pub max_datagram_frame_size: Option<u64>,
    #[serde(default)]
    pub version_information: Option<bool>,
    #[serde(default)]
    pub version_information_grease: Option<bool>,
    /// Empty string explicitly means that this parameter is absent.
    #[serde(default)]
    pub google_connection_options: Option<String>,
    #[serde(default)]
    pub grease_quic_bit: Option<bool>,
    #[serde(default)]
    pub source_connection_id_length: Option<u8>,
    #[serde(default)]
    pub retain_active_connection_id_limit: Option<bool>,
    #[serde(default)]
    pub retain_min_ack_delay: Option<bool>,
    #[serde(default)]
    pub retain_google_initial_rtt: Option<bool>,
    /// Makes an absent `max_ack_delay_ms` an explicit measured decision.
    #[serde(default)]
    pub max_ack_delay_present: Option<bool>,
}

impl QuicTransport {
    /// Structural completeness is not field qualification. Production must
    /// independently authenticate the catalog ID before using these values.
    pub fn has_complete_recipe(&self) -> bool {
        self.apply
            && self.initial_max_data.is_some()
            && self.initial_max_stream_data.is_some()
            && self.initial_max_streams_bidi.is_some()
            && self.initial_max_streams_uni.is_some()
            && self.max_idle_timeout_ms.is_some()
            && self.max_datagram_frame_size.is_some()
            && self.version_information.is_some()
            && self.version_information_grease.is_some()
            && self.google_connection_options.is_some()
            && self.grease_quic_bit.is_some()
            && self.source_connection_id_length.is_some()
            && self.retain_active_connection_id_limit.is_some()
            && self.retain_min_ack_delay.is_some()
            && self.retain_google_initial_rtt.is_some()
            && self.max_ack_delay_present.is_some()
            && self.max_ack_delay_present != Some(self.max_ack_delay_ms.is_none())
    }
}

impl QuicProfile {
    pub fn tls13_cipher_string(&self) -> String {
        self.tls13_ciphers.join(":")
    }
    pub fn groups_string(&self) -> String {
        self.groups.join(":")
    }
    pub fn alpn_wire(&self) -> Vec<Vec<u8>> {
        self.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    }
}

impl ChromeProfile {
    fn validate(&self) -> Result<(), Error> {
        let invalid = |s| Error::Profile(s);
        if self.schema != 1 || self.measured_on.is_empty() || self.measured_on.len() > 32 {
            return Err(invalid("unsupported schema or measurement date"));
        }
        let version: Vec<_> = self.measured_chrome.split('.').collect();
        if version.len() != 4
            || version
                .iter()
                .any(|s| s.is_empty() || s.parse::<u32>().is_err())
        {
            return Err(invalid("invalid browser version"));
        }
        let q = &self.quic;
        let known_ciphers = [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
        ];
        let known_groups = ["X25519MLKEM768", "X25519", "P-256", "P-384"];
        for (values, known) in [
            (&q.tls13_ciphers, known_ciphers.as_slice()),
            (&q.groups, known_groups.as_slice()),
        ] {
            if values.is_empty()
                || values.len() > known.len()
                || values.iter().any(|s| !known.contains(&s.as_str()))
                || values
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    != values.len()
            {
                return Err(invalid("unsupported or duplicate cipher/group"));
            }
        }
        const SIGALGS: &[u16] = &[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ];
        if q.signature_algorithms.is_empty()
            || q.signature_algorithms.len() > SIGALGS.len()
            || q.signature_algorithms.iter().any(|v| !SIGALGS.contains(v))
            || q.signature_algorithms
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != q.signature_algorithms.len()
        {
            return Err(invalid("unsupported or duplicate signature algorithm"));
        }
        if q.alpn != ["h3"] || q.cert_compression != ["brotli"] {
            return Err(invalid(
                "only browser h3 ALPN and brotli compression are supported",
            ));
        }
        let r = &q.transport;
        if !(1200..=1472).contains(&r.initial_mtu)
            || !(1..=1000).contains(&r.initial_rtt_ms)
            || !(8..=20).contains(&r.initial_destination_connection_id_length)
        {
            return Err(invalid("unsupported first-flight packet settings"));
        }
        if !r.has_complete_recipe() {
            return Err(invalid("incomplete transport recipe"));
        }
        for n in [
            r.initial_max_data,
            r.initial_max_stream_data,
            r.initial_max_streams_bidi,
            r.initial_max_streams_uni,
            r.max_idle_timeout_ms,
        ] {
            if n == Some(0) || n.is_none_or(|v| v >= (1 << 60)) {
                return Err(invalid("transport limit out of range"));
            }
        }
        if r.initial_max_streams_bidi.unwrap() >= (1 << 60)
            || r.initial_max_streams_uni.unwrap() >= (1 << 60)
            || r.max_idle_timeout_ms.unwrap() > 600_000
        {
            return Err(invalid("stream or timeout limit out of range"));
        }
        if r.max_datagram_frame_size != Some(65_536)
            || r.source_connection_id_length != Some(0)
            || r.grease_quic_bit != Some(false)
            || r.retain_active_connection_id_limit != Some(false)
            || r.retain_min_ack_delay != Some(false)
            || r.retain_google_initial_rtt != Some(true)
            || r.max_ack_delay_present != Some(false)
            || r.max_ack_delay_ms.is_some()
            || r.google_connection_options.as_deref() != Some("ORIGNOIP")
        {
            return Err(invalid(
                "transport setting is unsupported by this Quinn adapter",
            ));
        }
        if r.version_information_grease == Some(true) && r.version_information != Some(true) {
            return Err(invalid("version GREASE requires version information"));
        }
        if self.tls.opaque_extensions.len() > 2 {
            return Err(invalid("too many opaque extensions"));
        }
        let mut seen = std::collections::HashSet::new();
        for ext in &self.tls.opaque_extensions {
            if !seen.insert(ext.id) || ![0x12e0, 0xca34].contains(&ext.id) || ext.body.len() > 1024
            {
                return Err(invalid("unsupported or duplicate opaque extension"));
            }
            if ext.id == 0x12e0 && ext.body != [0, 0] {
                return Err(invalid("unsupported early-data hint"));
            }
            if ext.id == 0xca34 && !crate::config::extensions::trust_anchor_list(&ext.body) {
                return Err(invalid("invalid trust anchor hints"));
            }
        }
        Ok(())
    }
}
