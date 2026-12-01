# Third-party notices

The following original files are copied byte-for-byte from registry source distributions resolved in Cargo.lock. This inventory includes runtime, build, development and target-specific dependencies; inclusion does not imply every component is linked on every platform. Original license, patent and copyright notices control their respective components. The project license does not relicense dependencies.

AWS-LC contains BoringSSL/OpenSSL-derived code. Its complete upstream LICENSE, source-file inventory in that LICENSE, subcomponent license texts and available patent notices are retained below. Quinn and Rustls are separate dependencies. No modified cryptographic or Quinn source is bundled.

For alloc-stdlib, its omitted license is taken from the repository root at the exact package VCS commit. For r-efi, AUTHORS contains the original license grant and attribution. For yasna, omitted license files are retained from its exact package VCS commit via the original distribution; the source copyright header is also preserved. These exceptions and hashes are recorded in `licenses/INDEX.json`.

| Component | Version | Declared license | Original notice files |
|---|---|---|---|
| aes | 0.8.4 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/aes-0.8.4/LICENSE-APACHE), [LICENSE-MIT](licenses/aes-0.8.4/LICENSE-MIT) |
| aho-corasick | 1.1.5 | Unlicense OR MIT | [COPYING](licenses/aho-corasick-1.1.5/COPYING), [UNLICENSE](licenses/aho-corasick-1.1.5/UNLICENSE), [LICENSE-MIT](licenses/aho-corasick-1.1.5/LICENSE-MIT) |
| alloc-no-stdlib | 2.0.4 | BSD-3-Clause | [LICENSE](licenses/alloc-no-stdlib-2.0.4/LICENSE) |
| alloc-stdlib | 0.2.4 | BSD-3-Clause | [LICENSE](licenses/alloc-stdlib-0.2.4/LICENSE) |
| aws-lc-sys | 0.44.0 | ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) | [LICENSE](licenses/aws-lc-sys-0.44.0/LICENSE), [aws-lc/LICENSE](licenses/aws-lc-sys-0.44.0/aws-lc/LICENSE), [aws-lc/third_party/fiat/LICENSE](licenses/aws-lc-sys-0.44.0/aws-lc/third_party/fiat/LICENSE) |
| base64 | 0.22.1 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/base64-0.22.1/LICENSE-APACHE), [LICENSE-MIT](licenses/base64-0.22.1/LICENSE-MIT) |
| bindgen | 0.72.1 | BSD-3-Clause | [LICENSE](licenses/bindgen-0.72.1/LICENSE) |
| bitflags | 2.13.2 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/bitflags-2.13.2/LICENSE-APACHE), [LICENSE-MIT](licenses/bitflags-2.13.2/LICENSE-MIT) |
| brotli | 8.0.4 | BSD-3-Clause AND MIT | [LICENSE.MIT](licenses/brotli-8.0.4/LICENSE.MIT), [LICENSE.BSD-3-Clause](licenses/brotli-8.0.4/LICENSE.BSD-3-Clause) |
| brotli-decompressor | 5.0.3 | BSD-3-Clause/MIT | [LICENSE](licenses/brotli-decompressor-5.0.3/LICENSE) |
| bumpalo | 3.20.4 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/bumpalo-3.20.4/LICENSE-APACHE), [LICENSE-MIT](licenses/bumpalo-3.20.4/LICENSE-MIT) |
| bytes | 1.12.2 | MIT | [LICENSE](licenses/bytes-1.12.2/LICENSE) |
| cc | 1.12.0 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/cc-1.12.0/LICENSE-APACHE), [LICENSE-MIT](licenses/cc-1.12.0/LICENSE-MIT) |
| cexpr | 0.6.0 | Apache-2.0/MIT | [LICENSE-APACHE](licenses/cexpr-0.6.0/LICENSE-APACHE), [LICENSE-MIT](licenses/cexpr-0.6.0/LICENSE-MIT) |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/cfg-if-1.0.5/LICENSE-APACHE), [LICENSE-MIT](licenses/cfg-if-1.0.5/LICENSE-MIT) |
| cfg_aliases | 0.2.2 | MIT | [NOTICES.md](licenses/cfg_aliases-0.2.2/NOTICES.md), [LICENSE](licenses/cfg_aliases-0.2.2/LICENSE) |
| chacha20 | 0.9.1 | Apache-2.0 OR MIT | [LICENSE-APACHE](licenses/chacha20-0.9.1/LICENSE-APACHE), [LICENSE-MIT](licenses/chacha20-0.9.1/LICENSE-MIT) |
| chacha20 | 0.10.2 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/chacha20-0.10.2/LICENSE-APACHE), [LICENSE-MIT](licenses/chacha20-0.10.2/LICENSE-MIT) |
| cipher | 0.4.4 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/cipher-0.4.4/LICENSE-APACHE), [LICENSE-MIT](licenses/cipher-0.4.4/LICENSE-MIT) |
| clang-sys | 1.9.1 | Apache-2.0 | [LICENSE.txt](licenses/clang-sys-1.9.1/LICENSE.txt) |
| cmake | 0.1.58 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/cmake-0.1.58/LICENSE-APACHE), [LICENSE-MIT](licenses/cmake-0.1.58/LICENSE-MIT) |
| core-foundation | 0.10.1 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/core-foundation-0.10.1/LICENSE-APACHE), [LICENSE-MIT](licenses/core-foundation-0.10.1/LICENSE-MIT) |
| core-foundation-sys | 0.8.7 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/core-foundation-sys-0.8.7/LICENSE-APACHE), [LICENSE-MIT](licenses/core-foundation-sys-0.8.7/LICENSE-MIT) |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/cpufeatures-0.2.17/LICENSE-APACHE), [LICENSE-MIT](licenses/cpufeatures-0.2.17/LICENSE-MIT) |
| cpufeatures | 0.3.1 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/cpufeatures-0.3.1/LICENSE-APACHE), [LICENSE-MIT](licenses/cpufeatures-0.3.1/LICENSE-MIT) |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/crypto-common-0.1.7/LICENSE-APACHE), [LICENSE-MIT](licenses/crypto-common-0.1.7/LICENSE-MIT) |
| deranged | 0.5.9 | MIT OR Apache-2.0 | [LICENSE-Apache](licenses/deranged-0.5.9/LICENSE-Apache), [LICENSE-MIT](licenses/deranged-0.5.9/LICENSE-MIT) |
| dunce | 1.0.5 | CC0-1.0 OR MIT-0 OR Apache-2.0 | [LICENSE](licenses/dunce-1.0.5/LICENSE) |
| either | 1.19.0 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/either-1.19.0/LICENSE-APACHE), [LICENSE-MIT](licenses/either-1.19.0/LICENSE-MIT) |
| equivalent | 1.0.3 | Apache-2.0 OR MIT | [LICENSE-APACHE](licenses/equivalent-1.0.3/LICENSE-APACHE), [LICENSE-MIT](licenses/equivalent-1.0.3/LICENSE-MIT) |
| errno | 0.3.15 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/errno-0.3.15/LICENSE-APACHE), [LICENSE-MIT](licenses/errno-0.3.15/LICENSE-MIT) |
| fastrand | 2.5.0 | Apache-2.0 OR MIT | [LICENSE-APACHE](licenses/fastrand-2.5.0/LICENSE-APACHE), [LICENSE-MIT](licenses/fastrand-2.5.0/LICENSE-MIT) |
| find-msvc-tools | 0.1.16 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/find-msvc-tools-0.1.16/LICENSE-APACHE), [LICENSE-MIT](licenses/find-msvc-tools-0.1.16/LICENSE-MIT) |
| fs_extra | 1.3.0 | MIT | [LICENSE](licenses/fs_extra-1.3.0/LICENSE) |
| futures-core | 0.3.34 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/futures-core-0.3.34/LICENSE-APACHE), [LICENSE-MIT](licenses/futures-core-0.3.34/LICENSE-MIT) |
| futures-task | 0.3.34 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/futures-task-0.3.34/LICENSE-APACHE), [LICENSE-MIT](licenses/futures-task-0.3.34/LICENSE-MIT) |
| futures-util | 0.3.34 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/futures-util-0.3.34/LICENSE-APACHE), [LICENSE-MIT](licenses/futures-util-0.3.34/LICENSE-MIT) |
| generic-array | 0.14.7 | MIT | [LICENSE](licenses/generic-array-0.14.7/LICENSE) |
| getrandom | 0.2.17 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/getrandom-0.2.17/LICENSE-APACHE), [LICENSE-MIT](licenses/getrandom-0.2.17/LICENSE-MIT) |
| getrandom | 0.4.3 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/getrandom-0.4.3/LICENSE-APACHE), [LICENSE-MIT](licenses/getrandom-0.4.3/LICENSE-MIT) |
| glob | 0.3.4 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/glob-0.3.4/LICENSE-APACHE), [LICENSE-MIT](licenses/glob-0.3.4/LICENSE-MIT) |
| hashbrown | 0.17.2 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/hashbrown-0.17.2/LICENSE-APACHE), [LICENSE-MIT](licenses/hashbrown-0.17.2/LICENSE-MIT) |
| hex | 0.4.3 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/hex-0.4.3/LICENSE-APACHE), [LICENSE-MIT](licenses/hex-0.4.3/LICENSE-MIT) |
| indexmap | 2.14.2 | Apache-2.0 OR MIT | [LICENSE-APACHE](licenses/indexmap-2.14.2/LICENSE-APACHE), [LICENSE-MIT](licenses/indexmap-2.14.2/LICENSE-MIT) |
| inout | 0.1.4 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/inout-0.1.4/LICENSE-APACHE), [LICENSE-MIT](licenses/inout-0.1.4/LICENSE-MIT) |
| itertools | 0.13.0 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/itertools-0.13.0/LICENSE-APACHE), [LICENSE-MIT](licenses/itertools-0.13.0/LICENSE-MIT) |
| jobserver | 0.1.35 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/jobserver-0.1.35/LICENSE-APACHE), [LICENSE-MIT](licenses/jobserver-0.1.35/LICENSE-MIT) |
| js-sys | 0.3.107 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/js-sys-0.3.107/LICENSE-APACHE), [LICENSE-MIT](licenses/js-sys-0.3.107/LICENSE-MIT) |
| libc | 0.2.191 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/libc-0.2.191/LICENSE-APACHE), [LICENSE-MIT](licenses/libc-0.2.191/LICENSE-MIT) |
| libloading | 0.8.9 | ISC | [LICENSE](licenses/libloading-0.8.9/LICENSE) |
| linux-raw-sys | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | [LICENSE-APACHE](licenses/linux-raw-sys-0.12.1/LICENSE-APACHE), [LICENSE-Apache-2.0_WITH_LLVM-exception](licenses/linux-raw-sys-0.12.1/LICENSE-Apache-2.0_WITH_LLVM-exception), [COPYRIGHT](licenses/linux-raw-sys-0.12.1/COPYRIGHT), [LICENSE-MIT](licenses/linux-raw-sys-0.12.1/LICENSE-MIT) |
| log | 0.4.35 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/log-0.4.35/LICENSE-APACHE), [LICENSE-MIT](licenses/log-0.4.35/LICENSE-MIT) |
| lru-slab | 0.1.3 | MIT OR Apache-2.0 OR Zlib | [LICENSE-APACHE](licenses/lru-slab-0.1.3/LICENSE-APACHE), [LICENSE-ZLIB](licenses/lru-slab-0.1.3/LICENSE-ZLIB), [LICENSE-MIT](licenses/lru-slab-0.1.3/LICENSE-MIT) |
| memchr | 2.8.3 | Unlicense OR MIT | [COPYING](licenses/memchr-2.8.3/COPYING), [UNLICENSE](licenses/memchr-2.8.3/UNLICENSE), [LICENSE-MIT](licenses/memchr-2.8.3/LICENSE-MIT) |
| minimal-lexical | 0.2.1 | MIT/Apache-2.0 | [LICENSE.md](licenses/minimal-lexical-0.2.1/LICENSE.md), [LICENSE-APACHE](licenses/minimal-lexical-0.2.1/LICENSE-APACHE), [LICENSE-MIT](licenses/minimal-lexical-0.2.1/LICENSE-MIT) |
| mio | 1.2.5 | MIT | [LICENSE](licenses/mio-1.2.5/LICENSE) |
| nom | 7.1.3 | MIT | [LICENSE](licenses/nom-7.1.3/LICENSE) |
| num-conv | 0.2.2 | MIT OR Apache-2.0 | [LICENSE-Apache](licenses/num-conv-0.2.2/LICENSE-Apache), [LICENSE-MIT](licenses/num-conv-0.2.2/LICENSE-MIT) |
| once_cell | 1.21.4 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/once_cell-1.21.4/LICENSE-APACHE), [LICENSE-MIT](licenses/once_cell-1.21.4/LICENSE-MIT) |
| openssl-probe | 0.2.2 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/openssl-probe-0.2.2/LICENSE-APACHE), [LICENSE-MIT](licenses/openssl-probe-0.2.2/LICENSE-MIT) |
| pem | 3.0.6 | MIT | [LICENSE.md](licenses/pem-3.0.6/LICENSE.md) |
| pin-project-lite | 0.2.18 | Apache-2.0 OR MIT | [LICENSE-APACHE](licenses/pin-project-lite-0.2.18/LICENSE-APACHE), [LICENSE-MIT](licenses/pin-project-lite-0.2.18/LICENSE-MIT) |
| pkg-config | 0.3.34 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/pkg-config-0.3.34/LICENSE-APACHE), [LICENSE-MIT](licenses/pkg-config-0.3.34/LICENSE-MIT) |
| powerfmt | 0.2.1 | MIT OR Apache-2.0 | [LICENSE-Apache](licenses/powerfmt-0.2.1/LICENSE-Apache), [LICENSE-MIT](licenses/powerfmt-0.2.1/LICENSE-MIT) |
| prettyplease | 0.2.37 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/prettyplease-0.2.37/LICENSE-APACHE), [LICENSE-MIT](licenses/prettyplease-0.2.37/LICENSE-MIT) |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/proc-macro2-1.0.107/LICENSE-APACHE), [LICENSE-MIT](licenses/proc-macro2-1.0.107/LICENSE-MIT) |
| quinn | 0.11.9 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/quinn-0.11.9/LICENSE-APACHE), [LICENSE-MIT](licenses/quinn-0.11.9/LICENSE-MIT) |
| quinn-proto | 0.11.19 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/quinn-proto-0.11.19/LICENSE-APACHE), [LICENSE-MIT](licenses/quinn-proto-0.11.19/LICENSE-MIT) |
| quinn-udp | 0.5.16 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/quinn-udp-0.5.16/LICENSE-APACHE), [LICENSE-MIT](licenses/quinn-udp-0.5.16/LICENSE-MIT) |
| quote | 1.0.47 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/quote-1.0.47/LICENSE-APACHE), [LICENSE-MIT](licenses/quote-1.0.47/LICENSE-MIT) |
| r-efi | 6.0.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | [AUTHORS](licenses/r-efi-6.0.0/AUTHORS) |
| rand | 0.10.4 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/rand-0.10.4/LICENSE-APACHE), [COPYRIGHT](licenses/rand-0.10.4/COPYRIGHT), [LICENSE-MIT](licenses/rand-0.10.4/LICENSE-MIT) |
| rand_core | 0.10.1 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/rand_core-0.10.1/LICENSE-APACHE), [COPYRIGHT](licenses/rand_core-0.10.1/COPYRIGHT), [LICENSE-MIT](licenses/rand_core-0.10.1/LICENSE-MIT) |
| rand_pcg | 0.10.3 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/rand_pcg-0.10.3/LICENSE-APACHE), [COPYRIGHT](licenses/rand_pcg-0.10.3/COPYRIGHT), [LICENSE-MIT](licenses/rand_pcg-0.10.3/LICENSE-MIT) |
| rcgen | 0.13.2 | MIT OR Apache-2.0 | [LICENSE](licenses/rcgen-0.13.2/LICENSE) |
| regex | 1.13.2 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/regex-1.13.2/LICENSE-APACHE), [LICENSE-MIT](licenses/regex-1.13.2/LICENSE-MIT) |
| regex-automata | 0.4.19 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/regex-automata-0.4.19/LICENSE-APACHE), [LICENSE-MIT](licenses/regex-automata-0.4.19/LICENSE-MIT) |
| regex-syntax | 0.8.12 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/regex-syntax-0.8.12/LICENSE-APACHE), [LICENSE-MIT](licenses/regex-syntax-0.8.12/LICENSE-MIT), [src/unicode_tables/LICENSE-UNICODE](licenses/regex-syntax-0.8.12/src/unicode_tables/LICENSE-UNICODE) |
| ring | 0.17.14 | Apache-2.0 AND ISC | [LICENSE](licenses/ring-0.17.14/LICENSE), [LICENSE-other-bits](licenses/ring-0.17.14/LICENSE-other-bits), [LICENSE-BoringSSL](licenses/ring-0.17.14/LICENSE-BoringSSL), [third_party/fiat/LICENSE](licenses/ring-0.17.14/third_party/fiat/LICENSE), [src/polyfill/once_cell/LICENSE-APACHE](licenses/ring-0.17.14/src/polyfill/once_cell/LICENSE-APACHE), [src/polyfill/once_cell/LICENSE-MIT](licenses/ring-0.17.14/src/polyfill/once_cell/LICENSE-MIT) |
| rustc-hash | 2.1.3 | Apache-2.0 OR MIT | [LICENSE-APACHE](licenses/rustc-hash-2.1.3/LICENSE-APACHE), [LICENSE-MIT](licenses/rustc-hash-2.1.3/LICENSE-MIT) |
| rustix | 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | [LICENSE-APACHE](licenses/rustix-1.1.6/LICENSE-APACHE), [LICENSE-Apache-2.0_WITH_LLVM-exception](licenses/rustix-1.1.6/LICENSE-Apache-2.0_WITH_LLVM-exception), [COPYRIGHT](licenses/rustix-1.1.6/COPYRIGHT), [LICENSE-MIT](licenses/rustix-1.1.6/LICENSE-MIT) |
| rustls | 0.23.46 | Apache-2.0 OR ISC OR MIT | [LICENSE-APACHE](licenses/rustls-0.23.46/LICENSE-APACHE), [LICENSE-ISC](licenses/rustls-0.23.46/LICENSE-ISC), [LICENSE-MIT](licenses/rustls-0.23.46/LICENSE-MIT) |
| rustls-native-certs | 0.8.5 | Apache-2.0 OR ISC OR MIT | [LICENSE-APACHE](licenses/rustls-native-certs-0.8.5/LICENSE-APACHE), [LICENSE](licenses/rustls-native-certs-0.8.5/LICENSE), [LICENSE-ISC](licenses/rustls-native-certs-0.8.5/LICENSE-ISC), [LICENSE-MIT](licenses/rustls-native-certs-0.8.5/LICENSE-MIT) |
| rustls-pki-types | 1.16.0 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/rustls-pki-types-1.16.0/LICENSE-APACHE), [LICENSE-MIT](licenses/rustls-pki-types-1.16.0/LICENSE-MIT) |
| rustls-webpki | 0.103.17 | ISC | [LICENSE](licenses/rustls-webpki-0.103.17/LICENSE) |
| rustversion | 1.0.23 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/rustversion-1.0.23/LICENSE-APACHE), [LICENSE-MIT](licenses/rustversion-1.0.23/LICENSE-MIT) |
| schannel | 0.1.30 | MIT | [LICENSE.md](licenses/schannel-0.1.30/LICENSE.md) |
| security-framework | 3.7.0 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/security-framework-3.7.0/LICENSE-APACHE), [LICENSE-MIT](licenses/security-framework-3.7.0/LICENSE-MIT) |
| security-framework-sys | 2.17.0 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/security-framework-sys-2.17.0/LICENSE-APACHE), [LICENSE-MIT](licenses/security-framework-sys-2.17.0/LICENSE-MIT) |
| serde | 1.0.229 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/serde-1.0.229/LICENSE-APACHE), [LICENSE-MIT](licenses/serde-1.0.229/LICENSE-MIT) |
| serde_core | 1.0.229 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/serde_core-1.0.229/LICENSE-APACHE), [LICENSE-MIT](licenses/serde_core-1.0.229/LICENSE-MIT) |
| serde_derive | 1.0.229 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/serde_derive-1.0.229/LICENSE-APACHE), [LICENSE-MIT](licenses/serde_derive-1.0.229/LICENSE-MIT) |
| serde_spanned | 0.6.9 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/serde_spanned-0.6.9/LICENSE-APACHE), [LICENSE-MIT](licenses/serde_spanned-0.6.9/LICENSE-MIT) |
| shlex | 1.3.0 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/shlex-1.3.0/LICENSE-APACHE), [LICENSE-MIT](licenses/shlex-1.3.0/LICENSE-MIT) |
| shlex | 2.0.1 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/shlex-2.0.1/LICENSE-APACHE), [LICENSE-MIT](licenses/shlex-2.0.1/LICENSE-MIT) |
| slab | 0.4.12 | MIT | [LICENSE](licenses/slab-0.4.12/LICENSE) |
| socket2 | 0.6.5 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/socket2-0.6.5/LICENSE-APACHE), [LICENSE-MIT](licenses/socket2-0.6.5/LICENSE-MIT) |
| subtle | 2.6.1 | BSD-3-Clause | [LICENSE](licenses/subtle-2.6.1/LICENSE) |
| syn | 2.0.119 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/syn-2.0.119/LICENSE-APACHE), [LICENSE-MIT](licenses/syn-2.0.119/LICENSE-MIT) |
| syn | 3.0.10 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/syn-3.0.10/LICENSE-APACHE), [LICENSE-MIT](licenses/syn-3.0.10/LICENSE-MIT) |
| tempfile | 3.27.0 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/tempfile-3.27.0/LICENSE-APACHE), [LICENSE-MIT](licenses/tempfile-3.27.0/LICENSE-MIT) |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/thiserror-2.0.21/LICENSE-APACHE), [LICENSE-MIT](licenses/thiserror-2.0.21/LICENSE-MIT) |
| thiserror-impl | 2.0.21 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/thiserror-impl-2.0.21/LICENSE-APACHE), [LICENSE-MIT](licenses/thiserror-impl-2.0.21/LICENSE-MIT) |
| time | 0.3.55 | MIT OR Apache-2.0 | [LICENSE-Apache](licenses/time-0.3.55/LICENSE-Apache), [LICENSE-MIT](licenses/time-0.3.55/LICENSE-MIT) |
| time-core | 0.1.9 | MIT OR Apache-2.0 | [LICENSE-Apache](licenses/time-core-0.1.9/LICENSE-Apache), [LICENSE-MIT](licenses/time-core-0.1.9/LICENSE-MIT) |
| tinyvec | 1.13.3 | Zlib OR Apache-2.0 OR MIT | [LICENSE-MIT.md](licenses/tinyvec-1.13.3/LICENSE-MIT.md), [LICENSE-ZLIB.md](licenses/tinyvec-1.13.3/LICENSE-ZLIB.md), [LICENSE-APACHE.md](licenses/tinyvec-1.13.3/LICENSE-APACHE.md) |
| tokio | 1.54.1 | MIT | [LICENSE](licenses/tokio-1.54.1/LICENSE) |
| tokio-macros | 2.7.2 | MIT | [LICENSE](licenses/tokio-macros-2.7.2/LICENSE) |
| toml | 0.8.23 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/toml-0.8.23/LICENSE-APACHE), [LICENSE-MIT](licenses/toml-0.8.23/LICENSE-MIT) |
| toml_datetime | 0.6.11 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/toml_datetime-0.6.11/LICENSE-APACHE), [LICENSE-MIT](licenses/toml_datetime-0.6.11/LICENSE-MIT) |
| toml_edit | 0.22.27 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/toml_edit-0.22.27/LICENSE-APACHE), [LICENSE-MIT](licenses/toml_edit-0.22.27/LICENSE-MIT) |
| toml_write | 0.1.2 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/toml_write-0.1.2/LICENSE-APACHE), [LICENSE-MIT](licenses/toml_write-0.1.2/LICENSE-MIT) |
| tracing | 0.1.44 | MIT | [LICENSE](licenses/tracing-0.1.44/LICENSE) |
| tracing-attributes | 0.1.31 | MIT | [LICENSE](licenses/tracing-attributes-0.1.31/LICENSE) |
| tracing-core | 0.1.36 | MIT | [LICENSE](licenses/tracing-core-0.1.36/LICENSE), [src/spin/LICENSE](licenses/tracing-core-0.1.36/src/spin/LICENSE) |
| typenum | 1.20.1 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/typenum-1.20.1/LICENSE-APACHE), [LICENSE](licenses/typenum-1.20.1/LICENSE), [LICENSE-MIT](licenses/typenum-1.20.1/LICENSE-MIT) |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | [LICENSE-UNICODE](licenses/unicode-ident-1.0.27/LICENSE-UNICODE), [LICENSE-APACHE](licenses/unicode-ident-1.0.27/LICENSE-APACHE), [LICENSE-MIT](licenses/unicode-ident-1.0.27/LICENSE-MIT) |
| untrusted | 0.9.0 | ISC | [LICENSE.txt](licenses/untrusted-0.9.0/LICENSE.txt) |
| version_check | 0.9.5 | MIT/Apache-2.0 | [LICENSE-APACHE](licenses/version_check-0.9.5/LICENSE-APACHE), [LICENSE-MIT](licenses/version_check-0.9.5/LICENSE-MIT) |
| wasi | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | [LICENSE-APACHE](licenses/wasi-0.11.1+wasi-snapshot-preview1/LICENSE-APACHE), [LICENSE-Apache-2.0_WITH_LLVM-exception](licenses/wasi-0.11.1+wasi-snapshot-preview1/LICENSE-Apache-2.0_WITH_LLVM-exception), [LICENSE-MIT](licenses/wasi-0.11.1+wasi-snapshot-preview1/LICENSE-MIT) |
| wasm-bindgen | 0.2.130 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/wasm-bindgen-0.2.130/LICENSE-APACHE), [LICENSE-MIT](licenses/wasm-bindgen-0.2.130/LICENSE-MIT) |
| wasm-bindgen-macro | 0.2.130 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/wasm-bindgen-macro-0.2.130/LICENSE-APACHE), [LICENSE-MIT](licenses/wasm-bindgen-macro-0.2.130/LICENSE-MIT) |
| wasm-bindgen-macro-support | 0.2.130 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/wasm-bindgen-macro-support-0.2.130/LICENSE-APACHE), [LICENSE-MIT](licenses/wasm-bindgen-macro-support-0.2.130/LICENSE-MIT) |
| wasm-bindgen-shared | 0.2.130 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/wasm-bindgen-shared-0.2.130/LICENSE-APACHE), [LICENSE-MIT](licenses/wasm-bindgen-shared-0.2.130/LICENSE-MIT) |
| web-time | 1.1.0 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/web-time-1.1.0/LICENSE-APACHE), [LICENSE-MIT](licenses/web-time-1.1.0/LICENSE-MIT) |
| windows-link | 0.2.1 | MIT OR Apache-2.0 | [license-apache-2.0](licenses/windows-link-0.2.1/license-apache-2.0), [license-mit](licenses/windows-link-0.2.1/license-mit) |
| windows-sys | 0.52.0 | MIT OR Apache-2.0 | [license-apache-2.0](licenses/windows-sys-0.52.0/license-apache-2.0), [license-mit](licenses/windows-sys-0.52.0/license-mit) |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | [license-apache-2.0](licenses/windows-sys-0.61.2/license-apache-2.0), [license-mit](licenses/windows-sys-0.61.2/license-mit) |
| windows-targets | 0.52.6 | MIT OR Apache-2.0 | [license-apache-2.0](licenses/windows-targets-0.52.6/license-apache-2.0), [license-mit](licenses/windows-targets-0.52.6/license-mit) |
| windows_aarch64_gnullvm | 0.52.6 | MIT OR Apache-2.0 | [license-apache-2.0](licenses/windows_aarch64_gnullvm-0.52.6/license-apache-2.0), [license-mit](licenses/windows_aarch64_gnullvm-0.52.6/license-mit) |
| windows_aarch64_msvc | 0.52.6 | MIT OR Apache-2.0 | [license-apache-2.0](licenses/windows_aarch64_msvc-0.52.6/license-apache-2.0), [license-mit](licenses/windows_aarch64_msvc-0.52.6/license-mit) |
| windows_i686_gnu | 0.52.6 | MIT OR Apache-2.0 | [license-apache-2.0](licenses/windows_i686_gnu-0.52.6/license-apache-2.0), [license-mit](licenses/windows_i686_gnu-0.52.6/license-mit) |
| windows_i686_gnullvm | 0.52.6 | MIT OR Apache-2.0 | [license-apache-2.0](licenses/windows_i686_gnullvm-0.52.6/license-apache-2.0), [license-mit](licenses/windows_i686_gnullvm-0.52.6/license-mit) |
| windows_i686_msvc | 0.52.6 | MIT OR Apache-2.0 | [license-apache-2.0](licenses/windows_i686_msvc-0.52.6/license-apache-2.0), [license-mit](licenses/windows_i686_msvc-0.52.6/license-mit) |
| windows_x86_64_gnu | 0.52.6 | MIT OR Apache-2.0 | [license-apache-2.0](licenses/windows_x86_64_gnu-0.52.6/license-apache-2.0), [license-mit](licenses/windows_x86_64_gnu-0.52.6/license-mit) |
| windows_x86_64_gnullvm | 0.52.6 | MIT OR Apache-2.0 | [license-apache-2.0](licenses/windows_x86_64_gnullvm-0.52.6/license-apache-2.0), [license-mit](licenses/windows_x86_64_gnullvm-0.52.6/license-mit) |
| windows_x86_64_msvc | 0.52.6 | MIT OR Apache-2.0 | [license-apache-2.0](licenses/windows_x86_64_msvc-0.52.6/license-apache-2.0), [license-mit](licenses/windows_x86_64_msvc-0.52.6/license-mit) |
| winnow | 0.7.15 | MIT | [LICENSE-MIT](licenses/winnow-0.7.15/LICENSE-MIT) |
| yasna | 0.5.2 | MIT OR Apache-2.0 | [LICENSE-APACHE](licenses/yasna-0.5.2/LICENSE-APACHE), [LICENSE-MIT](licenses/yasna-0.5.2/LICENSE-MIT), [SOURCE-ATTRIBUTION.txt](licenses/yasna-0.5.2/SOURCE-ATTRIBUTION.txt) |
| zeroize | 1.9.2 | Apache-2.0 OR MIT | [LICENSE-APACHE](licenses/zeroize-1.9.2/LICENSE-APACHE), [LICENSE-MIT](licenses/zeroize-1.9.2/LICENSE-MIT) |
| zeroize_derive | 1.5.0 | Apache-2.0 OR MIT | [LICENSE-APACHE](licenses/zeroize_derive-1.5.0/LICENSE-APACHE), [LICENSE-MIT](licenses/zeroize_derive-1.5.0/LICENSE-MIT) |
