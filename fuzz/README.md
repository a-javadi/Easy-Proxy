# Easy-Proxy Parser Fuzzing (`libFuzzer` + `pb-cli fuzz`)

This directory is a standalone `cargo-fuzz` workspace (`[workspace]` in `fuzz/Cargo.toml`) so it remains completely decoupled from the main Easy-Proxy workspace build.

## Fuzz Targets

| Target | Covered Parsers & Invariants |
|---|---|
| `fuzz_proxy_url` | `pb_proxy::parse_proxy_url`, `pb_proxy::redact_url`, `ParsedProxyUrl::into_proxy` |
| `fuzz_sni_http` | `pb_relay::sniff::{inspect_buffer, parse_tls_sni, parse_http_host}` |
| `fuzz_packet` | `pb_intercept::packet::{packet_wire_len, parse_ip_tcp, parse_ip_udp, build_rst_from_syn, rewrite_client_to_relay, rewrite_relay_to_client, recalc_checksums}` |
| `fuzz_proxy_replies` | `pb_proxy::socks5::{parse_method_reply, parse_userpass_reply, parse_connect_reply}` and `pb_proxy::http_connect::{parse_connect_response, parse_connect_status_line}` |

## Running with `cargo fuzz` (Linux / macOS / WSL2 + Nightly)

`libfuzzer-sys` requires the Rust nightly toolchain and a POSIX host (or WSL2 on Windows) with sanitizer support:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz

# Run a single target (from the repository root):
cargo +nightly fuzz run fuzz_proxy_url -- -max_total_time=60
cargo +nightly fuzz run fuzz_sni_http -- -max_total_time=60
cargo +nightly fuzz run fuzz_packet -- -max_total_time=60
cargo +nightly fuzz run fuzz_proxy_replies -- -max_total_time=60
```

Passing `--fuzz-dir fuzz` is unnecessary when `fuzz/` is at the repository root, though you can also pass `--fuzz-dir fuzz` explicitly.

## Native Windows / CI Time-Bounded Fuzzing (`pb-cli fuzz`)

Because `libFuzzer` is unavailable on MSVC Windows targets, `pb-cli` includes a deterministic mutation fuzzer covering all five parser families:

```bash
cargo run -p pb-cli --release -- fuzz --seconds 5 --seed 1
```

Any panic or invariant violation prints the failing parser, seed, iteration, and hex input and exits non-zero.
