# Technical Decisions Log (`DECISIONS.md`)

This file records technical decisions made during AppRoute development, along with context and rationale.

---

## D001 — Dynamically load `WinDivert.dll` via `libloading` instead of `windivert-sys`

- **Date:** 2026-12-12
- **Milestone:** M0
- **Decision:** Write a minimal, isolated FFI wrapper (`windivert_ffi.rs`) that dynamically loads `WinDivert.dll` at runtime via `libloading`, matching the official WinDivert 2.2.2 `windivert.h` ABI.
- **Alternatives considered:** Using the `windivert` / `windivert-sys` crates.
- **Rationale:**
  1. **Licensing (LGPLv3):** Dynamic loading of the official unmodified `WinDivert.dll` + `WinDivert64.sys` keeps LGPLv3 compliance clean and unambiguous without static linking.
  2. **Build simplicity:** Eliminates C toolchain / `WINDIVERT_PATH` / `.lib` build-time dependencies. `cargo build` and `cargo test` work cleanly without native C compilation.
  3. **Better UX on missing DLL:** If `WinDivert.dll` is missing or blocked by antivirus, AppRoute starts cleanly and reports a friendly localized error instead of failing with a Windows loader popup before `main()` runs.
  4. **Exact control:** Direct access to `WinDivertRecvEx`, `WinDivertSendEx`, `WinDivertShutdown`, and `WinDivertSetParam` with compile-time layout assertions (`size_of::<WinDivertAddress>() == 80`).

## D002 — Pure-Rust IPv4/TCP packet parsing, rewriting, and RST synthesis

- **Date:** 2026-12-12
- **Milestone:** M0
- **Decision:** Parse and rewrite IPv4/TCP headers and synthesize `RST|ACK` packets in pure safe Rust (`packet.rs`), with full RFC 1071 checksum support, and still invoke `WinDivertHelperCalcChecksums` before re-injection on Windows.
- **Rationale:** Keeps `unsafe` isolated strictly to FFI calls, eliminates raw pointer casting on packet buffers, avoids per-packet allocations on the hot path, and allows comprehensive unit tests to run on any OS.

## D003 — Key SOCKET-layer PID map by `(local_port, remote_ip, remote_port, proto)`

- **Date:** 2026-12-12
- **Milestone:** M0
- **Decision:** Index the short-lived PID cache populated from `WINDIVERT_LAYER_SOCKET` (`CONNECT` events) by `(local_port, remote_ip, remote_port, proto)` rather than requiring `local_addr` to match the packet's `src_ip`.
- **Rationale:** At ALE connect authorization time, unbound sockets may report `0.0.0.0` (or `::`) as `LocalAddr` before source-IP route selection, whereas `LocalPort`, `RemoteAddr`, `RemotePort`, and `Protocol` are already populated. Meanwhile, the flow table (`by_relay_peer`) keys by `(client_ip, dst_ip, client_port)` so the relay still strictly verifies that accepted sockets match the exact local interface address `C_ip`.

## D004 — Non-blocking pending-SYN queue + separate timer/fallback thread

- **Date:** 2026-12-12
- **Milestone:** M0
- **Decision:** When a TCP SYN arrives on the `NETWORK` handle before its `SOCKET` `CONNECT` event has been processed, park the packet in a bounded `PendingSynQueue` (512 max, 50 ms deadline) instead of sleeping inside the packet worker thread. A lightweight timer thread resolves timed-out entries via `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` and injects them.
- **Rationale:** Prevents a single unknown SYN from stalling the packet worker and delaying unrelated direct traffic across the machine.
