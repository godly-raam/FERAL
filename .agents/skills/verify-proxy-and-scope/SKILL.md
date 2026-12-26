---
name: verify-proxy-and-scope
description: Verify FERAL's scope-enforcing proxy and system-clearance target extraction against header stripping, duplicate Host rejection, DNS/IP pinning, loopback and metadata blocking, chunked trailer caps, upstream timeouts, CONNECT tunnel permit release, and schemeless host/path scope checks.
---

# verify-proxy-and-scope

Use this pass after changes to `crates/cli/src/proxy.rs`, `crates/core/src/clearance.rs`, or `crates/core/src/scope.rs`.

## 1. Read the relevant code

- `crates/cli/src/proxy.rs`: `ProxyState::new`, `handle_connection`, `handle_http`, `handle_connect`, `parse_head`, `build_upstream_request`, `is_authorized`, `ip_policy_v4`/`ip_policy_v6`, `resolve_pinned`, `connect_pinned`, `read_head`, `read_chunked_body`, `read_body`.
- `crates/core/src/clearance.rs`: `extract_targets`, `is_host_candidate`, `DeviceExecutor::validate_args`.
- `crates/core/src/scope.rs`: `guard_in`.
- Tests: `crates/cli/tests/suites/proxy.rs` and `#[cfg(test)] mod tests` in `clearance.rs`.

## 2. Check each invariant

1. **Auth headers stripped before upstream.** `build_upstream_request` must skip `proxy-authorization`, `x-feral-token`, `proxy-connection`, `connection`, `keep-alive`, `upgrade`, and `expect`. `is_authorized` accepts only `X-Feral-Token` or `Proxy-Authorization` (Bearer or Basic). Confirm tests `proxy_auth_headers_are_stripped_before_upstream` and `proxy_token_env_auth_and_logs_are_redacted`.
2. **Duplicate Host rejected.** `parse_head` counts `Host` headers case-insensitively and rejects more than one with `multiple Host headers are not accepted`. It also rejects folded headers and more than `MAX_HEADERS` (128). Confirm `duplicate_host_headers_are_rejected` returns HTTP 400 before any upstream hit.
3. **DNS/IP pinning and policy.** `resolve_pinned` resolves once under `DNS_TIMEOUT` (5 s), rejects any address failing `ip_policy`, and `connect_pinned` connects only to those resolved `SocketAddr`s under `CONNECT_TIMEOUT` (10 s). Confirm `METADATA_V4` (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`), `METADATA_V6` (`fd00:ec2::254`), link-local, CGNAT (`100.64.0.0/10`), unspecified, multicast, and broadcast are blocked even when a scope rule matches. Loopback and private addresses require `[proxy] allow_loopback_lab = true`. Confirm `metadata_ip_is_blocked_even_when_a_scope_rule_matches_it`, `loopback_is_blocked_by_default_and_allowed_for_lab_targets`, and `out_of_scope_host_is_rejected_before_dialing`.
4. **Chunked trailer and body caps.** `read_chunked_body` limits trailer bytes to `MAX_HEADER_BYTES` (64 KiB) and trailer lines to `MAX_TRAILER_LINES` (128), returning HTTP 431 `chunked trailers are too large`. Bodies are capped at `MAX_BODY_BYTES` (8 MiB) with HTTP 413. Conflicting `Transfer-Encoding`/`Content-Length` or differing duplicate `Content-Length` returns 400. Confirm `chunked_trailers_are_bounded`.
5. **Upstream timeouts.** `handle_http` wraps upstream `read_head` in `UPSTREAM_TIMEOUT` (5 s), returns HTTP 504 on head timeout, and wraps `tokio::io::copy` in the same timeout, logging `upstream_body_timeout` when it expires. The client head uses `HEAD_TIMEOUT` (15 s). Confirm `stalled_upstream_responses_time_out_without_wedging_permits`.
6. **CONNECT tunnel permits.** `MAX_TUNNELS` is 64, guarded by `tunnel_slots: Arc<Semaphore>`. `handle_connect` acquires `_tunnel_slot` with `try_acquire_owned`, holds it for the tunnel lifetime, and drops it on every return path, including connect, write, and copy failures. Request concurrency permits (`limiter.acquire_permit`) are held only in `handle_http`, so idle CONNECT tunnels do not consume HTTP concurrency. Confirm `connect_tunnel_reaches_allowed_lab_and_blocks_metadata` and `idle_connect_tunnels_do_not_consume_request_concurrency`.
7. **Schemeless `host/path` scope checks.** `extract_targets` must collect `host/path` tokens such as `169.254.169.254/latest/meta-data` as target `169.254.169.254`, while skipping relative paths starting `/`, `.`, or `~`. `DeviceExecutor::validate_args` must pass each extracted target to `scope::guard_in`. Confirm `extract_targets_catches_schemeless_host_paths_without_relative_false_positives` and `allowlist_rejects_unlisted_binary_and_out_of_scope_host`.

## 3. Run focused tests

```bash
cargo test -p feral-cli --locked --test integration proxy::
cargo test -p feral-core --locked clearance::
```

Do not weaken caps, bypass address checks, or add comments to `.rs` files. Report each invariant checked and any failing test.
