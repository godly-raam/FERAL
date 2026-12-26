---
name: verify-proof-integrity
description: Verify FERAL's proof boundary against decoy false positives, parameterized-route skipping, BOLA own-object controls, fail-closed retest setup parsing, bounded CDP event buffers, verbatim audit snippets, text-only verdict caps, and Ed25519 receipt canonicalization.
---

# verify-proof-integrity

Use this pass after changes to the verifiers, retest flow, source audit, or receipt signing.

## 1. Read the relevant code

- `crates/verify/src/decoy.rs`
- `crates/verify/src/matrix.rs`
- `crates/verify/src/idor.rs`
- `crates/cli/src/retest.rs`
- `crates/verify/src/browser.rs`
- `crates/verify/src/audit.rs`
- `crates/core/src/receipt.rs`

## 2. Check each invariant

1. **Decoys ignore benign JSON scalars.** Run `benign_json_numbers_and_booleans_do_not_trigger_decoy_detection`. Benign `{"id": 42, "ok": true}` must make `looks_like_static_credentials` false, `static_credential_warning` return `None`, and `canary_warning` return `None` without sending the canary request. Credential-like strings (`password: "hunter2"`, `token: "sk-fake-static-token"`, and markers such as `AKIA`, `sk-`, `ghp_`, `eyJ`, `bearer `) must still trigger. `canary_warning` sends one anonymous GET to `/__feral_canary_<marker>_<nonce>` and warns only when it returns HTTP 200 with the same normalized `body_shape`.
2. **Matrix skips parameterized routes and does not confirm BOLA alone.** In `MatrixSweep::sweep`, skip routes where `route.contains('{')` before building a URL or probing; confirm `parameterized_route_is_skipped_before_probing`. In `evaluate`, cross-user BOLA findings must stay `AttemptResult::Likely` with evidence containing `own-object control absent`; confirm `user_b_cross_user_read_is_only_likely_bola_without_control` and `shared_authenticated_feed_is_not_confirmed_bola`. `Confirmed` BOLA belongs to `IdorVerifier` in `crates/verify/src/idor.rs`, which must run an own-object control and include `own-object control` in proof evidence; `crates/verify/tests/suites/juice_shop_idor.rs` asserts that evidence. Public catalogs must remain rejected as `public_unauthenticated_surface`.
3. **Retest parses stored setup fail-closed.** `retest_proof` parses `item.finding.setup` as `feral_core::chain::ChainSetup`. Malformed JSON must record `RetestOutcome::Error` with `stored chain setup could not be parsed` and error text starting `invalid stored setup JSON`, never `Remediated`. Candidates with `setup` route to `ChainVerifier`. Confirm `malformed_stored_setup_is_an_error_not_remediated` and `setup_candidates_route_to_the_chain_verifier`.
4. **CDP event buffer is bounded.** `MAX_CDP_EVENTS` is 256. `CdpClient::push_event` pops the oldest event and increments `dropped_events` at cap; `take_dropped_warning` emits `cdp_events_dropped: dropped <n> oldest CDP events after exceeding cap of 256`. The handshake response cap is 16 KiB and fragmented websocket messages are capped by `MAX_WS_FRAME`. Confirm the flood test in `crates/verify/tests/suites/browser_cdp.rs` (`flood_events: 300`) records the warning.
5. **Audit requires verbatim snippets and caps text-only findings.** `validate_candidate` must reject files outside the snapshot or segment, line ranges outside the snapshot or segment, and any snippet that is not byte-for-byte `lines[start_line - 1..end_line].join("\n")`. In `council`, only `options.reproducer.reproduce` may return `Verdict::Confirmed`; a text-only judge `confirmed` result must become `Verdict::Likely` with `text-only council survivor capped at likely; deterministic reproduction is required`, and a skeptic refutation also downgrades to `Likely`. Confirm `audit_rejects_altered_snippet_and_line_range` and `audit_council_caps_text_only_survivor_and_downgrades_on_skeptic_refutation`.
6. **Receipts canonicalize and verify strictly.** `canonical_json` sorts object keys with `BTreeMap`, emits compact JSON, and serializes numbers through `serde_json`. `signing_payload` strips `signature`, defaults `feral` metadata, and projects `feral`, `target_origin`, `engagement_scope_sha256`, `request_response_hashes`, `proof_verdict`, `benign_regression`, `timestamp`, `key_fingerprint`, and `bundle`. `sign_bundle_with_key` signs canonical bytes with Ed25519 and writes `alg: "ed25519"`, `pubkey_sha256`, `canonical_sha256`, and `sig_b64`. `verify_bundle_with_key` checks algorithm, key fingerprint, canonical digest, 64-byte signature length, and `verify_strict`. Raw signing (`attest sign --raw`) is used for release `SHA256SUMS.sig`.

## 3. Run focused tests

```bash
cargo test -p feral-verify --locked --test integration operational_policy::
cargo test -p feral-verify --locked matrix::tests
cargo test -p feral-verify --locked --features browser --test integration browser_cdp::
cargo test -p feral-cli --locked retest::tests
cargo test -p feral-cli --locked --test integration audit::
cargo test -p feral-cli --locked --test integration attest::
```

Do not relax caps, skip controls, or change signing projections without a corresponding failure test. Do not add comments to `.rs` files. Report each invariant checked and any failing test.
