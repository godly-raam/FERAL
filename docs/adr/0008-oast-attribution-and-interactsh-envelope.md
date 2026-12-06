# 0008 — Out-of-band proof requires the sent nonce and a silent control

## Context

Blind SSRF, command injection and similar flaws can only be proven by the
target calling back. An endpoint that merely accepts a URL proves nothing, and
a correlator can observe traffic unrelated to this run.

## Decision

Each run mints a per-run nonce embedded in the callback URL, plus a control
token that is never sent. Confirmation requires the exact nonce to arrive and
requires the control token never to be requested. Two providers implement the
`OastProvider` seam: a loopback listener (offline/Docker) and interactsh.

The interactsh provider speaks the real upstream protocol: registration
publishes an ephemeral RSA-2048 PKCS#8 public key, a 20-character lowercase
alphanumeric correlation id and a UUID secret; probes are
`https://<nonce>.<correlation>.<server>`. Polled interactions carry a base64
`aes_key` wrapped with RSA-OAEP-SHA256 and `data` items that are
`16-byte IV || AES-256-CFB ciphertext`; plaintext items are still accepted for
lightweight mocks. One `CallbackVerifier` registers once and shares that
correlation session across every candidate in the run, minting a distinct nonce
label per candidate underneath the registered correlation id, so attribution
stays per candidate without extra `/register` calls. The provider deregisters
once (`/deregister`) when the verifier is dropped, so self-hosted servers do not
accumulate sessions.

## Consequences

- Multipart-only sinks are retried as a form body, with field names taken from
  the candidate rather than a hard-coded schema.
- A target that sanitises the payload is discarded, never confirmed.
- A run holds one interactsh correlation session; candidates differ only by
  nonce, so a large verification queue costs one RSA keypair and one
  registration round-trip.
