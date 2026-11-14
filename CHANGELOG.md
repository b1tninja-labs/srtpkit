# Changelog

The format follows Keep a Changelog, and this project adheres to Semantic Versioning.

## Unreleased

- Breaking (round-18 review E finding 6): a `StreamContext` keeps the sender's rollover state in
  `send_index` and the receiver's in `index`; `protect` used to move `index`, so code that set or
  read `ctx.index` on a sending context uses `ctx.send_index` now. Protecting the very same packet
  twice (a plain retransmission) is no longer a `NonceReuseError`; a different payload, header or
  option at an index still is, and so is any packet behind the window.
- Security (review D1 finding 7): `protect` and `protect_rtcp` refuse an index already protected
  under the same keys (`NonceReuseError`; start a new key with `StreamContext.rekey`), and the
  SRTCP replay window now measures modulo 2^31, so a receiver keeps accepting packets after the
  sender's index wraps (it refused every one before). `ReplayWindow` takes a `bits` argument.

- The MKI on the wire: `context.for_mki_stream` makes a context with a master key table, and
  `protect`, `unprotect`, `protect_rtcp` and `unprotect_rtcp` then write and read the MKI field and
  select the keys per packet (RFC 3711 sec. 3.1, sec. 3.4, RFC 7714 sec. 8.2, sec. 9.2).

- Profile table and negotiation policy, packet index and ROC estimate, replay window, the SRTP key
  derivation (AES-CM PRF, 128 and 256 bit) with SRTCP labels, AES-CM keystream and crypt, and AES-GCM IV
  formation, checked against RFC 3711 App. B.2 and B.3, RFC 6188 sec. 7 and RFC 7714 sec. 16 and 17.
- Runtime dependency `cryptography>=42`. The unused `asn1core` edge is dropped from `docs/plan.md`.
- Still stubs: `context.for_stream`, `transform.protect` and `unprotect`, `srtcp.protect_rtcp`, `mki.select_key`
  and `dtls.export_keys` (cut). See [ROADMAP.md](ROADMAP.md).

## 0.0.0 - 2026-11-05

### Added

- Package skeleton, obligation matrix and CI gates for srtpkit.
- `srtpkit.apps` namespace reserved for composition that is not protocol behaviour.
