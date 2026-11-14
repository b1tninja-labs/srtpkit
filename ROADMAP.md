# Specification completeness -- and the roadmap it implies

This is the project's north star: every protocol obligation srtpkit could plausibly take on,
with an honest status against the code at `HEAD`. It is blunt about gaps on purpose. A
roadmap that overstates its coverage is not a plan, it is marketing.

**The honesty rule:** a row may read `[ok]` only when a named test would fail if the
behaviour regressed. Reading the code and agreeing with it is not enough. That is how
"decoded but never sent" quietly becomes "implemented".

Legend: `[ok]` implemented and pinned by a named test -- `[part]` partial, with what is
missing stated -- `[ ]` not implemented -- `[no]` deliberate non-goal.

A Where cell marked `(to be written)` names the test that will pin the row once it exists; no
such test has been written yet, and the row cannot leave `[ ]` until it has. The Milestone
column places the row on the ladder in section 2, and `-` means it is not placed yet.

Update the affected row in the same commit that changes the behaviour. A row and its test
drift apart within one release, and the document becomes useless exactly when it is needed.

## 1. Obligations

| Obligation | Spec | Status | Where | Milestone |
|---|---|---|---|---|
| `params.select_profile()` | RFC 3711, RFC 5764 sec. 4.1.2, RFC 7714 sec. 14.2 | `[ok]` | `tests/test_params.py::test_profile_table`, `tests/test_params.py::test_null_profiles_never_default`, `tests/test_params.py::test_policy_prefers_gcm_by_local_order` | M1 |
| `kdf.derive()` | RFC 3711 sec. 4.3.1, Appendix B.3, RFC 6188 sec. 7.2 | `[ok]` | `tests/test_kdf.py::test_appendix_b3_vectors`, `tests/test_kdf.py::test_aes_256_cm_prf_vectors_rfc6188` | M1 |
| `kdf.derive_session_keys()` | RFC 3711 sec. 4.3.1, sec. 4.3.2, RFC 7714 sec. 11 (erratum 4938) | `[part]` | `tests/test_kdf.py::test_gcm_salt_widened_by_2_16`, `tests/test_kdf.py::test_label_for_srtcp` | M1 |
| `kdf.widen_aead_salt()` | RFC 7714 sec. 11, erratum 4938 | `[part]` | `tests/test_kdf.py::test_gcm_salt_widened_by_2_16` | M1 |
| `aescm.crypt()` | RFC 3711 sec. 4.1.1, RFC 6188 sec. 2 | `[ok]` | `tests/test_kdf.py::test_aes_cm_keystream_vectors_rfc3711_b2`, `tests/test_kdf.py::test_aes_256_cm_keystream_vectors_rfc6188` | M1 |
| `aescm.keystream()` | RFC 3711 sec. 4.1.1, Appendix B.2, RFC 6188 sec. 7.1, sec. 7.3 | `[ok]` | `tests/test_kdf.py::test_aes_cm_keystream_vectors_rfc3711_b2`, `tests/test_kdf.py::test_aes_192_cm_keystream_vectors_rfc6188` | M1 |
| `gcm.srtp_iv()` | RFC 7714 sec. 8.1 | `[ok]` | `tests/test_gcm.py::test_srtp_iv_rfc7714_16`, `tests/test_gcm.py::test_srtp_gcm_encryption_rfc7714_16_1_1` | M2 |
| `gcm.srtcp_iv()` | RFC 7714 sec. 9.1, erratum 7858 | `[ok]` | `tests/test_gcm.py::test_srtcp_iv_rfc7714_17`, `tests/test_gcm.py::test_srtcp_gcm_encryption_of_the_corrected_packet_rfc7714_17_1` | M2 |
| `index.estimate()` | RFC 3711 sec. 3.3.1, Appendix A | `[ok]` | `tests/test_index.py::test_estimate_boundaries`, `tests/test_index.py::test_estimate_closest_within_half_window` | M3 |
| `index.update()` | RFC 3711 sec. 3.3.1 paragraph 8 | `[ok]` | `tests/test_index.py::test_update_rules_three_cases`, `tests/test_index.py::test_roc_wraps_mod_2_32` | M3 |
| `replay.check()` | RFC 3711 sec. 3.3.2 | `[ok]` | `tests/test_replay.py::test_window_refuses_duplicate`, `tests/test_replay.py::test_check_does_not_mutate`, `tests/test_replay.py::test_window_agrees_with_a_naive_set_oracle` | M3 |
| `context.for_stream()` (one SSRC, one direction: session keys, ROC and s_l, SRTP and SRTCP replay windows, SRTCP index; `derive_stream_keys` derives both key sets with key derivation rate 0) | RFC 3711 sec. 3.2 | `[ok]` | `tests/test_transform.py::test_packet_limits_and_rekey_keeps_the_rollover_counter` | M1 |
| `transform.protect()` (AES-CM with HMAC-SHA1 80 and 32, AES-GCM 128 and 256, NULL cipher with explicit keys; the RFC 7714 sec. 16.1.1 and 16.2.1 packets reproduce byte for byte, the AES-CM packet matches an oracle written from the RFC text) | RFC 7714 sec. 8, RFC 3711 sec. 3.3, sec. 4.1, sec. 4.2 | `[ok]` | `tests/test_transform.py::test_rfc7714_section16_protect`, `tests/test_transform.py::test_srtp_aes_cm_matches_the_oracle_and_roundtrips` | M2 |
| `transform.unprotect()` (estimate index, replay check, verify, decrypt, then update; a forged or failed packet changes nothing) | RFC 7714 sec. 8, RFC 3711 sec. 3.3 | `[ok]` | `tests/test_transform.py::test_rfc7714_section16_unprotect`, `tests/test_transform.py::test_gcm_tamper_and_failure_leave_the_context_unchanged`, `tests/test_transform.py::test_replay_reorder_and_forgery_for_aes_cm` | M2 |
| `srtcp.protect_rtcp()` (E flag, 31-bit index modulo 2^31, AES-CM with an 80-bit tag for every profile, AES-GCM with E=1 and E=0; the RFC 7714 sec. 17 packet as corrected by erratum 7858 reproduces) | RFC 3711 sec. 3.4, RFC 7714 sec. 9 | `[ok]` | `tests/test_transform.py::test_rfc7714_section17_protect`, `tests/test_transform.py::test_srtcp_aes_cm_matches_an_oracle_from_the_rfc_text` | M4 |
| `srtcp.unprotect_rtcp()` | RFC 3711 sec. 3.4, RFC 7714 sec. 9 | `[ok]` | `tests/test_transform.py::test_rfc7714_section17_unprotect`, `tests/test_transform.py::test_srtcp_gcm_without_encryption_and_aes_cm_both_ways` | M4 |
| `mki.select_key()` (`MasterKeys` table with one fixed MKI length, unique non-empty identifiers, profile-checked master key and salt; `select_key(identifier, keys)` derives the named master key's SRTP and SRTCP session keys, refuses an unknown or wrong-length identifier with `UnknownMkiError` before deriving) | RFC 3711 sec. 3.2.1, sec. 3.3 step 3, sec. 8.1 | `[ok]` | `tests/test_mki.py::test_select_key`, `tests/test_mki.py::test_select_key_refuses_an_unknown_or_misfitting_identifier`, `tests/test_mki.py::test_mki_length_is_fixed_and_identifiers_are_unique` | M4 |
| `mki.wire` (the MKI field in `protect` and `unprotect` and in SRTCP when the context has a table from `context.for_mki_stream`: the sender appends its active MKI after the payload and before the separate tag, after the index in SRTCP, outside the authenticated portion; the receiver reads it, selects the keys per packet with `select_key` (derivation cached per master key), verifies under them, and an unknown MKI or a too-short packet is refused with the context unchanged; `use_mki` re-keys keeping ROC and the SRTCP index; AES-GCM has no separate tag so the MKI is last. The oracle for the surrounding bytes is the same keys without an MKI, pinned by the RFC 3711 and RFC 7714 vectors) | RFC 3711 sec. 3.1, sec. 3.3, sec. 3.4, RFC 7714 sec. 8.2, sec. 9.2 | `[ok]` | `tests/test_mki.py::test_mki_on_the_wire`, `tests/test_mki.py::test_mki_refusals_leave_the_receiver_unchanged`, `tests/test_mki.py::test_a_retired_master_key_stops_working_at_once_and_a_context_without_a_table_is_unchanged` | M4 |
| `dtls.export_keys()` | RFC 5764 sec. 4.2, RFC 5705 | `[no]` | cut for now (PORTFOLIO.md section 9 item 15): the TLS exporter has no standard-library or `cryptography` path (`ssl` has no `export_keying_material` and no DTLS), so there is nothing to call; revisit only if a portfolio transport project is proposed | M5 |
| `dtls.split_keying_material()` (client key, server key, client salt, server salt; exact length checked; the NULL profiles give empty values) | RFC 5764 sec. 4.2, erratum 4788 | `[ok]` | `tests/test_transform.py::test_split_keying_material_order_and_lengths` | M5 |
| `index.packet_limits` (a sender refuses at the profile's `max_srtp_packets` and `max_srtcp_packets` with `KeyLifetimeError`; the counters are per key and restart at a re-key; a receiver does not count) | RFC 3711 sec. 3.3.1 paragraph 10, RFC 7714 sec. 14.2 | `[ok]` | `tests/test_transform.py::test_packet_limits_and_rekey_keeps_the_rollover_counter` | M3 |
| `context.rekey` (`StreamContext.rekey` replaces the keys and keeps ROC, s_l, replay lists and the SRTCP index; since review D1 finding 7 it also empties the sender's `sent` lists when the keys differ, and does nothing for the keys the context already has) | RFC 3711 sec. 3.3.1 paragraph 9, sec. 3.4 paragraph 8 | `[ok]` | `tests/test_transform.py::test_packet_limits_and_rekey_keeps_the_rollover_counter` | M4 |
| `transform.sender-nonce-reuse` (review D1 finding 7: `protect` and `protect_rtcp` refuse an index already protected under the current keys with `NonceReuseError`, for AES-CM and AES-GCM; `ctx.sent` and `ctx.srtcp_sent` are windows of the context's size, so an unused index reordered by less than the window is allowed and one behind the window is refused because its history is unknown (policy: the window is `for_stream(window=)`); a new key through `rekey` starts empty lists. The 2^48 and 2^31 packet limits already stop a full cycle of the index space under one key, which RFC 7714 sec. 8.4 asks for) | RFC 3711 sec. 9.1; RFC 7714 sec. 8.4 | `[ok]` | `tests/test_nonce_reuse.py::test_two_payloads_at_one_index_are_refused` | M3 |
| `replay.srtcp-31-bit-window` (review D1 finding 7, the suspected SRTCP wrap, confirmed: the receiver's SRTCP replay window measured distance modulo 2^48, so after the sender's index wrapped from 2^31-1 to 0 every packet looked 2^31 behind and was refused as too old; `ReplayWindow(bits=31)` now measures modulo 2^31 and `for_stream` uses it for SRTCP) | RFC 3711 sec. 3.4, sec. 3.3.2 | `[ok]` | `tests/test_nonce_reuse.py::test_srtcp_receiver_follows_the_index_across_the_2_pow_31_wrap` | M3 |
| `context.direction-split` (one `StreamContext` is still used for both directions: `protect` estimates the index from the same `(ROC, s_l)` that `unprotect` updates, so a caller that does both on one object corrupts both; the `sent` lists are separate, the index state is not) | RFC 3711 sec. 3.2, sec. 3.3.1 | `[ ]` | `tests/test_nonce_reuse.py::test_one_context_for_both_directions` (to be written) | M3 |
| `rtp.header_parse` (`rtp.parse_header`: 12-octet header, CSRC list, header extension, version 2 only; padding and payload type are not interpreted) | RFC 3550 sec. 5.1, sec. 5.3.1; RFC 3711 sec. 3.1 | `[ok]` | `tests/test_transform.py::test_header_parse_lengths`, `tests/test_transform.py::test_csrc_list_and_header_extension_are_authenticated_not_encrypted` | M2 |
| `kdf.null_cipher_master_key` (the NULL-cipher profiles 0x0005 and 0x0006 are not keyed: the texts support two readings, a zero-length master key or the RFC 3711 sec. 8.2 defaults, and the choice is open; see the question below; the code raises `NotImplementedError`) | RFC 5764 sec. 4.1.2, sec. 4.2; RFC 3711 sec. 4.3.1, sec. 4.3.3 | `[ ]` | `tests/test_kdf.py::test_null_cipher_profile_key_derivation` (to be written once the owner answers) | M5 |
| `srtp.cryptex` (`srtpkit.cryptex` layout plus `protect(..., cryptex=True)` and `unprotect(..., cryptex="off"\|"accept"\|"require")`; all twelve RFC 9335 appendix A vectors, six with AES_CM_128_HMAC_SHA1_80 and six with AEAD_AES_128_GCM, reproduce byte for byte and decrypt back; a packet with CSRCs only gets the empty 0xC0DE extension; a Cryptex packet is refused unless the caller opted in) | RFC 9335 sec. 5, sec. 6, appendix A | `[ok]` | `tests/test_cryptex.py::test_rfc9335_vectors` | M4 |
| `srtp.cryptex-sdp` (the `a=cryptex` negotiation of sec. 4 is signalling, not a transform: the caller decides when to pass `cryptex=True`) | RFC 9335 sec. 4 | `[no]` | `tests/test_cryptex.py::test_a_packet_with_nothing_to_hide_is_ordinary_srtp` | - |
| `srtp.header_extension_encryption` (`srtpkit.hdrext`: the k_he and k_hs derivation, the RFC 8285 element mask, the masked keystream, and `encrypted_extensions=` on `protect` and `unprotect` for AES-CM profiles; Appendix A.1 and A.2 reproduce, the extension is encrypted before the tag and decrypted only after it verifies) | RFC 6904 sec. 3, appendix A; RFC 8285 sec. 4 | `[part]` | `tests/test_hdrext.py::test_rfc6904_vectors` | - |
| `srtp.header_extension_encryption_gcm` (RFC 7714 sec. 8.3 says the AEAD profiles use the RFC 6904 AES-CM keystream, and the AES-CM IV formula of RFC 3711 sec. 4.1.1 is evaluable with a 96-bit salt, because that section pads each term of the XOR with leading zeros to 128 bits; what is open is which IV the AEAD profiles use for the header-extension keystream: the RFC 3711 sec. 4.1.1 formula with the 96-bit salt zero-padded (the reading the texts make evaluable), or some other construction; RFC 7714 sec. 8.3 only says the keystream is generated as RFC 6904 defines. Which one implementations use is unverified, so the code raises `NotImplementedError`; needs a vector from an implementation, not an RFC) | RFC 7714 sec. 8.3, RFC 6904 sec. 3.2 | `[ ]` | `tests/test_hdrext.py::test_refusals` (a GCM vector to be written) | - |
| `srtp.reduced_size_rtcp` (SRTCP never required an SR or RR first: the code asks only for the common header and a source SSRC, so a Generic NACK or a BYE alone protects and unprotects; there is no RFC 5506 vector, the test is a round trip over AES-GCM 128 and 256 and AES-CM) | RFC 5506 sec. 3.4.3; RFC 3711 sec. 3.4 | `[ok]` | `tests/test_srtcp.py::test_reduced_size_rtcp` | M4 |
| `srtp.f8_mode` | RFC 3711 sec. 4.1.2, Appendix B.1 | `[no]` | AES-f8 is not in any DTLS-SRTP protection profile; revisit if SDES or MIKEY signalling is added | - |
| `srtp.double_encryption` | RFC 8723 | `[no]` | a named document requires it | - |

## 2. Milestones

- M1 parameters, KDF and context against the worked examples in the specification
- M2 AES-GCM protect and unprotect, with vectors
- M3 rollover estimate and replay window
- M4 SRTCP and MKI
- M5 profile negotiation policy and the key-material split (DTLS key export itself is cut: no TLS exporter)
- M6 publication: 0.1.0 with a loopback call against a real RTP stack

Every milestone is accepted by its rows above flipping to `[ok]` with a named test, not by
the code existing. Coverage in `pyproject.toml` ratchets in the same commit.

## 3. Errata watch

- RFC 5764 carries 3 verified errata and is updated by RFC 7983 and RFC 9443, the latter covering multiplexing when QUIC joins the picture.
- RFC 7714 carries 2 verified errata. 4938 (96-bit salt widened by 2^16 before the KDF) is applied in `kdf.widen_aead_salt` and pinned by `tests/test_kdf.py::test_gcm_salt_widened_by_2_16`; 7858 (the sec. 17 example packet is misprinted) is pinned by `tests/test_gcm.py::test_srtcp_gcm_encryption_of_the_corrected_packet_rfc7714_17_1`. The corrected packet is `81c8000d 4d617273 4e545031 4e545032 52545020 0000042a 0000e930 4c756e61` followed by five `deadbeef`.
- RFC 3711 held erratum 3712: SRTCP key derivation uses a 48-bit index; implemented that way. Rejected 7606: B.3 prints 94 octets of auth key, checked in full.
- RFC 6188 is now in the spine (AES-192/256 and `AES_256_CM_PRF`, required by RFC 7714 sec. 11); so is RFC 5705, for the cut exporter.
- RFC 3711 has 6 errata on file with none verified, and is updated by RFC 5506, RFC 6904 and RFC 9335. Read all three before implementing the transform.

## 4. Deliberate non-goals

| Non-goal | Status | Revisit when |
|---|---|---|
| codecs, jitter buffers or any media handling | `[no]` | a named document requires it |
| RTP transport, which aiortp already does properly | `[no]` | a named document requires it |
| the legacy transforms nobody should negotiate, kept out of the default policy | `[no]` | a named document requires it |

## 5. Open questions

- Which profiles are negotiable by default: decided 2026-11-13 as a library convention, not by a document. 0x0001, 0x0007 and 0x0008 are negotiable; 0x0002 needs `allow_legacy`; the NULL-cipher 0x0005 and 0x0006 need `allow_null`. The owner may want 0x0001 behind `allow_legacy` too, so that AES-GCM is the only default; it is the DTLS-SRTP mandatory profile, which is why it is not.
- The interoperability oracle for the M6 loopback: the README concedes aiortp does RTP, and the only independent SRTP implementation is libsrtp (or `pylibsrtp`, listed as a live incumbent, not re-measured). Name it before M6.
- **NULL-cipher key derivation, the exact question (read 2026-11-13).** RFC 5764 sec. 4.1.2 gives SRTP_NULL_HMAC_SHA1_80 and _32 `cipher_key_length: 0` and `cipher_salt_length: 0` with a 160-bit HMAC key, so the sec. 4.2 exporter produces `2 * (0 + 0)` = 0 octets and the client and server master keys are empty. RFC 3711 sec. 4.3.1 paragraph 1 requires the SRTP key derivation "regardless of the encryption or message authentication transform", and sec. 4.3.3 defines the only PRF as AES-CM keyed with a 128, 192 or 256-bit master key. The texts support two readings. Reading A (zero-length key): RFC 5764 sec. 4.2 sizes the exporter output from the profile's key and salt lengths, which are 0 here, so the master key is empty and RFC 3711 sec. 4.3.3 (PRF keyed by a 128, 192 or 256-bit master key) cannot run; RFC 5764 does not say what replaces it. Reading B (the 3711 defaults apply): RFC 3711 sec. 8.2 lists master key length 128 and master salt length 112 as mandatory-to-support defaults for key management, sec. 5.1 makes the NULL cipher mandatory-to-implement, and RFC 5764 sec. 4.1.2 says the other parameters take defaults; under that reading the exporter would produce a 128-bit key and 112-bit salt per direction. RFC 5764 sec. 4.1.2 does not say this outright and sec. 4.2 uses `master_key_len` without defining it. Which reading libsrtp follows is unverified here (no libsrtp source was read). The row stays `[ ]`: the owner must say which reading to implement, or confirm the profiles stay out. A context for one of these profiles can still be built with explicit session keys, which `transform` and `srtcp` accept (tested in `tests/test_transform.py::test_null_cipher_authenticates_without_encrypting`).
- NULL-cipher profiles have a zero-length cipher key in RFC 5764 sec. 4.1.2, so under reading A there is no AES master key for the KDF to run with (reading B, 3711 sec. 8.2 defaults of 128 and 112 bits, is also supported by the texts; see the open question above); `kdf.derive_session_keys` raises `NotImplementedError` for them. If they are ever to be supported, the owner needs to say which reading applies.
- Spec spine: RFC 7983 and RFC 9443 (both update RFC 5764's multiplexing) are cited here and not yet in `docs/rfc-map.md`. RFC 3550 is in the spine as of 2026-11-13 (sec. 5.1 and sec. 5.3.1 read; it is Internet Standard STD 64, updated by many RFCs, 4 errata on file, none verified).
- Interoperability evidence for AES-CM and HMAC-SHA1 packets: the RFC sections read for the transform (RFC 3711 sec. 3.3, 3.4, 4.2, 4.3) print no complete SRTP packet vector, only the keystream and KDF vectors of appendix B, so the packet is checked against an oracle written from the text and by round trip. A packet vector from libsrtp or another implementation is still owed (`interop` row of the publication checklist).
- Decided in the transform: the same `StreamContext` is sender and receiver, the MKI only through `context.for_mki_stream` (built 2026-11-13, row `mki.wire`), no key derivation rate above zero, and header extension encryption (RFC 6904) and Cryptex (RFC 9335) are opt-in keywords of `protect` and `unprotect` (built 2026-11-13). RFC 6904 appendix A.2's prose names elements 1, 2 and 4 as encrypted while its printed mask and the sentence before it name 1, 3 and 4; the test follows the mask (no erratum is on file).

## 6. Publication checklist

- [ ] every `[ ]` row above either `[ok]` or moved to a named later milestone
- [ ] `docs/research.md` claims re-verified and the dated ones either promoted or deleted
- [ ] interoperability evidence recorded in `docs/` against a non-Python implementation
- [ ] `tools/check_dist.py` proves the wheel ships the fixtures the README promises
- [ ] version 0.1.0 tagged, trusted publisher configured, README badges uncommented
