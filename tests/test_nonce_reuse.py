"""A sender never protects two packets under one (SSRC, index) with one key (round-16 review D1, finding 7).

The AES-CM keystream and the AES-GCM IV are functions of the SSRC and the packet index alone
(RFC 3711 sec. 4.1.1, RFC 7714 sec. 8.1), so two payloads protected at one index under one key
repeat the keystream (their ciphertexts XOR to the XOR of the plaintexts) and, for GCM, repeat the
IV, which exposes the authentication key. RFC 3711 sec. 9.1: keystream "generated from the same
key and index MUST only be used to encrypt once"; RFC 7714 sec. 8.4 makes the sender's process
responsible for never repeating a (ROC, SEQ, SSRC) triple under one master key. The sender
refuses; a new key starts a new index space.

The SRTCP half of the finding is the receiver's window: the index is 31 bits and wraps modulo 2^31
(RFC 3711 sec. 3.4), so the replay window must measure distance modulo 2^31, not modulo 2^48.
"""

from __future__ import annotations

import struct

import pytest

from srtpkit.context import StreamKeys, for_stream
from srtpkit.errors import NonceReuseError, ReplayError, SrtpError
from srtpkit.kdf import SessionKeys
from srtpkit.params import profile
from srtpkit.replay import ReplayWindow
from srtpkit.srtcp import protect_rtcp, unprotect_rtcp
from srtpkit.transform import protect, unprotect

SSRC = 0x5501A0B2
PROFILES = [0x0001, 0x0007, 0x0008]  # AES-CM with HMAC-SHA1-80, AES-128-GCM, AES-256-GCM


def keys(profile_id: int, fill: int = 0) -> StreamKeys:
    size = 32 if profile_id == 0x0008 else 16
    salt = 12 if profile_id in (0x0007, 0x0008) else 14
    session = SessionKeys(bytes([fill]) * size, bytes([fill]) * 20, bytes([fill + 1]) * salt)
    return StreamKeys(profile(profile_id), session, session)


def rtp(seq: int, payload: bytes = b"payload!") -> bytes:
    return struct.pack(">BBHII", 0x80, 0x00, seq, 160 * seq, SSRC) + payload


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


@pytest.mark.parametrize("profile_id", PROFILES)
def test_two_payloads_at_one_index_are_refused(profile_id):
    ctx = for_stream(SSRC, keys(profile_id))
    protect(rtp(100, b"secret one!!"), ctx)
    with pytest.raises(NonceReuseError, match="rekey"):
        protect(rtp(100, b"secret two!!"), ctx)
    assert ctx.srtp_packets == 1  # the refused packet was not counted against the key


@pytest.mark.parametrize("profile_id", PROFILES)
def test_a_lower_sequence_number_that_maps_to_a_used_index_is_refused(profile_id):
    ctx = for_stream(SSRC, keys(profile_id))
    for seq in (10, 11, 12):
        protect(rtp(seq), ctx)
    with pytest.raises(NonceReuseError):
        protect(rtp(11, b"different"), ctx)
    # an index that was never used is not reuse, even when it arrives late (pacing reorders)
    protect(rtp(9), ctx)
    with pytest.raises(NonceReuseError):
        protect(rtp(9, b"different"), ctx)


def test_an_index_behind_the_window_is_refused_because_its_history_is_unknown():
    ctx = for_stream(SSRC, keys(0x0007), window=64)
    protect(rtp(1000), ctx)
    with pytest.raises(NonceReuseError):
        protect(rtp(1000 - 64), ctx)
    protect(rtp(1000 - 63), ctx)


def test_the_sequence_number_wrap_is_a_new_index_not_a_reuse():
    ctx = for_stream(SSRC, keys(0x0007))
    protect(rtp(65535), ctx)
    protect(rtp(0), ctx)  # ROC 1
    protect(rtp(1), ctx)
    with pytest.raises(NonceReuseError):
        protect(rtp(65535, b"again"), ctx)  # index 0x0000FFFF is used, whatever the ROC moved to


def test_the_keystream_repeat_the_check_prevents():
    # The finding's proof of concept, on a context that has been told to allow nothing: the two
    # ciphertexts XOR to the XOR of the plaintexts when the keystream repeats.
    first, second = b"attack at dawn!!", b"retreat at dusk!"
    one = for_stream(SSRC, keys(0x0001))
    two = for_stream(SSRC, keys(0x0001))
    c1 = protect(rtp(5, first), one)[12:-10]
    c2 = protect(rtp(5, second), two)[12:-10]  # separate contexts: what a reused index gives
    assert xor(c1, c2) == xor(first, second)
    with pytest.raises(NonceReuseError):
        protect(rtp(5, second), one)


@pytest.mark.parametrize("profile_id", PROFILES)
def test_a_new_key_starts_a_new_index_space(profile_id):
    ctx = for_stream(SSRC, keys(profile_id))
    protect(rtp(100), ctx)
    ctx.rekey(keys(profile_id, fill=1))
    out = protect(rtp(100), ctx)  # index 100 under the new key: not a reuse
    receiver = for_stream(SSRC, keys(profile_id, fill=1))
    assert unprotect(out, receiver) == rtp(100)


def test_rekeying_with_the_same_keys_does_not_start_a_new_key():
    ctx = for_stream(SSRC, keys(0x0007))
    protect(rtp(100), ctx)
    ctx.rekey(keys(0x0007))
    with pytest.raises(NonceReuseError):
        protect(rtp(100, b"again"), ctx)


def test_normal_streams_are_unaffected():
    ctx = for_stream(SSRC, keys(0x0007))
    receiver = for_stream(SSRC, keys(0x0007))
    for seq in range(65530, 65540):
        packet = rtp(seq % 65536, bytes([seq % 251]) * 20)
        assert unprotect(protect(packet, ctx), receiver) == packet
    assert ctx.srtp_packets == 10


@pytest.mark.parametrize("profile_id", PROFILES)
def test_srtcp_sender_refuses_a_repeated_index(profile_id):
    ctx = for_stream(SSRC, keys(profile_id))
    nack = bytes.fromhex("81cd0003") + struct.pack(">I", SSRC) + bytes.fromhex("cafebabe03e80005")
    protect_rtcp(nack, ctx)
    ctx.srtcp_index = (
        0  # a caller that rewinds the counter, or a counter that wrapped under one key
    )
    with pytest.raises(NonceReuseError):
        protect_rtcp(nack, ctx)


def test_replay_window_measures_modulo_its_index_width():
    window = ReplayWindow(64, bits=31)
    window.accept(2**31 - 2)
    window.accept(2**31 - 1)
    assert window.check(0)  # the wrapped index is ahead, not 2^31 behind
    window.accept(0)
    assert window.check(1)
    assert not window.check(2**31 - 1)  # received
    with pytest.raises(ValueError, match="31-bit"):
        window.check(2**31)  # a 32-bit value is not a 31-bit index


@pytest.mark.parametrize("profile_id", PROFILES)
def test_srtcp_receiver_follows_the_index_across_the_2_pow_31_wrap(profile_id):
    sender = for_stream(SSRC, keys(profile_id))
    receiver = for_stream(SSRC, keys(profile_id))
    sender.srtcp_index = 2**31 - 2
    bye = bytes.fromhex("81cb0001") + struct.pack(">I", SSRC)
    sealed = [protect_rtcp(bye, sender) for _ in range(4)]  # 2^31-2, 2^31-1, 0, 1
    for packet in sealed:
        assert unprotect_rtcp(packet, receiver) == bye
    with pytest.raises(ReplayError):
        unprotect_rtcp(sealed[0], receiver)
    with pytest.raises(SrtpError):
        unprotect_rtcp(sealed[2], receiver)  # an index already received after the wrap
