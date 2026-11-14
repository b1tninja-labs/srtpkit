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


@pytest.mark.parametrize("profile_id", PROFILES)
def test_an_identical_retransmission_is_not_nonce_reuse(profile_id):
    # round-18 review E finding 6: protecting the very same packet again repeats the keystream (or
    # the GCM IV) over the very same plaintext, so the output is bit for bit the first one and an
    # observer learns nothing; only a different payload at the index leaks. The sender tells them
    # apart by a digest of everything the output depends on, kept for the indices in the window.
    ctx = for_stream(SSRC, keys(profile_id))
    packet = rtp(100, b"secret one!!")
    first = protect(packet, ctx)
    assert protect(packet, ctx) == first  # a plain retransmission
    assert protect(packet, ctx) == first
    assert ctx.srtp_packets == 3  # every packet put on the wire counts against the key's life
    receiver = for_stream(SSRC, keys(profile_id))
    assert unprotect(first, receiver) == packet
    # a different payload, or a different header on the same payload, at that index is reuse
    with pytest.raises(NonceReuseError, match="rekey"):
        protect(rtp(100, b"secret two!!"), ctx)
    with pytest.raises(NonceReuseError):
        protect(struct.pack(">BBHII", 0x80, 0x80, 100, 160 * 100, SSRC) + b"secret one!!", ctx)
    with pytest.raises(NonceReuseError):
        protect(struct.pack(">BBHII", 0x80, 0x00, 100, 999, SSRC) + b"secret one!!", ctx)
    assert protect(packet, ctx) == first  # the refusals did not disturb the record


def test_a_retransmission_that_reorders_is_still_recognised_inside_the_window():
    ctx = for_stream(SSRC, keys(0x0007))
    sent = {seq: protect(rtp(seq, bytes([seq]) * 8), ctx) for seq in (10, 11, 12, 9)}
    assert protect(rtp(11, bytes([11]) * 8), ctx) == sent[11]
    assert protect(rtp(9, bytes([9]) * 8), ctx) == sent[9]
    with pytest.raises(NonceReuseError):
        protect(rtp(9, b"different"), ctx)


def test_an_identical_packet_behind_the_window_is_still_refused():
    # its history is gone, so the sender cannot tell a retransmission from a second payload
    ctx = for_stream(SSRC, keys(0x0007), window=64)
    packet = rtp(1000 - 70)
    protect(packet, ctx)
    for seq in range(1000 - 69, 1001):
        protect(rtp(seq), ctx)
    with pytest.raises(NonceReuseError):
        protect(packet, ctx)


def test_the_record_of_protected_packets_is_bounded():
    ctx = for_stream(SSRC, keys(0x0007), window=64)
    for seq in range(5000):
        protect(rtp(seq % 65536), ctx)
    assert len(ctx.sent_digests) <= 2 * ctx.sent.size
    ctx.rekey(keys(0x0007, fill=1))
    assert ctx.sent_digests == {}


def test_cryptex_and_extension_choices_are_part_of_what_must_be_identical():
    ctx = for_stream(SSRC, keys(0x0001))
    header = struct.pack(">BBHII", 0x90, 0x00, 7, 1120, SSRC)
    extension = struct.pack(">HH", 0xBEDE, 1) + bytes.fromhex("10aabbcc")
    packet = header + extension + b"payload!"
    protect(packet, ctx)
    assert protect(packet, ctx) == protect(packet, ctx)  # identical in, identical out
    with pytest.raises(NonceReuseError):
        protect(packet, ctx, cryptex=True)  # the same bytes in, a different packet out


def test_one_context_for_both_directions():
    # round-18 review E finding 6: `protect` and `unprotect` shared one (ROC, s_l), so a context
    # told its peer's ROC (as for_stream's docstring says a joining receiver is) sent under that
    # ROC too, and a packet it sent moved the ROC estimate for what it received
    both = for_stream(SSRC, keys(0x0007))
    both.index.roc = 7  # the receive direction: the peer is already at ROC 7
    peer_out = for_stream(SSRC, keys(0x0007))
    peer_out.send_index.roc = 7
    from_peer = protect(rtp(100, b"from the peer"), peer_out)
    assert unprotect(from_peer, both) == rtp(100, b"from the peer")
    # the send direction starts at ROC 0 whatever the receive direction was told
    to_peer = protect(rtp(100, b"to the peer!!"), both)
    peer_in = for_stream(SSRC, keys(0x0007))
    assert unprotect(to_peer, peer_in) == rtp(100, b"to the peer!!")
    assert (both.send_index.roc, both.index.roc) == (0, 7)
    # and what it sent does not move the estimate for what arrives: after sending seq 65535 the
    # shared state called a genuine peer packet at seq 10, ROC 7, a packet from ROC 8
    protect(rtp(65535), both)
    late = protect(rtp(10, b"peer again"), peer_out)
    assert unprotect(late, both) == rtp(10, b"peer again")


def test_a_context_used_both_ways_does_not_raise_nonce_reuse_falsely():
    both = for_stream(SSRC, keys(0x0007))
    peer = for_stream(SSRC, keys(0x0007))
    far_end = for_stream(SSRC, keys(0x0007))
    for seq in range(65530, 65540):
        sent = rtp(seq % 65536, b"out" + bytes([seq % 251]))
        assert unprotect(protect(sent, both), far_end) == sent
        heard = rtp((seq + 20000) % 65536, b"in" + bytes([seq % 251]))
        arrived = protect(heard, peer)
        assert unprotect(arrived, both) == heard
    assert both.send_index.roc == 1
    assert both.srtp_packets == 10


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
