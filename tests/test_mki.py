"""Master key selection by MKI (RFC 3711 sec. 3.2.1, sec. 3.3 step 3, sec. 8.1)."""

from __future__ import annotations

import pytest

from srtpkit.context import derive_stream_keys, for_mki_stream, for_stream
from srtpkit.errors import AuthenticationError, ReplayError, SrtpError
from srtpkit.mki import MasterKey, MasterKeys, UnknownMkiError, select_key
from srtpkit.params import profile
from srtpkit.srtcp import protect_rtcp, unprotect_rtcp
from srtpkit.transform import protect, unprotect

H = bytes.fromhex

# RFC 3711 Appendix B.3: the master key and salt, with the session keys it derives.
MK = H("E1F97A0D3E018BE0D64FA32C06DE4139")
MS = H("0EC675AD498AFEEBB6960B3AABE6")
B3_ENCRYPTION_KEY = H("C61E7A93744F39EE10734AFE3FF7A087")
B3_SALT = H("30CBBC08863D8C85D49DB34A9AE1")

OTHER_MK = bytes(range(16))
OTHER_MS = bytes(range(14))


def table() -> MasterKeys:
    return MasterKeys(
        profile(0x0001),
        [MasterKey(b"\x00\x01", MK, MS), MasterKey(b"\x00\x02", OTHER_MK, OTHER_MS)],
    )


def test_select_key():
    keys = table()
    first = select_key(b"\x00\x01", keys)
    # the key the MKI names is the Appendix B.3 master key, so its derived keys are the B.3 vectors
    assert first.srtp.encryption_key == B3_ENCRYPTION_KEY
    assert first.srtp.salt == B3_SALT
    assert first == derive_stream_keys(profile(0x0001), MK, MS)
    # the other identifier selects the other master key, and nothing leaks between them
    second = select_key(b"\x00\x02", keys)
    assert second == derive_stream_keys(profile(0x0001), OTHER_MK, OTHER_MS)
    assert second.srtp.encryption_key != first.srtp.encryption_key
    assert second.srtcp.encryption_key != second.srtp.encryption_key


def test_select_key_refuses_an_unknown_or_misfitting_identifier():
    keys = table()
    with pytest.raises(UnknownMkiError):
        select_key(b"\x00\x03", keys)
    # a wrong length is refused before any lookup: the length is fixed for the context
    for wrong in (b"", b"\x01", b"\x00\x00\x01"):
        with pytest.raises(UnknownMkiError, match="octets"):
            select_key(wrong, keys)
    assert issubclass(UnknownMkiError, SrtpError)


def test_select_key_header_extension_keys_follow_the_selected_master():
    keys = table()
    chosen = select_key(b"\x00\x02", keys, header_extension=True)
    assert chosen.header is not None
    assert chosen == derive_stream_keys(profile(0x0001), OTHER_MK, OTHER_MS, header_extension=True)


def test_mki_length_is_fixed_and_identifiers_are_unique():
    keys = table()
    assert keys.mki_length == 2
    with pytest.raises(ValueError, match="fixed at 2"):
        keys.add(MasterKey(b"\x01", MK, MS))
    with pytest.raises(ValueError, match="already"):
        keys.add(MasterKey(b"\x00\x01", OTHER_MK, OTHER_MS))
    with pytest.raises(ValueError, match="at least one octet"):
        keys.add(MasterKey(b"", MK, MS))
    with pytest.raises(ValueError, match="does not match the profile"):
        keys.add(MasterKey(b"\x00\x09", MK[:8], MS))
    # a rejected add changes nothing
    assert len(keys) == 2
    assert MasterKeys(profile(0x0001), mki_length=4).mki_length == 4
    with pytest.raises(ValueError, match="at least one octet"):
        MasterKeys(profile(0x0001), mki_length=0)


def test_retiring_a_master_key_removes_it():
    keys = table()
    keys.remove(b"\x00\x01")
    assert b"\x00\x01" not in keys
    with pytest.raises(UnknownMkiError):
        select_key(b"\x00\x01", keys)
    with pytest.raises(UnknownMkiError):
        keys.remove(b"\x00\x01")
    # the length stays fixed for the lifetime of the context even when the table empties
    keys.remove(b"\x00\x02")
    assert keys.mki_length == 2
    with pytest.raises(ValueError, match="fixed at 2"):
        keys.add(MasterKey(b"\x01", MK, MS))


SSRC = 0xDEADBEEF
# (profile id, master key bytes, master salt bytes, separate tag octets after the MKI)
WIRE_PROFILES = [(0x0001, 16, 14, 10), (0x0002, 16, 14, 4), (0x0007, 16, 12, 0)]


def wire_table(profile_id: int, key_bytes: int, salt_bytes: int, mki_length: int = 2):
    entries = [
        MasterKey(
            bytes([0, n]).rjust(mki_length, b"\x00"), bytes([n] * key_bytes), bytes(salt_bytes)
        )
        for n in (1, 2)
    ]
    return MasterKeys(profile(profile_id), entries)


def rtp(seq: int, payload: bytes = b"hello srtp") -> bytes:
    return H("8060") + seq.to_bytes(2, "big") + H("00000001") + SSRC.to_bytes(4, "big") + payload


@pytest.mark.parametrize(("profile_id", "key_bytes", "salt_bytes", "tag"), WIRE_PROFILES)
def test_mki_on_the_wire(profile_id, key_bytes, salt_bytes, tag):
    table = wire_table(profile_id, key_bytes, salt_bytes)
    first, second = b"\x00\x01", b"\x00\x02"
    sender = for_mki_stream(SSRC, table, first)
    receiver = for_mki_stream(SSRC, table, first)
    # the oracle for the bytes around the MKI is the same keys without an MKI, which the RFC 7714
    # and RFC 3711 vectors in test_transform.py pin: the MKI is outside the authenticated portion,
    # so the packet is the plain one with the MKI inserted before the separate tag
    plain = for_stream(SSRC, select_key(first, table))
    packet = rtp(7)
    sealed = protect(packet, sender)
    unmarked = protect(packet, plain)
    cut = len(unmarked) - tag
    assert sealed == unmarked[:cut] + first + unmarked[cut:]
    assert len(sealed) == len(unmarked) + 2
    assert unprotect(sealed, receiver) == packet
    # SRTCP: the MKI follows the E flag and index and precedes the 80-bit tag (AES-GCM has none)
    rtcp = H("81c90001") + SSRC.to_bytes(4, "big") + H("00000000")
    sealed_rtcp = protect_rtcp(rtcp, sender)
    unmarked_rtcp = protect_rtcp(rtcp, plain)
    rtcp_tag = 0 if profile_id == 0x0007 else 10
    cut = len(unmarked_rtcp) - rtcp_tag
    assert sealed_rtcp == unmarked_rtcp[:cut] + first + unmarked_rtcp[cut:]
    assert unprotect_rtcp(sealed_rtcp, receiver) == rtcp
    # re-keying by MKI: the sender moves to the second master key and keeps the ROC and the index;
    # the receiver finds the key per packet, the old one still working for late packets
    sender.use_mki(second)
    assert sender.mki == second
    late = protect(rtp(8), for_stream(SSRC, select_key(first, table)))
    late = late[: len(late) - tag] + first + late[len(late) - tag :]
    newer = protect(rtp(9), sender)
    assert newer[len(newer) - tag - 2 : len(newer) - tag] == second
    assert unprotect(newer, receiver) == rtp(9)
    assert unprotect(late, receiver) == rtp(8)
    assert sender.srtp_packets == 1  # the lifetime counter restarted with the new master key
    newer_rtcp = protect_rtcp(rtcp, sender)
    assert unprotect_rtcp(newer_rtcp, receiver) == rtcp
    assert sender.srtcp_index == 2  # the index carried over the re-key (sec. 3.4)


@pytest.mark.parametrize(("profile_id", "key_bytes", "salt_bytes", "tag"), WIRE_PROFILES)
def test_mki_refusals_leave_the_receiver_unchanged(profile_id, key_bytes, salt_bytes, tag):
    table = wire_table(profile_id, key_bytes, salt_bytes)
    sender = for_mki_stream(SSRC, table, b"\x00\x01")
    receiver = for_mki_stream(SSRC, table, b"\x00\x01")
    sealed = protect(rtp(1), sender)

    def swap(packet: bytes, mki: bytes, tag: int) -> bytes:
        cut = len(packet) - tag - 2
        return packet[:cut] + mki + packet[cut + 2 :]

    # an identifier with no master key
    with pytest.raises(UnknownMkiError):
        unprotect(swap(sealed, b"\x00\x09", tag), receiver)
    # an identifier that names the other master key selects that key, and the tag then fails
    with pytest.raises(AuthenticationError):
        unprotect(swap(sealed, b"\x00\x02", tag), receiver)
    # a packet too short to hold an MKI and a tag
    with pytest.raises(SrtpError, match="shorter"):
        unprotect(sealed[: 12 + tag + 1], receiver)
    assert receiver.index.s_l is None  # nothing above moved the index or the replay list
    assert unprotect(sealed, receiver) == rtp(1)
    with pytest.raises(ReplayError):
        unprotect(sealed, receiver)
    # the same for SRTCP
    rtcp = H("81c90001") + SSRC.to_bytes(4, "big") + H("00000000")
    sealed_rtcp = protect_rtcp(rtcp, sender)
    rtcp_tag = 0 if profile_id == 0x0007 else 10
    with pytest.raises(UnknownMkiError):
        unprotect_rtcp(swap(sealed_rtcp, b"\x00\x09", rtcp_tag), receiver)
    with pytest.raises(AuthenticationError):
        unprotect_rtcp(swap(sealed_rtcp, b"\x00\x02", rtcp_tag), receiver)
    with pytest.raises(SrtpError, match="shorter"):
        unprotect_rtcp(sealed_rtcp[: 8 + 4 + rtcp_tag + 1], receiver)
    assert unprotect_rtcp(sealed_rtcp, receiver) == rtcp
    with pytest.raises(ReplayError):
        unprotect_rtcp(sealed_rtcp, receiver)


def test_a_retired_master_key_stops_working_at_once_and_a_context_without_a_table_is_unchanged():
    table = wire_table(0x0001, 16, 14)
    sender = for_mki_stream(SSRC, table, b"\x00\x01")
    receiver = for_mki_stream(SSRC, table, b"\x00\x02")
    first = protect(rtp(1), sender)
    assert unprotect(first, receiver) == rtp(1)  # derives and caches the first master key
    table.remove(b"\x00\x01")
    with pytest.raises(UnknownMkiError):
        unprotect(protect(rtp(2), sender), receiver)
    with pytest.raises(ValueError, match="no MKI table"):
        for_stream(SSRC, select_key(b"\x00\x02", table)).use_mki(b"\x00\x02")
    plain = for_stream(SSRC, select_key(b"\x00\x02", table))
    assert unprotect(protect(rtp(3), plain), for_stream(SSRC, select_key(b"\x00\x02", table))) == (
        rtp(3)
    )
