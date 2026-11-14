"""Stream and session context: the keys, the rollover state and the replay lists (RFC 3711 sec. 3.2).

One :class:`StreamContext` is one SSRC in one direction. It holds the SRTP and SRTCP session keys
(:class:`StreamKeys`), the receiver's ROC and s_l (:mod:`srtpkit.index`), the SRTP replay window,
and for SRTCP the next index to send and its own replay window (sec. 3.4: a separate Replay List).

Policy decisions, each pinned by a test:

* ``derive_stream_keys`` runs the key derivation once, with a key derivation rate of zero, which is
  the only rate RFC 5764 sec. 4.1.2 allows for DTLS-SRTP. A re-derivation rate is not supported.
* The MKI (``for_mki_stream``): the indicator and the fixed length are set once, from the table;
  the sender writes its active MKI, the receiver selects the keys each packet's MKI names.
* One object serves both directions, each with its own ROC and s_l: ``protect`` estimates the
  index from ``send_index`` and updates it after every packet, which gives the sender-side rule of
  sec. 3.3.1 paragraph 2 (ROC increments when SEQ wraps), and ``unprotect`` does the same with
  ``index``, the receiver's pair, which a receiver joining a session in progress is given out of
  band. SRTCP always had separate sender and receiver state (``srtcp_index``, ``srtcp_replay``).
  The keys are one set: a context used both ways is a loopback, and a real session derives one
  context per direction.
* Re-keying keeps the ROC and the SRTCP index (sec. 3.3.1 paragraph 9, sec. 3.4 paragraph 8):
  :meth:`StreamContext.rekey` replaces only the keys. The packet counters that bound a key's life
  restart, because they count packets under one key.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .hdrext import derive_header_keys
from .index import IndexState
from .kdf import SessionKeys, derive_session_keys
from .params import Profile
from .replay import ReplayWindow

if TYPE_CHECKING:
    from .mki import MasterKey, MasterKeys

__all__ = ["StreamContext", "StreamKeys", "derive_stream_keys", "for_mki_stream", "for_stream"]


@dataclass(frozen=True)
class StreamKeys:
    """A profile with its SRTP and SRTCP session keys for one direction."""

    profile: Profile
    srtp: SessionKeys
    srtcp: SessionKeys
    header: SessionKeys | None = None  # k_he and k_hs of RFC 6904, when asked for


def derive_stream_keys(
    profile: Profile, master_key: bytes, master_salt: bytes, *, header_extension: bool = False
) -> StreamKeys:
    """Derive the SRTP and SRTCP session keys from one master key and salt (RFC 3711 sec. 4.3).

    A NULL-cipher profile raises ``NotImplementedError`` from the KDF: see
    ``kdf.derive_session_keys`` and the open question in ROADMAP.md. ``header_extension=True`` also
    derives the RFC 6904 header encryption key and salt (AES-CM profiles only).
    """
    header = derive_header_keys(profile, master_key, master_salt) if header_extension else None
    return StreamKeys(
        profile,
        derive_session_keys(profile, master_key, master_salt),
        derive_session_keys(profile, master_key, master_salt, srtcp=True),
        header,
    )


@dataclass
class StreamContext:
    """The cryptographic context of one SSRC in one direction (RFC 3711 sec. 3.2)."""

    ssrc: int
    keys: StreamKeys
    # The two directions keep their own (ROC, s_l): ``index`` is the receiver's, moved only by
    # ``unprotect``, and ``send_index`` is the sender's, moved only by ``protect`` (round-18 review E
    # finding 6). A context used both ways therefore estimates each direction from its own packets.
    index: IndexState = field(default_factory=IndexState)
    send_index: IndexState = field(default_factory=IndexState)
    replay: ReplayWindow = field(default_factory=ReplayWindow)
    srtcp_index: int = 0
    # SRTCP indices are 31 bits and wrap modulo 2^31 (sec. 3.4), so their window is 31 bits wide.
    srtcp_replay: ReplayWindow = field(default_factory=lambda: ReplayWindow(bits=31))
    # The indices this sender has protected under the current keys, so an index is never used
    # twice: the AES-CM keystream and the AES-GCM IV depend on (SSRC, index) alone. A new key
    # (``rekey`` with different keys) starts empty lists. Not the receiver's replay lists.
    sent: ReplayWindow = field(default_factory=ReplayWindow, repr=False)
    # For each index in the ``sent`` window, a digest of everything the protected packet depends on
    # (the packet, whether Cryptex was asked for, the encrypted extension IDs). The same input at
    # the same index gives the same output under one key, so protecting it again (a plain
    # retransmission) reveals nothing; a different input at the index is nonce reuse. Pruned to
    # about twice the window.
    sent_digests: dict[int, bytes] = field(default_factory=dict, repr=False, compare=False)
    srtcp_sent: ReplayWindow = field(default_factory=lambda: ReplayWindow(bits=31), repr=False)
    srtp_packets: int = 0
    srtcp_packets: int = 0
    # The MKI of RFC 3711 sec. 3.2.1: when ``mki_keys`` is set the MKI indicator is one, every packet
    # carries an MKI of ``mki_keys.mki_length`` octets, a sender writes ``mki``, and a receiver
    # selects the keys the received MKI names (:mod:`srtpkit.mki`). ``keys`` are the sender's keys.
    mki_keys: MasterKeys | None = field(default=None, repr=False)
    mki: bytes | None = None
    mki_cache: dict[bytes, tuple[MasterKey, StreamKeys]] = field(
        default_factory=dict, repr=False, compare=False
    )

    def rekey(self, keys: StreamKeys) -> None:
        """Switch to new keys, keeping the ROC, s_l, replay lists and SRTCP index.

        Different keys start a new index space for the sender: the lists of indices already
        protected are emptied and the packet counters restart. Passing the keys the context
        already has changes nothing, because a repeated key is not a new one and the indices it
        has protected stay used.
        """
        if keys == self.keys:
            return
        self.keys = keys
        self.srtp_packets = 0
        self.srtcp_packets = 0
        self.sent = ReplayWindow(self.sent.size)
        self.sent_digests = {}
        self.srtcp_sent = ReplayWindow(self.srtcp_sent.size, bits=31)

    def use_mki(self, mki: bytes) -> None:
        """Make ``mki`` the master key this sender protects with (RFC 3711 sec. 8.1 re-keying).

        The keys come from the context's table (``UnknownMkiError`` if it has no such entry) and the
        switch is a :meth:`rekey`: the ROC, the replay lists and the SRTCP index carry over.
        """
        from .mki import select_key

        if self.mki_keys is None:
            raise ValueError("this context has no MKI table")
        self.rekey(select_key(mki, self.mki_keys, header_extension=self.keys.header is not None))
        self.mki = mki


def for_stream(ssrc: int, keys: StreamKeys, *, window: int = 128) -> StreamContext:
    """Make the context of stream ``ssrc`` under ``keys``, ROC 0 (RFC 3711 sec. 3.2, sec. 3.3.1).

    ``window`` is the replay window size, at least 64 (sec. 3.3.2). A receiver joining a session
    in progress sets ``ctx.index.roc`` to the current value it was given out of band (a sender
    resuming after a restart sets ``ctx.send_index.roc``).
    """
    if not 0 <= ssrc < 1 << 32:
        raise ValueError("an SSRC is 32 bits")
    return StreamContext(
        ssrc,
        keys,
        replay=ReplayWindow(window),
        srtcp_replay=ReplayWindow(window, bits=31),
        sent=ReplayWindow(window),
        srtcp_sent=ReplayWindow(window, bits=31),
    )


def for_mki_stream(
    ssrc: int,
    table: MasterKeys,
    active: bytes,
    *,
    window: int = 128,
    header_extension: bool = False,
) -> StreamContext:
    """Make the context of stream ``ssrc`` with the MKI indicator set (RFC 3711 sec. 3.2.1).

    ``table`` holds the master keys, each named by an MKI of the table's one fixed length.
    ``active`` is the MKI a sender writes into its packets; a receiver reads the MKI from each
    packet instead and only needs ``active`` to name some entry. Packets are written and read with
    the MKI field by :func:`srtpkit.transform.protect` and friends once the context has a table.
    """
    from .mki import select_key

    keys = select_key(active, table, header_extension=header_extension)
    ctx = for_stream(ssrc, keys, window=window)
    ctx.mki_keys = table
    ctx.mki = active
    return ctx
