"""Offline two-key custody and SRTP experiment. See srtp-custody.md.

Synthetic audio and fresh random test keys only. No sockets, signalling, key
exchange, credential input or packet capture. This file is outside the package.
"""
import asyncio
import hmac
import math
import secrets
import struct
import unittest

import pylibsrtp as srtp
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

from ragleap_phone import rtp
from ragleap_phone.endpoint import EndpointConfig, RtpCall
from ragleap_phone.frame import Frame

PROFILE = srtp.Policy.SRTP_PROFILE_AEAD_AES_128_GCM
MATERIAL = 16 + 12  # RFC 7714 master key and salt, per direction
CONTEXT = 16  # fresh opaque identifier per synthetic session
PACKETS = 50
SOURCE = ("127.0.0.1", 10001)  # just the tuple that RtpCall requires


def check_keys(inner, outer):
    """Require two distinct random wrapping keys in this model."""
    if any(not isinstance(k, bytes) or len(k) != 32 for k in (inner, outer)):
        raise ValueError("both test wrapping keys are required")
    if hmac.compare_digest(inner, outer):
        raise ValueError("test wrapping keys must differ")


def new_fixture(inner, outer):
    """Model storage of an ephemeral bundle under two nested AES-KW layers."""
    check_keys(inner, outer)
    context = secrets.token_bytes(CONTEXT)
    material = secrets.token_bytes(2 * MATERIAL)
    return context, aes_key_wrap(outer, aes_key_wrap(inner, context + material))


def recover(context, wrapped, inner, outer):
    """Recover both directions only for the expected synthetic session."""
    check_keys(inner, outer)
    bundle = aes_key_unwrap(inner, aes_key_unwrap(outer, wrapped))
    if len(bundle) != CONTEXT + 2 * MATERIAL or not hmac.compare_digest(context, bundle[:CONTEXT]):
        raise ValueError("wrong test session")
    forward, reverse = bundle[CONTEXT:-MATERIAL], bundle[-MATERIAL:]
    if hmac.compare_digest(forward[:16], reverse[:16]):
        raise ValueError("direction keys must differ")
    return forward, reverse


def session(material, *, outbound):
    """Create a single-direction libSRTP context for this in-memory peer."""
    direction = srtp.Policy.SSRC_ANY_OUTBOUND if outbound else srtp.Policy.SSRC_ANY_INBOUND
    return srtp.Session(srtp.Policy(key=material, ssrc_type=direction, srtp_profile=PROFILE))


def synthetic_frame(hz):
    """One second of 16 kHz mono tone with no microphone or file input."""
    samples = [int(8000 * math.sin(2 * math.pi * hz * i / 16000)) for i in range(16000)]
    return Frame(struct.pack("<16000h", *samples), 16000, 0)


class Custody(unittest.TestCase):
    def setUp(self):
        self.a, self.b = secrets.token_bytes(32), secrets.token_bytes(32)
        self.ctx, self.envelope = new_fixture(self.a, self.b)

    def test_missing_or_reused_key(self):
        for a, b in ((None, None), (self.a, None), (None, self.b), (self.a, self.a)):
            with self.assertRaises(ValueError):
                recover(self.ctx, self.envelope, a, b)

    def test_incorrect_key_or_order(self):
        other = secrets.token_bytes(32)
        for a, b in ((other, self.b), (self.a, other), (self.b, self.a)):
            with self.assertRaises(InvalidUnwrap):
                recover(self.ctx, self.envelope, a, b)

    def test_other_session(self):
        next_context, _ = new_fixture(self.a, self.b)
        with self.assertRaisesRegex(ValueError, "wrong test session"):
            recover(next_context, self.envelope, self.a, self.b)

    def test_changed_envelope(self):
        changed = self.envelope[:-1] + bytes([self.envelope[-1] ^ 1])
        with self.assertRaises(InvalidUnwrap):
            recover(self.ctx, changed, self.a, self.b)

    def test_direction_and_session_separation(self):
        fwd, rev = recover(self.ctx, self.envelope, self.a, self.b)
        ctx2, enc2 = new_fixture(self.a, self.b)
        fwd2, _ = recover(ctx2, enc2, self.a, self.b)
        raw = rtp.build(0, 1, 0, 11, bytes(160))
        packet = session(fwd, outbound=True).protect(raw)
        for material in (rev, fwd2):
            with self.assertRaises(srtp.Error):
                session(material, outbound=False).unprotect(packet)
        self.assertTrue(session(fwd, outbound=False).unprotect(packet) == raw)

    def test_plain_changed_and_repeated_packets(self):
        fwd, _ = recover(self.ctx, self.envelope, self.a, self.b)
        tx, rx = session(fwd, outbound=True), session(fwd, outbound=False)
        raw = rtp.build(0, 1, 0, 17, bytes(160))
        protected = tx.protect(raw)
        changed = protected[:-1] + bytes([protected[-1] ^ 1])
        for rejected in (raw, changed):
            with self.assertRaises(srtp.Error):
                rx.unprotect(rejected)
        self.assertTrue(rx.unprotect(protected) == raw)
        with self.assertRaises(srtp.Error):
            rx.unprotect(protected)
        following = rtp.build(0, 2, 160, 17, bytes(160))
        self.assertTrue(rx.unprotect(tx.protect(following)) == following)


class Audio(unittest.TestCase):
    async def transfer(self, sender, receiver, material, hz):
        """Use the existing G.711 paths on both sides of a simulated media hop."""
        tx, rx = session(material, outbound=True), session(material, outbound=False)
        await sender.send_audio(synthetic_frame(hz))
        sender.flush_playback()
        frames = receiver.audio_in()
        for _ in range(PACKETS):
            raw = sender.pop_datagram()
            self.assertIsNotNone(raw)
            self.assertEqual(len(raw), 172)
            protected = tx.protect(raw)
            self.assertEqual(len(protected), 188)
            self.assertTrue(protected[12:172] != raw[12:])
            recovered = rx.unprotect(protected)  # errors propagate, no plaintext fallback
            self.assertTrue(recovered == raw)
            receiver.on_datagram(recovered, SOURCE)
            frame = await asyncio.wait_for(anext(frames), timeout=1)
            self.assertEqual(frame.sample_rate, 16000)
            self.assertTrue(any(frame.pcm))
        self.assertTrue(sender.pop_datagram() is None)
        self.assertEqual(receiver.counts["accepted"], PACKETS)
        await frames.aclose()

    async def round_trip(self, law):
        a, b = secrets.token_bytes(32), secrets.token_bytes(32)
        context, wrapped = new_fixture(a, b)
        forward, reverse = recover(context, wrapped, a, b)
        left = RtpCall(EndpointConfig(law, *SOURCE))
        right = RtpCall(EndpointConfig(law, *SOURCE))
        try:
            await self.transfer(left, right, forward, 400)
            await self.transfer(right, left, reverse, 600)
        finally:
            await left.hangup()
            await right.hangup()

    def test_ulaw(self):
        asyncio.run(self.round_trip("ulaw"))

    def test_alaw(self):
        asyncio.run(self.round_trip("alaw"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
