"""Attestation KeyDescription parser tests using a synthetic DER structure."""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in __import__("sys").path:
    __import__("sys").path.insert(0, str(ROOT))

from keylens.attestation import parse_key_description


def der_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content=b""):
    return tag + der_len(len(content)) + content


def seq(*items):
    return tlv(b"\x30", b"".join(items))


def integer(n):
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return tlv(b"\x02", b)


def enum(n):
    return tlv(b"\x0a", bytes([n]))


def octets(b):
    return tlv(b"\x04", b)


def ctx(num, content):
    if num < 31:
        return tlv(bytes([0xA0 | num]), content)
    # High-tag-number form for context-specific constructed tags (e.g. 704).
    parts = []
    n = num
    parts.append(n & 0x7F)
    n >>= 7
    while n:
        parts.append(0x80 | (n & 0x7F))
        n >>= 7
    return tlv(b"\xBF" + bytes(reversed(parts)), content)


class AttestationTests(unittest.TestCase):
    def test_key_description_root_of_trust(self):
        root = seq(
            octets(b"\x11" * 32),
            tlv(b"\x01", b"\xff"),
            enum(0),
            octets(b"\x22" * 32),
        )
        tee = seq(
            ctx(704, root),
            ctx(705, integer(33)),
            ctx(706, integer(20261201)),
            ctx(709, octets(b"\x30\x00")),
        )
        der = seq(
            integer(3), enum(1), integer(4), enum(1),
            octets(b"challenge"), octets(b"unique"),
            seq(), tee,
        )
        parsed = parse_key_description(der)
        self.assertEqual(parsed["attestationVersion"], 3)
        self.assertEqual(parsed["attestationSecurityLevelLabel"], "TEE")
        self.assertEqual(parsed["attestationChallenge"]["len"], 9)
        self.assertEqual(parsed["rootOfTrust"]["deviceLocked"], True)
        self.assertEqual(parsed["rootOfTrust"]["verifiedBootStateLabel"], "Verified")
        self.assertEqual(len(parsed["rootOfTrust"]["verifiedBootKeySha256"]), 64)
        self.assertTrue(parsed["teeEnforced"]["root_of_trust"])

    def test_malformed_is_rejected(self):
        with self.assertRaises(Exception):
            parse_key_description(b"\x30\x02\x02")


if __name__ == "__main__":
    unittest.main()
