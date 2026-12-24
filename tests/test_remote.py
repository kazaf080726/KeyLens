"""Revocation/cache tests with a fake HTTP response (no real network)."""
from __future__ import annotations

import json
import copy
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in __import__("sys").path:
    __import__("sys").path.insert(0, str(ROOT))

from keylens.asn1 import parse_certificates_from_pem
from keylens.classify import analyze_document
from keylens.parser import parse_payload
from keylens.refs import ReferenceIndex
from keylens.remote import RevocationService, evaluate_certificates


class FakeResponse:
    def __init__(self, payload: bytes, status: int = 200):
        self.payload = payload
        self.status = status
        self.headers = {"Date": "Thu, 11 Dec 2026 02:00:00 GMT"}

    def read(self, n=None):
        return self.payload if n is None else self.payload[:n]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def certs():
    raw = (ROOT / "有效密钥参考" / "keybox.xml").read_text(encoding="utf-8")
    return parse_certificates_from_pem(raw)


def parsed_doc():
    raw = (ROOT / "有效密钥参考" / "keybox.xml").read_bytes()
    return parse_payload(raw, {"name": "keybox.xml", "kind": "file"})[0][0]


REF_FIXTURES_PRESENT = (ROOT / "有效密钥参考" / "keybox.xml").is_file()


@unittest.skipUnless(REF_FIXTURES_PRESENT, "reference keybox fixtures are not included in the public source repository")
class RemoteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.certs = certs()
        self.leaf = self.certs[0]
        # Official status keys can be decimal serial strings.
        self.serial_dec = str(int(self.leaf.serial_hex, 16))
        self.payload = json.dumps({
            "entries": {
                self.serial_dec: {"status": "SUSPENDED", "reason": "KEY_COMPROMISE"},
            }
        }).encode()

    def tearDown(self):
        self.tmp.cleanup()

    def test_online_fetch_cache_and_revoked(self):
        svc = RevocationService(str(self.base))
        with patch("keylens.remote.urlopen", return_value=FakeResponse(self.payload)) as mocked:
            ctx = svc.online_context(force=True)
            self.assertTrue(mocked.called)
        self.assertEqual(ctx.source, "online")
        self.assertTrue(ctx.success)
        self.assertTrue(Path(ctx.cache_path).exists())
        rev = evaluate_certificates(self.certs, ctx)
        self.assertEqual(rev["state"], "revoked")
        self.assertEqual(rev["raw_status"], "SUSPENDED")
        self.assertIn("已吊销", rev["label"])
        # Cache reuse: no network on a fresh cache.
        with patch("keylens.remote.urlopen", side_effect=AssertionError("must not network")):
            cached = svc.online_context(force=False)
        self.assertEqual(cached.source, "cache")
        self.assertFalse(cached.attempted)
        self.assertEqual(evaluate_certificates(self.certs, cached)["state"], "revoked")
        self.assertEqual(evaluate_certificates(self.certs, cached)["source"], "cache")

    def test_local_reads_cache_but_never_networks(self):
        svc = RevocationService(str(self.base))
        with patch("keylens.remote.urlopen", return_value=FakeResponse(self.payload)):
            svc.online_context(force=True)
        with patch("keylens.remote.urlopen", side_effect=AssertionError("local mode called network")):
            ctx = svc.local_context()
            rev = evaluate_certificates(self.certs, ctx)
        self.assertEqual(ctx.source, "local_cache")
        self.assertTrue(ctx.cache_readonly)
        self.assertFalse(ctx.attempted)
        self.assertEqual(rev["state"], "revoked")
        self.assertTrue(any("本地缓存" in x for x in ctx.notes))

    def test_local_without_cache_is_unknown(self):
        svc = RevocationService(str(self.base))
        with patch("keylens.remote.urlopen", side_effect=AssertionError("local mode called network")):
            ctx = svc.local_context()
            rev = evaluate_certificates(self.certs, ctx)
        self.assertEqual(ctx.source, "none")
        self.assertEqual(rev["state"], "local_no_cache")
        self.assertIn("吊销状态未知", rev["summary"])

    def test_online_failure_no_cache_is_query_failed(self):
        svc = RevocationService(str(self.base))
        with patch("keylens.remote.urlopen", side_effect=TimeoutError("blocked")):
            ctx = svc.online_context(force=True)
            rev = evaluate_certificates(self.certs, ctx)
        self.assertEqual(ctx.source, "none")
        self.assertFalse(ctx.success)
        self.assertEqual(rev["state"], "query_failed")
        self.assertIn("查询失败", rev["summary"])

    def test_status_semantics_revoked_failed_and_cache(self):
        idx = ReferenceIndex(str(ROOT))
        doc = parsed_doc()
        # This test covers revocation status precedence, so make the decoded
        # provisioning gate green and keep time inside the certificate window.
        doc = copy.deepcopy(doc)
        doc.provisioning["8"] = "green"
        now = datetime(2026, 12, 11, 1, 30, tzinfo=timezone(timedelta(hours=8)))
        svc = RevocationService(str(self.base))
        with patch("keylens.remote.urlopen", return_value=FakeResponse(self.payload)):
            ctx = svc.online_context(force=True)
        result = analyze_document(doc, idx, now=now, mode="online", revocation_context=ctx)
        self.assertEqual(result["status"]["key"], "revoked")
        self.assertFalse(result["usage"]["eligible"])
        # Force the no-cache failure branch.
        Path(svc.cache_path).unlink()
        with patch("keylens.remote.urlopen", side_effect=TimeoutError("blocked")):
            failed = svc.online_context(force=True)
        result2 = analyze_document(doc, idx, now=now, mode="online", revocation_context=failed)
        self.assertEqual(result2["revocation"]["state"], "query_failed")
        self.assertEqual(result2["status"]["key"], "valid")
        self.assertIn("查询失败", result2["one_line"])

    def test_online_failure_falls_back_to_cache(self):
        svc = RevocationService(str(self.base))
        with patch("keylens.remote.urlopen", return_value=FakeResponse(self.payload)):
            svc.online_context(force=True)
        with patch("keylens.remote.urlopen", side_effect=TimeoutError("blocked")):
            ctx = svc.online_context(force=True)
        self.assertEqual(ctx.source, "cache")
        self.assertTrue(ctx.attempted)
        self.assertTrue(ctx.cache_stale)
        self.assertTrue(ctx.error)
        self.assertEqual(evaluate_certificates(self.certs, ctx)["state"], "revoked")


if __name__ == "__main__":
    unittest.main()
