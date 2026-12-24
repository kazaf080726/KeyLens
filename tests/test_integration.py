"""Integration tests: mixed batch, HTTP server, rename, export."""
from __future__ import annotations

import base64
import csv
import hashlib
import json
import re
import time
import unittest
import urllib.request
import urllib.error
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in __import__("sys").path:
    __import__("sys").path.insert(0, str(ROOT))

from keylens.jobs import JobManager
from keylens.naming import create_renamed_copies
from keylens.refs import ReferenceIndex
from keylens.server import LocalServer


def wait_job(job, timeout=40):
    end = time.time() + timeout
    while time.time() < end:
        if job.status in ("done", "error", "cancelled") and job.finished_at:
            return job
        time.sleep(0.1)
    raise TimeoutError("job did not finish")


REF_FIXTURES_PRESENT = (ROOT / "有效密钥参考" / "keybox.xml").is_file()


@unittest.skipUnless(REF_FIXTURES_PRESENT, "reference keybox fixtures are not included in the public source repository")
class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ref = ReferenceIndex(str(ROOT))
        cls.tmp = TemporaryDirectory()
        cls.tmpdir = Path(cls.tmp.name)
        # Mixed batch: valid Xiaomi, valid OnePlus, invalid, malformed, duplicate,
        # generic text, and a multi-keybox container.
        (cls.tmpdir / "a-valid-xiaomi.xml").write_bytes((ROOT / "有效密钥参考" / "keybox.xml").read_bytes())
        (cls.tmpdir / "b-valid-oneplus.xml").write_bytes((ROOT / "有效密钥参考" / "keybox (3).xml").read_bytes())
        (cls.tmpdir / "c-invalid.xml").write_bytes((ROOT / "无效密钥参考" / "keybox.xml").read_bytes())
        (cls.tmpdir / "d-malformed.xml").write_text("<AndroidAttestation><Keybox DeviceID='x'>", encoding="utf-8")
        (cls.tmpdir / "e-duplicate.xml").write_bytes((ROOT / "有效密钥参考" / "keybox.xml").read_bytes())
        (cls.tmpdir / "f-generic.txt").write_text("GOOGLE-ONE-PLUS-XIAOMI-2026-12-31-DEMO", encoding="utf-8")
        first = (ROOT / "有效密钥参考" / "keybox.xml").read_text(encoding="utf-8")
        second = (ROOT / "有效密钥参考" / "keybox (3).xml").read_text(encoding="utf-8")
        kb1 = first[first.index("<Keybox"):first.index("</Keybox>") + len("</Keybox>")]
        kb2 = second[second.index("<Keybox"):second.index("</Keybox>") + len("</Keybox>")]
        (cls.tmpdir / "g-multi.xml").write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n<AndroidAttestation>'
            f"<NumberOfKeyboxes>2</NumberOfKeyboxes>{kb1}{kb2}</AndroidAttestation>", encoding="utf-8")
        cls.orig_hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in cls.tmpdir.iterdir()}
        cls.manager = JobManager(str(ROOT), cls.ref)
        sources, errors = cls.manager.build_sources_from_uploads([], [], [str(cls.tmpdir)])
        cls.input_errors = errors
        cls.job = cls.manager.submit(sources, {"mode": "summary", "workers": 3, "batch_size": 4})
        wait_job(cls.job)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_batch_completed_and_isolated(self):
        self.assertEqual(self.job.status, "done")
        self.assertTrue(self.job.finished_at)
        self.assertGreaterEqual(len(self.job.results), 8)
        self.assertTrue(any(r["status"]["key"] == "format_error" for r in self.job.results))
        self.assertTrue(any(r["duplicate"] for r in self.job.results))
        self.assertTrue(self.job.plan.workers >= 1)
        self.assertTrue(self.job.plan.batch_size >= 1)
        self.assertGreaterEqual(self.job.public()["throughput_keys_per_second"], 0)
        # Every input source must have been attempted.
        self.assertEqual(self.job.processed_sources, self.job.total_sources)

    def test_vendors_and_statuses(self):
        vendors = {r["vendor"]["category"] for r in self.job.results}
        self.assertTrue({"xiaomi", "oneplus"}.issubset(vendors))
        statuses = {r["status"]["key"] for r in self.job.results}
        self.assertIn("format_error", statuses)
        # The bundled reference keybox is historical: its VBS is orange (or
        # missing for older samples), so strengthened detection must not say
        # any orange/missing sample is valid.
        self.assertFalse(any(r["status"]["key"] == "valid"
                             and (r.get("verified_boot_state") or {}).get("verdict") != "pass"
                             for r in self.job.results))
        self.assertTrue(any((r.get("verified_boot_state") or {}).get("state") == "orange"
                            for r in self.job.results))
        # The bundled invalid reference sample has aged past its certificate
        # expiry; depending on the local date it is reported as invalid or expired.
        self.assertTrue(statuses & {"invalid", "expired"})
        oneplus = next(r for r in self.job.results if r["vendor"]["category"] == "oneplus")
        self.assertEqual(oneplus["vendor"]["display"], "一加 OnePlus")

    def test_multi_keybox_split(self):
        multi = [r for r in self.job.results if "g-multi" in (r["source"].get("display_name") or "")]
        self.assertEqual(len(multi), 2)
        self.assertTrue(all(r["keybox_total"] == 2 for r in multi))

    def test_compact_no_private_material(self):
        raw = (ROOT / "有效密钥参考" / "keybox.xml").read_text(encoding="utf-8")
        secret_fragment = re.search(r"BEGIN EC PRIVATE KEY-----\s*(.{60})", raw, re.S).group(1)
        serialized = json.dumps(self.job.results, ensure_ascii=False)
        self.assertNotIn(secret_fragment[:40], serialized)
        self.assertTrue(self.job.summary_path)
        data = json.loads(Path(self.job.summary_path).read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], "keylens/job/v1")
        self.assertNotIn("_doc", json.dumps(data)[:1000000])

    def test_rename_non_destructive(self):
        mapping = create_renamed_copies(self.job)
        self.assertEqual(len(mapping["rows"]), len(self.job.results))
        names = [r["new_name"] for r in mapping["rows"]]
        self.assertTrue(any(n.startswith("小米-") for n in names))
        self.assertTrue(any(n.startswith("OnePlus-") for n in names))
        self.assertTrue(all(n.split(".")[0].count("-") >= 2 for n in names))
        self.assertTrue(any(n.endswith("-orange.xml") for n in names))
        self.assertTrue(any(re.search(r"_\d+\.xml$", n) for n in names))
        for p in self.tmpdir.iterdir():
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), self.orig_hashes[p.name])
        for row in mapping["rows"]:
            if row["status"] == "成功":
                self.assertTrue(Path(row["new_path"]).exists())
                self.assertTrue(Path(row["new_path"]).parent.name.startswith(self.job.id))

    def test_export_csv_has_chinese_headers(self):
        from keylens.exports import export_job
        out = export_job(self.job, self.manager, "csv")
        self.assertTrue(Path(out["path"]).exists())
        with open(out["path"], "r", encoding="utf-8-sig", newline="") as fh:
            rows = list(csv.reader(fh))
            self.assertIn("密钥编号", rows[0])
            for col in ("Verified Boot State", "VBS 判定", "Manufacturer", "Certs Issued (30d)",
                        "System Patch Level", "Form Factor", "Verified Boot Hash"):
                self.assertIn(col, rows[0])
            self.assertTrue(all(len(row) == len(rows[0]) for row in rows))
            self.assertIn("剩余/已过期天数", rows[0])
            self.assertGreaterEqual(len(rows), 2)


@unittest.skipUnless(REF_FIXTURES_PRESENT, "reference keybox fixtures are not included in the public source repository")
class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = LocalServer(str(ROOT), port=0)
        cls.url = cls.server.start()
        html = urllib.request.urlopen(cls.url).read().decode("utf-8")
        cls.token = re.search(r'name="keylens-token" content="([^"]+)"', html).group(1)
        req = urllib.request.Request(
            cls.url + "api/session/mode",
            data=json.dumps({"mode": "local"}).encode("utf-8"),
            headers={"X-KeyLens-Token": cls.token, "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as res:
            cls.mode_response = json.loads(res.read().decode("utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def call(self, path, data=None, method=None):
        req = urllib.request.Request(
            self.url + path,
            data=json.dumps(data).encode("utf-8") if data is not None else None,
            headers={"X-KeyLens-Token": self.token, "Content-Type": "application/json"},
            method=method or ("POST" if data is not None else "GET"),
        )
        with urllib.request.urlopen(req) as res:
            return json.loads(res.read().decode("utf-8"))

    def test_http_end_to_end(self):
        health = json.loads(urllib.request.urlopen(self.url + "api/health").read().decode("utf-8"))
        self.assertTrue(health["ok"])
        job = self.call("api/jobs", {"local_paths": [str(ROOT / "有效密钥参考" / "keybox.xml")],
                                     "config": {"mode": "summary", "workers": 1, "batch_size": 1}})["job"]
        end = time.time() + 40
        while time.time() < end:
            st = self.call("api/jobs/" + job["id"])["job"]
            if st["status"] in ("done", "error"):
                break
            time.sleep(0.2)
        self.assertEqual(st["status"], "done")
        payload = self.call("api/jobs/" + job["id"] + "/results?limit=200")
        self.assertGreaterEqual(len(payload["items"]), 1)
        key_id = payload["items"][0]["id"]
        detail = self.call("api/jobs/" + job["id"] + "/detail?key=" + key_id + "&deep=1")["detail"]
        self.assertEqual(len(detail["layers"]), 11)
        self.assertIn("verified_boot_state", detail)
        self.assertIn("provisioning_summary", detail)
        self.assertIn("verified_boot_state", [c["key"] for c in detail["integrity"]["checks"]])
        # rename consumes a JSON body; it must not corrupt the next keep-alive request.
        rename = self.call("api/jobs/" + job["id"] + "/rename", {})
        self.assertTrue(rename["ok"])
        export = self.call("api/jobs/" + job["id"] + "/export", {"format": "csv"})
        self.assertTrue(export["ok"])
        self.assertIn("download_url", export)
        # download
        req = urllib.request.Request(self.url + export["download_url"].lstrip("/"),
                                     headers={"X-KeyLens-Token": self.token})
        with urllib.request.urlopen(req) as res:
            self.assertEqual(res.status, 200)
            self.assertGreater(len(res.read()), 10)


class ModeGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = LocalServer(str(ROOT), port=0)
        cls.url = cls.server.start()
        html = urllib.request.urlopen(cls.url).read().decode("utf-8")
        cls.token = re.search(r'name="keylens-token" content="([^"]+)"', html).group(1)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def call(self, path, data=None):
        req = urllib.request.Request(
            self.url + path,
            data=json.dumps(data).encode("utf-8") if data is not None else None,
            headers={"X-KeyLens-Token": self.token, "Content-Type": "application/json"},
            method="POST" if data is not None else "GET",
        )
        try:
            with urllib.request.urlopen(req) as res:
                return res.status, json.loads(res.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_mode_is_mandatory_and_locked(self):
        status, payload = self.call("api/session")
        self.assertEqual(status, 200)
        self.assertTrue(payload["session"]["needs_selection"])
        status, _ = self.call("api/jobs")
        self.assertEqual(status, 428)
        status, _ = self.call("api/jobs", {"local_paths": []})
        self.assertEqual(status, 428)
        status, payload = self.call("api/session/mode", {"mode": "online"})
        self.assertEqual(status, 200)
        self.assertEqual(payload["session"]["mode"], "online")
        status, _ = self.call("api/session/mode", {"mode": "local"})
        self.assertEqual(status, 400)
        status, _ = self.call("api/jobs")
        self.assertEqual(status, 200)
        self.assertEqual(self.server.manager.network_events, [])


if __name__ == "__main__":
    unittest.main()
