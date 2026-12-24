"""Offline model catalog and model-aware rename/detail tests."""
from __future__ import annotations

import shutil
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in __import__("sys").path:
    __import__("sys").path.insert(0, str(ROOT))

from keylens.classify import analyze_document
from keylens.jobs import JobManager
from keylens.models import catalog
from keylens.parser import parse_payload
from keylens.refs import ReferenceIndex
from keylens.rename_ops import build_preview

REF_FIXTURES_PRESENT = (ROOT / "有效密钥参考" / "keybox.xml").is_file()


def wait_job(job, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        if job.status in ("done", "error", "cancelled") and job.finished_at:
            return job
        time.sleep(0.05)
    raise TimeoutError("job timed out")


class ModelCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ref = ReferenceIndex(str(ROOT))

    def test_catalog_coverage_and_search(self):
        c = catalog()
        info = c.info()
        self.assertGreater(info["count"], 30000)
        self.assertGreater(info["brand_count"], 100)
        self.assertEqual(c.search("华为 Mate 70", limit=5)["items"][0]["brand"], "华为")
        self.assertTrue(any("Pixel 9 Pro" in x["full_name"] for x in c.search("Pixel 9 Pro", limit=10)["items"]))
        self.assertEqual(c.infer_from_filename("Huawei_Mate 70 Pro_2026-12-31_主.xml")["model"], "Mate 70 Pro")
        # A brand-only filename must not invent a model.
        self.assertIsNone(c.infer_from_filename("keybox (3).xml"))

    @unittest.skipUnless(REF_FIXTURES_PRESENT, "reference keybox fixtures are not included in the public source repository")
    def test_model_names_and_detail_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            shutil.copy2(ROOT / "有效密钥参考" / "keybox (7).xml", d / "Google_Pixel 9 Pro.xml")
            manager = JobManager(str(ROOT), self.ref)
            manager.set_mode("local")
            sources, errors = manager.build_sources_from_uploads([], [], [str(d)])
            self.assertFalse(errors)
            job = manager.submit(sources, {"mode": "summary"}, mode="local")
            wait_job(job)
            kid = job.results[0]["id"]
            preview = build_preview(job, mode="copy")
            row = preview["rows"][0]
            self.assertEqual(row["model"], "Pixel 9 Pro")
            self.assertEqual(row["model_source"], "auto")
            # The new filename is 厂商-日期-VBS; a model choice is detail-only
            # and must not affect the filename.
            self.assertEqual(row["new_name"], "Google-2026-12-13-未提供.xml")
            manual = build_preview(job, mode="copy", model_assignments={kid: "huawei:mate70pro"})
            self.assertEqual(manual["rows"][0]["new_name"], "Google-2026-12-13-未提供.xml")
            self.assertEqual(manual["rows"][0]["model"], "Mate 70 Pro")
            unknown = build_preview(job, mode="copy", model_assignments={kid: ""})
            self.assertEqual(unknown["rows"][0]["new_name"], "Google-2026-12-13-未提供.xml")
            detail = manager.key_detail(job.id, kid)
            self.assertEqual(detail["model_match"]["model"], "Pixel 9 Pro")
            titles = [t.get("title") for t in detail["layers"][4].get("tables", [])]
            self.assertIn("逐证书完整摘要", titles)
            self.assertIn("证书 X.509 扩展清单", titles)


if __name__ == "__main__":
    unittest.main()
