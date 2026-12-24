"""Rename preview/execution tests: preview is inert; copy and in-place are explicit."""
from __future__ import annotations

import hashlib
import re
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in __import__("sys").path:
    __import__("sys").path.insert(0, str(ROOT))

from keylens.jobs import JobManager
from keylens.refs import ReferenceIndex
from keylens.rename_ops import build_preview, execute_rename, vendor_label


def wait_job(job, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        if job.status in ("done", "error", "cancelled") and job.finished_at:
            return job
        time.sleep(0.05)
    raise TimeoutError("job timed out")


REF_FIXTURES_PRESENT = (ROOT / "有效密钥参考" / "keybox.xml").is_file()


@unittest.skipUnless(REF_FIXTURES_PRESENT, "reference keybox fixtures are not included in the public source repository")
class RenameTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ref = ReferenceIndex(str(ROOT))

    def make_job(self, directory: Path):
        (directory / "a-valid.xml").write_bytes((ROOT / "有效密钥参考" / "keybox.xml").read_bytes())
        (directory / "b-invalid.xml").write_bytes((ROOT / "无效密钥参考" / "keybox.xml").read_bytes())
        manager = JobManager(str(ROOT), self.ref)
        manager.set_mode("local")
        sources, errors = manager.build_sources_from_uploads([], [], [str(directory)])
        self.assertFalse(errors, errors)
        job = manager.submit(sources, {"mode": "summary"}, mode="local")
        wait_job(job)
        self.assertEqual(job.status, "done")
        return manager, job

    def test_preview_is_inert_and_copy_preserves_sources(self):
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            d = Path(td)
            _, job = self.make_job(d)
            before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir()}
            out = Path(out_td) / "copies"
            preview = build_preview(job, mode="copy", copy_dir=str(out))
            self.assertFalse(out.exists(), "preview must not create the output directory")
            self.assertTrue(all(re.match(
                r"^(小米|Google|OnePlus|其他|未知)-\d{4}-\d{2}-\d{2}-(green|orange|yellow|red|未提供)\.xml$", n)
                for n in [r["new_name"] for r in preview["rows"]]))
            self.assertTrue(all(r["new_name"].endswith(".xml") for r in preview["rows"]))
            self.assertEqual({r["verified_boot_state"] for r in preview["rows"]}, {"orange", "未提供"})
            self.assertEqual(preview["stats"]["vbs_orange"], 1)
            self.assertEqual(preview["stats"]["vbs_unknown"], 1)
            self.assertEqual(preview["stats"]["vbs_green"], 0)
            mapping = execute_rename(job, preview)
            self.assertEqual(mapping["stats"]["success"], 2)
            self.assertFalse(mapping["stats"]["failed"])
            after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir()}
            self.assertEqual(before, after)
            self.assertTrue(out.exists())
            self.assertTrue(Path(mapping["mapping_csv"]).exists())
            self.assertTrue(Path(mapping["mapping_md"]).exists())
            for row in mapping["rows"]:
                self.assertTrue(Path(row["new_path"]).exists())

    def test_inplace_requires_confirmation_and_preserves_content(self):
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as op_td:
            d = Path(td)
            manager, job = self.make_job(d)
            with patch("keylens.rename_ops.RENAME_ROOT", Path(op_td)):
                with self.assertRaises(ValueError):
                    manager.start_rename(job.id, mode="inplace", confirm_inplace=False)
                preview = build_preview(job, mode="inplace")
                self.assertTrue(all(r["status"] == "ready" for r in preview["rows"]))
                before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir()}
                mapping = execute_rename(job, preview)
            self.assertEqual(mapping["stats"]["success"], 2)
            self.assertEqual(mapping["mode"], "inplace")
            self.assertTrue(mapping["backup_manifest"])
            self.assertTrue(Path(mapping["backup_manifest"]).exists())
            self.assertEqual(len(list(d.iterdir())), 2)
            # Names changed, bytes did not.
            for row in mapping["rows"]:
                self.assertTrue(Path(row["new_path"]).exists())
            after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir()}
            self.assertNotEqual(set(before), set(after))
            self.assertEqual(sorted(before.values()), sorted(after.values()))

    def test_google_and_oneplus_names_are_separate(self):
        self.assertEqual(vendor_label({"vendor": {"category": "google"}}), "Google")
        self.assertEqual(vendor_label({"vendor": {"category": "oneplus"}}), "OnePlus")
        self.assertEqual(vendor_label({"vendor": {"category": "xiaomi"}}), "小米")
        self.assertNotEqual(vendor_label({"vendor": {"category": "google"}}),
                            vendor_label({"vendor": {"category": "oneplus"}}))

    def test_upload_batch_explains_inplace_unavailable(self):
        import base64
        with tempfile.TemporaryDirectory() as td:
            manager = JobManager(str(ROOT), self.ref)
            manager.set_mode("local")
            data = base64.b64encode((ROOT / "有效密钥参考" / "keybox.xml").read_bytes()).decode()
            sources, errors = manager.build_sources_from_uploads(
                [{"name": "keybox.xml", "data_base64": data}], [], [])
            self.assertFalse(errors)
            job = manager.submit(sources, {"mode": "summary"}, mode="local")
            wait_job(job)
            preview = build_preview(job, mode="copy")
            self.assertFalse(preview["inplace_available"])
            self.assertEqual(preview["stats"]["inplace_eligible"], 0)
            self.assertIn("本机路径", preview["inplace_note"])
            self.assertEqual(preview["rows"][0]["status"], "ready")

    def test_partial_selection_renames_only_selected(self):
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            d = Path(td)
            _, job = self.make_job(d)
            selected = job.results[0]["id"]
            preview = build_preview(job, mode="copy", selected_ids=[selected], copy_dir=str(Path(out_td) / "part"))
            self.assertEqual(len(preview["rows"]), 1)
            mapping = execute_rename(job, preview)
            self.assertEqual(mapping["stats"]["total"], 1)
            self.assertEqual(mapping["stats"]["success"], 1)


if __name__ == "__main__":
    unittest.main()
