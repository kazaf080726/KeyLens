"""Core unit tests (stdlib unittest)."""
from __future__ import annotations

import json
import copy
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in __import__("sys").path:
    __import__("sys").path.insert(0, str(ROOT))

from keylens import cbor, dates
from keylens.asn1 import (
    certificate_signature_check,
    parse_certificates_from_pem,
    parse_private_key_pem,
    self_signed_check,
)
from keylens.classify import analyze_document
from keylens.naming import new_basename, sanitize_component
from keylens.parser import parse_payload, split_pasted_text
from keylens.refs import ReferenceIndex
from keylens.resources import make_plan


REF_FIXTURES_PRESENT = (ROOT / "有效密钥参考" / "keybox.xml").is_file()


@unittest.skipUnless(REF_FIXTURES_PRESENT, "reference keybox fixtures are not included in the public source repository")
class CoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = ROOT
        cls.valid_path = ROOT / "有效密钥参考" / "keybox.xml"
        cls.invalid_path = ROOT / "无效密钥参考" / "keybox.xml"
        cls.valid_data = cls.valid_path.read_bytes()
        cls.invalid_data = cls.invalid_path.read_bytes()
        cls.valid_doc = parse_payload(cls.valid_data, {"name": "keybox.xml", "kind": "file"})[0][0]
        cls.invalid_doc = parse_payload(cls.invalid_data, {"name": "keybox.xml", "kind": "file"})[0][0]
        cls.ref = ReferenceIndex(str(ROOT))

    def test_asn1_and_chain(self):
        certs = parse_certificates_from_pem(self.valid_data.decode("utf-8"))
        self.assertEqual(len(certs), 4)
        self.assertEqual(certs[0].curve_name, "P-256")
        self.assertEqual(certs[2].curve_name, "P-384")
        self.assertTrue(certificate_signature_check(certs[0], certs[1])["ok"])
        self.assertTrue(certificate_signature_check(certs[2], certs[3])["ok"])
        self.assertTrue(self_signed_check(certs[-1])["ok"])
        private = parse_private_key_pem(self.valid_data.decode("utf-8"))
        self.assertEqual(private.curve_name, "P-256")
        self.assertEqual(private.derived_public_point, certs[0].public_point)

    def test_cbor_official_fields(self):
        prov = self.valid_doc.provisioning
        self.assertEqual(prov["3"], "Xiaomi")
        self.assertEqual(prov["7"], 20261101)
        self.assertEqual(prov["8"], "orange")
        self.assertEqual(prov["5"]["1"], "APPROVED")
        self.assertEqual(prov["1"], 2)

    def test_date_rule(self):
        # The sample's notAfter is 2026-12-21T18:45:43Z = 2026-12-22 02:45:43 +08.
        before = datetime(2026, 12, 22, 2, 0, tzinfo=timezone(timedelta(hours=8)))
        after = datetime(2026, 12, 22, 3, 0, tzinfo=timezone(timedelta(hours=8)))
        m1 = dates.validity_metrics(self.valid_doc.leaf.not_before_utc,
                                    self.valid_doc.leaf.not_after_utc, before)
        m2 = dates.validity_metrics(self.valid_doc.leaf.not_before_utc,
                                    self.valid_doc.leaf.not_after_utc, after)
        self.assertEqual(m1["phase"], "valid")
        self.assertEqual(m1["display"], "今天到期")
        self.assertEqual(m2["phase"], "expired")
        self.assertEqual(m2["display"], "已过期不足 1 天")
        self.assertIn("本地当前时间", dates.EXPIRY_RULE)

    def test_vendor_and_status(self):
        now = datetime(2026, 12, 11, 1, 30, tzinfo=timezone(timedelta(hours=8)))
        orange = analyze_document(self.valid_doc, self.ref, now)
        self.assertEqual(orange["vendor"]["category"], "xiaomi")
        self.assertEqual(orange["status"]["key"], "invalid")
        self.assertEqual(orange["verified_boot_state"]["state"], "orange")
        self.assertEqual(orange["verified_boot_state"]["verdict"], "fail")
        self.assertEqual(orange["expiry"]["expiry_date"], "2026-12-22")
        self.assertEqual(len(orange["layers"]), 11)
        # Make the decoded provisioning map green in memory to exercise the
        # current pass path without changing the certificate fixture.
        green_doc = copy.deepcopy(self.valid_doc)
        green_doc.provisioning["8"] = "green"
        valid = analyze_document(green_doc, self.ref, now)
        self.assertEqual(valid["status"]["key"], "valid")
        self.assertTrue(valid["usage"]["eligible"])
        self.assertEqual(valid["verified_boot_state"]["verdict"], "pass")
        self.assertEqual(valid["provisioning_summary"]["system_patch_level"], "2026-11-01")
        self.assertEqual(valid["provisioning_summary"]["certs_issued_30d"], 2)
        self.assertEqual(valid["provisioning_summary"]["verified_boot_hash"][:8], "79a2d5f2")
        missing = copy.deepcopy(self.valid_doc)
        missing.provisioning.pop("8", None)
        no_vbs = analyze_document(missing, self.ref, now)
        self.assertEqual(no_vbs["status"]["key"], "unknown")
        self.assertIn("Verified Boot State", no_vbs["status"]["reason"])
        self.assertFalse(no_vbs["usage"]["eligible"])
        yellow = copy.deepcopy(self.valid_doc)
        yellow.provisioning["8"] = "yellow"
        self.assertEqual(analyze_document(yellow, self.ref, now)["status"]["key"], "invalid")
        invalid = analyze_document(self.invalid_doc, self.ref, now)
        self.assertEqual(invalid["status"]["key"], "invalid")
        # OnePlus sample
        op_path = ROOT / "有效密钥参考" / "keybox (3).xml"
        op_doc = parse_payload(op_path.read_bytes(), {"name": op_path.name, "kind": "file"})[0][0]
        op = analyze_document(op_doc, self.ref, now)
        self.assertEqual(op["vendor"]["category"], "oneplus")

    def test_masking(self):
        now = datetime(2026, 12, 11, 1, 30, tzinfo=timezone(timedelta(hours=8)))
        result = analyze_document(self.valid_doc, self.ref, now, deep=True)
        result.pop("_doc", None)
        serialized = json.dumps(result, ensure_ascii=False)
        self.assertNotIn("MHcCAQEEIIuvgxxG", serialized)
        raw_layer = next(l for l in result["layers"] if l["id"] == "L0")
        self.assertIn("已等长脱敏", json.dumps(raw_layer, ensure_ascii=False))
        self.assertTrue(raw_layer["deep"]["raw_masked"].count("*") > 50)

    def test_date_candidates_patch_is_not_expiry(self):
        now = datetime(2026, 12, 11, 1, 30, tzinfo=timezone(timedelta(hours=8)))
        result = analyze_document(self.valid_doc, self.ref, now)
        adopted = result["date_info"]["adopted_expiry"]
        self.assertEqual(adopted["iso_date"], "2026-12-22")
        patch = [c for c in result["date_info"]["candidates"] if "字段 7" in c["source"]]
        self.assertTrue(patch)
        self.assertFalse(patch[0]["adopted"])
        self.assertIn("补丁", patch[0]["reason"])

    def test_missing_reference_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            idx = ReferenceIndex(tmp)
            self.assertFalse(idx.available)
            self.assertTrue(idx.warnings)
            now = datetime(2026, 12, 11, 1, 30, tzinfo=timezone(timedelta(hours=8)))
            green = copy.deepcopy(self.valid_doc)
            green.provisioning["8"] = "green"
            result = analyze_document(green, idx, now)
            self.assertIn(result["status"]["key"], ("valid", "unknown"))
            self.assertTrue(any("不联网" in x for x in result["unknowns"]))

    def test_plan_low_config(self):
        profile = {
            "logical_cores": 2, "physical_cores": 1, "available_memory_mb": 640,
            "cpu_load_percent": 20, "memory_load_percent": 70,
        }
        plan = make_plan(tasks=100, avg_key_length=6000, profile=profile)
        self.assertLessEqual(plan.workers, 2)
        self.assertGreaterEqual(plan.workers, 1)
        self.assertLessEqual(plan.batch_size, 16)
        deep = make_plan(tasks=100, avg_key_length=6000, profile=profile, deep=True)
        self.assertLessEqual(deep.workers, plan.workers)

    def test_generic_ambiguous_vendor_is_unknown(self):
        doc = parse_payload(
            "GOOGLE-ONE-PLUS-XIAOMI-DEMO-KEY-2026-12-31".encode("utf-8"),
            {"name": "generic.txt", "kind": "file"},
        )[0][0]
        self.assertEqual(doc.format, "generic_text")
        now = datetime(2026, 12, 11, 1, 30, tzinfo=timezone(timedelta(hours=8)))
        result = analyze_document(doc, self.ref, now)
        self.assertEqual(result["vendor"]["category"], "unknown")
        self.assertEqual(result["status"]["key"], "unknown")
        self.assertIn("普通文本密钥", result["one_line"])

    def test_malformed_gets_result_not_dropped(self):
        docs, errors = parse_payload(
            b"<AndroidAttestation><Keybox DeviceID='x'>",
            {"name": "broken.xml", "kind": "file"},
        )
        self.assertTrue(errors)
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0].format, "unknown")

    def test_split_paste(self):
        entries = split_pasted_text("key-one\nkey-two\n\nkey-three")
        self.assertEqual(len(entries), 2)  # blank line groups win
        entries = split_pasted_text("a\nb\nc")
        self.assertEqual(len(entries), 3)
        xml = "<AndroidAttestation><NumberOfKeyboxes>1</NumberOfKeyboxes><Keybox DeviceID=\"a\"></Keybox></AndroidAttestation>"
        self.assertEqual(split_pasted_text(xml)[0][0], "粘贴-XML-1")

    def test_filename_rules(self):
        self.assertEqual(sanitize_component("Google/One:Plus?"), "Google_One_Plus")
        self.assertEqual(sanitize_component("CON"), "_CON")
        result = {"vendor": {"filename_name": "Xiaomi"},
                  "date_info": {"adopted_expiry": {"iso_date": "2026-12-22"}},
                  "provisioning_summary": {"system_patch_level": "2026-11-01",
                                           "verified_boot_state": {"state": "orange"}}}
        self.assertEqual(new_basename(result, ".xml"), "Xiaomi-2026-11-01-orange.xml")


if __name__ == "__main__":
    unittest.main()
