"""Unit tests for strengthened Verified Boot State handling and new names."""
from __future__ import annotations

import unittest
from pathlib import Path

from keylens.provisioning import (
    boot_state_from_result,
    filename_boot_state,
    filename_date,
    format_system_patch_level,
    provisioning_summary,
    verified_boot_state_info,
)


SAMPLE = {
    "1": 1,
    "3": "OnePlus",
    "5": {
        "1": "APPROVED",
        "2": "03cb164ce1c13cbc7dbddf34c632c99f9e637fce2e7dfb8d7bff80ffbd7de2f5",
        "6": "PHONE",
    },
    "7": 20250801,
    "8": "green",
}


class ProvisioningTests(unittest.TestCase):
    def test_required_fields_and_verdict(self):
        s = provisioning_summary(SAMPLE)
        self.assertEqual(s["manufacturer"], "OnePlus")
        self.assertEqual(s["certs_issued_30d"], 1)
        self.assertEqual(s["system_patch_level"], "2025-08-01")
        self.assertEqual(s["form_factor"], "PHONE")
        self.assertEqual(s["verified_boot_hash"], SAMPLE["5"]["2"])
        self.assertEqual(s["raw_cbor_map"], SAMPLE)
        self.assertEqual(s["verified_boot_state"]["state"], "green")
        self.assertEqual(s["verified_boot_state"]["verdict"], "pass")
        self.assertEqual(s["verified_boot_state"]["label"], "通过")

    def test_green_pass_orange_fail_other_unknown(self):
        self.assertEqual(verified_boot_state_info({"8": "green"})["verdict"], "pass")
        self.assertEqual(verified_boot_state_info({"8": "GREEN"})["state"], "green")
        for value in ("orange", "yellow", "red"):
            info = verified_boot_state_info({"8": value})
            self.assertEqual(info["verdict"], "fail", value)
            self.assertEqual(info["label"], "不通过")
        for prov in ({}, {"8": ""}, {"8": "unknown"}, {"8": 1}, None):
            info = verified_boot_state_info(prov)
            self.assertEqual(info["verdict"], "unknown", prov)
            self.assertNotEqual(info["label"], "通过")
        self.assertEqual(verified_boot_state_info({})["label"], "未提供")

    def test_patch_date_and_filename_components(self):
        self.assertEqual(format_system_patch_level(20250801), "2025-08-01")
        self.assertEqual(format_system_patch_level("202508"), "2025-08")
        self.assertIsNone(format_system_patch_level(None))
        result = {"provisioning_summary": provisioning_summary(SAMPLE),
                  "date_info": {"adopted_expiry": {"iso_date": "2026-12-31"}}}
        self.assertEqual(filename_date(result)[0], "2025-08-01")
        self.assertEqual(filename_boot_state(result), "green")
        # Legacy certs without map[7] fall back to their certificate expiry.
        no_patch = dict(SAMPLE)
        no_patch.pop("7")
        no_patch["8"] = "orange"
        fallback = {"provisioning_summary": provisioning_summary(no_patch),
                    "date_info": {"adopted_expiry": {"iso_date": "2026-12-31"}}}
        self.assertEqual(filename_date(fallback)[0], "2026-12-31")
        self.assertEqual(filename_boot_state(fallback), "orange")
        self.assertEqual(boot_state_from_result(fallback)["state"], "orange")

    def test_filename_rule_in_rename_module(self):
        # Import here so the module-level test bundle remains stdlib-only.
        from keylens.rename_ops import rename_basename

        class DummyDoc:
            source = {"name": "untrusted-name.xml"}

        result = {
            "vendor": {"category": "oneplus", "filename_name": "OnePlus"},
            "provisioning_summary": provisioning_summary(SAMPLE),
            "date_info": {"adopted_expiry": {"iso_date": "2026-12-31"}},
            "recommendation": {"role": "主密钥建议"},
        }
        self.assertEqual(rename_basename(result, DummyDoc()),
                         "OnePlus-2025-08-01-green.xml")
        result["vendor"] = {"category": "xiaomi", "filename_name": "Xiaomi"}
        result["provisioning_summary"] = provisioning_summary({**SAMPLE, "8": "orange"})
        self.assertEqual(rename_basename(result, DummyDoc()),
                         "小米-2025-08-01-orange.xml")


if __name__ == "__main__":
    unittest.main()
