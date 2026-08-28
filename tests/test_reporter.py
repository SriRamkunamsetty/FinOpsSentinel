import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from myModule.reporter import FinOpsReporter


class ReporterTestCase(unittest.TestCase):
    def setUp(self):
        self.workdir = tempfile.TemporaryDirectory()
        self.previous_cwd = os.getcwd()
        os.chdir(self.workdir.name)
        self.output_dir = Path(self.workdir.name) / "reports"
        self.reporter = FinOpsReporter(output_dir=str(self.output_dir))

    def tearDown(self):
        os.chdir(self.previous_cwd)
        self.workdir.cleanup()

    @patch("myModule.azure_scanner.AzureResourceScanner")
    def test_successful_scan_writes_versioned_unified_schema(self, scanner_class):
        scanner_class.return_value.scan_all.return_value = [
            {
                "resource_id": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/disks/disk",
                "name": "disk",
                "resource_group": "rg",
                "type": "Unattached Managed Disk",
                "estimated_monthly_cost_usd": 1.60,
            }
        ]

        self.reporter.export_reports(subscription_id="sub", mode="DRY-RUN (SAFE)")

        report = json.loads((self.output_dir / "audit_latest.json").read_text(encoding="utf-8"))
        self.assertEqual(report["schema_version"], "1.0")
        self.assertEqual(report["scan_status"], "SUCCESS")
        self.assertEqual(report["total_orphaned_assets"], 1)
        self.assertEqual(report["findings"][0]["resource_id"].split("/")[-1], "disk")
        self.assertEqual(report["actions"], [])

        markdown = (self.output_dir / "report_latest.md").read_text(encoding="utf-8")
        self.assertIn("Scan Status:** `SUCCESS`", markdown)
        self.assertIn("| `disk` |", markdown)

    @patch("myModule.azure_scanner.AzureResourceScanner")
    def test_failed_scan_never_reports_clean_subscription(self, scanner_class):
        scanner_class.side_effect = RuntimeError("Azure unavailable")

        self.reporter.export_reports(subscription_id="sub", mode="LIVE APPLY")

        report = json.loads((self.output_dir / "audit_latest.json").read_text(encoding="utf-8"))
        self.assertEqual(report["scan_status"], "FAILED")
        self.assertIsNone(report["total_orphaned_assets"])
        markdown = (self.output_dir / "report_latest.md").read_text(encoding="utf-8")
        self.assertIn("Scan failed", markdown)
        self.assertNotIn("No active orphaned assets were found", markdown)

    def test_savings_are_counted_only_for_truthful_outcomes(self):
        self.reporter.log_action(
            "delete_azure_resource",
            {"resource_type": "disk"},
            {"status": "error", "estimated_monthly_cost_usd": 1.60},
            "EXECUTED",
        )
        self.assertEqual(self.reporter.realized_savings_usd, 0.0)

        self.reporter.log_action(
            "delete_azure_resource",
            {"resource_type": "disk"},
            {"status": "success", "dry_run": True, "estimated_monthly_cost_usd": 1.60},
            "EXECUTED",
        )
        self.assertEqual(self.reporter.potential_savings_usd, 1.60)
        self.assertEqual(self.reporter.realized_savings_usd, 0.0)

        self.reporter.log_action(
            "delete_azure_resource",
            {"resource_type": "public_ip"},
            {"status": "success", "estimated_monthly_cost_usd": 3.60},
            "EXECUTED",
        )
        self.assertEqual(self.reporter.realized_savings_usd, 3.60)


if __name__ == "__main__":
    unittest.main()
