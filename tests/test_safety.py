import unittest
from unittest.mock import MagicMock, patch

from myModule.azure_scanner import AzureResourceScanner
from myModule.guardrails import SafetyGuardrailInterceptor
from myModule.remediator import AzureRemediator
from myModule.tools import ToolRegistry


class ScannerScopeTest(unittest.TestCase):
    def test_resource_group_is_forwarded_to_scoped_sdk_methods(self):
        scanner = AzureResourceScanner.__new__(AzureResourceScanner)
        scanner.compute_client = MagicMock()
        scanner.network_client = MagicMock()
        scanner.compute_client.disks.list_by_resource_group.return_value = []
        scanner.network_client.public_ip_addresses.list.return_value = []

        self.assertEqual(scanner.scan_unattached_disks("rg-a"), [])
        self.assertEqual(scanner.scan_unassigned_public_ips("rg-a"), [])
        scanner.compute_client.disks.list_by_resource_group.assert_called_once_with("rg-a")
        scanner.network_client.public_ip_addresses.list.assert_called_once_with("rg-a")


class RegistrySafetyTest(unittest.TestCase):
    def setUp(self):
        self.registry = ToolRegistry.__new__(ToolRegistry)
        self.registry.dry_run = False
        self.registry.scanner = MagicMock()
        self.registry.remediator = MagicMock()
        self.registry.scan_findings = {}

    def test_deletion_requires_a_currently_verified_scan_finding(self):
        blocked = self.registry.execute_tool(
            "delete_azure_resource",
            {"resource_group": "rg", "resource_name": "disk", "resource_type": "disk"},
        )
        self.assertEqual(blocked["status"], "blocked")
        self.registry.remediator.delete_unattached_disk.assert_not_called()

        self.registry.scanner.scan_unattached_disks.return_value = [
            {
                "name": "disk",
                "resource_group": "rg",
                "type": "Unattached Managed Disk",
                "estimated_monthly_cost_usd": 4.25,
            }
        ]
        self.registry.execute_tool("scan_orphaned_disks", {"resource_group": "rg"})
        self.registry.scanner.verify_unattached.return_value = True
        self.registry.remediator.delete_unattached_disk.return_value = True

        result = self.registry.execute_tool(
            "delete_azure_resource",
            {"resource_group": "rg", "resource_name": "disk", "resource_type": "disk"},
        )
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["estimated_monthly_cost_usd"], 4.25)
        self.registry.scanner.verify_unattached.assert_called_once_with("rg", "disk", "disk")
        self.registry.remediator.delete_unattached_disk.assert_called_once_with("rg", "disk")

    def test_scan_arguments_are_forwarded(self):
        self.registry.scanner.scan_unattached_disks.return_value = []
        self.registry.execute_tool("scan_orphaned_disks", {"resource_group": "rg-a"})
        self.registry.scanner.scan_unattached_disks.assert_called_once_with("rg-a")


class GuardrailTest(unittest.TestCase):
    def test_tag_requires_full_resource_id_and_non_empty_tags(self):
        guardrail = SafetyGuardrailInterceptor()
        allowed, reason = guardrail.validate_and_intercept(
            "tag_azure_resource", {"resource_id": "disk", "tags": {"Owner": "FinOps"}}
        )
        self.assertFalse(allowed)
        self.assertIn("full Azure resource ID", reason)

    @patch("builtins.input", return_value="YES")
    def test_delete_confirmation_is_case_sensitive_and_explicit(self, _input):
        guardrail = SafetyGuardrailInterceptor(dry_run=False)
        allowed, reason = guardrail.validate_and_intercept(
            "delete_azure_resource",
            {"resource_group": "rg", "resource_name": "disk", "resource_type": "disk"},
        )
        self.assertTrue(allowed)
        self.assertEqual(reason, "APPROVED_BY_HUMAN")


class RemediatorTaggingTest(unittest.TestCase):
    def test_tagging_uses_merge_patch(self):
        remediator = AzureRemediator.__new__(AzureRemediator)
        remediator.dry_run = False
        remediator.resource_client = MagicMock()
        remediator.resource_client.tags.begin_update_at_scope.return_value.wait.return_value = None

        self.assertTrue(
            remediator.tag_resource(
                "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/disks/disk",
                {"FinOpsSentinelStatus": "Orphaned"},
            )
        )
        call = remediator.resource_client.tags.begin_update_at_scope.call_args
        patch_resource = call.kwargs["parameters"]
        self.assertEqual(patch_resource.operation, "Merge")
        self.assertEqual(patch_resource.properties.tags["FinOpsSentinelStatus"], "Orphaned")


if __name__ == "__main__":
    unittest.main()
