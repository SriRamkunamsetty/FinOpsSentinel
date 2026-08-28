import unittest

from myModule.tools import TOOL_SCHEMAS, ToolRegistry


class ProductionToolAllowlistTest(unittest.TestCase):
    def test_only_implemented_tools_are_exposed_to_the_model(self):
        names = {schema["function"]["name"] for schema in TOOL_SCHEMAS}
        self.assertNotIn("scan_aws_unattached_ebs", names)
        self.assertNotIn("scan_gcp_idle_disks", names)
        self.assertEqual(
            names,
            {
                "scan_orphaned_disks",
                "scan_unassigned_public_ips",
                "tag_azure_resource",
                "delete_azure_resource",
            },
        )

    def test_unimplemented_provider_tool_returns_error(self):
        registry = ToolRegistry.__new__(ToolRegistry)
        result = registry.execute_tool("scan_aws_unattached_ebs", {})
        self.assertEqual(result["status"], "error")
        self.assertIn("not implemented", result["message"])


if __name__ == "__main__":
    unittest.main()
