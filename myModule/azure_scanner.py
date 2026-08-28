import json
import subprocess
from typing import Any

from azure.identity import DefaultAzureCredential
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.network import NetworkManagementClient


class AzureResourceScanner:
    """Scan Azure for orphaned resources within a subscription or resource group."""

    def __init__(self, subscription_id: str, credential: Any | None = None):
        self.subscription_id = subscription_id
        self.credential = credential or DefaultAzureCredential()
        self.compute_client = ComputeManagementClient(self.credential, self.subscription_id)
        self.network_client = NetworkManagementClient(self.credential, self.subscription_id)

    @staticmethod
    def _resource_group_from_id(resource_id: str | None) -> str | None:
        if not resource_id:
            return None
        parts = [part for part in resource_id.split("/") if part]
        try:
            index = next(index for index, part in enumerate(parts) if part.lower() == "resourcegroups")
            return parts[index + 1]
        except (StopIteration, IndexError):
            return None

    def scan_unattached_disks(self, resource_group: str | None = None) -> list[dict[str, Any]]:
        """Discover managed disks where ``managed_by`` is ``None``."""
        print("🔍 Scanning Azure Compute API for unattached Managed Disks...")
        disks = (
            self.compute_client.disks.list_by_resource_group(resource_group)
            if resource_group
            else self.compute_client.disks.list()
        )
        orphaned_disks = []
        for disk in disks:
            if disk.managed_by is None:
                orphaned_disks.append(
                    {
                        "resource_id": disk.id,
                        "name": disk.name,
                        "type": "Unattached Managed Disk",
                        "resource_group": self._resource_group_from_id(disk.id),
                        "size_gb": disk.disk_size_gb,
                        "location": disk.location,
                        "status": "Unattached",
                        "estimated_monthly_cost_usd": round((disk.disk_size_gb or 0) * 0.05, 2),
                    }
                )
        return orphaned_disks

    def scan_unassigned_public_ips(self, resource_group: str | None = None) -> list[dict[str, Any]]:
        """Discover public IPs where ``ip_configuration`` is ``None``."""
        print("🔍 Scanning Azure Network API for unassigned Public IPs...")
        public_ips = (
            self.network_client.public_ip_addresses.list(resource_group)
            if resource_group
            else self.network_client.public_ip_addresses.list_all()
        )
        orphaned_ips = []
        for ip in public_ips:
            if ip.ip_configuration is None:
                orphaned_ips.append(
                    {
                        "resource_id": ip.id,
                        "name": ip.name,
                        "type": "Unassigned Public IP",
                        "resource_group": self._resource_group_from_id(ip.id),
                        "ip_address": ip.ip_address or "Unassigned Static",
                        "location": ip.location,
                        "status": "Unassociated",
                        "estimated_monthly_cost_usd": 3.60,
                    }
                )
        return orphaned_ips

    def verify_unattached(
        self, resource_group: str, resource_name: str, resource_type: str
    ) -> bool:
        """Re-fetch a deletion target and confirm it is still unattached."""
        if resource_type == "disk":
            disk = self.compute_client.disks.get(resource_group, resource_name)
            return disk.managed_by is None
        if resource_type == "public_ip":
            public_ip = self.network_client.public_ip_addresses.get(resource_group, resource_name)
            return public_ip.ip_configuration is None
        raise ValueError(f"Unsupported resource type: {resource_type}")

    def scan_all(self, resource_group: str | None = None) -> list[dict[str, Any]]:
        """Execute a full scoped scan across supported resource types."""
        return self.scan_unattached_disks(resource_group) + self.scan_unassigned_public_ips(resource_group)


if __name__ == "__main__":
    try:
        sub_info = subprocess.check_output(["az", "account", "show", "--output", "json"], text=True)
        subscription_id = json.loads(sub_info)["id"]
        scanner = AzureResourceScanner(subscription_id=subscription_id)
        results = scanner.scan_all()
        print(f"\n🎯 SCAN COMPLETE: Found {len(results)} Orphaned Assets")
        print(json.dumps(results, indent=2))
    except Exception as exc:
        print(f"❌ Error during execution: {exc}")
        print("💡 Hint: configure Azure credentials and a valid subscription before scanning.")
