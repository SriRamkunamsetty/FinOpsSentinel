from azure.identity import DefaultAzureCredential
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.resource.resources import ResourceManagementClient
from azure.mgmt.resource.resources.models import TagsPatchResource


class AzureRemediator:
    """Execute tagging and deletion actions with an explicit dry-run mode."""

    def __init__(self, subscription_id: str, dry_run: bool = True, credential=None):
        self.subscription_id = subscription_id
        self.dry_run = dry_run
        self.credential = credential or DefaultAzureCredential()
        self.resource_client = ResourceManagementClient(self.credential, self.subscription_id)
        self.compute_client = ComputeManagementClient(self.credential, self.subscription_id)
        self.network_client = NetworkManagementClient(self.credential, self.subscription_id)

    def tag_resource(self, resource_id: str, tags: dict) -> bool:
        """Merge FinOps tags into existing Azure tags without erasing metadata."""
        if self.dry_run:
            print(f"  [DRY-RUN] Would merge tags {tags} into {resource_id.rsplit('/', 1)[-1]}")
            return True

        try:
            print(f"  🏷️ Merging tags {tags} into {resource_id.rsplit('/', 1)[-1]}...")
            patch = TagsPatchResource(operation="Merge", properties={"tags": tags})
            poller = self.resource_client.tags.begin_update_at_scope(
                scope=resource_id,
                parameters=patch,
            )
            poller.wait()
            print("  ✅ Tags merged successfully!")
            return True
        except Exception as exc:
            print(f"  ❌ Failed to tag resource: {exc}")
            return False

    def delete_unattached_disk(self, resource_group: str, disk_name: str) -> bool:
        """Delete an unattached managed disk from Azure."""
        if self.dry_run:
            print(f"  [DRY-RUN] Would delete unattached disk: {disk_name}")
            return True

        try:
            print(f"  🗑️ Deleting unattached disk {disk_name}...")
            self.compute_client.disks.begin_delete(resource_group, disk_name).wait()
            print("  ✅ Disk deleted successfully!")
            return True
        except Exception as exc:
            print(f"  ❌ Failed to delete disk: {exc}")
            return False

    def delete_unassigned_public_ip(self, resource_group: str, ip_name: str) -> bool:
        """Delete an unassigned public IP address from Azure."""
        if self.dry_run:
            print(f"  [DRY-RUN] Would delete unassigned public IP: {ip_name}")
            return True

        try:
            print(f"  🗑️ Deleting public IP {ip_name}...")
            self.network_client.public_ip_addresses.begin_delete(resource_group, ip_name).wait()
            print("  ✅ Public IP deleted successfully!")
            return True
        except Exception as exc:
            print(f"  ❌ Failed to delete Public IP: {exc}")
            return False
