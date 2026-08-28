import re


class SafetyGuardrailInterceptor:
    """Validate tool calls and enforce human approval for destructive operations."""

    RESOURCE_ID_PATTERN = re.compile(
        r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/[^/]+/.+$",
        re.IGNORECASE,
    )
    PROTECTED_TAGS = {
        "environment": {"prod", "production"},
        "donotdelete": {"true", "yes", "1"},
        "finopsexclusion": {"true", "yes", "1"},
    }

    def __init__(self, dry_run: bool = True):
        self.dry_run = dry_run
        self.protected_patterns = [r"prod", r"production", r"critical", r"db", r"database"]

    def is_protected_resource(self, resource_name: str | None) -> bool:
        """Check whether a name contains a configured protected-resource token."""
        if not resource_name:
            return False
        return any(re.search(pattern, resource_name, re.IGNORECASE) for pattern in self.protected_patterns)

    def has_exclusion_tags(self, tags: dict | None) -> bool:
        """Return true when tags explicitly mark a resource as production or excluded."""
        if not isinstance(tags, dict):
            return False
        for key, values in self.PROTECTED_TAGS.items():
            value = tags.get(key) or tags.get(next((candidate for candidate in tags if candidate.casefold() == key), ""))
            if value is not None and str(value).casefold() in values:
                return True
        return False

    def validate_resource_id(self, resource_id: str | None) -> bool:
        """Accept only full Azure resource IDs for tag operations."""
        return bool(resource_id and self.RESOURCE_ID_PATTERN.fullmatch(resource_id))

    def validate_and_intercept(self, tool_name: str, arguments: dict) -> tuple[bool, str]:
        """Return whether a tool call is allowed and explain the policy decision."""
        if tool_name in {"scan_orphaned_disks", "scan_unassigned_public_ips"}:
            return True, "SAFE_READ_ONLY"

        if tool_name == "tag_azure_resource":
            resource_id = arguments.get("resource_id")
            tags = arguments.get("tags")
            if not self.validate_resource_id(resource_id):
                return False, "BLOCKED: resource_id must be a full Azure resource ID"
            if not isinstance(tags, dict) or not tags:
                return False, "BLOCKED: non-empty tags are required"
            if self.is_protected_resource(resource_id) or self.has_exclusion_tags(tags):
                return False, "BLOCKED: protected resource or exclusion tags cannot be changed"
            return True, "SAFE_TAGGING"

        if tool_name == "delete_azure_resource":
            res_name = arguments.get("resource_name")
            res_group = arguments.get("resource_group")
            res_type = arguments.get("resource_type")
            if res_type not in {"disk", "public_ip"}:
                return False, "BLOCKED: unsupported resource type"
            if not isinstance(res_name, str) or not res_name or not isinstance(res_group, str) or not res_group:
                return False, "BLOCKED: resource_group and resource_name are required"
            if self.is_protected_resource(res_name) or self.is_protected_resource(res_group):
                print(
                    f"\n🚨 [GUARDRAIL BLOCK] Protected deletion target: '{res_name}' in group '{res_group}'"
                )
                return False, "BLOCKED: resource name or group matches protection rules"

            print("\n" + "!" * 60)
            print("🚨 HUMAN-IN-THE-LOOP (HITL) APPROVAL REQUIRED")
            print("!" * 60)
            print("  • Requested Action: DELETION")
            print(f"  • Target Resource : {res_name}")
            print(f"  • Resource Group  : {res_group}")
            print(f"  • Resource Type   : {res_type}")
            print(f"  • Mode            : {'DRY-RUN (Simulated)' if self.dry_run else 'LIVE APPLY (Permanent)'}")
            print("-" * 60)

            user_choice = input("👉 Confirm execution? Type 'YES' to approve, or press Enter to cancel: ").strip()
            if user_choice == "YES":
                print("✅ HITL Approval Granted by Engineer.")
                return True, "APPROVED_BY_HUMAN"
            print("❌ HITL Request Denied by Engineer.")
            return False, "DENIED_BY_HUMAN: deletion was not approved"

        return False, f"BLOCKED: unknown tool '{tool_name}'"
