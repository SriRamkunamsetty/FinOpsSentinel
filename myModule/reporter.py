import json
import os
from datetime import datetime, timezone
from typing import Any


class FinOpsReporter:
    """Track actions and export truthful JSON and Markdown audit reports."""

    SCHEMA_VERSION = "1.0"

    def __init__(self, output_dir: str = "reports"):
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)
        self.audit_log: list[dict[str, Any]] = []
        self.potential_savings_usd = 0.0
        self.realized_savings_usd = 0.0
        self.scan_status = "NOT_RUN"
        self.scan_error: str | None = None

    @property
    def total_savings_usd(self) -> float:
        """Backward-compatible alias for realized savings."""
        return self.realized_savings_usd

    def log_action(self, tool_name: str, args: dict, result: dict, status: str) -> None:
        """Record a tool action and count savings only from truthful outcomes."""
        result_status = str(result.get("status", "unknown")).lower()
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "tool": tool_name,
            "arguments": args,
            "status": status,
            "result": result,
        }
        self.audit_log.append(entry)

        if tool_name != "delete_azure_resource" or result_status != "success":
            return

        try:
            estimated_savings = float(
                result.get("estimated_monthly_cost_usd", args.get("estimated_monthly_cost_usd", 0.0))
            )
        except (TypeError, ValueError):
            estimated_savings = 0.0

        if result.get("dry_run"):
            self.potential_savings_usd += estimated_savings
        elif status == "EXECUTED":
            self.realized_savings_usd += estimated_savings

    def export_reports(self, subscription_id: str, mode: str) -> None:
        """Generate a consistent report without converting scan errors into clean results."""
        timestamp = datetime.now(timezone.utc)
        timestamp_str = timestamp.strftime("%Y%m%d_%H%M%S_%f")
        dry_run = mode.startswith("DRY-RUN")

        print("[STATUS] Re-scanning infrastructure to confirm state changes...")
        live_findings: list[dict[str, Any]] = []
        self.scan_status = "SUCCESS"
        self.scan_error = None

        try:
            from .azure_scanner import AzureResourceScanner

            scanner = AzureResourceScanner(subscription_id=subscription_id)
            scanned = scanner.scan_all()
            for item in scanned:
                res_name = item.get("name")
                res_type = item.get("type")
                est_cost = item.get("estimated_monthly_cost_usd", 0.0)
                live_findings.append(
                    {
                        "resource_id": item.get("resource_id"),
                        "resource_name": res_name,
                        "resource_group": item.get("resource_group"),
                        "resource_type": res_type,
                        "risk_level": "LOW",
                        "recommended_action": "TAG_FOR_DELETION",
                        "reasoning": f"The unattached/unassigned {res_type} poses a cost risk.",
                        "estimated_savings_usd": est_cost,
                        "dry_run_executed": dry_run,
                    }
                )
        except Exception as exc:
            self.scan_status = "FAILED"
            self.scan_error = f"{type(exc).__name__}: {exc}"
            print(f"[ERROR] Azure re-scan failed; findings are unavailable: {self.scan_error}")

        json_data = {
            "schema_version": self.SCHEMA_VERSION,
            "project": "FinOpsSentinel",
            "timestamp": timestamp.isoformat().replace("+00:00", "Z"),
            "scan_status": self.scan_status,
            "scan_error": self.scan_error,
            "dry_run": dry_run,
            "execution_mode": mode,
            "subscription_id": subscription_id,
            "total_orphaned_assets": len(live_findings) if self.scan_status == "SUCCESS" else None,
            "findings": live_findings,
            "actions": self.audit_log,
            "potential_savings_usd": round(self.potential_savings_usd, 2),
            "realized_savings_usd": round(self.realized_savings_usd, 2),
        }

        self._write_json("finops_audit_report.json", json_data, root=True)
        self._write_json("finops_audit_report.json", json_data)
        self._write_json("audit_latest.json", json_data)
        json_filename = os.path.join(self.output_dir, f"finops_audit_{timestamp_str}.json")
        self._write_json_path(json_filename, json_data)

        md_filename = os.path.join(self.output_dir, f"finops_report_{timestamp_str}.md")
        md_content = self._generate_markdown(subscription_id, mode, live_findings)
        with open(md_filename, "w", encoding="utf-8") as stream:
            stream.write(md_content)
        with open(os.path.join(self.output_dir, "report_latest.md"), "w", encoding="utf-8") as stream:
            stream.write(md_content)

        print("\n" + "=" * 50)
        print("[REPORT] FINOPSSENTINEL REPORT GENERATED")
        print("=" * 50)
        print(f"  • JSON Audit Log : {json_filename}")
        print(f"  • Markdown Report: {md_filename}")
        print(f"  • Potential Monthly Savings: ${round(self.potential_savings_usd, 2)} USD")
        print(f"  • Realized Monthly Savings: ${round(self.realized_savings_usd, 2)} USD")
        print("=" * 50 + "\n")

    def _write_json(self, filename: str, data: dict[str, Any], root: bool = False) -> None:
        path = filename if root else os.path.join(self.output_dir, filename)
        self._write_json_path(path, data)

    @staticmethod
    def _write_json_path(path: str, data: dict[str, Any]) -> None:
        with open(path, "w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2)

    def _generate_markdown(
        self, subscription_id: str, mode: str, live_findings: list[dict[str, Any]]
    ) -> str:
        """Build a Markdown report that distinguishes clean, failed, and successful scans."""
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        md = f"""# FinOpsSentinel - Cloud Audit & Remediation Summary

**Date:** {now}  
**Subscription ID:** `{subscription_id}`  
**Execution Mode:** `{mode}`  
**Scan Status:** `{self.scan_status}`
**Potential Monthly Savings:** **${self.potential_savings_usd:.2f} USD**
**Realized Monthly Savings:** **${self.realized_savings_usd:.2f} USD**

---

## Live Findings

"""
        if self.scan_status != "SUCCESS":
            md += (
                "**Scan failed. Findings are unavailable; this report must not be interpreted as a clean subscription.**\n\n"
            )
            if self.scan_error:
                md += f"`{self.scan_error}`\n\n"
        elif not live_findings:
            md += "*No active orphaned assets were found by the completed scan.*\n\n"
        else:
            md += "| Resource Name | Resource Type | Risk Level | Recommended Action | Estimated Savings |\n"
            md += "| :--- | :--- | :--- | :--- | :--- |\n"
            for finding in live_findings:
                name = finding.get("resource_name", "")
                resource_type = finding.get("resource_type", "")
                risk = finding.get("risk_level", "")
                action = finding.get("recommended_action", "")
                savings = finding.get("estimated_savings_usd", 0.0)
                md += f"| `{name}` | `{resource_type}` | `{risk}` | `{action}` | `${savings:.2f} USD` |\n"
            md += "\n"

        md += """## Action Log Details

| Timestamp (UTC) | Tool Name | Target Resource / Arguments | Execution Status |
| :--- | :--- | :--- | :--- |
"""
        for item in self.audit_log:
            timestamp = item["timestamp"].split("T", 1)[-1][:8]
            tool = item["tool"]
            status = item["status"]
            args = json.dumps(item["arguments"], sort_keys=True)
            status_badge = "EXECUTED" if status == "EXECUTED" else status
            md += f"| `{timestamp}` | `{tool}` | `{args}` | `{status_badge}` |\n"

        md += "\n---\n*Report auto-generated by FinOpsSentinel.*\n"
        return md
