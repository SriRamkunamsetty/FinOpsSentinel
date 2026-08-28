# /usr/bin/env python3

try:
    import sys
    import json
    import argparse
    import subprocess
    from myModule.ai_auditor import FinOpsAIAuditor
    from myModule.tools import ToolRegistry
    from myModule.guardrails import SafetyGuardrailInterceptor
    from myModule.reporter import FinOpsReporter
except ModuleNotFoundError :
    print('[WARNING] Module not found')
    exit()
except Exception as e :
    print(f'[WARNING] : {e}')
    exit()

BANNER = """
====================================================================
  ███████╗██╗███╗   ██╗██████╗ ██████╗ ███████╗███╗   ██╗████████╗
  ██╔════╝██║████╗  ██║██╔══██╗██╔══██╗██╔════╝████╗  ██║╚══██╔══╝
  █████╗  ██║██╔██╗ ██║██║  ██║██████╔╝███████╗██╔██╗ ██║   ██║   
  ██╔══╝  ██║██║╚██╗██║██║  ██║██╔═══╝ ╚════██║██║╚██╗██║   ██║   
  ██║     ██║██║ ╚████║██████╔╝██║     ███████║██║ ╚████║   ██║   
  ╚═╝     ╚═╝╚═╝  ╚═══╝╚═════╝ ╚═╝     ╚══════╝╚═╝  ╚═══╝   ╚═╝   
             Autonomous Multi-Cloud FinOps & Security AI Agent
====================================================================
"""

MAX_HISTORY_MESSAGES = 100


def parse_tool_arguments(raw_arguments):
    """Parse and validate the JSON object returned by the model."""
    if isinstance(raw_arguments, str):
        raw_arguments = json.loads(raw_arguments)
    if not isinstance(raw_arguments, dict):
        raise ValueError("tool arguments must be a JSON object")
    return raw_arguments


def trim_message_history(messages):
    """Bound conversation growth while preserving the system message."""
    if len(messages) <= MAX_HISTORY_MESSAGES:
        return messages
    system_message = messages[0] if messages and messages[0].get("role") == "system" else None
    recent_messages = messages[-(MAX_HISTORY_MESSAGES - (1 if system_message else 0)) :]
    return ([system_message] if system_message else []) + recent_messages


def main():
    parser = argparse.ArgumentParser(
        description="FinOpsSentinel: Autonomous Multi-Cloud AI Agent for FinOps & Governance",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--apply", action="store_true", help="Execute live remediation actions (default: dry-run mode)")
    args = parser.parse_args()

    print(BANNER)

    dry_run_mode = not args.apply
    mode_str = "DRY-RUN (SAFE)" if dry_run_mode else "LIVE APPLY"

    print(f"⚙️  Execution Mode  : [{mode_str}]")
    print(f"🔒 Safety Guardrails: [ACTIVE - HITL ENABLED]")

    # Fetch Active Azure Subscription ID
    try:
        sub_info = subprocess.check_output("az account show", shell=True)
        subscription_id = json.loads(sub_info)["id"]
        print(f"🔑 Active Azure Sub : {subscription_id}\n")
    except Exception:
        print("⚠️  Azure CLI not logged in. Running in Multi-Cloud Sandbox Mode.\n")
        subscription_id = "sandbox-sub-0000"

    auditor = FinOpsAIAuditor()
    registry = ToolRegistry(subscription_id=subscription_id, dry_run=dry_run_mode)
    guardrail = SafetyGuardrailInterceptor(dry_run=dry_run_mode)
    reporter = FinOpsReporter()

    messages = []
    print("🤖 FinOpsSentinel Ready! (Type 'exit' or 'quit' to end session)\n")

    try:
        while True:
            user_input = input("👤 You > ").strip()
            if not user_input:
                continue
            if user_input.lower() in ["exit", "quit", "q"]:
                print("👋 Ending FinOpsSentinel session...")
                break

            messages.append({"role": "user", "content": user_input})

            while True:
                messages = trim_message_history(messages)
                try:
                    response_message = auditor.run_agent_step(messages)
                except Exception as exc:
                    result = {"status": "error", "message": f"Agent request failed: {exc}"}
                    reporter.log_action("agent_step", {}, result, status="FAILED")
                    print(f"\n❌ Agent request failed: {exc}\n")
                    break

                msg_dict = {"role": "assistant"}
                if response_message.content:
                    msg_dict["content"] = response_message.content
                if response_message.tool_calls:
                    msg_dict["tool_calls"] = [
                        {
                            "id": tc.id,
                            "type": tc.type,
                            "function": {
                                "name": tc.function.name,
                                "arguments": tc.function.arguments,
                            },
                        }
                        for tc in response_message.tool_calls
                    ]
                messages.append(msg_dict)

                if response_message.tool_calls:
                    for tool_call in response_message.tool_calls:
                        func_name = getattr(tool_call.function, "name", "unknown")
                        try:
                            call_args = parse_tool_arguments(tool_call.function.arguments)
                            is_allowed, status_msg = guardrail.validate_and_intercept(func_name, call_args)
                            if not is_allowed:
                                result = {"status": "blocked", "reason": status_msg}
                                action_status = "BLOCKED"
                            else:
                                result = registry.execute_tool(func_name, call_args)
                                action_status = "EXECUTED" if result.get("status") == "success" else "FAILED"
                        except (TypeError, ValueError, json.JSONDecodeError) as exc:
                            call_args = {}
                            result = {"status": "error", "message": f"Invalid tool call: {exc}"}
                            action_status = "FAILED"
                        except Exception as exc:
                            result = {"status": "error", "message": f"Tool execution failed: {exc}"}
                            action_status = "FAILED"

                        reporter.log_action(func_name, call_args, result, status=action_status)
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": tool_call.id,
                                "name": func_name,
                                "content": json.dumps(result),
                            }
                        )
                    continue

                print(f"\n🤖 Agent > {response_message.content}\n")
                break

    except KeyboardInterrupt:
        print("\n👋 Session interrupted.")
    finally:
        reporter.export_reports(subscription_id=subscription_id, mode=mode_str)

if __name__ == "__main__":
    main()
