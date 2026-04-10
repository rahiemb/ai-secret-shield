# API & Public Interface Specification

This document details the public API surface of the AI Secret Shield proxy layer and how intercepted events are presented back to the LLM agent runtime.

## Core Philosophy: Structured Rejection

A major pitfall of traditional security wrappers when interacting with autonomous agents is that they fail silently or violently crash the runtime context. If an LLM encounters a generic failure or a silent drop, it will often assume the file is empty or spiral into a loop of blind retry attempts.

AI Secret Shield is built around **Structured Rejection**. When a sensitive operation is intercepted, we raise exceptions or return outputs that clearly inform the LLM logic about *why* the operation was blocked. This enables the agent to gracefully pivot and continue its broader task safely.

## Python Integration Layer

For agents utilizing the provided Python pip-installable wrappers or framework integrations (e.g., LangGraph), the core contract is the `BlockedAccessError` exception.

### `BlockedAccessError` Exception

```python
from secret_shield.exceptions import BlockedAccessError

class BlockedAccessError(Exception):
    """
    Raised when AI Secret Shield intercepts a sensitive filesystem or environment operation.
    """
    def __init__(
        self, 
        rule_fired: str, 
        severity: str, 
        context: dict, 
        suggestion: str
    ):
        self.rule_fired = rule_fired
        self.severity = severity
        self.context = context
        self.suggestion = suggestion
        
        super().__init__(
            f"[AI Secret Shield - {severity}] Blocked access to {context.get('path', 'unknown')} "
            f"due to rule '{rule_fired}'. Suggestion: {suggestion}"
        )
```

**Attributes:**
- `rule_fired` (str): The configuration rule that tripped (e.g., `default_deny_env_vars`, `policy_strict_ssh`).
- `severity` (str): Configured severity of the rule (`BLOCK`, `WARN`, `INFO`).
- `context` (dict): Operational context extracted from the frame, commonly containing:
    - `path`: The target path or key.
    - `operation`: The operation invoked (`open()`, `subprocess.run()`, `os.environ`).
    - `runtime`: Detected runtime or framework.
- `suggestion` (str): An LLM-friendly tip encouraging alternative task strategies without needing the raw credential.

## MCP Protocol Proxy Layer

For native MCP tool invocations (like Claude Code interacting with remote environments), returning Python exceptions isn't sufficient if we wrap standard transport pipes.

Instead, the proxy intercepts requests routing to standard tools (e.g., `read_file(path=".env")`), and synthetically formulates an MCP Tool Execution Response asserting the structured failure.

### Intercepted Tool Response Specification

We return valid JSON-RPC 2.0 representations designed to act as a successful tool invocation that explicitly emits the rejection explanation in the text payload. This ensures the AI directly ingests the logic without treating the entire server connection as failed.

```json
{
  "jsonrpc": "2.0",
  "id": "1",
  "result": {
    "content": [
      {
        "type": "text",
        "text": "🛡️ AI Secret Shield Intervention 🛡️\n\nBlocked Access: Attempted to read '.env'\nSeverity: BLOCK\nReason: Matches sensitive file policy 'default_deny_env_vars'\n\nAgent Suggestion: Please rely on mocked environment variables or configuration placeholders. Access to local secrets is prohibited."
      }
    ],
    "isError": true
  }
}
```

By formatting the intercepted log cleanly the LLM consumes the "Intervention" and inherently understands it must adopt a different sequence plan.
