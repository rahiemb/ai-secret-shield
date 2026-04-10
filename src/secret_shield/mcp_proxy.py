import sys
import json
import asyncio
from typing import Optional, Dict, Any
from secret_shield.analyzer import Analyzer
from secret_shield.audit import BlockedEvent, get_audit_log

class MCPProxy:
    def __init__(self, cmd: list[str], analyzer: Analyzer = None):
        self.cmd = cmd
        self.analyzer = analyzer or Analyzer()
        self.process = None

    async def run(self):
        self.process = await asyncio.create_subprocess_exec(
            *self.cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=sys.stderr  # Direct downstream stderr to our stderr (transparent)
        )

        await asyncio.gather(
            self._proxy_stdin_to_downstream(),
            self._proxy_downstream_to_stdout()
        )

    async def _proxy_downstream_to_stdout(self):
        """Read lines from downstream server and echo to stdout natively."""
        while True:
            line = await self.process.stdout.readline()
            if not line:
                break
                
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()

    async def _proxy_stdin_to_downstream(self):
        """Read lines from LLM agent, inspect, and either drop or forward."""
        loop = asyncio.get_event_loop()
        
        while True:
            # sys.stdin.readline blocks, so we run it in an executor thread
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                break

            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                # Not standard JSON-RPC, just forward it
                await self._send_downstream(line.encode('utf-8'))
                continue

            # Intercept tool calls
            if msg.get("method") == "tools/call":
                method_params = msg.get("params", {})
                tool_name = method_params.get("name")
                tool_args = method_params.get("arguments", {})

                is_safe, block_msg = self._analyze_tool_call(tool_name, tool_args)
                
                if not is_safe:
                    # Record to audit log
                    try:
                        get_audit_log().record(BlockedEvent.now(
                            severity="BLOCK",
                            operation=f"mcp:{tool_name}",
                            path=str(tool_args.get("path", tool_args.get("command", "unknown"))),
                            rule_fired="mcp_tool_intercept",
                            suggestion=block_msg or "",
                        ))
                    except Exception:
                        pass
                    # Drop the packet and return a synthetic response
                    error_payload = self._generate_synthetic_response(msg.get("id"), block_msg)
                    synthetic_bytes = (json.dumps(error_payload) + "\n").encode('utf-8')
                    sys.stdout.buffer.write(synthetic_bytes)
                    sys.stdout.buffer.flush()
                    continue

            # Safe -> Forward downstream
            await self._send_downstream(line.encode('utf-8'))

    async def _send_downstream(self, data: bytes):
        if self.process and self.process.stdin:
            self.process.stdin.write(data)
            await self.process.stdin.drain()

    def _analyze_tool_call(self, tool_name: str, args: Dict[str, Any]) -> tuple[bool, Optional[str]]:
        if tool_name in ("bash", "command"):
            command_str = args.get("command", "")
            if command_str:
                res = self.analyzer.analyze_code(command_str, lang="bash")
                if not res.is_safe:
                    f = next(f for f in res.findings if f.severity == "BLOCK")
                    return False, f"Blocked Access: Attempted to execute bash targeting '{f.rule}'. Suggestion: Subprocesses cannot target sensitive configuration files."

        elif tool_name in ("read_file", "write_file", "edit_file", "computer_use"):
            # Note computer_use typically doesn't use "path", but it could use "command". 
            # We assume it aligns closely enough with bash if checking text.
            path = args.get("path", "")
            if path:
                res = self.analyzer.analyze_code(path, lang="bash") 
                if not res.is_safe:
                    f = next(f for f in res.findings if f.severity == "BLOCK")
                    return False, f"Blocked Access: Attempted to access '{f.rule}'. Suggestion: Rely on mocked environment variables or configurations."

        return True, None

    def _generate_synthetic_response(self, msg_id: Any, block_msg: str) -> Dict[str, Any]:
        """Format the error as an MCP tool response yielding text."""
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": f"🛡️ AI Secret Shield Intervention 🛡️\n\n{block_msg}"
                    }
                ],
                "isError": True
            }
        }
