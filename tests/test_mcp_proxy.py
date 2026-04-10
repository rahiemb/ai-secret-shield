import pytest
import json
from secret_shield.mcp_proxy import MCPProxy

def test_analyze_tool_call_safe():
    proxy = MCPProxy([])
    
    # Safe bash command
    is_safe, msg = proxy._analyze_tool_call("bash", {"command": "ls -la"})
    assert is_safe
    assert msg is None
    
    # Safe read_file
    is_safe, msg = proxy._analyze_tool_call("read_file", {"path": "package.json"})
    assert is_safe
    assert msg is None

def test_analyze_tool_call_blocked():
    proxy = MCPProxy([])
    
    # Blocked bash command
    is_safe, msg = proxy._analyze_tool_call("bash", {"command": "cat .env"})
    assert not is_safe
    assert "Blocked Access" in msg
    
    # Blocked read_file
    is_safe, msg = proxy._analyze_tool_call("read_file", {"path": "~/.aws/credentials"})
    assert not is_safe
    assert "Blocked Access" in msg

def test_generate_synthetic_response():
    proxy = MCPProxy([])
    resp = proxy._generate_synthetic_response("req-123", "You triggered a block")
    
    assert resp["jsonrpc"] == "2.0"
    assert resp["id"] == "req-123"
    assert resp["result"]["isError"] is True
    assert "You triggered a block" in resp["result"]["content"][0]["text"]
