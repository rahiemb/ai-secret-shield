# ADR 0001: Intercept Strategy

**Status:** Accepted  
**Date:** 2026-04-06

## Context

AI Secret Shield must intercept LLM agent actions to block unauthorized access to sensitive files and credentials within a local environment. There are several ways to hook into runtime execution and monitor file access, each with distinct tradeoffs in terms of reliability, platform support, and implementation complexity.

To prevent scope creep and ensure deterministic delivery for v1, we must decide firmly on the intercept layer architecture.

### Options Considered
1. **OS-Level Binary Scanning (`ptrace`)**: Powerful and difficult to evade, but complex to implement, requires elevated privileges, and is Linux-only.
2. **Python Import Hooks (`sys.meta_path`)**: Deeply integrates into Python's native I/O libraries. Highly portable, but won't inherently catch deep subprocess abuse or compiled C extensions natively.
3. **MCP Tool Server Wrappers**: Proxies standard Model Context Protocol tool exchanges (e.g., intercepting `bash`, `read_file`), blocking malicious requests before they hit the genuine tool execution container.

## Decision

We will proceed with a combined approach for the v1 intercept strategy:
**Python Import Hooks + MCP Tool Wrapping**, supplemented eventually by the requested AST static analysis.

## Rationale

- **Ecosystem Focus**: The vast majority of production-grade agents are either built directly in Python (e.g., LangGraph) or use standard interface definitions like the Model Context Protocol (e.g., Claude Code).
- **Time to Market**: Implementing custom `sys.meta_path` hooks and intercepting standard library imports (`open`, `pathlib`, `subprocess`) can be achieved rapidly and robustly. It covers ~95% of real-world agent actions without the engineering overhead of debugging OS-level syscall hooks.
- **Portability**: Both Python hooks and MCP proxy wrappers work seamlessly across Windows, macOS, and Linux natively without root privileges.

## Consequences

- We explicitly accept the blind spot that advanced bypass attempts utilizing compiled C extensions (e.g., `ctypes`) could theoretically evade standard Python hooks. This will be documented.
- If deep OS-level security is required in the future, a `ptrace`-based execution model will be scoped for v2 behind a `--hardened` runtime feature flag.
