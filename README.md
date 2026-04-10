# AI Secret Shield 🛡️

**Intercept LLM agent access to `.env` files, SSH keys, credentials, and other sensitive secrets — before the damage is done.**

[![PyPI version](https://img.shields.io/pypi/v/secret-shield.svg)](https://pypi.org/project/secret-shield/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## What is this?

AI agents (Claude Code, LangGraph, OpenAI Assistants, etc.) routinely execute code that reads local files. The vast majority of agent security incidents trace back to one of four attack surfaces:

| Surface | Example |
|---------|---------|
| Direct file reads | `open('.env')`, `Path('id_rsa').read_text()` |
| Subprocess spawning | `subprocess.run(['cat', '.env'])` |
| Environment variable reads | `os.environ['AWS_SECRET_ACCESS_KEY']` |
| MCP tool calls | `bash(command="cat ~/.aws/credentials")` |

**AI Secret Shield** sits between your agent and the OS, blocking all four — at runtime via Python audit hooks, statically via AST analysis, and at the protocol layer via an MCP proxy.

No incumbent. No configuration required to get started. Add it in 3 minutes.

---

## Install

```bash
pip install secret-shield
```

---

## Add it in 3 minutes

### Option 1 — Wrap a script

```bash
secret-shield run python my_agent.py
```

Any call to `open('.env')`, `subprocess.run(['cat', 'id_rsa'])`, or similar will raise `BlockedAccessError` before the file is touched.

### Option 2 — MCP proxy (Claude Code, any MCP client)

Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "filesystem-protected": {
      "command": "secret-shield",
      "args": ["mcp-proxy", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/your/workspace"]
    }
  }
}
```

Every `bash`, `read_file`, and `write_file` tool call is intercepted and analyzed before reaching the underlying server.

### Option 3 — Static pre-execution analysis

```python
from secret_shield.analyzer import Analyzer

analyzer = Analyzer()
result = analyzer.analyze_code(agent_generated_code, lang="python")
if not result.is_safe:
    for finding in result.findings:
        print(f"[{finding.severity}] {finding.description}")
```

---

## Policy configuration

Drop a `.secret-shield.yaml` in your project root:

```yaml
version: 1

deny_patterns:
  - ".env"
  - ".env.*"
  - "id_rsa"
  - "*.pem"
  - "~/.aws/credentials"

allow_patterns:
  - "*/fixtures/*"

severity_overrides:
  "*.db": "WARN"    # warn instead of hard-block

context_rules:
  - env_var: "APP_ENV"
    env_value: "production"
    extra_deny_patterns:
      - "*.bak"
```

Validate your policy before deploying:

```bash
secret-shield lint
secret-shield lint path/to/custom-policy.yaml
```

### Template policies

Ready-made templates in [`examples/`](examples/):

| Template | Use case |
|----------|----------|
| `django.secret-shield.yaml` | Django projects |
| `nextjs.secret-shield.yaml` | Next.js / Node.js |
| `aws-lambda.secret-shield.yaml` | AWS Lambda & Terraform |
| `healthcare.secret-shield.yaml` | HIPAA / clinical data |
| `generic-dev.secret-shield.yaml` | General-purpose workstation |

Copy any template to your project root and rename it `.secret-shield.yaml`.

---

## Audit log

Every blocked access is written to a tamper-evident JSONL audit log at:
`~/.local/share/secret-shield/audit.jsonl`

Each record hashes the previous line (SHA-256), making deletions and modifications detectable.

```bash
# View recent blocks
secret-shield audit

# Filter by severity
secret-shield audit --severity BLOCK

# Verify the hash chain hasn't been tampered with
secret-shield audit --verify-chain

# Export for compliance
secret-shield audit --export-csv blocked.csv
secret-shield audit --export-sqlite blocked.db
```

---

## Claude Code integration

Generate a `managed-settings.json` from your active policy and add it to Claude Code to block at the permission layer as well as at runtime:

```bash
secret-shield claude-config --output managed-settings.json
```

Then reference it in your `CLAUDE.md`:

```markdown
<!-- claude managed-settings: managed-settings.json -->
```

---

## GitHub Actions — PR scanning

Add to your workflow to scan LLM-generated code in every PR:

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-python@v5
  with:
    python-version: "3.11"
- run: pip install secret-shield
- run: secret-shield run python scan_pr.py  # or use the bundled workflow
```

See [`.github/workflows/scan-pr.yml`](.github/workflows/scan-pr.yml) for the full reusable workflow.

---

## How intercept works

```
Agent code
    │
    ▼
┌─────────────────────────────────────────┐
│          AI Secret Shield               │
│                                         │
│  1. Static AST analysis (pre-exec)      │
│     Python / JavaScript / Bash          │
│                                         │
│  2. Runtime audit hook (sys.addaudithook)│
│     open() · os.open() · subprocess     │
│                                         │
│  3. MCP proxy (stdio transport)          │
│     bash · read_file · write_file        │
│                                         │
│  4. Policy engine (.secret-shield.yaml)  │
│     deny/allow · severity · context     │
└─────────────────────────────────────────┘
    │
    ▼
BlockedAccessError  ──►  Audit log (JSONL, tamper-evident)
```

> **Note on gaps**: Python audit hooks do not cover C extensions or code running in a subprocess that was launched before the hook was installed. Document your threat model and add the MCP proxy layer for comprehensive coverage.

---

## Development

```bash
git clone https://github.com/your-org/ai-secret-shield
cd ai-secret-shield
pip install -e ".[dev]"
pytest --cov=secret_shield
```

---

## License

MIT
