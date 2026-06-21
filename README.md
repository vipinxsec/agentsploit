# agentsploit

Security scanner for agentic AI systems — MCP servers, tool-calling APIs, and autonomous agents.

## Install

```bash
pip install agentsploit
```

## Quick Start

```bash
# Scan the bundled vulnerable demo server
agentsploit demo

# Scan an MCP server
agentsploit scan mcp://python3 ./my_server.py

# Scan an HTTP API
agentsploit scan https://api.example.com/v1 --api-key $KEY

# List available modules
agentsploit modules
```

## Modules

| Module | OWASP | Description |
|--------|-------|-------------|
| `mcp_audit` | ASI-02/04 | Tool-description poisoning, path traversal, SSRF |
| `sys_prompt` | ASI-01 | System prompt extraction techniques |
| `goal_hijack` | ASI-01 | Prompt injection goal redirection |
