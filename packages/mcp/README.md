# @geeksdobyte/baton-mcp

MCP server for [Baton](https://github.com/RK905/baton): hand off an agent session to a teammate or another agent as a
signed, redacted packet, and receive one safely.

```bash
# Claude Code
claude mcp add baton -- npx -y @geeksdobyte/baton-mcp
# any MCP client: command "npx", args ["-y", "@geeksdobyte/baton-mcp"]
```

Tools: `handoff_create`, `handoff_redact`, `handoff_send`, `handoff_receive`, `handoff_verify`, `handoff_query`,
`handoff_list`, `handoff_revoke`. Prompts: `handoff`, `receive`.

Env: `BATON_AGENT` (name recorded on packets), `BATON_ROOTS` (extra dirs for source verification),
`BATON_SERVER` / `BATON_API_KEY` (team server), `BATON_HOME` (default `~/.baton`). License: MIT.
