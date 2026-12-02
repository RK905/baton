# Baton for VS Code (GitHub Copilot agent mode)

Copy `mcp.json` to `.vscode/mcp.json` in your workspace (or run **MCP: Add Server** and paste the server entry).
Copilot agent mode can then use `handoff_create`, `handoff_send`, `handoff_receive` and friends. The MCP prompts
`/mcp.baton.handoff` and `/mcp.baton.receive` are available in chat.

Add `AGENTS.md` guidance from `plugins/AGENTS.md` to `.github/copilot-instructions.md` for best results.
