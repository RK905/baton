# Agent integrations

Baton speaks MCP, so any MCP-capable agent can create and receive packets. Each folder has a drop-in config.

| Agent | Folder | How |
|---|---|---|
| Claude Code | [`claude-code/`](claude-code) | `/plugin marketplace add RK905/baton` → `/plugin install baton@baton` |
| Claude Desktop | [`claude-desktop/`](claude-desktop) | merge `claude_desktop_config.json` |
| Cursor | [`cursor/`](cursor) | `~/.cursor/mcp.json` + `.cursor/rules/baton.mdc` |
| VS Code (Copilot agent) | [`vscode/`](vscode) | `.vscode/mcp.json` |
| Windsurf | [`windsurf/`](windsurf) | `~/.codeium/windsurf/mcp_config.json` |
| OpenAI Codex CLI | [`codex/`](codex) | `~/.codex/config.toml` + `AGENTS.md` |
| Gemini CLI | [`gemini-cli/`](gemini-cli) | `~/.gemini/settings.json` + `GEMINI.md` |
| Zed | [`zed/`](zed) | `context_servers` in settings |
| Anything else | [`AGENTS.md`](AGENTS.md) | MCP stdio: `npx -y @geeksdobyte/baton-mcp`, or the `baton` CLI |
| Python agents (LangGraph, CrewAI, OpenAI Agents SDK, custom) | [`../sdks/python`](../sdks/python) | `pip install` the SDK, call the team server |

> All configs run the published MCP server with `npx -y @geeksdobyte/baton-mcp` (Node.js 20.11+). To run a local
> build instead, use `node /absolute/path/to/baton/packages/mcp/dist/index.js` after `pnpm install && pnpm build`.

Set `BATON_AGENT` so packets record which tool authored them, and `BATON_ROOTS` (colon-separated) if the agent's
working directory isn't the repository root you want sources verified against.
