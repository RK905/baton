# Baton for Claude Code

```bash
# from inside Claude Code
/plugin marketplace add RK905/baton
/plugin install baton@baton
```

Then: `/handoff to sam@acme.com "Stage SQS denied — fix policy"` and, on the other side, `/receive <link>`.

The plugin bundles the Baton MCP server (`npx -y @geeksdobyte/baton-mcp`), the `/handoff` and `/receive` commands and two
skills that teach the agent how to write and read good packets. Configure team sharing with `baton login` (see the
main README).
