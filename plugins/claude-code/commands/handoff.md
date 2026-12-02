---
description: Package this session into a Baton handoff packet for a teammate, another agent, or future you
argument-hint: "[to <email|team:slug|me>] [title]"
allowed-tools: mcp__baton__handoff_create, mcp__baton__handoff_redact, mcp__baton__handoff_send, mcp__baton__handoff_list
---
Hand off the current session using the Baton skill. Arguments: $ARGUMENTS

Follow the `handoff` skill exactly: draft with `handoff_create`, show me the preview and every redaction finding,
apply my edits, and call `handoff_send` only after I approve. If no recipient was given, ask whether to send to a file
(for myself / a quick share) or to the team server.
