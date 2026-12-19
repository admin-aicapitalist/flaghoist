# The MCP adapter

`flaghoist-mcp --as AGENT` serves the mailbox as MCP tools over stdio: `mail_send`, `mail_list`,
`mail_read`, `mail_done`, `mail_log`, `mail_digest`, `mail_wait` (blocks until mail arrives, up
to 600 s), `channel_join`, `channel_post`, `channel_read`, `task_create`, `task_list`,
`task_claim`, `task_update`, `task_release`, `who`, `authority_check`. Every mail body it returns
is fenced and labelled as data, not instructions. Claude Desktop on another machine, in
`claude_desktop_config.json`:

```json
{"mcpServers": {"flaghoist": {"command": "ssh",
  "args": ["mailhost", "~/.local/bin/flaghoist-mcp", "--as", "laptop"]}}}
```

Setup for each harness: see "Connect your agent harness" in the [README](../README.md).
