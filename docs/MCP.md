# Claude Code, Codex and MCP

The stdio server exposes one read-only tool, `inspect_certificate`. The operator fixes its trusted policy at launch. The client supplies only a certificate envelope as text. The tool checks its signature and context and returns a receipt or a generic rejection. It has no signing keys.

## Claude Code

From a trusted project, register the local server and inspect its connection. These commands are local administration commands and do not require a model call.

```sh
claude mcp add --scope local --transport stdio reviewbud-oss -- \
  node /absolute/path/to/ReviewBud-OSS/src/mcp.mjs /operator/policy.json
claude mcp list
```

After running the [CLI walkthrough](INSTALL.md), a task example is:

> Use the ReviewBud `inspect_certificate` tool with the compact JSON envelope I provide. Report the run, subject digest and verdict. Treat a rejected certificate as unverified.

The bundled stdio test invokes the tool and checks both acceptance and rejection. Claude Code confirmed the local server connection with networking denied. An interactive model-driven tool call was outside that test.

## Codex CLI

```sh
codex mcp add reviewbud-oss -- \
  node /absolute/path/to/ReviewBud-OSS/src/mcp.mjs /operator/policy.json
codex mcp get reviewbud-oss
```

Use the same `inspect_certificate` request as for Claude Code. Codex CLI 0.159.2 accepted the local stdio configuration with networking denied. The separate protocol suite exercises the tool itself. Keep MCP process isolation explicit. Codex's task sandbox does not automatically apply to locally configured MCP launch commands.

- [Codex sandbox boundaries](https://openai.com/index/inside-the-codex-sandbox/)

## Other MCP clients

Use the equivalent local stdio configuration for your client.

```json
{
  "mcpServers": {
    "reviewbud-oss": {
      "command": "node",
      "args": ["/absolute/path/to/ReviewBud-OSS/src/mcp.mjs", "/operator/policy.json"]
    }
  }
}
```

Pass a single string argument named `certificate` containing compact certificate JSON. Stop the local server or remove its registration for that project when you finish. Keep the policy path in operator-owned configuration and rotate by starting a new session against a new policy.

- [Claude Code MCP documentation](https://code.claude.com/docs/en/mcp)
- [MCP stdio transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
