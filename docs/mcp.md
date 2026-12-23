# Control Center MCP

Open **Connect to MCP** in the console for the MCP address
and OAuth client ID. Connect to `<API address>/mcp` and sign in once to check
machine status, query metrics and logs, manage app policy, and publish apps.
Existing connections can use publisher tools with the signed-in account’s
catalog permissions.

If you previously added separate metrics or logs connections, replace them
with the unified address and sign in using the client ID shown in the console.

## Claude

In Claude on the web, desktop, or mobile, add a custom connector with the MCP
address. Choose your own OAuth client and enter the client ID. Leave the secret
blank. Connect and sign in to Control Center.

## Claude Code

Run the command from the console, or substitute your MCP address and OAuth
client ID below.

```sh
claude mcp add --transport http --client-id 'YOUR-OAUTH-CLIENT-ID' \
  --callback-port 3118 livepeer-control-center 'https://YOUR-API-HOST/mcp'
```

Run `/mcp` in Claude Code to sign in.

## Codex

Run the command from the console, or substitute your MCP address and OAuth
client ID below.

```sh
codex -c mcp_oauth_callback_port=3118 \
  -c 'mcp_oauth_callback_url="http://127.0.0.1:3118/callback"' \
  mcp add livepeer-control-center --url 'https://YOUR-API-HOST/mcp' \
  --oauth-client-id 'YOUR-OAUTH-CLIENT-ID'
```

Ask your administrator to register the exact callback URL Codex prints,
including any server-specific path suffix. Use the same callback port and URL
on retry. [Codex OAuth setup](https://learn.chatgpt.com/docs/extend/mcp?surface=cli#oauth-client-registration-and-callbacks)

```sh
codex -c mcp_oauth_callback_port=3118 \
  -c 'mcp_oauth_callback_url="http://127.0.0.1:3118/callback"' \
  mcp login livepeer-control-center
```

## Antigravity

Find your MCP configuration file.

- **App** — Open **Customizations → Installed → MCP Servers**.
- **CLI** — Open `~/.gemini/config/mcp_config.json`.
- **IDE** — Open **MCP Servers → Manage MCP Servers → View raw config**.

Merge the entry below into `mcp_config.json` after substituting your MCP
address and OAuth client ID. [Antigravity MCP setup](https://antigravity.google/docs/mcp/#getting-started-by-surface)

```json
{
  "mcpServers": {
    "livepeer-control-center": {
      "serverUrl": "https://YOUR-API-HOST/mcp",
      "oauth": {
        "clientId": "YOUR-OAUTH-CLIENT-ID"
      }
    }
  }
}
```

Choose **Authenticate** for the server and paste the authorization code from
your browser into Antigravity. In the CLI, run `/mcp` to open the server's
actions. [Antigravity OAuth setup](https://antigravity.google/docs/mcp/#authenticate-a-server)

## Publish apps

Use `create_publisher_catalog` to create a catalog and join as its first
member. Use `list_publisher_catalogs` to find your catalogs and
`list_publisher_members` to see a catalog’s roster. Use
`list_publisher_apps` and `get_publisher_app` to inspect workloads and their
revision history. Use `get_publisher_app_revision` to read a revision's
original TOML.

Validate the TOML with `validate_publisher_app`, then call
`publish_publisher_app`. For a new workload, pass the catalog and TOML.
For an update, also pass the unqualified workload name and the current head
revision ID from `get_publisher_app`. To retire a revision, pass its ID and
current lifecycle version to `retire_publisher_app_revision`.

Publisher tools use the signed-in account’s catalog membership. Creating a
catalog or publishing also requires membership in an active orchestrator. Manage
memberships and invitations in the console or REST API. Administrators assign
revisions to machines in Control Center. See [App registry](app-registry.md#publish-from-a-publisher-catalog)
for catalog and workload limits.

## Permissions

Current orchestrator membership governs inventory, machine status, and app
policy, including for administrators. App policy changes use the current
generation from `list_apps`; denying an app can stop it on your machines.
Manage invitations, enrollment credentials, and retirement in the console.

Metrics and logs follow Grafana's read permissions, including fleet-wide access
for administrators.

Administrators enable the connector and register its callbacks during deployment.
[MCP deployment setup](../deploy/README.md#mcp)
