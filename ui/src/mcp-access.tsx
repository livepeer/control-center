// Keep the loopback port fixed so it matches the registered OAuth redirect URI.
const callbackPort = 3118
const serverName = 'livepeer-control-center'

export type MCPConfig = { url: string; client_id: string; telemetry_enabled: boolean; publisher_enabled: boolean }

export function MCPAccess({ url: address, client_id: client, telemetry_enabled: telemetry, publisher_enabled: publisher }: MCPConfig) {
  const claudeCommand = `claude mcp add --transport http --client-id ${client} --callback-port ${callbackPort} ${serverName} ${address}`
  const codexOAuth = `-c mcp_oauth_callback_port=${callbackPort} -c 'mcp_oauth_callback_url="http://127.0.0.1:${callbackPort}/callback"'`
  const codexCommand = `codex ${codexOAuth} mcp add ${serverName} --url ${address} --oauth-client-id ${client}`
  const antigravityConfig = JSON.stringify({
    mcpServers: { [serverName]: { serverUrl: address, oauth: { clientId: client } } },
  }, null, 2)
  return <details className="machine-panel mcp-panel">
    <summary>Connect to MCP</summary>
    <div className="mcp-body">
      <p>{telemetry ? 'Use one sign-in to check machine status, query metrics and logs, and manage app policy.' : 'Use one sign-in to check machine status and manage app policy.'}{publisher && ' You can also manage publisher catalogs and app revisions.'}</p>
      <dl className="mcp-values">
        <div><dt>MCP address</dt><dd><code>{address}</code></dd></div>
        <div><dt>OAuth client ID</dt><dd><code>{client}</code></dd></div>
      </dl>
      <h3>Claude</h3>
      <ol>
        <li>In Claude settings, add a custom connector with the MCP address.</li>
        <li>Choose your own OAuth client and enter the client ID. Leave the secret blank.</li>
        <li>Connect and sign in to Control Center.</li>
      </ol>
      <h3>Claude Code</h3>
      <pre className="mcp-command" aria-label="Claude Code command"><code>{claudeCommand}</code></pre>
      <p className="mcp-next">Run <code>/mcp</code> in Claude Code to sign in.</p>
      <h3>Codex</h3>
      <pre className="mcp-command" aria-label="Codex command"><code>{codexCommand}</code></pre>
      <p className="mcp-next">Ask your administrator to register the exact callback URL Codex prints, including any path suffix. Run <code>{`codex ${codexOAuth} mcp login ${serverName}`}</code> to retry sign-in.</p>
      <h3>Antigravity</h3>
      <p>Merge this block into <code>mcp_config.json</code>. Find the file under <strong>Customizations → Installed → MCP Servers</strong> in the app, at <code>~/.gemini/config/mcp_config.json</code> in the CLI, or under <strong>MCP Servers → Manage MCP Servers → View raw config</strong> in the IDE.</p>
      <pre className="mcp-command" aria-label="Antigravity configuration"><code>{antigravityConfig}</code></pre>
      <p className="mcp-next">Choose <strong>Authenticate</strong> for <code>{serverName}</code> and paste the authorization code from your browser into Antigravity. In the CLI, run <code>/mcp</code> to open the server’s actions.</p>
    </div>
  </details>
}
