// How a person connects an AI assistant to their metrics and logs. Shown only
// where the deployment has assistant access switched on, which is when the
// API names the client ID an assistant signs in with.

// Claude Code listens here for the sign-in to come back. The sign-in service
// knows this address and no other on the person's computer.
const callbackPort = 3118

export function AssistantAccess({ api, client }: { api: string; client: string }) {
  const base = api.replace(/\/+$/, '')
  const metrics = `${base}/mcp/metrics`
  const logs = `${base}/mcp/logs`
  const add = (name: string, address: string) => `claude mcp add --transport http --client-id ${client} --callback-port ${callbackPort} ${name} ${address}`
  return <details className="machine-panel fleet-panel assistant-panel">
    <summary>Connect an AI assistant</summary>
    <div className="assistant-body">
      <p>Ask an assistant about your machines in your own words. It reads the same metrics and logs you see in Grafana and nothing else, and it cannot change anything here.</p>
      <dl className="assistant-values">
        <div><dt>Metrics address</dt><dd><code>{metrics}</code></dd></div>
        <div><dt>Logs address</dt><dd><code>{logs}</code></dd></div>
        <div><dt>OAuth client ID</dt><dd><code>{client}</code></dd></div>
      </dl>
      <h3>Claude</h3>
      <ol>
        <li>In Claude’s settings, add a custom connector with one of the addresses. Add a second one for the other address if you want both.</li>
        <li>Choose your own OAuth client and enter the client ID. Leave the secret blank.</li>
        <li>Connect. You sign in here and allow it once for each connector.</li>
      </ol>
      <h3>Claude Code</h3>
      <pre className="assistant-command" aria-label="Claude Code commands"><code>{add('livepeer-metrics', metrics)}{'\n'}{add('livepeer-logs', logs)}</code></pre>
      <p className="assistant-next">Then run /mcp in Claude Code and sign in to each. Try asking “Which of my machines had the highest load in the last hour?” or “Show the errors in my machines’ logs since midnight.”</p>
    </div>
  </details>
}
