# NagiCode relay for Cloudflare Workers

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/InternetBugs/NagiCode/tree/main/deploy/relay-worker)

The button creates a copy of this directory in your Git account. Cloudflare provisions the Worker and its two SQLite-backed Durable Object classes on the Workers Free or Paid plan.

1. Set `NAGIC_RELAY_TOKEN` to a new random secret of at least 32 characters in the deployment form. Keep it for the next step. Choose **Deploy**.
2. In NagiCode, open **Settings → Sharing & access → Self-hosted relay**. Paste the HTTPS `workers.dev` URL into **Relay server URL** and the same secret into **Access token**. Enable the tunnel and save. Use the default path routing.
3. Choose **Create pairing link**. Open the link in a browser or scan it from another device. The browser loads the web client from the paired computer through the tunnel, so the computer needs to be online with the bundled web client installed.

Only share the deployment secret with trusted computers. It lets them publish their web client on this origin. Visiting devices use the one-time pairing link. Companion sync uses a separate sync key shared by the participating computers. The Worker stores encrypted documents and portrait chunks in the vault's SQLite storage.

To check the deployment, open `/relay/health` on the Worker URL. A configured relay returns `{"ok":true,"service":"nagicode-relay"}`. For `relay_token_required`, add `NAGIC_RELAY_TOKEN` as a secret in **Settings → Variables and Secrets** and deploy the change.

## Local development

From this directory, run `npm install`. Copy `.dev.vars.example` to `.dev.vars` and fill in the token for local use. Run `npm run dev` to start the relay, `npm run check` to generate the Worker types and type-check, and `npm test` for the integration tests.

For a manual deployment, use `npm run deploy -- --secrets-file .dev.vars` with a file containing only your deployment secret. Subsequent `npm run deploy` calls reuse that secret.
