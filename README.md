# Sunny Relay Node

A TypeScript worker that implements one hop in the Sunny Relay three-hop onion network.
Deploy the **same `worker.ts` file** to every platform — no platform-specific code is needed.

## Supported Platforms

| Platform | Deployment command |
|---|---|
| **Deno Deploy** | `deployctl deploy --project=<name> worker.ts` |
| **Cloudflare Workers** | `wrangler deploy` |
| **Vercel Edge Functions** | `vercel deploy` |
| **Bun / Node.js server** | `bun run worker.ts` |

---

## Quickstart: Deploy a New Node

### 1. Generate a keypair

```bash
deno run deploy/relay-node/keygen.ts --region us-east --url https://your-worker.example.com/relay
```

This prints:
- `RELAY_NODE_SK=<hex>` — set this as a secret environment variable in your platform.
- A JSON snippet to add to `Resources/relay-nodes.json`.

> **Never commit or share `RELAY_NODE_SK`.**  The `pubkey` field in the manifest is public.

---

### 2. Deploy

#### Deno Deploy

```bash
deployctl deploy \
  --project=sunny-relay-a \
  --entrypoint=deploy/relay-node/worker.ts \
  --env RELAY_NODE_SK=<your-hex-sk>
```

Or set `RELAY_NODE_SK` in the Deno Deploy dashboard under **Settings → Environment Variables**.

#### Cloudflare Workers

1. Create `deploy/relay-node/wrangler.toml`:

```toml
name = "sunny-relay-a"
main = "worker.ts"
compatibility_date = "2024-01-01"

[vars]
# Set RELAY_NODE_SK as a secret, not here:
# wrangler secret put RELAY_NODE_SK
```

2. Deploy:

```bash
cd deploy/relay-node
wrangler secret put RELAY_NODE_SK   # paste your hex key
wrangler deploy
```

#### Vercel Edge Functions

1. Create `deploy/relay-node/vercel.json`:

```json
{
  "functions": {
    "api/relay.ts": { "runtime": "edge" }
  }
}
```

2. Set the secret:

```bash
vercel env add RELAY_NODE_SK production
```

3. Deploy:

```bash
vercel deploy --prod
```

---

### 3. Add the node to the manifest

Edit `Resources/relay-nodes.json` and add the entry printed by `keygen.ts`:

```json
{
  "nodes": [
    {
      "url": "https://your-worker.example.com/relay",
      "pubkey": "<base64-32-bytes>",
      "region": "us-east"
    }
  ]
}
```

Rebuild and redeploy the app to pick up the new node.

---

## Security Notes

- **Stateless**: No request data is stored. Workers are ephemeral.
- **Forward secrecy**: Each circuit uses a fresh X25519 ephemeral key. Compromising a node's
  long-term key does not reveal past traffic.
- **Unidirectional knowledge**: Forwarding nodes see only ciphertext + the next hop URL.
  The exit node sees only the target host; it never sees the client IP.
- **Open source**: All code is in this repository. The deployed binary is verifiable.

---

## Health Check

```bash
curl https://your-worker.example.com/health
# {"status":"ok","relay":true}
```

---

## Adding More Nodes

The client randomly picks 3 nodes per circuit from the pool and prefers geographic diversity
when `region` tags are set.  You can add as many nodes as you like — the client requires ≥ 3
and handles any N > 3 automatically.
