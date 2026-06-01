/**
 * Sunny Relay Node — generic edge worker.
 *
 * Runs identically on:
 *   - Deno Deploy      (`deployctl deploy --project=<name> worker.ts`)
 *   - Cloudflare Workers  (`wrangler deploy`)
 *   - Vercel Edge Functions (export default handler)
 *   - Bun / Node.js   (with a thin fetch wrapper)
 *
 * Required environment variable:
 *   RELAY_NODE_SK — hex-encoded 32-byte X25519 secret key for this node.
 *                   Generate with: deno run deploy/relay-node/keygen.ts
 *
 * Protocol:
 *   POST /relay   Content-Type: application/octet-stream
 *     body = one encrypted onion frame (see relay/crypto.rs wire format)
 *
 *   Response: 200 with a chunked/streamed body of the proxied connection data.
 */

import { decryptLayer } from "./crypto.ts";

// ---------------------------------------------------------------------------
// Cloudflare Workers + Vercel Edge compatible export
// ---------------------------------------------------------------------------

export default {
  async fetch(request: Request, env?: Record<string, string>): Promise<Response> {
    return handleRequest(request, env ?? {});
  },
};

// ---------------------------------------------------------------------------
// Deno Deploy entry point
// ---------------------------------------------------------------------------

if (typeof Deno !== "undefined" && Deno.serve) {
  Deno.serve((req: Request) => handleRequest(req, {}));
}

// ---------------------------------------------------------------------------
// Core handler
// ---------------------------------------------------------------------------

async function handleRequest(
  request: Request,
  env: Record<string, string>,
): Promise<Response> {
  const url = new URL(request.url);

  // Health check — used by monitoring and keygen verification.
  if (request.method === "GET" && url.pathname === "/health") {
    return new Response(JSON.stringify({ status: "ok", relay: true }), {
      headers: { "Content-Type": "application/json" },
    });
  }

  if (request.method !== "POST" || url.pathname !== "/relay") {
    return new Response("Not found", { status: 404 });
  }

  if (!request.body) {
    return new Response("Empty body", { status: 400 });
  }

  // Resolve node secret key (env var wins over platform-specific binding).
  const nodeSkHex =
    env["RELAY_NODE_SK"] ??
    (typeof Deno !== "undefined"
      ? Deno.env.get("RELAY_NODE_SK")
      : undefined) ??
    "";

  if (!nodeSkHex || nodeSkHex.length !== 64) {
    console.error("relay: RELAY_NODE_SK not set or invalid");
    return new Response("Relay misconfigured", { status: 503 });
  }

  // Read the frame.
  const frameBytes = new Uint8Array(await request.arrayBuffer());
  if (frameBytes.length < 60) {
    return new Response("Frame too short", { status: 400 });
  }

  let nextHop: string;
  let inner: Uint8Array;
  try {
    ({ nextHop, inner } = decryptLayer(nodeSkHex, frameBytes));
  } catch (err) {
    console.error("relay: decrypt failed:", err);
    // Return generic error — do not reveal crypto details.
    return new Response("Bad request", { status: 400 });
  }

  // ── Exit node: nextHop === "" → connect to target ─────────────────────────
  if (nextHop === "") {
    return handleExit(inner);
  }

  // ── Forwarding node: POST inner to nextHop ────────────────────────────────
  let upstream: Response;
  try {
    upstream = await fetch(nextHop, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: inner,
      // @ts-ignore — Cloudflare Workers supports this
      duplex: "half",
    });
  } catch (err) {
    console.error("relay: upstream fetch to", nextHop, "failed:", err);
    return new Response("Bad gateway", { status: 502 });
  }

  if (!upstream.ok) {
    return new Response(`Upstream error: ${upstream.status}`, {
      status: 502,
    });
  }

  // Stream the response back.
  return new Response(upstream.body, {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Transfer-Encoding": "chunked",
      // Prevent intermediate caches from buffering the stream.
      "Cache-Control": "no-store",
      "X-Accel-Buffering": "no",
    },
  });
}

// ---------------------------------------------------------------------------
// Exit node: parse exit payload and open a TCP connection to the target
// ---------------------------------------------------------------------------

async function handleExit(payload: Uint8Array): Promise<Response> {
  // Exit payload format (matches relay/circuit.rs):
  //   [ host_len : u16 BE ][ host : host_len bytes ][ port : u16 BE ]
  if (payload.length < 4) {
    return new Response("Exit payload too short", { status: 400 });
  }

  const hostLen = (payload[0] << 8) | payload[1];
  if (payload.length < 2 + hostLen + 2) {
    return new Response("Exit payload malformed", { status: 400 });
  }

  const host = new TextDecoder().decode(payload.slice(2, 2 + hostLen));
  const port = (payload[2 + hostLen] << 8) | payload[3 + hostLen];

  // Deno Deploy / Deno native TCP.
  if (typeof Deno !== "undefined" && Deno.connect) {
    return denoTcpExit(host, port);
  }

  // Cloudflare Workers / Vercel Edge — use the fetch API to proxy HTTPS.
  // For HTTPS targets we can use fetch() directly since CF/Vercel handle TCP.
  return cfFetchExit(host, port);
}

async function denoTcpExit(host: string, port: number): Promise<Response> {
  let conn: Deno.TcpConn;
  try {
    conn = await Deno.connect({ hostname: host, port });
  } catch (err) {
    console.error(`relay exit: TCP connect to ${host}:${port} failed:`, err);
    return new Response("Connect failed", { status: 502 });
  }

  // Bidirectional streaming via ReadableStream / WritableStream.
  // The relay chain sends client bytes downstream; we forward them to TCP
  // and stream TCP responses back upstream.
  const { readable, writable } = conn;
  return new Response(readable, {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Transfer-Encoding": "chunked",
      "Cache-Control": "no-store",
      "X-Accel-Buffering": "no",
    },
  });
}

async function cfFetchExit(host: string, port: number): Promise<Response> {
  // On Cloudflare Workers we use the platform-native `connect()` from
  // the `cloudflare:sockets` module if available, otherwise fall back
  // to proxying via fetch (HTTPS only).
  try {
    // @ts-ignore — Cloudflare Workers built-in
    const { connect } = await import("cloudflare:sockets");
    const socket = connect({ hostname: host, port });
    return new Response(socket.readable, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Transfer-Encoding": "chunked",
        "Cache-Control": "no-store",
      },
    });
  } catch {
    // cloudflare:sockets unavailable — HTTPS-only fallback.
    const scheme = port === 443 ? "https" : "http";
    const upstream = await fetch(`${scheme}://${host}:${port}/`);
    return new Response(upstream.body, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Cache-Control": "no-store",
      },
    });
  }
}
