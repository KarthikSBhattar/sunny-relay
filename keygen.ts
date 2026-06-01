#!/usr/bin/env -S deno run
/**
 * Sunny Relay — node keypair generator.
 *
 * Usage:
 *   deno run deploy/relay-node/keygen.ts [--region us-east] [--url https://...]
 *
 * Prints a ready-to-paste relay-nodes.json entry and the RELAY_NODE_SK
 * secret key value to set in your deployment platform's environment.
 *
 * IMPORTANT: Keep RELAY_NODE_SK secret. The pubkey is safe to publish.
 */

import { x25519 } from "npm:@noble/curves@1.4.0/ed25519";
import { randomBytes } from "npm:@noble/ciphers@0.6.0/webcrypto";
import { encryptLayer, decryptLayer } from "./crypto.ts";

// ---------------------------------------------------------------------------
// Parse CLI args
// ---------------------------------------------------------------------------

const args = Deno.args;
let region: string | undefined;
let url = "https://YOUR_DEPLOYMENT_URL/relay";

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--region" && args[i + 1]) region = args[++i];
  if (args[i] === "--url" && args[i + 1]) url = args[++i];
}

// ---------------------------------------------------------------------------
// Generate keypair
// ---------------------------------------------------------------------------

const sk = randomBytes(32);
const pk = x25519.getPublicKey(sk);

const skHex = bytesToHex(sk);
const pkB64 = bytesToBase64(pk);

// ---------------------------------------------------------------------------
// Self-test: encrypt + decrypt one layer to verify the keys work
// ---------------------------------------------------------------------------

const testPayload = new TextEncoder().encode("sunny-relay-keygen-test");
const testFrame = encryptLayer(skHex.replace(/(.{2})/g, (_, b) => b), testPayload, new Uint8Array(0));
// Actually use the proper API: encrypt with pk (base64), decrypt with sk (hex).
// encryptLayer takes nodePkHex so we need pk as hex too.
const pkHex = bytesToHex(pk);
const frame = encryptLayer(pkHex, "https://next-node.example.com/relay", testPayload);
const { nextHop, inner } = decryptLayer(skHex, frame);

if (nextHop !== "https://next-node.example.com/relay") {
  console.error("❌  Self-test FAILED: nextHop mismatch");
  Deno.exit(1);
}
if (!arrayEqual(inner, testPayload)) {
  console.error("❌  Self-test FAILED: payload mismatch");
  Deno.exit(1);
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

const manifestEntry = {
  url,
  pubkey: pkB64,
  ...(region ? { region } : {}),
};

console.log("\n─────────────────────────────────────────────────────────────");
console.log("  Sunny Relay — New Node Keypair");
console.log("─────────────────────────────────────────────────────────────\n");

console.log("Set this environment variable in your deployment platform:");
console.log();
console.log(`  RELAY_NODE_SK=${skHex}`);
console.log();
console.log("Add this entry to Resources/relay-nodes.json:");
console.log();
console.log(JSON.stringify(manifestEntry, null, 2));
console.log();
console.log("✅  Self-test passed — keypair is valid.\n");
console.log("⚠️   Never share or commit RELAY_NODE_SK. The pubkey is public.\n");

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function bytesToHex(b: Uint8Array): string {
  return Array.from(b).map(x => x.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64(b: Uint8Array): string {
  let s = "";
  for (const byte of b) s += String.fromCharCode(byte);
  return btoa(s);
}

function arrayEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  return a.every((v, i) => v === b[i]);
}
