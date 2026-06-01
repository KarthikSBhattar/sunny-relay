/**
 * Sunny Relay — per-layer X25519 + ChaCha20-Poly1305 cryptography.
 *
 * Uses @noble/curves (X25519) and @noble/ciphers (ChaCha20-Poly1305).
 * Both are pure-TypeScript, zero-dependency, audited libraries that run
 * in every edge runtime (Cloudflare Workers, Deno Deploy, Vercel Edge,
 * Bun) without WASM.
 *
 * Wire format of a relay frame (matches relay/crypto.rs exactly):
 *
 *   [ ephemeral_pk : 32 bytes ]
 *   [ nonce        : 12 bytes ]
 *   [ ciphertext   :  N bytes ]  (includes 16-byte Poly1305 tag)
 *
 * Plaintext inside ciphertext:
 *
 *   [ next_hop_len : u16 BE ]
 *   [ next_hop     : next_hop_len bytes ]  ("" = exit node)
 *   [ inner        : remaining bytes   ]
 */

import { x25519 } from "npm:@noble/curves@1.4.0/ed25519";
import { chacha20poly1305 } from "npm:@noble/ciphers@0.6.0/chacha";
import { randomBytes } from "npm:@noble/ciphers@0.6.0/webcrypto";

const PUBKEY_LEN = 32;
const NONCE_LEN = 12;

export interface DecryptedLayer {
  /** URL of the next relay node, or "" for the exit node. */
  nextHop: string;
  /** Remaining encrypted onion (or exit payload for the exit node). */
  inner: Uint8Array;
}

/**
 * Decrypt one onion layer.
 *
 * @param nodeSkHex  Hex-encoded 32-byte node secret key (from RELAY_NODE_SK env var).
 * @param frame      Raw frame bytes received in the POST body.
 */
export function decryptLayer(nodeSkHex: string, frame: Uint8Array): DecryptedLayer {
  if (frame.length < PUBKEY_LEN + NONCE_LEN + 16 /* tag */) {
    throw new Error(`relay: frame too short (${frame.length} bytes)`);
  }

  // Parse frame.
  const ephPk = frame.slice(0, PUBKEY_LEN);
  const nonce = frame.slice(PUBKEY_LEN, PUBKEY_LEN + NONCE_LEN);
  const ciphertext = frame.slice(PUBKEY_LEN + NONCE_LEN);

  // X25519 ECDH: node_sk × ephemeral_pk → shared secret.
  const nodeSk = hexToBytes(nodeSkHex);
  const sharedSecret = x25519.getSharedSecret(nodeSk, ephPk);

  // ChaCha20-Poly1305 decrypt.
  const cipher = chacha20poly1305(sharedSecret, nonce);
  const plaintext = cipher.decrypt(ciphertext);

  // Parse plaintext header.
  if (plaintext.length < 2) {
    throw new Error("relay: plaintext too short for next_hop_len");
  }
  const nhLen = (plaintext[0] << 8) | plaintext[1];
  if (plaintext.length < 2 + nhLen) {
    throw new Error(`relay: plaintext too short for next_hop (need ${2 + nhLen}, have ${plaintext.length})`);
  }

  const nextHop = new TextDecoder().decode(plaintext.slice(2, 2 + nhLen));
  const inner = plaintext.slice(2 + nhLen);

  return { nextHop, inner };
}

/**
 * Encrypt one onion layer (used by keygen self-test only).
 */
export function encryptLayer(
  nodePkHex: string,
  nextHop: string,
  inner: Uint8Array,
): Uint8Array {
  const ephSk = randomBytes(32);
  const ephPk = x25519.getPublicKey(ephSk);
  const nodePk = hexToBytes(nodePkHex);
  const sharedSecret = x25519.getSharedSecret(ephSk, nodePk);

  // Build plaintext.
  const nhBytes = new TextEncoder().encode(nextHop);
  const nhLenBuf = new Uint8Array(2);
  new DataView(nhLenBuf.buffer).setUint16(0, nhBytes.length, false /* big-endian */);
  const plaintext = concat([nhLenBuf, nhBytes, inner]);

  // Encrypt.
  const nonce = randomBytes(NONCE_LEN);
  const cipher = chacha20poly1305(sharedSecret, nonce);
  const ciphertext = cipher.encrypt(plaintext);

  return concat([ephPk, nonce, ciphertext]);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error("invalid hex length");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}
