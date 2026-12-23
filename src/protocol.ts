// Cloudflare copies only this directory. Keep the v1 wire format in sync with packages/shared/src/selfRelay.ts.
export const ROUTE = /^rt-[a-z2-7]{26}$/;
export const VAULT = /^vt-[a-z2-7]{26}$/;
export const NO_STORE = {
  "cache-control": "no-store, no-transform",
  "cdn-cache-control": "no-store",
};
export const TAG = { request: 1, response: 2, text: 3, binary: 4 } as const;
export const encoder = new TextEncoder();
export const decoder = new TextDecoder();

export type HeadersList = [string, string][];
export type VaultUpdate = {
  type: "vault_updated";
  vaultId: string;
  kind: string;
  revision: number;
  sourceHostId: string;
};
export type HostMessage =
  | { type: "ping"; ts: number }
  | { type: "http_res_start"; id: number; status: number; headers: HeadersList }
  | { type: "http_res_end"; id: number }
  | { type: "http_res_error"; id: number; status: number; message: string }
  | { type: "ws_opened"; id: number; protocol?: string }
  | { type: "ws_close"; id: number; code?: number; reason?: string }
  | { type: "vault_subscribe"; vaultId: string; authPreimage: string };

export function problem(status: number, error: string) {
  return Response.json({ error }, { status, headers: NO_STORE });
}

export function frame(tag: number, id: number, payload: Uint8Array) {
  const result = new Uint8Array(5 + payload.length);
  result[0] = tag;
  new DataView(result.buffer).setUint32(1, id);
  result.set(payload, 5);
  return result;
}

export function preimage(request: Request, kind: "route" | "vault") {
  const prefix = kind === "route" ? "Bearer preimage.v1." : "Bearer vault.v1.";
  const value = request.headers.get("authorization");
  return value?.startsWith(prefix) ? value.slice(prefix.length).trim() : "";
}

export async function verifies(id: string, secret: string) {
  const route = ROUTE.test(id);
  if ((!route && !VAULT.test(id)) || typeof secret !== "string" || secret.length < 16) return false;
  const domain = route ? "nagicode-relay-route-v1:" : "nagicode-vault-id-v1:";
  const hash = await crypto.subtle.digest("SHA-256", encoder.encode(domain + secret));
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let bits = 0;
  let buffer = 0;
  let expected = route ? "rt-" : "vt-";
  for (const byte of new Uint8Array(hash)) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      expected += alphabet[(buffer >>> bits) & 31];
    }
    if (expected.length >= id.length) break;
  }
  return expected.slice(0, id.length) === id;
}
