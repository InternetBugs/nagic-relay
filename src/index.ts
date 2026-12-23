import { NO_STORE, preimage, problem, ROUTE, VAULT, verifies, encoder } from "./protocol";

export { RelayRoute } from "./route";
export { CompanionVault } from "./vault";

function authorized(request: Request, token: string) {
  const supplied = encoder.encode(request.headers.get("x-relay-token") ?? "");
  const expected = encoder.encode(token);
  return expected.length === supplied.length && crypto.subtle.timingSafeEqual(supplied, expected);
}

function pairingRoute(url: URL) {
  const host = URL.parse(url.searchParams.get("host") ?? "");
  if (!host || host.origin !== url.origin) return null;
  const id = /^\/r\/([^/]+)\/?$/.exec(host.pathname)?.[1];
  return id && ROUTE.test(id) ? id : null;
}

// Use the paired host's bundled web client, including its matching hashed assets. The
// cookie selects the web bundle only. API requests always carry their own route ID.
async function hostedApp(request: Request, url: URL, env: Env) {
  const pairing = url.pathname === "/pair" && url.searchParams.has("host");
  const routeId = pairing
    ? pairingRoute(url)
    : /(?:^|;\s*)nagic_web=([^;]+)/.exec(request.headers.get("cookie") ?? "")?.[1];
  if (!routeId || !ROUTE.test(routeId)) {
    if (pairing) return problem(400, "invalid_pairing_host");
    if (url.pathname === "/") return health();
    return problem(404, "not_found");
  }
  const asset = url.pathname.startsWith("/assets/") || /^\/[\w.-]+\.[\w]+$/.test(url.pathname);
  const path = asset ? url.pathname + url.search : "/index.html";
  const target = new URL("/r/" + routeId + path, url);
  const headers = new Headers();
  const range = request.headers.get("range");
  if (asset && range) headers.set("range", range);
  const response = await env.ROUTES.getByName(routeId).fetch(target, {
    method: request.method,
    headers,
  });
  if (asset || !response.ok || request.method === "HEAD") return response;
  const page = new Response(response.body, response);
  page.headers.set("cache-control", "no-store, no-transform");
  page.headers.delete("etag");
  if (pairing) {
    const secure = url.protocol === "https:" ? "; Secure" : "";
    page.headers.append(
      "set-cookie",
      "nagic_web=" + routeId + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000" + secure,
    );
  }
  return new HTMLRewriter()
    .on("head", {
      element(head) {
        head.prepend('<meta name="nagicode-hosted-relay" content="1">', { html: true });
      },
    })
    .transform(page);
}

function health() {
  return Response.json({ ok: true, service: "nagicode-relay" }, { headers: NO_STORE });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const token = env.NAGIC_RELAY_TOKEN?.trim();
    if (!token) return problem(503, "relay_token_required");
    if (url.pathname === "/relay/health") return health();
    if (url.pathname === "/relay/tunnel") {
      if (!authorized(request, token)) return problem(401, "invalid_relay_token");
      const id = url.searchParams.get("routeId") ?? "";
      if (!ROUTE.test(id) || !(await verifies(id, preimage(request, "route")))) {
        return problem(403, "invalid_route_preimage");
      }
      if (request.headers.get("upgrade")?.toLowerCase() !== "websocket")
        return problem(400, "upgrade_required");
      return env.ROUTES.getByName(id).fetch(request);
    }
    const vault = /^\/relay\/vault\/([^/]+)\//.exec(url.pathname)?.[1];
    if (vault && VAULT.test(vault)) {
      if (!authorized(request, token)) return problem(401, "invalid_relay_token");
      const secret = preimage(request, "vault");
      if (!secret) return problem(401, "missing_vault_authorization");
      if (!(await verifies(vault, secret))) return problem(403, "invalid_vault_preimage");
      return env.VAULTS.getByName(vault).fetch(request);
    }
    const route = /^\/r\/([^/]+)(?:\/|$)/.exec(url.pathname)?.[1];
    if (route && ROUTE.test(route)) return env.ROUTES.getByName(route).fetch(request);
    if (/^\/(?:r|relay)(?:\/|$)/.test(url.pathname)) return problem(404, "not_found");
    if (request.method === "GET" || request.method === "HEAD") return hostedApp(request, url, env);
    return problem(404, "not_found");
  },
} satisfies ExportedHandler<Env>;
