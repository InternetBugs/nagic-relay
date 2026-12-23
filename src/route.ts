// oxlint-disable effecttsgo/crypto-random-uuid, effecttsgo/global-timers -- This standalone template runs on workerd with native socket timers and Web Crypto.
import { DurableObject } from "cloudflare:workers";
import {
  decoder,
  encoder,
  frame,
  NO_STORE,
  problem,
  TAG,
  VAULT,
  verifies,
  type HeadersList,
  type HostMessage,
  type VaultUpdate,
} from "./protocol";

const hopHeaders = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "content-length",
  "content-encoding",
]);
const socketHeaders = new Set(["authorization", "cookie", "dpop", "origin", "user-agent"]);

function forwardHeaders(request: Request, url: URL, prefix: string, socket: boolean) {
  const headers: HeadersList = [];
  for (const [key, value] of request.headers) {
    if (socket && !socketHeaders.has(key)) continue;
    if (
      key === "host" ||
      key === "x-relay-token" ||
      key === "forwarded" ||
      key.startsWith("x-forwarded-") ||
      key.startsWith("cf-") ||
      hopHeaders.has(key)
    )
      continue;
    if (key === "cookie") {
      const cookies = value.split(/;\s*/).filter((part) => part.split("=", 1)[0] !== "nagic_web");
      if (cookies.length) headers.push([key, cookies.join("; ")]);
    } else headers.push([key, value]);
  }
  const ip = request.headers.get("cf-connecting-ip");
  if (ip) headers.push(["x-forwarded-for", ip]);
  headers.push(
    ["x-forwarded-host", url.host],
    ["x-forwarded-proto", url.protocol.slice(0, -1)],
    ["x-forwarded-prefix", prefix],
  );
  return headers;
}

interface Host {
  routeId: string;
  session: string;
  next: number;
  vaultId?: string;
}
interface Pending {
  resolve: (response: Response) => void;
  timer: ReturnType<typeof setTimeout>;
  method: string;
  protocols?: string[];
  body?: ReadableStreamDefaultController<Uint8Array>;
}

export class RelayRoute extends DurableObject<Env> {
  private host = this.ctx
    .getWebSockets("host")
    .find((socket) => socket.readyState === WebSocket.OPEN);
  private info: Host | undefined = this.host?.deserializeAttachment();
  // Pending fetches keep the object awake. Open sockets and the stream counter survive hibernation.
  private readonly pending = new Map<number, Pending>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // A host close can wake a hibernating object after the host socket has been removed.
    if (!this.host) this.disconnect();
  }

  private disconnect() {
    this.host = undefined;
    this.info = undefined;
    for (const id of this.pending.keys()) this.finish(id, problem(503, "host_offline"));
    for (const client of this.ctx.getWebSockets("client")) client.close(1012, "Host disconnected");
  }

  private attachHost(routeId: string) {
    if (this.host) {
      this.host.close(4001, "Replaced by newer tunnel");
      this.disconnect();
    }
    const pair = new WebSocketPair();
    this.host = pair[1];
    this.info = { routeId, session: crypto.randomUUID(), next: 1 };
    this.ctx.acceptWebSocket(this.host, ["host"]);
    this.host.serializeAttachment(this.info);
    return new Response(null, { status: 101, webSocket: pair[0] });
  }

  private finish(id: number, response?: Response) {
    const stream = this.pending.get(id);
    if (!stream) return;
    this.pending.delete(id);
    clearTimeout(stream.timer);
    if (stream.body) {
      if (response) stream.body.error(new Error("Upstream interrupted"));
      else stream.body.close();
    } else stream.resolve(response ?? problem(502, "missing_response"));
  }

  private abort(id: number, status: number, error: string) {
    const stream = this.pending.get(id);
    if (!stream) return;
    this.finish(id, problem(status, error));
    this.host?.send(JSON.stringify({ type: stream.protocols ? "ws_close" : "http_req_abort", id }));
  }

  async fetch(request: Request) {
    const url = new URL(request.url);
    if (url.pathname === "/relay/tunnel") return this.attachHost(url.searchParams.get("routeId")!);
    const host = this.host;
    if (!host || !this.info || host.readyState !== WebSocket.OPEN)
      return problem(503, "host_offline");
    const prefix = "/r/" + this.info.routeId;
    const path = (url.pathname.slice(prefix.length) || "/") + url.search;
    const socket = request.headers.get("upgrade")?.toLowerCase() === "websocket";
    const protocols = socket
      ? (request.headers.get("sec-websocket-protocol") ?? "")
          .split(",")
          .map((item) => item.trim())
          .filter(Boolean)
      : undefined;
    const headers = forwardHeaders(request, url, prefix, socket);
    const id = this.info.next;
    this.info.next = (id + 1) >>> 0;
    host.serializeAttachment(this.info);
    const { promise, resolve } = Promise.withResolvers<Response>();
    const timer = setTimeout(() => this.abort(id, 504, "gateway_timeout"), socket ? 15000 : 120000);
    this.pending.set(id, { resolve, timer, method: request.method, protocols });
    try {
      if (socket) {
        host.send(JSON.stringify({ type: "ws_open", id, path, headers, protocols }));
      } else {
        host.send(
          JSON.stringify({ type: "http_req_start", id, method: request.method, path, headers }),
        );
        if (request.body) {
          for await (const chunk of request.body) {
            if (!this.pending.has(id)) return promise;
            for (let offset = 0; offset < chunk.length; offset += 65536) {
              host.send(frame(TAG.request, id, chunk.subarray(offset, offset + 65536)));
            }
          }
        }
        host.send(JSON.stringify({ type: "http_req_end", id }));
      }
    } catch {
      this.abort(id, 502, "upstream_interrupted");
    }
    return promise;
  }

  private startResponse(message: Extract<HostMessage, { type: "http_res_start" }>) {
    const { id, status } = message;
    const stream = this.pending.get(id);
    if (!stream || stream.body || stream.protocols) return;
    const headers = new Headers();
    for (const [key, value] of message.headers) {
      if (!hopHeaders.has(key.toLowerCase())) headers.append(key, value);
    }
    if (!headers.has("cache-control")) headers.set("cache-control", NO_STORE["cache-control"]);
    headers.set("cdn-cache-control", "no-store");
    headers.set("x-accel-buffering", "no");
    if (stream.method === "HEAD" || [204, 205, 304].includes(status)) {
      this.finish(id, new Response(null, { status, headers }));
      return;
    }
    clearTimeout(stream.timer);
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        stream.body = controller;
      },
      cancel: () => this.abort(id, 499, "client_closed"),
    });
    stream.resolve(new Response(body, { status, headers }));
  }

  private openClient(id: number, protocol?: string) {
    const stream = this.pending.get(id);
    if (!stream?.protocols || !this.info) return;
    const selected = protocol ?? stream.protocols[0];
    if (selected && !stream.protocols.includes(selected)) {
      this.abort(id, 502, "invalid_protocol");
      return;
    }
    const pair = new WebSocketPair();
    const session = this.info.session;
    this.ctx.acceptWebSocket(pair[1], ["client", session + ":" + id]);
    pair[1].serializeAttachment({ session, id });
    this.finish(
      id,
      new Response(null, {
        status: 101,
        webSocket: pair[0],
        headers: selected ? { "sec-websocket-protocol": selected } : {},
      }),
    );
  }

  private client(id: number) {
    return this.ctx.getWebSockets(this.info?.session + ":" + id)[0];
  }

  async webSocketMessage(socket: WebSocket, data: string | ArrayBuffer) {
    if (!this.info || !this.host) return;
    if (socket !== this.host) {
      const client = socket.deserializeAttachment();
      if (client.session !== this.info.session || typeof client.id !== "number") return;
      const text = typeof data === "string";
      this.host.send(
        frame(
          text ? TAG.text : TAG.binary,
          client.id,
          text ? encoder.encode(data) : new Uint8Array(data),
        ),
      );
      return;
    }
    if (typeof data !== "string") {
      if (data.byteLength < 5) return;
      const tag = new Uint8Array(data)[0];
      const id = new DataView(data).getUint32(1);
      const payload = new Uint8Array(data, 5);
      if (tag === TAG.response) this.pending.get(id)?.body?.enqueue(payload);
      if (tag === TAG.text) this.client(id)?.send(decoder.decode(payload));
      if (tag === TAG.binary) this.client(id)?.send(payload);
      return;
    }
    let message: HostMessage;
    try {
      message = JSON.parse(data);
    } catch {
      return;
    }
    if (!message) return;
    switch (message.type) {
      case "ping":
        socket.send(JSON.stringify({ type: "pong", ts: message.ts }));
        break;
      case "http_res_start":
        this.startResponse(message);
        break;
      case "http_res_end":
        this.finish(message.id);
        break;
      case "http_res_error":
        this.finish(message.id, problem(message.status || 502, message.message));
        break;
      case "ws_opened":
        this.openClient(message.id, message.protocol);
        break;
      case "ws_close":
        this.finish(message.id, problem(502, message.reason || "ws_upstream_closed"));
        this.client(message.id)?.close(message.code || 1000, message.reason);
        break;
      case "vault_subscribe": {
        const { vaultId, authPreimage } = message;
        if (
          !VAULT.test(vaultId) ||
          !(await verifies(vaultId, authPreimage)) ||
          socket !== this.host
        )
          return;
        this.info.vaultId = vaultId;
        socket.serializeAttachment(this.info);
        await this.env.VAULTS.getByName(vaultId).subscribe(this.info.routeId);
      }
    }
  }

  notify(update: VaultUpdate) {
    if (!this.host || this.info?.vaultId !== update.vaultId) return false;
    this.host.send(JSON.stringify(update));
    return true;
  }

  webSocketClose(socket: WebSocket) {
    if (socket === this.host) return this.disconnect();
    const client = socket.deserializeAttachment();
    if (typeof client.id === "number" && client.session === this.info?.session) {
      this.host?.send(JSON.stringify({ type: "ws_close", id: client.id, code: 1000 }));
    }
  }

  webSocketError(socket: WebSocket) {
    this.webSocketClose(socket);
  }
}
