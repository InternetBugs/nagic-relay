import * as NodeAssert from "node:assert/strict";
import * as NodeEvents from "node:events";
import * as NodeTest from "node:test";
import { unstable_dev } from "wrangler";
import WebSocket from "ws";

// Fixed v1 vectors from the host's deriveRouteId and deriveVaultCredentials.
const routeSecret = "nagic-worker-interop-v1";
const route = "rt-jjw6fh7rm2mvsdmjetc64otiuw";
const vault = "vt-5zylsnv5fnei2zb6a25dpgbfcm";
const preimage = "LkLTDnBGvew-5e0odmeO0PLAvwJt_GsGjnSqM13Fooo";
const token = crypto.randomUUID();
const auth = {
  "x-relay-token": token,
  authorization: "Bearer preimage.v1." + routeSecret,
};
const vaultAuth = { "x-relay-token": token, authorization: "Bearer vault.v1." + preimage };
let worker;
let origin;
let tunnel;

NodeTest.before(async () => {
  worker = await unstable_dev("src/index.ts", {
    local: true,
    persist: false,
    port: 0,
    inspectorPort: 0,
    logLevel: "error",
    vars: { NAGIC_RELAY_TOKEN: token },
    experimental: { disableExperimentalWarning: true, disableDevRegistry: true, watch: false },
  });
  origin = "http://127.0.0.1:" + worker.port;
  tunnel = origin.replace("http:", "ws:") + "/relay/tunnel?routeId=" + route + "&v=1";
});

NodeTest.after(async () => worker?.stop());

async function connect(t, url, headers) {
  const socket = new WebSocket(url, { headers });
  t.after(() => socket.terminate());
  await NodeEvents.once(socket, "open");
  return socket;
}

function send(socket, message) {
  socket.send(JSON.stringify(message));
}

function frame(tag, id, body) {
  const header = Buffer.alloc(5);
  header[0] = tag;
  header.writeUInt32BE(id, 1);
  return Buffer.concat([header, Buffer.from(body)]);
}

function reader(socket) {
  const events = NodeEvents.on(socket, "message", { close: ["close"] });
  return async () => {
    const {
      value: [data, binary],
    } = await events.next();
    return binary ? data : JSON.parse(data);
  };
}

NodeTest.test("the deployment token and matching route proof are both required", async () => {
  for (const [headers, status] of [
    [{}, 401],
    [vaultAuth, 403],
  ]) {
    const response = await fetch(tunnel.replace("ws:", "http:"), { headers });
    NodeAssert.equal(response.status, status);
  }
});

NodeTest.test(
  "pairing serves the host bundle and multiplexes HTTP and socket data across reconnects",
  async (t) => {
    const host = await connect(t, tunnel, auth);
    const next = reader(host);
    const base = origin + "/r/" + route + "/";
    const page = fetch(origin + "/pair?host=" + encodeURIComponent(base) + "#token=private");
    const start = await next();
    NodeAssert.equal(start.path, "/index.html");
    NodeAssert.deepEqual(await next(), { type: "http_req_end", id: start.id });
    send(host, {
      type: "http_res_start",
      id: start.id,
      status: 200,
      headers: [["content-type", "text/html"]],
    });
    host.send(frame(2, start.id, "<html><head></head></html>"));
    send(host, { type: "http_res_end", id: start.id });
    const response = await page;
    NodeAssert.match(await response.text(), /nagicode-hosted-relay/);
    const cookie = response.headers.get("set-cookie").split(";")[0];
    const js = fetch(origin + "/assets/main.js", { headers: { cookie } });
    const asset = await next();
    NodeAssert.equal(asset.path, "/assets/main.js");
    await next();
    send(host, { type: "http_res_start", id: asset.id, status: 204, headers: [] });
    send(host, { type: "http_res_end", id: asset.id });
    NodeAssert.equal((await js).status, 204);

    const opening = connect(t, base.replace("http:", "ws:") + "ws?ticket=abc");
    const ws = await next();
    NodeAssert.equal(ws.path, "/ws?ticket=abc");
    send(host, { type: "ws_opened", id: ws.id });
    const client = await opening;
    const receive = reader(client);
    client.send("hello");
    NodeAssert.deepEqual(await next(), frame(3, ws.id, "hello"));
    host.send(frame(4, ws.id, [0, 1, 255]));
    NodeAssert.deepEqual(await receive(), Buffer.from([0, 1, 255]));
    const post = fetch(base + "api/pair?x=1", {
      method: "POST",
      body: "pair",
      headers: { "x-forwarded-prefix": "/spoof", cookie },
    });
    const req = await next();
    NodeAssert.equal(req.path, "/api/pair?x=1");
    NodeAssert.equal(Object.fromEntries(req.headers)["x-forwarded-prefix"], "/r/" + route);
    NodeAssert.equal(Object.fromEntries(req.headers).cookie, undefined);
    NodeAssert.deepEqual(await next(), frame(1, req.id, "pair"));
    NodeAssert.equal((await next()).type, "http_req_end");
    const closed = NodeEvents.once(client, "close");
    const replacement = await connect(t, tunnel, auth);
    NodeAssert.equal((await post).status, 503);
    await closed;
    const read = reader(replacement);
    send(replacement, { type: "ping", ts: 42 });
    NodeAssert.deepEqual(await read(), { type: "pong", ts: 42 });
  },
);

NodeTest.test(
  "vault revisions and incomplete uploads preserve the last committed data",
  async (t) => {
    const host = await connect(t, tunnel, auth);
    const next = reader(host);
    send(host, { type: "vault_subscribe", vaultId: vault, authPreimage: preimage });
    const request = (path, method = "GET", body) =>
      fetch(origin + "/relay/vault/" + vault + "/" + path, { headers: vaultAuth, method, body });
    const invalid = await fetch(origin + "/relay/vault/" + vault + "/state", { headers: auth });
    NodeAssert.equal(invalid.status, 401);
    const put = (ciphertext) =>
      request(
        "state/profiles",
        "PUT",
        JSON.stringify({ expectedRevision: 0, iv: "iv", ciphertext }),
      );
    const results = await Promise.all([put("first"), put("second")]);
    NodeAssert.deepEqual(results.map((res) => res.status).sort(), [200, 409]);
    const saved = await results.find((res) => res.ok).json();
    NodeAssert.deepEqual(await next(), {
      type: "vault_updated",
      vaultId: vault,
      revision: 1,
      kind: "profiles",
      sourceHostId: "",
    });
    NodeAssert.deepEqual((await results.find((res) => !res.ok).json()).current, saved);
    NodeAssert.deepEqual((await (await request("state")).json()).profiles, saved);
    const path = "blobs/" + "a".repeat(64);
    const upload = (i, data) =>
      request(path + "/chunks/" + i + "?uploadId=testupload&total=2", "PUT", data);
    const commit = () =>
      request(path + "/commit", "POST", JSON.stringify({ uploadId: "testupload", total: 2 }));
    NodeAssert.equal((await request(path, "PUT", "old")).status, 204);
    NodeAssert.equal((await upload(1, "tail")).status, 204);
    NodeAssert.equal((await commit()).status, 400);
    NodeAssert.equal(await (await request(path)).text(), "old");
    const head = "a".repeat(2 * 1024 * 1024);
    NodeAssert.equal((await upload(0, head)).status, 204);
    NodeAssert.equal((await commit()).status, 204);
    NodeAssert.equal(
      (await request(path, "HEAD")).headers.get("content-length"),
      String(head.length + 4),
    );
    NodeAssert.equal(await (await request(path)).text(), head + "tail");
    NodeAssert.equal((await request(path, "DELETE")).status, 204);
    NodeAssert.equal((await request(path)).status, 404);
  },
);
