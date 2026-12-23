// oxlint-disable effecttsgo/crypto-random-uuid, effecttsgo/global-date -- The standalone Worker uses the runtime clock for Durable Object alarms and Web Crypto for subscriber IDs.
import { DurableObject } from "cloudflare:workers";
import { decoder, encoder, NO_STORE, problem, type VaultUpdate } from "./protocol";

const MIB = 1024 * 1024;
const MAX_BLOB = 24 * MIB;
const UPLOAD_TTL = 24 * 60 * 60 * 1000;
const uploadPattern = /^[a-zA-Z0-9_-]{8,64}$/;
const empty = () => new Response(null, { status: 204, headers: NO_STORE });

async function readBody(request: Request, limit: number) {
  if (Number(request.headers.get("content-length")) > limit) return null;
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (request.body) {
    for await (const chunk of request.body) {
      size += chunk.length;
      if (size > limit) return null;
      chunks.push(chunk);
    }
  }
  const data = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    data.set(chunk, offset);
    offset += chunk.length;
  }
  return data;
}

function parse(bytes: Uint8Array) {
  try {
    return JSON.parse(decoder.decode(bytes)) as Record<string, unknown> | null;
  } catch {
    return null;
  }
}

export class CompanionVault extends DurableObject<Env> {
  private readonly sql = this.ctx.storage.sql;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS parts (
      name TEXT NOT NULL, part INTEGER NOT NULL, block INTEGER NOT NULL,
      total INTEGER NOT NULL, expires INTEGER, data BLOB NOT NULL,
      PRIMARY KEY(name, part, block)
    )`);
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS subscribers (route TEXT PRIMARY KEY, session TEXT NOT NULL)",
    );
  }

  subscribe(route: string) {
    this.sql.exec("INSERT OR REPLACE INTO subscribers VALUES (?, ?)", route, crypto.randomUUID());
  }

  private async broadcast(update: VaultUpdate) {
    const routes = this.sql
      .exec<{ route: string; session: string }>("SELECT * FROM subscribers")
      .toArray();
    await Promise.allSettled(
      routes.map(async ({ route, session }) => {
        const active = await this.env.ROUTES.getByName(route).notify(update);
        if (!active)
          this.sql.exec("DELETE FROM subscribers WHERE route = ? AND session = ?", route, session);
      }),
    );
  }

  // Split a single protocol chunk into rows below SQLite's per-value limit.
  private write(
    name: string,
    bytes: Uint8Array,
    part = 0,
    total = 1,
    expires: number | null = null,
  ) {
    this.ctx.storage.transactionSync(() => {
      if (expires) this.sql.exec("DELETE FROM parts WHERE name = ? AND part = ?", name, part);
      else this.sql.exec("DELETE FROM parts WHERE name = ?", name);
      for (let offset = 0; offset < bytes.length; offset += MIB) {
        const block = bytes.subarray(offset, offset + MIB);
        this.sql.exec(
          "INSERT INTO parts VALUES (?, ?, ?, ?, ?, ?)",
          name,
          part,
          offset,
          total,
          expires,
          block,
        );
      }
    });
  }

  private size(name: string) {
    return this.sql
      .exec<{ size: number | null }>(
        "SELECT sum(length(data)) AS size FROM parts WHERE name = ?",
        name,
      )
      .one().size;
  }

  private read(name: string, size = this.size(name)) {
    if (!size) return null;
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const { data } of this.sql.exec<{ data: ArrayBuffer }>(
      "SELECT data FROM parts WHERE name = ? ORDER BY part, block",
      name,
    )) {
      bytes.set(new Uint8Array(data), offset);
      offset += data.byteLength;
    }
    return bytes;
  }

  private document(kind: string) {
    const data = this.read(kind);
    return data ? parse(data) : null;
  }

  private async update(request: Request, vaultId: string, kind: string) {
    const bytes = await readBody(request, 8 * MIB);
    if (!bytes) return problem(413, "payload_too_large");
    const body = parse(bytes);
    const expected = body?.expectedRevision;
    if (
      typeof expected !== "number" ||
      !Number.isSafeInteger(expected) ||
      expected < 0 ||
      typeof body?.iv !== "string" ||
      !body.iv ||
      typeof body.ciphertext !== "string" ||
      !body.ciphertext
    ) {
      return problem(400, "invalid_vault_document");
    }
    const current = this.document(kind);
    if (expected !== (current?.revision ?? 0)) {
      return Response.json({ conflict: true, current }, { status: 409, headers: NO_STORE });
    }
    const revision = expected + 1;
    const saved = {
      version: 1,
      revision,
      updatedAt: new Date().toISOString(),
      iv: body.iv,
      ciphertext: body.ciphertext,
    };
    this.write(kind, encoder.encode(JSON.stringify(saved)));
    const sourceHostId = typeof body.sourceHostId === "string" ? body.sourceHostId : "";
    this.ctx.waitUntil(
      this.broadcast({ type: "vault_updated", vaultId, kind, revision, sourceHostId }),
    );
    return Response.json(saved, { headers: NO_STORE });
  }

  private async upload(request: Request, url: URL, blob: string, index: number) {
    const uploadId = url.searchParams.get("uploadId") ?? "";
    const total = Number(url.searchParams.get("total"));
    if (
      !uploadPattern.test(uploadId) ||
      !Number.isInteger(total) ||
      total < 1 ||
      total > 64 ||
      index >= total
    ) {
      return problem(400, "invalid_blob_chunk");
    }
    const data = await readBody(request, 4 * MIB);
    if (!data) return problem(413, "chunk_too_large");
    if (!data.length) return problem(400, "empty_chunk");
    const expires = Date.now() + UPLOAD_TTL;
    this.write(blob + ":" + uploadId, data, index, total, expires);
    if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(expires);
    return empty();
  }

  async alarm() {
    this.sql.exec("DELETE FROM parts WHERE expires <= ?", Date.now());
    const { next } = this.sql
      .exec<{ next: number | null }>("SELECT min(expires) AS next FROM parts")
      .one();
    if (next) await this.ctx.storage.setAlarm(next);
  }

  private async commit(request: Request, blob: string) {
    const bytes = await readBody(request, 1024);
    const body = bytes && parse(bytes);
    const total = body?.total;
    if (
      typeof body?.uploadId !== "string" ||
      !uploadPattern.test(body.uploadId) ||
      typeof total !== "number" ||
      !Number.isInteger(total) ||
      total < 1 ||
      total > 64
    )
      return problem(400, "invalid_commit_params");
    const name = blob + ":" + body.uploadId;
    const parts = this.sql
      .exec<{ part: number; total: number; size: number }>(
        "SELECT part, total, sum(length(data)) AS size FROM parts WHERE name = ? GROUP BY part, total ORDER BY part",
        name,
      )
      .toArray();
    if (
      parts.length !== total ||
      parts.some((row, index) => row.part !== index || row.total !== total)
    ) {
      return problem(400, "missing_blob_chunk");
    }
    if (parts.reduce((sum, row) => sum + row.size, 0) > MAX_BLOB)
      return problem(413, "payload_too_large");
    this.ctx.storage.transactionSync(() => {
      this.sql.exec("DELETE FROM parts WHERE name = ?", blob);
      this.sql.exec("UPDATE parts SET name = ?, expires = NULL WHERE name = ?", blob, name);
    });
    return empty();
  }

  async fetch(request: Request) {
    const url = new URL(request.url);
    const vaultId = url.pathname.split("/")[3];
    const path = url.pathname.slice(("/relay/vault/" + vaultId + "/").length);
    const method = request.method;
    if (path === "state" && method === "GET") {
      return Response.json(
        {
          profiles: this.document("profiles"),
          journal: this.document("journal"),
          portraitsManifest: this.document("portraitsManifest"),
        },
        { headers: NO_STORE },
      );
    }
    const kind = /^state\/(profiles|journal|portraitsManifest)$/.exec(path)?.[1];
    if (kind && method === "PUT") return this.update(request, vaultId, kind);
    const match = /^blobs\/([a-f0-9]{64})(?:\/(commit|chunks\/(\d+)))?$/.exec(path);
    if (!match) return problem(404, "not_found");
    const [, blob, action, index] = match;
    if (index && method === "PUT") return this.upload(request, url, blob, Number(index));
    if (action === "commit" && method === "POST") return this.commit(request, blob);
    if (action) return problem(404, "not_found");
    if (method === "DELETE") {
      this.sql.exec("DELETE FROM parts WHERE name = ?", blob);
      return empty();
    }
    if (method === "PUT") {
      const bytes = await readBody(request, MAX_BLOB);
      if (!bytes) return problem(413, "payload_too_large");
      if (!bytes.length) return problem(400, "empty_blob");
      this.write(blob, bytes);
      return empty();
    }
    if (method === "HEAD" || method === "GET") {
      const size = this.size(blob);
      if (!size) return problem(404, "blob_not_found");
      return new Response(method === "HEAD" ? null : this.read(blob, size), {
        headers: {
          ...NO_STORE,
          "content-type": "application/octet-stream",
          "content-length": String(size),
        },
      });
    }
    return problem(404, "not_found");
  }
}
