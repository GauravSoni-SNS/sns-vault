// A deliberately malicious server (Part IV, adversary A3).
//
// This is a proxy that sits in front of the real API and lies to the client in
// each of the specific ways the manifest exists to catch. It was written before
// the defences were wired into the client, so that the defences could not be
// written to satisfy a harness that shared their assumptions.
//
// It is a development tool. It never runs in production and holds no secrets —
// it cannot, which is the point: every attack below is one a server can mount
// *without* being able to decrypt anything.
//
//   node adversary.mjs                       # honest passthrough
//   SNS_ATTACK=withhold node adversary.mjs   # drop one record from every pull
//   SNS_ATTACK=replay   node adversary.mjs   # serve an older manifest
//   SNS_ATTACK=strip    node adversary.mjs   # claim there is no manifest at all
//   SNS_ATTACK=tamper   node adversary.mjs   # flip a bit in the manifest
//   SNS_ATTACK=fork     node adversary.mjs   # rewrite the client's own attestation
//
// The attack can also be switched at runtime:
//   curl -X POST localhost:8788/__attack/withhold

import { createServer } from "node:http";

const UPSTREAM = process.env.SNS_UPSTREAM ?? "http://127.0.0.1:8787";
const PORT = Number(process.env.SNS_ADVERSARY_PORT ?? 8788);

export const ATTACKS = ["none", "withhold", "replay", "strip", "tamper", "fork"];
let attack = process.env.SNS_ATTACK ?? "none";

/** Manifests seen going past, so "replay" has something old to serve. */
const seen = [];

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

/**
 * Rewrite a JSON response on its way to the client.
 *
 * Every branch here is something a server can do with ciphertext it cannot read.
 * None of them involves forging a signature, because none of them can.
 */
function lie(path, payload) {
  if (attack === "none") return payload;

  // Drop an object from the sync delta and say nothing. Before the manifest this
  // was undetectable; it is the whole reason the manifest exists.
  if (attack === "withhold" && path.startsWith("/v1/sync") && Array.isArray(payload.records)) {
    if (payload.records.length > 0) {
      const dropped = payload.records.pop();
      console.log(`  ✂  withheld record ${dropped.id}`);
    }
    return payload;
  }

  if (path === "/v1/manifest" && payload.envelope) {
    if (attack === "strip") {
      console.log("  ✂  claimed there is no manifest");
      return { counter: 0, envelope: null };
    }
    if (attack === "replay" && seen.length > 1) {
      const old = seen[0];
      console.log(`  ⟲  replayed manifest ${old.counter} instead of ${payload.counter}`);
      return old;
    }
    if (attack === "tamper") {
      const raw = Buffer.from(payload.envelope, "base64");
      raw[raw.length - 1] ^= 0x01;
      console.log("  ✎  flipped a bit in the manifest");
      return { ...payload, envelope: raw.toString("base64") };
    }
  }

  // Suppress the client's own attestation, which is the first move in keeping
  // two devices apart.
  if (attack === "fork" && path === "/v1/attestations" && Array.isArray(payload.attestations)) {
    console.log("  ✎  rewrote the device's own attestation");
    return {
      attestations: payload.attestations.map((a) => ({
        ...a,
        envelopeHash: Buffer.alloc(32, 0xbb).toString("base64"),
      })),
    };
  }

  return payload;
}

const server = createServer(async (req, res) => {
  // Control plane: flip the attack without restarting.
  if (req.url.startsWith("/__attack/")) {
    const next = req.url.slice("/__attack/".length);
    if (!ATTACKS.includes(next)) {
      res.writeHead(400).end(`unknown attack; one of ${ATTACKS.join(", ")}`);
      return;
    }
    attack = next;
    console.log(`\n=== attack set to: ${attack} ===`);
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ attack }));
    return;
  }

  const body = await readBody(req);
  let upstream;
  try {
    upstream = await fetch(UPSTREAM + req.url, {
      method: req.method,
      headers: { ...req.headers, host: new URL(UPSTREAM).host },
      body: ["GET", "HEAD"].includes(req.method) ? undefined : body,
      redirect: "manual",
    });
  } catch (e) {
    res.writeHead(502).end(`adversary could not reach the real server: ${e.message}`);
    return;
  }

  const text = await upstream.text();
  const headers = Object.fromEntries(upstream.headers);
  delete headers["content-length"];
  delete headers["content-encoding"];

  let out = text;
  if (headers["content-type"]?.includes("application/json") && text) {
    try {
      const payload = JSON.parse(text);
      // Remember manifests as they go past, both directions.
      if (req.url === "/v1/manifest" && payload.envelope) {
        if (!seen.some((m) => m.counter === payload.counter)) seen.push(payload);
      }
      out = JSON.stringify(lie(req.url, payload));
    } catch {
      /* not JSON after all */
    }
  }

  console.log(`${req.method} ${req.url} -> ${upstream.status}${attack === "none" ? "" : ` [${attack}]`}`);
  res.writeHead(upstream.status, headers).end(out);
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`malicious proxy on http://127.0.0.1:${PORT} -> ${UPSTREAM}`);
  console.log(`attack: ${attack}   (POST /__attack/<${ATTACKS.join("|")}> to change)`);
});
