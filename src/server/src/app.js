// Fastify application wiring (master spec, Part XI §5).

import cookie from "@fastify/cookie";
import helmet from "@fastify/helmet";
import Fastify from "fastify";
import { ZodError } from "zod";
import { config } from "./config.js";
import { commitRequestContext, enterRequestContext, releaseRequestContext } from "./db.js";
import { registerRoutes } from "./routes.js";

export async function buildApp({ logger = false } = {}) {
  const app = Fastify({
    logger,
    bodyLimit: config.limits.maxBodyBytes,
    trustProxy: config.isProduction,
    // The client generates its own ids; the server never needs to echo one back.
    disableRequestLogging: true,
  });

  // A database context per request, entered first so everything after it —
  // hooks and handler — runs inside it. Row-level security (db/007) depends on
  // it; see db.js. The pinned connection is released however the request ends.
  app.decorateRequest("dbContext", null);
  app.addHook("onRequest", (req, _reply, done) => {
    req.dbContext = enterRequestContext(done);
  });
  // Commit BEFORE the response leaves: a client must never see "saved" for a
  // write that then fails to commit.
  app.addHook("onSend", async (req, reply, payload) => {
    try {
      await commitRequestContext(req.dbContext);
      return payload;
    } catch {
      reply.code(500);
      reply.header("content-type", "application/json; charset=utf-8");
      return JSON.stringify({ code: "internal_error", message: "internal error" });
    }
  });
  app.addHook("onResponse", async (req) => {
    await releaseRequestContext(req.dbContext);
  });
  app.addHook("onRequestAbort", async (req) => {
    await releaseRequestContext(req.dbContext);
  });

  await app.register(helmet, {
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'none'"],
        formAction: ["'none'"],
      },
    },
    // The API is not a website; it should never be framed, sniffed or referred from.
    referrerPolicy: { policy: "no-referrer" },
    crossOriginResourcePolicy: { policy: "same-site" },
  });

  await app.register(cookie, {});

  // CORS is deliberately narrow: exactly the app origin, credentials allowed,
  // and nothing else. A wildcard here would hand the session to any site.
  app.addHook("onRequest", async (req, reply) => {
    const origin = req.headers.origin;
    if (origin) {
      if (!config.allowedOrigins.includes(origin)) {
        return reply.code(403).send({ code: "forbidden_origin", message: "origin not allowed" });
      }
      reply.header("access-control-allow-origin", origin);
      reply.header("access-control-allow-credentials", "true");
      reply.header("vary", "origin");
    }
    if (req.method === "OPTIONS") {
      reply.header("access-control-allow-methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
      reply.header("access-control-allow-headers", "content-type");
      return reply.code(204).send();
    }
  });

  await registerRoutes(app);

  // One error shape for everything. No stack trace, no SQL, no internal hostname,
  // no dependency version — an error must not become a reconnaissance tool.
  app.setErrorHandler((err, req, reply) => {
    if (err instanceof ZodError) {
      return reply.code(400).send({ code: "invalid_request", message: "request failed validation" });
    }
    const status = err.statusCode ?? 500;
    if (status >= 500) {
      // Logged server-side only, and never returned to the caller.
      req.log?.error({ err }, "unhandled error");
      return reply.code(500).send({ code: "internal_error", message: "internal error" });
    }
    // A route may name a more specific code (e.g. "seat_limit"); otherwise one per status.
    return reply.code(status).send({ code: err.code && typeof err.code === "string" && /^[a-z_]+$/.test(err.code) ? err.code : codeFor(status), message: err.message });
  });

  app.setNotFoundHandler((_req, reply) => {
    reply.code(404).send({ code: "not_found", message: "not found" });
  });

  return app;
}

function codeFor(status) {
  return (
    {
      400: "invalid_request",
      401: "unauthenticated",
      403: "forbidden",
      404: "not_found",
      409: "conflict",
      429: "rate_limited",
    }[status] ?? "error"
  );
}
