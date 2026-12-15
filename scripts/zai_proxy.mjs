#!/usr/bin/env node
/**
 * The bridge that lets SAQR think with the sandbox's own z-ai model.
 *
 * It speaks exactly the slice of the OpenAI chat-completions shape the SAQR
 * gateway already understands (POST /v1/chat/completions, non-streaming), so
 * the provider "zai" in nawa_core/gateway/providers.py can point at
 * http://127.0.0.1:8355/v1 and the run uses this model like any other.
 *
 * Loopback only, no key, nothing leaves the box: this is a local brain, not an
 * egress path. Start it before a run:
 *
 *   node scripts/zai_proxy.mjs            # port 8355
 *   PORT=9000 node scripts/zai_proxy.mjs  # or your own port
 *
 * Health check: GET /healthz -> {"ok":true,"model":"z-ai"}
 */
import http from "node:http";

const PORT = Number(process.env.PORT || 8355);
const HOST = "127.0.0.1";

// The SDK lives in the global bun install; try the well-known absolute path
// first, then normal resolution, so the script works from any checkout.
let ZAI;
const CANDIDATES = [
  "/home/z/.bun/install/global/node_modules/z-ai-web-dev-sdk/dist/index.js",
  "z-ai-web-dev-sdk",
];
for (const candidate of CANDIDATES) {
  try {
    const mod = await import(candidate);
    ZAI = mod.default ?? mod;
    console.log(`[zai-proxy] sdk loaded from ${candidate}`);
    break;
  } catch (err) {
    console.error(`[zai-proxy] could not load sdk from ${candidate}: ${err.message}`);
  }
}
if (!ZAI) {
  console.error("[zai-proxy] fatal: z-ai-web-dev-sdk not found; install it or fix the path");
  process.exit(1);
}

let zai = null;
async function client() {
  if (!zai) zai = await ZAI.create();
  return zai;
}

function json(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(data),
  });
  res.end(data);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${HOST}:${PORT}`);

  if (req.method === "GET" && url.pathname === "/healthz") {
    return json(res, 200, { ok: true, model: "z-ai", shape: "openai_compat" });
  }

  if (req.method === "POST" && (url.pathname === "/v1/chat/completions"
                                || url.pathname === "/chat/completions")) {
    let body = "";
    for await (const chunk of req) body += chunk;
    let parsed;
    try {
      parsed = JSON.parse(body || "{}");
    } catch {
      return json(res, 400, { error: { message: "body is not JSON" } });
    }
    const messages = Array.isArray(parsed.messages) ? parsed.messages : [];
    if (!messages.length) {
      return json(res, 400, { error: { message: "messages must be a non-empty array" } });
    }
    try {
      const z = await client();
      const params = {
        messages: messages.map((m) => ({ role: m.role, content: String(m.content ?? "") })),
      };
      if (Number.isFinite(parsed.temperature)) params.temperature = parsed.temperature;
      if (Number.isFinite(parsed.max_tokens)) params.max_tokens = parsed.max_tokens;
      const completion = await z.chat.completions.create(params);
      const choice = completion?.choices?.[0];
      const content = choice?.message?.content ?? "";
      const usage = completion?.usage
        ?? { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 };
      return json(res, 200, {
        id: completion?.id ?? `zai-${Date.now()}`,
        object: "chat.completion",
        created: Math.floor(Date.now() / 1000),
        model: parsed.model || "z-ai",
        choices: [{
          index: 0,
          message: { role: "assistant", content },
          finish_reason: choice?.finish_reason ?? "stop",
        }],
        usage,
      });
    } catch (err) {
      console.error(`[zai-proxy] completion failed: ${err.message}`);
      return json(res, 502, { error: { message: `z-ai completion failed: ${err.message}` } });
    }
  }

  return json(res, 404, { error: { message: `no route for ${req.method} ${url.pathname}` } });
});

server.listen(PORT, HOST, () => {
  console.log(`[zai-proxy] listening on http://${HOST}:${PORT}/v1/chat/completions`);
});
