import type { VercelRequest, VercelResponse } from "@vercel/node";
import { getTunnel, setCorsHeaders, validateKey } from "../../lib/store";
import { baseUrl, resolveAccessToken } from "../../lib/oauth";

export const config = {
  api: {
    bodyParser: false,
  },
};

async function readRawBody(req: VercelRequest): Promise<Buffer | undefined> {
  if (req.method === "GET" || req.method === "HEAD" || req.method === "OPTIONS") {
    return undefined;
  }

  // Handle cases where a runtime/test harness pre-populates req.body
  if (Buffer.isBuffer(req.body)) {
    return req.body;
  }
  if (typeof req.body === "string") {
    return Buffer.from(req.body, "utf8");
  }
  if (req.body && typeof req.body === "object") {
    return Buffer.from(JSON.stringify(req.body), "utf8");
  }

  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  if (chunks.length === 0) {
    return undefined;
  }
  return Buffer.concat(chunks);
}

function extractJsonRpcId(rawBody?: Buffer): string | number | null {
  if (!rawBody || rawBody.length === 0) return null;
  try {
    const parsed = JSON.parse(rawBody.toString("utf8")) as { id?: unknown };
    if (typeof parsed?.id === "string" || typeof parsed?.id === "number") {
      return parsed.id;
    }
  } catch {
    // Ignore non-JSON bodies
  }
  return null;
}

function getHeaderValue(
  value: string | string[] | undefined
): string | undefined {
  if (!value) return undefined;
  return Array.isArray(value) ? value.join(", ") : value;
}

function buildUpstreamUrl(tunnelUrl: string, req: VercelRequest): string {
  const upstream = new URL(tunnelUrl);
  if (req.url) {
    const incoming = new URL(req.url, "http://localhost");
    incoming.searchParams.forEach((value, param) => {
      if (param !== "key") {
        upstream.searchParams.append(param, value);
      }
    });
  }
  return upstream.toString();
}

export default async function handler(
  req: VercelRequest,
  res: VercelResponse
): Promise<void> {
  setCorsHeaders(res);

  if (req.method === "OPTIONS") {
    res.status(204).end();
    return;
  }

  if (
    req.method !== "POST" &&
    req.method !== "GET" &&
    req.method !== "DELETE"
  ) {
    res.status(405).json({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32600,
        message: "Method not allowed. MCP endpoint accepts POST, GET, DELETE, or OPTIONS.",
      },
    });
    return;
  }

  const rawKey = Array.isArray(req.query.key) ? req.query.key[0] : req.query.key;
  const isOAuthEndpoint = rawKey === "oauth";
  let tunnelKey = "";
  if (isOAuthEndpoint) {
    const authHeader = getHeaderValue(req.headers.authorization) || "";
    const bearer = authHeader.match(/^Bearer\s+(.+)$/i)?.[1] || "";
    const access = await resolveAccessToken(bearer);
    if (!access) {
      const metadataUrl = `${baseUrl(req)}/.well-known/oauth-protected-resource`;
      res.setHeader("WWW-Authenticate", `Bearer resource_metadata="${metadataUrl}", scope="mcp:tools"`);
      res.status(401).json({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32000, message: "OAuth access token required. Authorize Gemini through Mobile Studio first." },
      });
      return;
    }
    tunnelKey = access.tunnelKey;
  } else {
    const keyCheck = validateKey(rawKey);
    if (!keyCheck.ok) {
      res.status(400).json({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32602,
          message: `Invalid MCP key: ${keyCheck.error}`,
        },
      });
      return;
    }
    tunnelKey = keyCheck.key;
  }

  const rawBody = await readRawBody(req);
  const rpcId = extractJsonRpcId(rawBody);
  let rpcMethod = "unknown";
  let rpcToolName: string | undefined;
  if (rawBody?.length) {
    try {
      const parsed = JSON.parse(rawBody.toString("utf8")) as {
        method?: unknown;
        params?: { name?: unknown };
      };
      if (typeof parsed?.method === "string") rpcMethod = parsed.method;
      if (typeof parsed?.params?.name === "string") rpcToolName = parsed.params.name;
    } catch {
      // Keep diagnostics free of request contents and credentials.
    }
  }
  console.info("[mcp-relay] inbound", {
    method: req.method,
    rpcMethod,
    hasBody: Boolean(rawBody?.length),
    bodyBytes: rawBody?.length ?? 0,
  });

  let record;
  try {
    record = await getTunnel(tunnelKey);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Relay store error.";
    res.status(500).json({
      jsonrpc: "2.0",
      id: rpcId,
      error: {
        code: -32603,
        message: `MCP relay storage error: ${message}`,
      },
    });
    return;
  }

  if (!record) {
    res.status(503).json({
      jsonrpc: "2.0",
      id: rpcId,
      error: {
        code: -32001,
        message:
          "Mobile Studio is offline. Open Mobile Studio on your Android device and toggle MCP ON to reconnect.",
      },
    });
    return;
  }

  const upstreamHeaders = new Headers();
  upstreamHeaders.set("bypass-tunnel-reminder", "true");

  const forwardHeaderNames = [
    "content-type",
    "accept",
    "mcp-session-id",
    "last-event-id",
    "mcp-protocol-version",
  ] as const;

  for (const name of forwardHeaderNames) {
    const val = getHeaderValue(req.headers[name]);
    if (val) {
      upstreamHeaders.set(name, val);
    }
  }

  const incomingAuth = getHeaderValue(req.headers.authorization);
  // OAuth bearer tokens terminate at the relay; never forward them to the phone tunnel.
  // The tunnel's own local token remains the upstream credential.
  if (record.token && (isOAuthEndpoint || !incomingAuth)) {
    upstreamHeaders.set("authorization", `Bearer ${record.token}`);
  } else if (incomingAuth && !isOAuthEndpoint) {
    upstreamHeaders.set("authorization", incomingAuth);
  }

  const targetUrl = buildUpstreamUrl(record.tunnelUrl, req);
  const controller = new AbortController();
  // IncomingMessage "close" fires when the request body has been consumed,
  // which is normally before the upstream MCP response arrives. Watching it
  // aborts valid tool calls. Only cancel upstream work if the client closes
  // the response connection before we finish writing the response.
  const onResponseClose = () => {
    if (!res.writableEnded) {
      controller.abort();
    }
  };
  res.on("close", onResponseClose);

  try {
    const upstream = await fetch(targetUrl, {
      method: req.method,
      headers: upstreamHeaders,
      body: rawBody,
      redirect: "follow",
      signal: controller.signal,
    });

    const contentType = upstream.headers.get("content-type");
    const responseSummary: Record<string, unknown> = {};
    if (
      (rpcMethod === "tools/call" || rpcMethod === "tools/list") &&
      contentType?.toLowerCase().includes("application/json")
    ) {
      try {
        const payload = await upstream.clone().json() as {
          result?: {
            isError?: unknown;
            content?: unknown;
            structuredContent?: unknown;
            tools?: unknown;
          };
          error?: { code?: unknown; message?: unknown };
        };
        const result = payload?.result;
        responseSummary.hasResult = Boolean(result);
        if (rpcMethod === "tools/call") {
          responseSummary.isError = result?.isError === true;
          responseSummary.contentItems = Array.isArray(result?.content) ? result.content.length : 0;
          responseSummary.contentTypes = Array.isArray(result?.content)
            ? result.content.map((item: any) => typeof item?.type === "string" ? item.type : "unknown").slice(0, 12)
            : [];
          responseSummary.hasStructuredContent = result?.structuredContent !== undefined;
        } else if (rpcMethod === "tools/list") {
          const tools = Array.isArray(result?.tools) ? result.tools : [];
          responseSummary.toolCount = tools.length;
          responseSummary.toolNames = tools
            .map((tool: any) => typeof tool?.name === "string" ? tool.name : "unknown")
            .slice(0, 60);
        }
        if (payload?.error) {
          responseSummary.jsonRpcErrorCode = payload.error.code;
          responseSummary.jsonRpcErrorMessage = String(payload.error.message ?? "").slice(0, 180);
        }
      } catch {
        responseSummary.parseableJson = false;
      }
    }
    console.info("[mcp-relay] upstream response", {
      rpcMethod,
      toolName: rpcToolName,
      status: upstream.status,
      contentType,
      hasSessionId: Boolean(upstream.headers.get("mcp-session-id")),
      ...responseSummary,
    });
    const sessionId = upstream.headers.get("mcp-session-id");
    const protocolVersion = upstream.headers.get("mcp-protocol-version");
    const cacheControl = upstream.headers.get("cache-control");

    if (contentType) {
      res.setHeader("Content-Type", contentType);
    }
    if (sessionId) {
      res.setHeader("Mcp-Session-Id", sessionId);
    }
    if (protocolVersion) {
      res.setHeader("MCP-Protocol-Version", protocolVersion);
    }

    const isSse = contentType?.toLowerCase().includes("text/event-stream") ?? false;
    if (isSse) {
      res.setHeader("Cache-Control", "no-cache, no-transform");
      res.setHeader("Connection", "keep-alive");
      res.setHeader("X-Accel-Buffering", "no");
    } else if (cacheControl) {
      res.setHeader("Cache-Control", cacheControl);
    }

    res.status(upstream.status);
    res.flushHeaders?.();

    if (!upstream.body) {
      res.end();
      return;
    }

    const reader = upstream.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        res.write(Buffer.from(value));
      }
    }
    res.end();
  } catch (err) {
    if (controller.signal.aborted && res.writableEnded) {
      return;
    }
    const detail = err instanceof Error ? err.message : "Upstream tunnel unreachable.";
    console.error("[mcp-relay] upstream error", { rpcMethod, detail });
    if (!res.headersSent) {
      res.status(503).json({
        jsonrpc: "2.0",
        id: rpcId,
        error: {
          code: -32002,
          message: `Could not reach your Mobile Studio device (${detail}). Toggle MCP OFF and ON in Mobile Studio to refresh the tunnel.`,
        },
      });
    } else {
      res.end();
    }
  } finally {
    res.off("close", onResponseClose);
  }
}
