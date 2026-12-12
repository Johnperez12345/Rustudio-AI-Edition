import type { VercelRequest, VercelResponse } from "@vercel/node";
import { CLIENT_TTL, getOAuthClient, randomToken, setOAuthRecord, allowedRedirect, sendOAuthError } from "../../lib/oauth";

export default async function handler(req: VercelRequest, res: VercelResponse): Promise<void> {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Cache-Control", "no-store");
  if (req.method === "OPTIONS") { res.status(204).end(); return; }
  if (req.method !== "POST") { res.setHeader("Allow", "POST, OPTIONS"); sendOAuthError(res, 405, "invalid_request", "Use POST for dynamic client registration."); return; }

  let body: any = req.body;
  if (typeof body === "string") { try { body = JSON.parse(body); } catch { body = null; } }
  if (!body || typeof body !== "object" || Array.isArray(body)) { sendOAuthError(res, 400, "invalid_client_metadata"); return; }
  const redirects = body.redirect_uris;
  if (!Array.isArray(redirects) || redirects.length < 1 || redirects.length > 10 ||
      redirects.some((uri: unknown) => typeof uri !== "string" || !allowedRedirect(uri))) {
    sendOAuthError(res, 400, "invalid_redirect_uri", "Register one or more valid Google HTTPS OAuth redirect URIs.");
    return;
  }
  const grants = Array.isArray(body.grant_types) ? body.grant_types : ["authorization_code"];
  const responses = Array.isArray(body.response_types) ? body.response_types : ["code"];
  if (grants.some((v: unknown) => !["authorization_code", "refresh_token"].includes(String(v))) ||
      !grants.includes("authorization_code") || responses.length !== 1 || responses[0] !== "code") {
    sendOAuthError(res, 400, "invalid_client_metadata", "Only authorization_code and refresh_token grants with response_type=code are supported.");
    return;
  }
  const method = String(body.token_endpoint_auth_method || "client_secret_basic");
  if (!["none", "client_secret_basic", "client_secret_post"].includes(method)) {
    sendOAuthError(res, 400, "invalid_client_metadata", "Unsupported token_endpoint_auth_method.");
    return;
  }
  const id = `ms_${randomToken(24)}`;
  const secret = method === "none" ? "" : randomToken(48);
  const client = {
    client_id: id,
    client_secret: secret,
    redirect_uris: redirects as string[],
    grant_types: grants,
    response_types: responses,
    token_endpoint_auth_method: method,
    client_name: typeof body.client_name === "string" ? body.client_name.slice(0, 100) : "Gemini Connected App"
  };
  await setOAuthRecord(`client:${id}`, client, CLIENT_TTL);
  const issued = Math.floor(Date.now() / 1000);
  res.status(201).json({
    client_id: id,
    ...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}),
    client_id_issued_at: issued,
    redirect_uris: redirects,
    grant_types: grants,
    response_types: responses,
    token_endpoint_auth_method: method,
    client_name: client.client_name
  });
}
