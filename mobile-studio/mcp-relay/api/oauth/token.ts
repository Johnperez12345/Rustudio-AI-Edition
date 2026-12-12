import type { VercelRequest, VercelResponse } from "@vercel/node";
import { authenticateClient, getOAuthClient, consumeOAuthRecord, getOAuthRecord, issueAccessToken, OAUTH_SCOPE, parseForm, REFRESH_TTL, randomToken, setOAuthRecord, secureEqual, pkceS256, sendOAuthError } from "../../lib/oauth";

export default async function handler(req: VercelRequest, res: VercelResponse): Promise<void> {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  if (req.method === "OPTIONS") { res.status(204).end(); return; }
  if (req.method !== "POST") { res.setHeader("Allow", "POST, OPTIONS"); res.status(405).end(); return; }
  const body = parseForm(req);
  if (!(await authenticateClient(req, body))) { res.setHeader("WWW-Authenticate", 'Basic realm="Mobile Studio OAuth"'); sendOAuthError(res, 401, "invalid_client"); return; }
  const grant = body.grant_type || "";
  if (grant === "authorization_code") {
    const code = body.code || "";
    const record = await consumeOAuthRecord<{ tunnelKey: string; clientId: string; redirectUri: string; challenge: string; challengeMethod: string; scope: string }>(`code:${code}`);
    if (!record || !code || !(await getOAuthClient(record.clientId)) || (body.client_id !== undefined && record.clientId !== body.client_id)) { sendOAuthError(res, 400, "invalid_grant", "Authorization code is invalid or expired."); return; }
    if (!secureEqual(record.redirectUri, body.redirect_uri || "")) { sendOAuthError(res, 400, "invalid_grant", "redirect_uri does not match."); return; }
    if (record.challenge) {
      if (!body.code_verifier || !secureEqual(pkceS256(body.code_verifier), record.challenge)) { sendOAuthError(res, 400, "invalid_grant", "PKCE verification failed."); return; }
    }
    const accessToken = await issueAccessToken(record.tunnelKey, record.clientId);
    const refreshToken = randomToken(48);
    await setOAuthRecord(`refresh:${refreshToken}`, { tunnelKey: record.tunnelKey, clientId: record.clientId }, REFRESH_TTL);
    res.status(200).json({ access_token: accessToken, token_type: "Bearer", expires_in: 3600, refresh_token: refreshToken, scope: record.scope || OAUTH_SCOPE });
    return;
  }
  if (grant === "refresh_token") {
    const oldToken = body.refresh_token || "";
    const record = await getOAuthRecord<{ tunnelKey: string; clientId: string }>(`refresh:${oldToken}`);
    if (!record || !oldToken || !(await getOAuthClient(record.clientId))) { sendOAuthError(res, 400, "invalid_grant", "Refresh token is invalid or expired."); return; }
    const accessToken = await issueAccessToken(record.tunnelKey, record.clientId);
    // Persistent linking: keep the same refresh token and extend its lifetime.
    await setOAuthRecord(`refresh:${oldToken}`, record, REFRESH_TTL);
    res.status(200).json({ access_token: accessToken, token_type: "Bearer", expires_in: 3600, refresh_token: oldToken, scope: OAUTH_SCOPE });
    return;
  }
  sendOAuthError(res, 400, "unsupported_grant_type", "Supported grants: authorization_code and refresh_token.");
}
