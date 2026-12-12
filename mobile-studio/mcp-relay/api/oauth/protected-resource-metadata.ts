import type { VercelRequest, VercelResponse } from "@vercel/node";
import { baseUrl } from "../../lib/oauth";

export default function handler(req: VercelRequest, res: VercelResponse): void {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Cache-Control", "public, max-age=300");
  if (req.method === "OPTIONS") { res.status(204).end(); return; }
  if (req.method !== "GET") { res.setHeader("Allow", "GET, OPTIONS"); res.status(405).end(); return; }
  const issuer = baseUrl(req);
  res.status(200).json({
    resource: `${issuer}/api/mcp/oauth`,
    authorization_servers: [issuer],
    bearer_methods_supported: ["header"],
    scopes_supported: ["mcp:tools"],
    resource_documentation: "https://github.com/Johnperez12345/Mobile-Studio"
  });
}
