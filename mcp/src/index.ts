import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const apiOrigin = new URL(process.env.SENTINEL_API_URL ?? "http://127.0.0.1:8080");
const apiToken = process.env.SENTINEL_API_TOKEN ?? "";
const allowRemote = process.env.SENTINEL_MCP_ALLOW_REMOTE_API === "true";

if (!["http:", "https:"].includes(apiOrigin.protocol)) {
  throw new Error("SENTINEL_API_URL must use HTTP or HTTPS");
}
const localHosts = ["127.0.0.1", "localhost", "::1"];
if (!allowRemote && !localHosts.includes(apiOrigin.hostname)) {
  throw new Error("Remote API origins are disabled; set SENTINEL_MCP_ALLOW_REMOTE_API=true only for a trusted private deployment");
}
if (!localHosts.includes(apiOrigin.hostname) && apiOrigin.protocol !== "https:") {
  throw new Error("Remote SENTINEL API connections must use HTTPS");
}
if (!apiToken) {
  throw new Error("SENTINEL_API_TOKEN is required");
}
if (apiOrigin.username || apiOrigin.password || apiOrigin.search || apiOrigin.hash) {
  throw new Error("SENTINEL_API_URL must not contain credentials, query parameters, or fragments");
}

const readOnlyTools = new Set(["sentinel_list_projects", "sentinel_list_findings", "sentinel_list_detections", "sentinel_event_timeline"]);

async function apiGet(toolId: string, path: string): Promise<string> {
  if (!readOnlyTools.has(toolId)) throw new Error("Tool is not approved by the SENTINEL MCP guard");
  // Paths are authored by this server. Tool input is never interpreted as a URL.
  if (!path.startsWith("/api/v1/") || path.includes("..") || path.includes("\\") || path.startsWith("//")) {
    throw new Error("Blocked API path");
  }
  const target = new URL(path, apiOrigin);
  if (target.origin !== apiOrigin.origin) throw new Error("API origin mismatch");

  const response = await fetch(target, {
    method: "GET",
    headers: { Authorization: `Bearer ${apiToken}`, Accept: "application/json" },
    signal: AbortSignal.timeout(5_000),
  });
  if (!response.ok) throw new Error(`SENTINEL API returned HTTP ${response.status}`);
  const declaredLength = Number(response.headers.get("content-length") ?? "0");
  if (declaredLength > 512_000) {
    await response.body?.cancel();
    throw new Error("SENTINEL API response exceeded the 512 KiB MCP limit");
  }
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const part = await reader.read();
    if (part.done) break;
    total += part.value.byteLength;
    if (total > 512_000) {
      await reader.cancel();
      throw new Error("SENTINEL API response exceeded the 512 KiB MCP limit");
    }
    chunks.push(part.value);
  }
  const joined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { joined.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder().decode(joined);
}

function result(text: string) {
  return { content: [{ type: "text" as const, text }] };
}

const server = new McpServer({
  name: "sentinel-defensive-security",
  version: "0.1.0",
});

server.tool("sentinel_list_projects", "List projects visible to the configured SENTINEL API token. Read-only.", {}, async () => {
  return result(await apiGet("sentinel_list_projects", "/api/v1/projects"));
});

server.tool("sentinel_list_findings", "List findings visible to the configured SENTINEL API token. Read-only.", {}, async () => {
  return result(await apiGet("sentinel_list_findings", "/api/v1/findings"));
});

server.tool(
  "sentinel_list_detections",
  "List explainable detection findings for one SENTINEL project. Read-only; does not trigger scans or response actions.",
  { project_id: z.string().min(1).max(128) },
  async ({ project_id }) => result(await apiGet("sentinel_list_detections", `/api/v1/detections?project_id=${encodeURIComponent(project_id)}`)),
);

server.tool(
  "sentinel_event_timeline",
  "Read a bounded event timeline for one SENTINEL project. Read-only; returns at most 100 events.",
  { project_id: z.string().min(1).max(128), asset_id: z.string().max(128).optional() },
  async ({ project_id, asset_id }) => {
    const query = new URLSearchParams({ project_id, limit: "100" });
    if (asset_id) query.set("asset_id", asset_id);
    return result(await apiGet("sentinel_event_timeline", `/api/v1/events?${query.toString()}`));
  },
);

await server.connect(new StdioServerTransport());
