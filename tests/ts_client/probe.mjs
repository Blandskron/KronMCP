// Prueba real con @modelcontextprotocol/client 2.6 contra el gateway HTTP de KronMCP.
// Recibe KRONMCP_URL, KRONMCP_KEY y KRONMCP_MODE ("2026-07-28" | "legacy") por entorno.

import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";

const url = new URL(process.env.KRONMCP_URL);
const key = process.env.KRONMCP_KEY;
const mode = process.env.KRONMCP_MODE ?? "2026-07-28";

function connect(token) {
  const transport = new StreamableHTTPClientTransport(url, {
    requestInit: { headers: { Authorization: `Bearer ${token}` } },
  });
  const versionNegotiation =
    mode === "legacy" ? { mode: "legacy" } : { mode: { pin: mode } };
  const client = new Client(
    { name: "kronmcp-ts-compat", version: "0.1.0" },
    { versionNegotiation },
  );
  return { client, transport };
}

async function run() {
  // 1. Clave inválida -> rechazada (401).
  let badKeyRejected = false;
  {
    const { client, transport } = connect("kronmcp_invalida");
    try {
      await client.connect(transport);
      await client.listTools();
    } catch {
      badKeyRejected = true;
    } finally {
      await client.close().catch(() => {});
    }
  }

  // 2. Clave válida: paginación completa, structuredContent, denegación y cancelación HTTP.
  const { client, transport } = connect(key);
  try {
    await client.connect(transport);
    const pages = [];
    const names = [];
    let cursor;
    do {
      const page = await client.listTools(cursor ? { cursor } : undefined);
      pages.push(page.tools.length);
      for (const tool of page.tools) names.push(tool.name);
      cursor = page.nextCursor;
    } while (cursor);

    const structured = await client.callTool({
      name: "demo__structured",
      arguments: { numero: 42 },
    });

    const denied = await client.callTool({
      name: "demo__drop",
      arguments: {},
    });

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error("cancel")), 250);
    let cancelled = false;
    try {
      await client.callTool(
        { name: "demo__slow", arguments: {} },
        { signal: controller.signal },
      );
    } catch {
      cancelled = true;
    } finally {
      clearTimeout(timer);
    }

    console.log(
      JSON.stringify({
        protocol: transport.protocolVersion ?? null,
        badKeyRejected,
        pages,
        toolCount: names.length,
        firstTool: names[0],
        lastTool: names[names.length - 1],
        structuredContent: structured.structuredContent ?? null,
        structuredIsError: Boolean(structured.isError),
        deniedIsError: Boolean(denied.isError),
        deniedText: denied.content?.[0]?.text ?? "",
        cancelled,
      }),
    );
  } finally {
    await client.close().catch(() => {});
  }
}

run().catch((error) => {
  console.error(error);
  process.exit(1);
});
