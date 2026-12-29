// Plantilla mínima de servidor MCP por Streamable HTTP con el SDK oficial (v2).
// Pensada para correr en la red interna de Compose junto a KronMCP.
// No pide clave: no la abras a otra red sin comprobar una credencial en Authorization.

import { createServer } from "node:http";
import {
  hostHeaderValidation,
  originValidation,
  toNodeHandler,
} from "@modelcontextprotocol/node";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import * as z from "zod/v4";

const handleMcp = toNodeHandler(
  createMcpHandler(() => {
    const server = new McpServer({ name: "mi-proyecto", version: "0.1.0" });
    server.registerTool(
      "buscar_pedido",
      {
        description: "Devuelve el estado de un pedido por su número.",
        inputSchema: z.object({ numero: z.number().int() }),
        outputSchema: z.object({ numero: z.string(), estado: z.string() }),
      },
      async ({ numero }) => {
        const pedido = { numero: String(numero), estado: "enviado" }; // Aquí, tu código.
        return {
          content: [{ type: "text", text: JSON.stringify(pedido) }],
          structuredContent: pedido,
        };
      },
    );
    return server;
  }),
);

const allowedHosts = (process.env.ALLOWED_HOSTS ?? "mi-mcp,localhost,127.0.0.1")
  .split(",")
  .map((item) => item.trim())
  .filter(Boolean);
const validateHost = hostHeaderValidation(allowedHosts);
const validateOrigin = originValidation([]);
const host = process.env.HOST ?? "127.0.0.1";
const port = Number(process.env.PORT ?? 9000);

const server = createServer((req, res) => {
  if (req.url !== "/mcp") {
    res.writeHead(404).end();
    return;
  }
  if (!validateHost(req, res) || !validateOrigin(req, res)) return;
  void handleMcp(req, res);
});

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => server.close(() => process.exit(0)));
}

server.listen(port, host);
