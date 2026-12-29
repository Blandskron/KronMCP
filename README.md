# KronMCP by Blandskron

Un gateway [MCP](https://modelcontextprotocol.io) que corre en tu equipo o tu servidor: conecta tu proyecto con cualquier cliente MCP y tú decides qué herramientas se pueden usar. **Powered by [Agnara](https://github.com/Blandskron/Agnara).**

> **En construcción.** Ya funciona con servidores MCP por HTTP, con API que tengan OpenAPI o partiendo de las plantillas de [Python](templates/python) y [TypeScript](templates/typescript); está probado con Claude Code, Codex y KronFlow. Hay que construir la imagen: no hay versión publicada ni lista para producción. Lo que falta está en el [roadmap](ROADMAP.md).

## La idea

1. Descargas la imagen (hoy, la construyes).
2. Le dices a tu agente: **«Integra KronMCP en este proyecto leyendo su manual con `docker run --rm kronmcp:0.0.0 guide`».**
3. Revisas un archivo, decides qué se permite y tu cliente MCP ya lo usa.

Sin nube, sin cuentas de nadie y sin otro producto Kron obligatorio.

## Qué puedes hacer hoy

| Quieres | Ve a |
|---|---|
| Integrarlo en un proyecto, tú o tu agente | [Manual](docs/manual.md) (también desde la imagen con `kronmcp guide`): de cero a un cliente que llama, y qué no funciona todavía |
| Saber si un servidor MCP es publicable | La orden de abajo |
| Saber qué viene y en qué orden | [Roadmap](ROADMAP.md) |

Con [uv](https://docs.astral.sh/uv/), que instala Python 3.14 si falta:

```bash
uv sync
uv run kronmcp inspect https://servidor.example/mcp
```

Enseña qué herramientas se podrían publicar y cuáles se rechazan y por qué. No ejecuta ninguna.

## Qué lo hace distinto

- **Nada se publica solo.** Si un servidor cambia una herramienta ya aceptada, el cambio espera una revisión.
- **Lo peligroso se bloquea**: borrar, ejecutar, pagos, datos sensibles o irreversible. Todavía no hay forma de aprobarlo.
- **Tu clave no viaja.** El servidor de destino recibe la suya, nunca la del cliente.

## Para quien cambia KronMCP

[Reglas para agentes y colaboradores](AGENTS.md) · [Arquitectura y decisiones](docs/arquitectura.md) · [Seguridad: avisar de un fallo y modelo de amenazas](SECURITY.md) · [Cambios](CHANGELOG.md)

Licencia [Apache-2.0](LICENSE). Los nombres y logotipos no se incluyen ([NOTICE](NOTICE)).
