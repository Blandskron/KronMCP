# KronMCP by Blandskron

Gateway y plataforma de administración de servidores y herramientas [MCP](https://modelcontextprotocol.io), autohospedable. **Powered by [Agnara](https://github.com/Blandskron/Agnara).**

> **En construcción: aún no es un producto.** No hay pantallas de administración ni ninguna versión publicada. Existe el núcleo, probado de extremo a extremo, una orden para inspeccionar servidores y una instancia donde se crea el primer administrador y se entra, pero aún no se administra nada. Lo que falta está en el [roadmap](ROADMAP.md).

## Qué será

Descargas una imagen, la arrancas, conectas un servidor MCP y publicas solo las herramientas que elijas. Cualquier cliente MCP las usa por una dirección, con sus permisos. Sin KronIAM ni ningún otro producto Kron obligatorio, y sin que nadie de fuera tenga que conocer Agnara.

## Qué hay hoy

| Pieza | Qué hace |
|---|---|
| [Cliente](upstream/client.py) | Descubre y llama a servidores MCP remotos, actuales y anteriores |
| [Motor](engine/engine.py) | Ejecuta cada herramienta como capacidad de Agnara: permiso, aprobación, validación y plazo |
| [Gateway](gateway/app.py) | Las sirve a un cliente MCP estándar, con clave y sin sesiones |
| [Instancia](installation/services.py) | Prepara la base de datos, en SQLite o PostgreSQL, y la clave maestra ([configuración](docs/arquitectura.md#configuración)) |
| [Red](core/net.py) | Impide llegar a la red interna desde una dirección registrada |

Lo peligroso (borrar, ejecutar, pagos, datos sensibles, irreversible) se bloquea: todavía no hay quien lo apruebe.

## Pruébalo

Con [uv](https://docs.astral.sh/uv/), que instala Python 3.14 si falta:

```bash
uv sync
uv run kronmcp inspect https://servidor.example/mcp
```

Enseña la versión del protocolo, qué herramientas se podrían publicar y cuáles se rechazan y por qué. No ejecuta ninguna. Con `--bearer-env VARIABLE` lee el token de una variable; con `--private servidor:puerto` autoriza un destino de tu red.

## Documentación

- [Investigación](docs/investigacion.md): Agnara, MCP y otras plataformas
- [Arquitectura](docs/arquitectura.md) y [compatibilidad MCP](docs/arquitectura.md#compatibilidad-mcp)
- [Decisiones](docs/decisiones.md) y lo que espera al propietario
- [Modelo de amenazas](docs/seguridad.md) y [cómo avisar de un fallo](SECURITY.md)
- [Cómo contribuir](CONTRIBUTING.md) y [registro de cambios](CHANGELOG.md)

Licencia [Apache-2.0](LICENSE). Los nombres y logotipos no se incluyen ([NOTICE](NOTICE)).
