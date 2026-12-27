# Reglas para agentes y colaboradores

**¿Vienes a integrar KronMCP en otro proyecto?** Lee el [manual](docs/manual.md); esto es para cambiar KronMCP.

**Estado:** en marcha la [E1](ROADMAP.md#e1-un-archivo-un-mcp). Hay núcleo, organizaciones, cuentas, claves de API, servidores revisados, herramientas publicadas y concedidas, API con OpenAPI y `kronmcp.toml` para prepararlo todo, con `init` y `doctor`; no hay consola. Lee también la [arquitectura](docs/arquitectura.md) y las [decisiones](docs/decisiones.md).

## Trabajo

1. Una tarea del [roadmap](ROADMAP.md) por vez, con sus dependencias hechas. Termina cuando cumple su criterio y los [quality gates](ROADMAP.md#quality-gates), no cuando compila.
2. Para apartarte de una decisión, cámbiala en [decisiones](docs/decisiones.md) con el motivo, en el mismo cambio.
3. No llames implementado, validado o seguro a algo sin código o prueba enlazados. Un servidor simulado no es una integración real: dilo.
4. **No supongas que Agnara hace algo.** Compruébalo en la versión instalada. Si falta, apúntalo en [decisiones](docs/decisiones.md#lo-que-falta-en-agnara); no copies su código ni toques su repositorio.
5. Ramas y commits, según [CONTRIBUTING](CONTRIBUTING.md). Nadie sube directamente a `main` ni a `develop`.
6. No publiques imágenes ni versiones, ni cambies otros repositorios, sin autorización del propietario.
7. MCP cambia: comprueba cada detalle en la especificación oficial, no de memoria, y anota su versión.
8. No añadas un documento si cabe en uno existente. Al terminar una tarea, actualiza su documento y `CHANGELOG.md` si algo se nota.

## Reglas que no se rompen

**Alcance**

- Agnara ejecuta; KronMCP administra, guarda, protege y publica. KronMCP no define agentes.
- Lo opcional nace apagado. El núcleo funciona sin KronIAM, KronLLM, KronRAG ni Redis.
- Sin extensiones propias del protocolo: un cliente MCP estándar basta.

**Código**

- Los módulos puros no importan Django ([reglas](tests/architecture.py)). Solo `engine` importa Agnara; solo `upstream` y `gateway`, el SDK de MCP.
- Un origen nuevo de herramientas no cambia el motor.
- Consola y API llaman a los mismos servicios; ninguna escribe modelos.
- Quien cambia algo llama a `audit.record` en la misma transacción, con detalles del [catálogo](audit/catalog.py): identificadores y números, nunca texto libre.
- Toda tabla de cliente hereda de `OrganizationOwned` y se consulta con `in_organization`. Una ruta con datos entra con su prueba de cruce.

**Seguridad**

- Todo lo que venga de un servidor ajeno es un dato hostil: nombre, descripción, anotaciones, esquema, error y resultado.
- La clasificación y el permiso los decide una persona. Ni un modelo ni un servidor los conceden. El archivo con el que alguien instala KronMCP cuenta como su decisión, con los límites de [ADR-22](docs/decisiones.md#adr-22-la-integración-se-describe-en-un-archivo).
- El permiso se comprueba al listar **y** al llamar.
- Toda salida de red pasa por `core.net`. La credencial de un cliente nunca se reenvía.
- Nada se reintenta si pudo ejecutarse.
- Un secreto se guarda solo en un `SealedField`, y nunca se enseña después de guardarlo.
- El código ajeno no corre en el proceso de KronMCP, tampoco como subproceso.
- Ningún secreto, argumento ni resultado aparece en registros, trazas, errores o pruebas. Única excepción: el código de instalación ([ADR-20](docs/decisiones.md#adr-20-el-primer-administrador-se-crea-con-un-código-del-registro)).
- Ninguna regla de seguridad usa `assert`. Sin usuarios, claves ni secretos por defecto.
- Ante la duda, se deniega. Un filtro de texto es una capa más, nunca el permiso.
- Criptografía y protocolos, con bibliotecas establecidas.

**Dependencias y CI**

- Versiones fijadas con hash; imágenes por digest; acciones por SHA.
- Una dependencia nueva se justifica en el pull request: qué evita escribir y qué arrastra.

## Comandos

Requieren [uv](https://docs.astral.sh/uv/), que instala Python 3.14 si falta.

```bash
uv sync                        # entorno con las versiones bloqueadas
uv run pytest                  # con -n4, en paralelo
uv run ruff format && uv run ruff check && uv run mypy
KRONMCP_TEST_DATABASE_URL=postgresql://postgres@127.0.0.1/postgres uv run pytest   # en PostgreSQL

# Imagen, con Docker en marcha. No publica nada.
uv run python deploy/build_image.py
KRONMCP_TEST_IMAGE=kronmcp:0.0.0 uv run pytest tests/test_image.py
uv run python deploy/check_image.py kronmcp:0.0.0    # vulnerabilidades, secretos y SBOM
```

- **Un módulo nuevo** se añade en `pyproject.toml` y en `.dockerignore`; sus reglas ya están en [tests/architecture.py](tests/architecture.py) y en la tabla de la [arquitectura](docs/arquitectura.md#módulos), que deben coincidir. **Un paquete externo**, en `EXTERNAL`, solo para el módulo que lo usa.
- **Una migración:** `python -m django makemigrations`, con `DJANGO_SETTINGS_MODULE=kronmcp_test_settings` y `tests` en `PYTHONPATH`.
- **Los servidores de prueba** son de verdad, con uvicorn en un puerto libre ([tests/samples.py](tests/samples.py)). El servidor ajeno simulado es `Fake`, en [tests/test_end_to_end.py](tests/test_end_to_end.py).
- **Los documentos se prueban:** enlaces, tareas citadas, variables de configuración y suma de puntos del roadmap. Las órdenes del [manual](docs/manual.md), a mano: si cambias una, ejecútala.

## Estilo

Documentación en español, directa y sin promesas. Código, API e identificadores en inglés; comentarios y mensajes en español.
