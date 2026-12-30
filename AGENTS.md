# Reglas para agentes y colaboradores

**¿Vienes a integrar KronMCP en otro proyecto?** Lee el [manual](docs/manual.md); esto es para cambiar KronMCP.

**Estado:** un proyecto con MCP por HTTP, con OpenAPI o desde las [plantillas](templates) se integra de principio a fin con `kronmcp.toml`, con consola web, API v1, `guide`, `doctor`, `backup` y el piloto contra KronFlow ya probados; aún no hay versión publicada. Lo que falta, en el [roadmap](ROADMAP.md). Lee también la [arquitectura](docs/arquitectura.md), con sus decisiones.

## Trabajo

1. Una tarea del [roadmap](ROADMAP.md) por vez, con sus dependencias hechas. Termina cuando cumple su criterio y los [quality gates](ROADMAP.md#quality-gates), no cuando compila.
2. Para apartarte de una decisión, cámbiala en [decisiones](docs/arquitectura.md#decisiones) con el motivo, en el mismo cambio.
3. No llames implementado, validado o seguro a algo sin código o prueba enlazados. Un servidor simulado no es una integración real: dilo.
4. **No supongas que Agnara hace algo.** Compruébalo en la versión instalada. Si falta, apúntalo en [su lista](docs/arquitectura.md#lo-que-falta-en-agnara); no copies su código ni toques su repositorio.
5. Ramas, commits y pull requests, según [este apartado](#ramas-y-pull-requests). Nadie sube directamente a `main` ni a `develop`.
6. No publiques imágenes ni versiones, ni cambies otros repositorios, sin autorización del propietario.
7. MCP cambia: comprueba cada detalle en la especificación oficial, no de memoria, y anota su versión.
8. **Un tema, un documento**, y ninguno más: [README](README.md) presenta, [manual](docs/manual.md) enseña a usarlo, [arquitectura](docs/arquitectura.md) dice cómo es y por qué, [SECURITY](SECURITY.md) lleva las amenazas, [ROADMAP](ROADMAP.md) lo pendiente, [CHANGELOG](CHANGELOG.md) lo hecho y este archivo, las reglas. Al terminar una tarea, quítala del [roadmap](ROADMAP.md), actualiza su documento y, si algo se nota, `CHANGELOG.md`.

## Reglas que no se rompen

**Alcance**

- Agnara ejecuta; KronMCP administra, guarda, protege y publica. KronMCP no define agentes.
- Lo opcional nace apagado. El núcleo funciona sin KronIAM, KronLLM, KronRAG ni Redis.
- Sin extensiones propias del protocolo: un cliente MCP estándar basta.

**Código**

- Los módulos puros no importan Django ([reglas](tests/architecture.py)). Solo `engine` importa Agnara; solo `upstream` y `gateway`, el SDK de MCP.
- Un origen nuevo de herramientas es otra implementación de [`Invoke`](docs/arquitectura.md#contratos-internos) y no cambia el motor. Si el servicio ya tiene un servidor MCP oficial, se registra en vez de escribir un conector.
- Consola y API llaman a los mismos servicios; ninguna escribe modelos.
- Quien cambia algo llama a `audit.record` en la misma transacción, con detalles del [catálogo](audit/catalog.py): identificadores y números, nunca texto libre.
- Toda tabla de cliente hereda de `OrganizationOwned` y se consulta con `in_organization`. Una ruta con datos entra con su prueba de cruce.

**Seguridad**

- Todo lo que venga de un servidor ajeno es un dato hostil: nombre, descripción, anotaciones, esquema, error y resultado.
- La clasificación y el permiso los decide una persona. Ni un modelo ni un servidor los conceden. El archivo con el que alguien instala KronMCP cuenta como su decisión, con los límites de [ADR-22](docs/arquitectura.md#adr-22-la-integración-se-describe-en-un-archivo).
- El permiso se comprueba al listar **y** al llamar.
- Toda salida de red pasa por `core.net`. La credencial de un cliente nunca se reenvía.
- Nada se reintenta si pudo ejecutarse.
- Un secreto se guarda solo en un `SealedField`, y nunca se enseña después de guardarlo.
- El código ajeno no corre en el proceso de KronMCP, tampoco como subproceso.
- Ningún secreto, argumento ni resultado aparece en registros, trazas, errores o pruebas. Única excepción: el código de instalación ([ADR-20](docs/arquitectura.md#adr-20-el-primer-administrador-se-crea-con-un-código-del-registro)).
- Ninguna regla de seguridad usa `assert`. Sin usuarios, claves ni secretos por defecto.
- Ante la duda, se deniega. Un filtro de texto es una capa más, nunca el permiso.
- Criptografía y protocolos, con bibliotecas establecidas.

**Dependencias y CI**

- Versiones fijadas con hash; imágenes por digest; acciones por SHA.
- Una dependencia nueva se justifica en el pull request: qué evita escribir y qué arrastra.

## Ramas y pull requests

Git Flow de Blandskron, BLK-ENG-001 v1.0, igual que KronIAM. **Un fallo de seguridad no va en una incidencia ni en un pull request:** lee [SECURITY](SECURITY.md).

| Rama | Qué es | Qué recibe |
|---|---|---|
| `main` | Lo entregable | Un PR desde `develop`, o desde `hotfix/` si es urgente. Merge |
| `develop` | Donde se integra el trabajo | Un PR desde una rama de tarea. Merge o squash |
| De tarea | Un cambio pequeño. Se borra al integrarse | Tus commits |

- **Nombre:** `tipo/id-descripcion`, en minúsculas ASCII, como `feature/t1-20-connect`. Tipos: `feature`, `fix`, `hotfix`, `docs`, `refactor`, `test`, `chore`, `ci`, `perf`, `security` y `spike`.
- **Commits y título del PR:** [Conventional Commits](https://www.conventionalcommits.org/es/v1.0.0/), como `feat(gateway): limitar la frecuencia`. Lo incompatible lleva `!`.
- **El PR dice** qué tarea o incidencia resuelve y qué queda fuera; qué se ha ejecutado de verdad y qué no, con una prueba por criterio; y su impacto en seguridad, datos personales, migraciones, compatibilidad y dependencias, y cómo se deshace. Sin secretos ni datos personales, tampoco en capturas.
- **Antes de integrarlo**, alguien lee el diff entero.
- **GitHub lo exige**, también al propietario: `main` y `develop` solo cambian con un PR y la CI en verde, y no se borran ni se reescriben. Si cambias el nombre de un trabajo de la CI, cambia también las reglas del repositorio, o nada podrá integrarse.
- **Deshacer:** `git revert` en una rama nueva. Nunca `reset` ni `push --force` en `main` o `develop`.
- **Versiones:** `MAYOR.MENOR.PARCHE`. Publicar una lo autoriza el propietario.
- **Hay un solo mantenedor**, así que nadie independiente aprueba los cambios. No se finge esa revisión.

Lo que aportes se publica con la licencia [Apache-2.0](LICENSE) del proyecto.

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
- **Un cliente nuevo en `kronmcp connect`** entra con su prueba en [tests/test_connect.py](tests/test_connect.py), que abre el programa real. No corre en la CI: necesita su ruta en `KRONMCP_TEST_CLAUDE` o `KRONMCP_TEST_CODEX`.
- **Los documentos se prueban:** enlaces, tareas citadas, variables de configuración y suma de puntos del roadmap. Las órdenes del [manual](docs/manual.md), a mano: si cambias una, ejecútala.

## Estilo

Documentación en español, directa y sin promesas. Código, API e identificadores en inglés; comentarios y mensajes en español.
