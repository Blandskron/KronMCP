# Registro de cambios

Versiones `MAYOR.MENOR.PARCHE`. Hasta la 1.0, una versión menor puede romper el contrato; se dirá aquí.

## Sin publicar

Todavía no hay ninguna versión. Esto es lo que ya hace y llevará la 0.1.

**Integrar un proyecto**

- `kronmcp.toml` describe servidores, herramientas aceptadas y clientes. `init` escribe el primero sin conceder nada, `plan` enseña qué cambiaría, `apply` lo hace, `client-key` da la clave de un cliente y `schema` escribe el formato.
- `kronmcp connect` da la configuración de Claude Code y de Codex, sin la clave: dice de qué variable la leen.
- `kronmcp doctor` recorre la integración como un cliente real: por cada fallo, un código, la causa y qué hacer.
- Orígenes: servidores MCP por HTTP y API con OpenAPI 3.0 o 3.1 en JSON.
- Plantillas mínimas de servidor MCP en [Python](templates/python) (`mcp` 2.4) y [TypeScript](templates/typescript) (`@modelcontextprotocol/server` 2.6), con `Dockerfile` y `compose.yaml` listos para arrancar junto a KronMCP.
- `kronmcp inspect` enseña qué herramientas de un servidor MCP se podrían publicar.
- `kronmcp guide` entrega el manual completo desde el paquete y desde la imagen endurecida sin red ni configuración ([test_guide.py](tests/test_guide.py), [test_image.py](tests/test_image.py)).
- Piloto real contra KronFlow Operational (`/api/v1/mcp` sobre PostgreSQL 18): consulta de contactos desde clientes MCP (incl. Codex) y bloqueo de escritura sin permiso ni aprobación, con réplica de protocolo en CI y prueba opt-in contra servidor real ([test_kronflow_pilot.py](tests/test_kronflow_pilot.py)).
- [Manual](docs/manual.md), pensado también para agentes, validado con 6/6 [ensayos reales](docs/manual.md#ensayos-con-agentes) (Claude Code y Codex sobre proyectos con MCP, con OpenAPI y sin nada).

**Servir herramientas**

- Gateway MCP sin sesiones, con motor sobre Agnara. Cada clave ve y usa solo lo concedido, y retirarlo se nota en la petición siguiente.
- Recursos, plantillas de recursos y prompts MCP (`resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, `prompts/get`) por el mismo camino que las herramientas: descubrimiento con detección de diferencias por huella, revisión explícita, clasificación con bloqueo de aprobación, publicación con URI/nombre público sin exponer destinos internos ni permitir saltos de ruta, permisos por clave, límites, trazas y registro sin argumentos ni resultados, gestionables desde consola y API v1 ([capabilities.py](tools/capabilities.py), [registry/capabilities.py](registry/capabilities.py), [test_capabilities.py](tests/test_capabilities.py)).
- Progreso por petición (`notifications/progress`) y avisos de cambios (`subscriptions/listen`, MCP `2026-07-28`): el progreso llega únicamente al cliente que envió `progressToken`, saneado y con tope por llamada; los avisos de herramientas, recursos, prompts y recursos actualizados respetan organización, gateway e identidad (sin reconocer URIs no concedidas ni exponer direcciones internas), con memoria estrictamente acotada ([progress.py](core/progress.py), [changes.py](core/changes.py), [test_notifications.py](tests/test_notifications.py)).
- Pedir datos a la persona (elicitation MCP `2026-07-28` sin sesiones): formulario y URL HTTPS con atribución visible del servidor (`[servidor <slug>]`), rechazo de sampling/roots/esquemas inseguros/URLs sin HTTPS y `requestState` cifrado y firmado con `Purpose.ELICITATION_STATE`, atado a identidad, organización, herramienta y servidor, y con caducidad obligatoria ([core/elicitation.py](core/elicitation.py), [tools/elicitation.py](tools/elicitation.py), [test_elicitation.py](tests/test_elicitation.py)).
- Varios gateways dedicados (`/g/<id>/mcp`) por organización, proyecto o aplicación, cada uno con sus herramientas, sus propios alias y aislamiento total entre gateways y respecto a `/mcp` ([gateways.py](registry/gateways.py), [test_gateways.py](tests/test_gateways.py)).
- Paginación por cursor, salida estructurada (`outputSchema`) y cancelación por HTTP probadas en ambas eras con los SDK oficiales de Python (`mcp` 2.4) y TypeScript (`@modelcontextprotocol/client` 2.6); cifras de carga en SQLite y PostgreSQL publicadas en [arquitectura](docs/arquitectura.md#rendimiento-y-límites).
- Claves de API que se enseñan una vez, caducan y se revocan al momento.
- OAuth 2.1 / OIDC y KronIAM opcional para clientes MCP (apagado por defecto): metadatos RFC 9728 (`/.well-known/oauth-protected-resource*` y `WWW-Authenticate`), validación obligatoria de `iss` y `aud` (A-17) por JWKS asimétrico con rotación de `kid` o introspección RFC 7662 (KronIAM 1.1.0), concesiones explícitas `OAuthGrant` (`sub`, `role` acotado por organización externa, `scope`) en consola y API v1, probado con proveedor OIDC RS256/JWKS y contra un KronIAM 1.1.0 real ([core/oauth.py](core/oauth.py), [registry/oauth.py](registry/oauth.py), [test_oauth.py](tests/test_oauth.py)).
- Credenciales OAuth hacia servidores remotos por servidor, proyecto o persona (`client_credentials` y `refresh_token`) cifradas con `SealedField` (`Purpose.UPSTREAM_OAUTH`), renovación automática con rotación de `refresh_token`, revocación inmediata con RFC 7009 y salida obligada por `core.net.Guard`, sin reenviar jamás la credencial del cliente MCP; gestionables desde consola y API v1 ([oauth_client.py](core/oauth_client.py), [upstream_auth.py](registry/upstream_auth.py), [test_upstream_oauth.py](tests/test_upstream_oauth.py)).
- Límite de peticiones por clave, por minuto y a la vez: `KRONMCP_CALLS_PER_MINUTE` y `KRONMCP_CALLS_AT_ONCE`.
- Un cambio de una herramienta ya aceptada se detecta y no altera lo que se sirve. Lo peligroso se bloquea.
- Cada petición a un servidor lleva un identificador que no se repite.
- Resiliencia por servidor: estado de salud, circuit breaker con recuperación controlada, tope de concurrencia independiente (un servidor lento no retrasa a los demás) y reintentos con espera exponencial **solo** para herramientas declaradas explícitamente como repetibles ([resilience.py](engine/resilience.py), [test_resilience.py](tests/test_resilience.py)).

**Operar**

- Imagen que atiende sin más configuración que su servicio en el `compose.yaml`: sin root, en solo lectura y con sonda.
- `kronmcp serve` y `migrate`, con SQLite o PostgreSQL, papeles `all`, `console` y `gateway`, y sondas `/livez` y `/readyz`.
- Observabilidad opcional (apagada por defecto): trazas OpenTelemetry de punta a punta con propagación W3C `traceparent` y exportación OTLP/HTTP JSON (`KRONMCP_OTEL_ENDPOINT`), correlación `trace_id`/`span_id` en registros y métricas Prometheus en `/metrics` (`KRONMCP_METRICS=true`), sin secretos ni argumentos ([telemetry.py](core/telemetry.py), [test_observability.py](tests/test_observability.py)).
- Primer administrador con un código del registro, cuentas locales y bloqueo progresivo de intentos.
- Roles por organización (`owner`, `operator`, `reviewer`, `viewer`) y permisos finos por organización, servidor y herramienta evaluados en una sola decisión que deniega por defecto y donde prevalece la denegación explícita ([permissions.py](access/permissions.py), [test_permissions.py](tests/test_permissions.py)).
- API de administración v1 (`/api/v1/`) sobre DRF y OpenAPI 3.1 (`/api/v1/schema/`), usando los mismos servicios de dominio con aislamiento `404` por cada ruta y detector de cambios incompatibles del contrato en CI ([api/openapi.json](api/openapi.json), [test_api.py](tests/test_api.py), [test_api_contract.py](tests/test_api_contract.py)).
- Consola web completa sobre `KronDesignSystem` (`0.1.0-alpha.1`, sin CDN ni Node, con tema claro/oscuro/sistema y diseño adaptable): organizaciones, proyectos, servidores, revisión de herramientas con diferencias pendientes, gateways dedicados, claves de API, personas, roles, permisos finos, política de red y auditoría, con CSP estricta sin código en línea y aislamiento `404` probado en cada ruta ([console/views.py](console/views.py), [test_console.py](tests/test_console.py)).
- Prueba real de herramientas aceptadas desde consola y API v1 (`POST /api/v1/organizations/<id>/tools/<id>/test/`): requiere confirmación explícita de ejecución real y atraviesa el mismo motor (`Engine` + Agnara, validación de entrada/salida, bloqueo de aprobación, política de red por organización, resiliencia y auditoría `tool.tested` sin argumentos ni resultados) ([testing.py](registry/testing.py), [execution.py](config/execution.py), [test_tool_test.py](tests/test_tool_test.py)).
- Playground en consola (`/org/<id>/playground/`) y API v1 (`/tools/<id>/simulate/`, `/playground/history/`): formularios generados desde el esquema JSON (`tools/form.py`) con sincronización progresiva sin código en línea (`playground.js`), modo simulación (valida esquema, plantilla OpenAPI, aprobación y política de red sin abrir credenciales ni salir a la red) frente a ejecución real, tiempos en milisegundos e historial persistido (`PlaygroundRun`) sin argumentos, resultados ni secretos ([test_playground.py](tests/test_playground.py)).
- Organizaciones y proyectos con sus datos separados, y auditoría de administración consultable por organización desde la consola y la API v1.
- Secretos cifrados y rotación de la clave maestra sin parar: `kronmcp key`.
- Copia y recuperación: `kronmcp backup save`, `restore` y `verify` (copia en línea de SQLite sin la clave maestra, restauración atómica con migración y comprobación de todos los secretos en SQLite y PostgreSQL), con procedimiento en el manual.
- Salida de red protegida; `KRONMCP_PRIVATE_SERVERS` autoriza destinos de la red propia y `KRONMCP_ALLOWED_ORIGINS` fija el techo de orígenes de navegador, ambos acotables por organización ([network.py](tenancy/network.py), [test_network_policy.py](tests/test_network_policy.py)).
