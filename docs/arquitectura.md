# Arquitectura

Para quien cambia KronMCP: qué hay y cómo encaja. Lo que aún no existe lleva su tarea del [roadmap](../ROADMAP.md). Los motivos están al final, en [decisiones](#decisiones); cómo usarlo, en el [manual](manual.md).

## Estado

**Hoy se integra de principio a fin un proyecto con servidor MCP por HTTP, con API OpenAPI o partiendo de las plantillas en [Python](../templates/python) y [TypeScript](../templates/typescript).** Un `kronmcp.toml` dice qué servidores, herramientas aceptadas y clientes hay; `kronmcp apply` lo deja en SQLite o PostgreSQL, el gateway lo sirve, la consola web y la API v1 permiten administrarlo con roles, `kronmcp guide` entrega el manual desde la imagen y `kronmcp backup` copia y restaura los datos. Lo que falta está en el [roadmap](../ROADMAP.md).

## Vista general

```mermaid
flowchart LR
    client["Cliente MCP<br/>IDE, agente, aplicación"]
    admin["Persona que administra"]
    subgraph kronmcp["KronMCP · una imagen"]
        subgraph execution["Plano de ejecución"]
            gateway["gateway<br/>protocolo MCP"]
            engine["engine<br/>permiso · aprobación · validación · plazo"]
            agnara["Agnara"]
            upstream["upstream<br/>cliente MCP"]
            connectors["connectors<br/>API con OpenAPI"]
            net["core.net<br/>salida protegida"]
        end
        subgraph control["Plano de control"]
            console["kronmcp.toml<br/>console y api · E2"]
            registry["registry · access · tenancy · audit"]
        end
        db[("SQLite o<br/>PostgreSQL")]
    end
    runner["runner aislado · E4<br/>STDIO y código"]
    remote["Servidores MCP remotos y API"]
    client -->|"HTTPS + clave"| gateway --> engine --> agnara --> upstream --> net --> remote
    agnara --> connectors --> net
    engine -.-> runner
    admin --> console --> registry --> db
    registry -->|"lo concedido a la clave"| engine
```

Las líneas continuas existen y están probadas; las discontinuas están previstas.

- **Dos planos.** El de control escribe; el de ejecución solo lee, una vez por petición, lo concedido a la clave que llama. Una consola caída no corta las llamadas.
- **Una imagen, varios papeles:** `all` para empezar; `console` y `gateway` para separarlos sin cambiar nada más. `runner` y `worker` llegarán en E4.
- **Un monolito modular.** Lo único que se aísla en otro proceso es lo que ejecuta código ajeno.

## Recorrido de una llamada

```mermaid
sequenceDiagram
    participant C as Cliente
    participant G as gateway
    participant E as engine · Agnara
    participant U as upstream
    participant S as Servidor MCP
    C->>G: tools/call con su clave
    G->>G: Host, Origin, tamaño, clave y límite
    G->>E: identidad, nombre público, argumentos
    E->>E: ¿existe y la tiene concedida?
    E->>E: ¿permiso? ¿necesita aprobación?
    E->>E: ¿argumentos válidos?
    E->>U: plazo y cancelación
    U->>U: resuelve, comprueba y fija la IP
    U->>S: una vez, con la credencial del servidor
    S-->>U: resultado
    U-->>E: sin metadatos, con tamaño acotado
    E->>E: ¿cumple el esquema de salida?
    E-->>G: resultado o motivo
    E->>E: registro sin argumentos
    G-->>C: respuesta MCP
```

Cada comprobación que falla corta ahí: el servidor no se entera. Los pasos de `engine` los ordena Agnara.

### Módulos

Cada uno es una carpeta en la raíz, como en KronIAM. Las dependencias van en un solo sentido. [Una prueba](../tests/test_architecture.py) lo comprueba y compara además esta tabla con sus reglas.

| Módulo | Responsabilidad | Puede depender de |
|---|---|---|
| `core` | Configuración, clave maestra, cifrado, errores, secretos, telemetría, verificación OAuth/OIDC/RFC 7662, firma/entrega de webhooks y la única salida de red. Puro | — |
| `tools` | Definición, esquema, clasificación, huella y nombre público. Puro, sin red | `core` |
| `engine` | Ejecutar lo publicado, sobre Agnara. Puro | `core`, `tools` |
| `upstream` | Cliente de servidores MCP ajenos. Puro | `core`, `tools` |
| `gateway` | Servidor MCP que ven los clientes. Puro | `core`, `tools`, `engine` |
| `connectors` | API y servicios como herramientas: OpenAPI 3.0/3.1, REST escrito a mano, GraphQL con consultas fijadas, KronRAG opcional, bases de datos controladas (PostgreSQL y MySQL) y el hospedador `ConnectorHost` sobre `kronmcp-connector`. Puro | `core`, `tools` |
| `runner` | Hablar con el proceso aislado que ejecuta STDIO y código (E4). Puro | `core`, `tools` |
| `audit` | Eventos de administración: quién, qué y cuándo | `core` |
| `vault` | Columnas cifradas: guardar un secreto, leerlo y renovarlo | `core` |
| `tenancy` | Organización y proyecto: de quién es cada dato | `core`, `audit` |
| `access` | Cuentas, sesión, bloqueo de intentos, claves de API, roles y permisos finos | `core`, `audit`, `tenancy` |
| `registry` | Servidores, credenciales, herramientas, revisiones, gateways, publicaciones y permisos | `core`, `tools`, `audit`, `vault`, `tenancy`, `access` |
| `manifest` | `kronmcp.toml`: leerlo, comprobarlo y llevar la instancia a lo que dice | `core`, `tools`, `audit`, `tenancy`, `access`, `registry` |
| `installation` | Migrar, crear y rotar la clave maestra, comprobar que se puede arrancar, crear el primer administrador, y copiar y restaurar la base | `core`, `tools`, `audit`, `vault`, `tenancy`, `access`, `registry` |
| `console` | Consola web sobre KronDesignSystem con CSP estricta, usando los servicios de dominio | `core`, `tools`, `audit`, `tenancy`, `access`, `registry`, `installation` |
| `api` | API de administración v1 sobre DRF y OpenAPI 3.1 | `core`, `tools`, `audit`, `tenancy`, `access`, `registry`, `installation` |

`config` compone la aplicación y ningún módulo lo importa. **Existen** `core`, `tools`, `engine`, `upstream`, `connectors`, `gateway`, `audit`, `vault`, `tenancy`, `access`, `registry`, `manifest`, `installation`, `console`, `api` y `config`; `runner` tiene ya su regla, no su código.

Los módulos **puros** no llegan a Django ni a la base de datos. Solo `engine` importa Agnara; solo `upstream` y `gateway`, el SDK de MCP. Cambiar cualquiera de los dos toca un módulo.

### Contratos internos

| Contrato | Dónde | Quién lo cumple |
|---|---|---|
| `Invoke`: publicación y argumentos → resultado | [engine](../engine/engine.py) | `upstream` y `connectors`; `runner` en E4 |
| `Authenticate`: clave → identidad con sus herramientas | [gateway](../gateway/app.py) | `access` (claves de API) y `core.oauth` + `registry.oauth` (OIDC / KronIAM opcional) |
| `Guard`: destino → IP permitida | [core.net](../core/net.py) | Toda salida, sin excepción |
| `Publication`: lo que una persona aceptó | [tools](../tools/model.py) | `registry` guarda ya lo aceptado; [publicarlo y concederlo](../registry/publishing.py), también |
| `Discover`: servidor → lo que ofrece | [registry](../registry/services.py) | [config](../config/discovery.py), con `upstream` o `connectors` |
| `ToolRunner`: publicación y argumentos → resultado real | [registry](../registry/testing.py) | [config](../config/execution.py), con `engine`, `upstream` y `connectors` |

Un origen nuevo de herramientas es otro `Invoke`. Si exige cambiar el motor, el contrato está mal.

## Compatibilidad MCP

**Probado** significa que hay una prueba en CI por HTTP real con el SDK oficial de Python (`mcp` 2.4.1), en [test_end_to_end](../tests/test_end_to_end.py) y [test_compat](../tests/test_compat.py). El SDK oficial de TypeScript (`@modelcontextprotocol/client` 2.6.0) corre también en CI contra el gateway en ambas eras (`2026-07-28` y `2025-11-25`: paginación, salida estructurada, denegación y cancelación). Claude Code (2.1.220) y Codex (0.180.0-alpha.5.1) listan y llaman a una herramienta con [su propia prueba](../tests/test_connect.py), que se lanza a mano: la CI no los tiene.

| Función | Hacia los clientes | Hacia los servidores |
|---|---|---|
| Versión 2026-07-28, sin estado | Probado (Python y TypeScript) | Probado |
| Versión 2025-11-25, con `initialize` | Probado (Python y TypeScript) | Probado |
| Versión 2025-03-26 | La negocia el SDK; sin prueba propia | Probado (piloto real con KronFlow y su réplica en CI) |
| 2025-06-18 y 2024-11-05 | Las negocia el SDK; sin prueba propia | Igual |
| Streamable HTTP | Probado | Probado |
| STDIO | T3-01 | T3-01, solo en el runner |
| HTTP+SSE antiguo | No: obsoleto | T2-14, si hay demanda |
| `tools/list` y `tools/call` | Probado | Probado |
| Contenido estructurado y `outputSchema` | Probado por HTTP | Probado por HTTP |
| Paginación | Probado por HTTP (cursor estable) | Probado por HTTP y acotado |
| Cancelación | Probado por HTTP (ambas eras) | Probado por HTTP |
| Autorización | Clave de API o OAuth 2.1 / OIDC / KronIAM opcional con RFC 9728 (emisor y audiencia obligatorios) | Cabecera fija u OAuth cifrado por servidor, proyecto o persona (renovación y revocación por `core.net`) |
| Recursos, plantillas y prompts | Probado por HTTP (`resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, `prompts/get`) | Probado por HTTP (misma revisión, permiso, límite y registro) |
| Avisos de cambios (`subscriptions/listen`) | Probado por HTTP (`2026-07-28`, por identidad/organización/gateway y con memoria acotada) | Probado por HTTP (recursos actualizados traducidos a URI pública) |
| Progreso | Probado por HTTP (solo al cliente solicitante, saneado y acotado) | Probado por HTTP |
| Pedir datos a la persona (elicitation) | Probado por HTTP (`2026-07-28`, atribución `[servidor <slug>]` y `requestState` firmado y con caducidad) | Probado por HTTP (formulario y URL HTTPS; rechaza sampling/roots) |
| Sampling, roots y logging | No: obsoletos en MCP | No se anuncian |
| Tareas (extensión) | T4-03 | T4-03 |

No hay extensiones propias: un cliente MCP estándar no necesita saber que habla con KronMCP ni que dentro hay Agnara.

## Nombres públicos

`github` y `issues.create` se publican como `github__issues_create`. Es el subconjunto que aceptan los clientes más estrictos: letras, cifras, `_` y `-`, hasta 64 caracteres. Si no cabe, se pide un alias; nunca se recorta. Un identificador de servidor no lleva guion bajo, así que dos servidores no pueden producir el mismo nombre.

Para recursos, plantillas de recursos y prompts ([tools/capabilities.py](../tools/capabilities.py), [registry/capabilities.py](../registry/capabilities.py)) se aplica el mismo principio sin ambigüedad: cada recurso se publica bajo `kronmcp://<servidor>/resources/<nombre>`, cada plantilla bajo `kronmcp://<servidor>/templates/<nombre>/{var}` (impidiendo saltos de ruta y caracteres de control al sustituir variables RFC 6570) y cada prompt como `<servidor>__<prompt>`. Ninguna dirección interna del servidor remoto se expone al cliente. Todos pasan por revisión explícita, detección de cambios por huella, clasificación, bloqueo de aprobación, permiso por clave, límite y registro sin secretos ni contenidos ([test_capabilities.py](../tests/test_capabilities.py)).

## Comportamiento

Cómo se instala y se configura está en el [manual](manual.md#configuración).

### Claves de API

Con ellas entran los clientes MCP, en la cabecera `Authorization: Bearer kronmcp_…`. Se crean y se revocan desde la consola, la API v1, `kronmcp client-key` y el archivo, o [desde código](../access/api_keys.py). Una clave válida entra, pero solo ve lo que se le haya concedido.

- **Se enseña una vez.** Se guardan su resumen y sus cuatro primeros caracteres aleatorios, para reconocerla.
- **Caduca siempre**, entre 1 y 365 días después.
- **Revocar es inmediato y definitivo.** Cada petición consulta la base, sin caché. Una llamada que ya estaba en marcha termina.
- **Es de un proyecto**, no de quien la creó. La gestiona quien administra la instancia o quien tiene `api_key.manage` en su organización.
- **Tiene un límite** de peticiones por minuto y a la vez ([ADR-24](#adr-24-el-uso-se-limita-por-clave-en-memoria)). Al pasarse, 429 y no se ejecuta nada.
- **401 y 503 no son lo mismo.** Una clave desconocida, caducada o revocada recibe el mismo 401. Si la base no responde, nadie entra y se contesta 503: la clave puede ser buena.

### OAuth para clientes y KronIAM opcional

OAuth 2.1 / OIDC es opcional y nace apagado (`KRONMCP_OAUTH_ISSUER` sin definir): sin configurarlo, los extremos `/.well-known/oauth-protected-resource*` devuelven `404` y las claves de API funcionan igual.

- **Metadatos RFC 9728:** al activar `KRONMCP_OAUTH_ISSUER` y `KRONMCP_OAUTH_AUDIENCE` (ambos obligatorios, A-17), el gateway publica `/.well-known/oauth-protected-resource`, `/.well-known/oauth-protected-resource/mcp` y `/.well-known/oauth-protected-resource/g/{gateway}/mcp`, e incluye `resource_metadata` y `scope` en el desafío `WWW-Authenticate` de los `401`.
- **Verificación dual ([core/oauth.py](../core/oauth.py)):** admite tanto JWT asimétricos verificados por descubrimiento OIDC y JWKS (`PyJWT`, con rotación por `kid`, rechazando `alg: none` y `HS*`) como tokens opacos mediante introspección RFC 7662 (`KRONMCP_OAUTH_CLIENT_ID` y `KRONMCP_OAUTH_CLIENT_SECRET`, compatible con KronIAM 1.1.0, con caché SHA-256 de hasta 60 s sin cachear `active: false`). Toda petición hacia el proveedor pasa por `core.net.Guard`.
- **Concesiones explícitas ([registry/oauth.py](../registry/oauth.py)):** sin una fila `OAuthGrant` coincidente (`sub`, `role` con `external_org` obligatorio o `scope`, opcionalmente filtrada por `subject_type`), una identidad OAuth no ve ni ejecuta herramientas. Probado en CI con un proveedor OIDC RS256/JWKS y con introspección RFC 7662, además de prueba opt-in ejecutada contra un KronIAM 1.1.0 real ([test_oauth.py](../tests/test_oauth.py)).
- **Credenciales OAuth hacia servidores remotos ([core/oauth_client.py](../core/oauth_client.py), [registry/upstream_auth.py](../registry/upstream_auth.py)):** soporta credenciales OAuth (`client_credentials` y `refresh_token`) cifradas con `Purpose.UPSTREAM_OAUTH` por persona (`sub`), por proyecto o por servidor, con precedencia estricta `persona > proyecto > servidor > estática`, renovación automática guardando el `refresh_token` rotado antes de usar el acceso, revocación inmediata con borrado de secretos y notificación RFC 7009, y paso obligado de toda dirección de tokens por `core.net.Guard` ([test_upstream_oauth.py](../tests/test_upstream_oauth.py)). La credencial del cliente nunca se reenvía.

### Roles y permisos

Toda acción administrativa pasa por una sola decisión ([permissions.py](../access/permissions.py)) que **deniega por defecto**. Una cuenta nueva nace sin permisos en ninguna organización hasta recibir un rol o una regla explícita.

- **Roles por organización** (`Membership`, una persona puede tener roles distintos en organizaciones distintas): `owner` (todo dentro de su organización, nunca administra la instancia), `operator` (servidores, herramientas y claves), `reviewer` (comprobar servidores y aceptar definiciones) y `viewer` (solo lectura).
- **Permisos finos** (`ScopedPermission`): reglas explícitas `allow` o `deny` por organización, por servidor (`server_id`) o por herramienta concreta (`server_id` + `tool_id`), validadas por alcance en código y en base de datos.
- **Precedencia:** una denegación explícita (`deny`) en organización, servidor o herramienta prevalece siempre sobre cualquier concesión o rol; una cuenta desactivada se deniega siempre; los cambios se registran en auditoría y al borrar un servidor se retiran sus reglas finas.

### Servidores y herramientas

Un servidor ajeno es de una organización. Se gestiona desde la consola, la API v1, el archivo o [desde código](../registry/services.py).

1. **Registrar.** Se guardan su identificador, su dirección y su credencial. No se conecta todavía.
2. **Comprobar.** Se le pregunta qué ofrece. Lo que no se puede publicar se devuelve con el motivo y no se guarda. Si no contesta en 60 segundos, no cambia nada.
3. **Revisar y aceptar.** Una persona lee cada definición y la clasifica. Acepta la huella de lo que leyó: si mientras tanto cambió, se le pide que la revise otra vez.
4. **Vigilar.** Al comprobar de nuevo, cada herramienta queda como nueva, aceptada, cambiada o desaparecida. Lo aceptado no se toca, y se enseña cada diferencia, también dentro de los esquemas.

- **Se comprueba cuando alguien lo pide.** Nada lo hace solo todavía.
- **La credencial va cifrada junto con la dirección.** Cambiar la dirección en la base no la envía a otro sitio. Por eso un servidor no cambia de dirección: se registra otro.
- **La dirección no admite `?` ni `#`**, donde suelen ir claves. Un servidor que solo acepte la clave ahí no se puede registrar.
- **Aceptar no publica.** Es el paso siguiente.
- **Borrar un servidor** se lleva su credencial, sus herramientas y sus revisiones. En la auditoría queda qué se hizo, no el texto aceptado.

### Publicar y conceder

Hacen falta las dos cosas. Lo hace [el archivo](#adr-22-la-integración-se-describe-en-un-archivo), con los mismos [servicios](../registry/publishing.py) que usará la consola.

1. **Publicar** da a una herramienta aceptada su nombre público, único en la organización. Un alias sustituye al nombre de la herramienta, nunca al del servidor.
2. **Conceder** la une a una clave. Sin eso, para esa clave no existe.

- **Se lee en cada petición**, junto con la clave: retirar algo se nota en la siguiente. Si la base no responde, nadie entra.
- **Se sirve lo último que se aceptó.** Un cambio del servidor no llega a los clientes hasta aceptarlo. Si deja de ofrecer la herramienta, se deja de servir.
- **Despublicar retira los permisos.** Publicarla otra vez no los devuelve.

### Varios gateways

Además del extremo general `/mcp`, una organización puede crear varios gateways dedicados ([gateways.py](../registry/gateways.py)): para toda la organización, para un proyecto concreto o varios dentro del mismo proyecto para distintas aplicaciones.

- **Cada gateway tiene su dirección propia** (`/g/<id>/mcp`), sus herramientas publicadas, sus propios alias (manteniendo siempre el prefijo del servidor) y sus propias concesiones a claves.
- **Aislamiento total.** Nada publicado o concedido en un gateway se ve ni se puede invocar desde otro ni desde `/mcp`, ni siquiera con la misma clave.
- **Alcance estricto.** Un gateway de proyecto solo admite claves de ese proyecto; cualquier clave de otro proyecto, de otra organización, o dirigida a un gateway inexistente o mal formado recibe el mismo `401`, sin delatar si existe.

### Consola web

La consola ([console](../console/views.py)) sirve plantillas HTML de Django con los activos estáticos fijados de `KronDesignSystem` (`0.1.0-alpha.1`, sin CDN ni Node en tiempo de ejecución, [ADR-13](#adr-13-la-interfaz-usa-krondesignsystem-sin-cdn)).

- **Mismos servicios, cero escrituras directas:** cubre organizaciones, proyectos, servidores, revisión de herramientas con diferencias pendientes, prueba real avisada y Playground (formularios generados desde el esquema JSON, simulación sin red frente a ejecución real, tiempos e historial `PlaygroundRun` sin secretos), publicación, gateways dedicados, claves de API (mostradas una sola vez), personas, roles, permisos finos, política de red y auditoría filtrable.
- **Defensa ante datos hostiles (A-19):** todo texto ajeno se escapa con el autoescape de Django y todas las respuestas llevan CSP estricta (`script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`) sin código ni estilos en línea ([middleware.py](../console/middleware.py)).
- **Aislamiento y accesibilidad:** toda ruta de organización devuelve `404` ante organizaciones o recursos ajenos; soporta tema claro, oscuro y del sistema, salto al contenido, regiones accesibles y diseño adaptable a móvil ([test_console.py](../tests/test_console.py)).

### API de administración v1

El plano de control expone una API JSON bajo `/api/v1/` ([api](../api/urls.py)) sobre Django REST Framework y OpenAPI 3.1 (`drf-spectacular`, ADR-04).

- **Mismos servicios, cero escrituras directas:** todas las rutas delegan en `tenancy.services`, `access.services`, `access.permissions`, `access.api_keys`, `registry.services`, `registry.publishing` y `registry.gateways`.
- **Sesión y aislamiento:** solo admite sesión autenticada de persona (nunca claves de cliente MCP); cada ruta de organización comprueba pertenencia y devuelve el mismo `404` ante cualquier organización o recurso ajeno ([test_api.py](../tests/test_api.py)).
- **Contrato verificado en CI:** el esquema OpenAPI 3.1 queda fijado en [openapi.json](../api/openapi.json) y [contract.py](../api/contract.py) hace fallar la CI ante cualquier cambio incompatible ([test_api_contract.py](../tests/test_api_contract.py)).

### Auditoría de administración

Cada cambio deja un evento con la acción, quién, cuándo, sobre qué y, si es de una, en qué organización. Se escribe **en la transacción del cambio**: si uno falla, el otro tampoco queda.

- **Sin secretos.** El [catálogo](../audit/catalog.py) dice qué detalles admite cada acción. Lo que no esté ahí, un `Secret` o un texto libre se rechaza en vez de taparse. Qué entra en el catálogo lo decide quien lo revisa.
- **Solo se añade.** KronMCP no puede cambiar ni borrar un evento.
- **Un olvido falla en la CI.** [Una prueba](../tests/test_audit.py) recorre el código y no deja pasar una función que escriba en la base o en la clave maestra y no llame al registro. No ve si lo llama en todos los casos: eso lo prueba cada servicio.

Lo que hace una orden consta como `server`: alguien con acceso al servidor, o su arranque. Cada organización consulta sus eventos desde la consola (`/org/<id>/audit/`) o la API v1.

`/livez` dice que el proceso responde; `/readyz`, que además responde la base de datos. La imagen [pregunta por la segunda](../config/probe.py) para decir si está sana.

### Observabilidad

Lo opcional nace apagado ([telemetry.py](../core/telemetry.py)):

- **Trazas OpenTelemetry de punta a punta.** Cada petición HTTP en el gateway extrae el contexto W3C (`traceparent`/`tracestate`), abre los spans `kronmcp.gateway` → `kronmcp.engine.call` → `kronmcp.resilience.call` → `kronmcp.upstream.call` o `kronmcp.connector.call`, propaga `traceparent` hacia el servidor remoto y añade `trace_id` y `span_id` al registro JSON de llamadas (`kronmcp.calls`). Solo se exportan por OTLP/HTTP JSON cuando se configura `KRONMCP_OTEL_ENDPOINT`.
- **Métricas de Prometheus.** `/metrics` devuelve `404` por defecto y expone contadores, histogramas de latencia y estados agregados de salud y circuit breaker de servidores cuando `KRONMCP_METRICS=true`. Ninguna etiqueta lleva secretos, argumentos ni datos de organizaciones.
- **Sin secretos.** Ningún span registra excepciones crudas, `Secret`, credenciales, argumentos ni resultados; en conectores OpenAPI solo se registra la plantilla de ruta (`url.template`). [Una prueba](../tests/test_observability.py) lo comprueba sobre trazas, OTLP, métricas y registros.

## Datos

Django con SQLite para probar y PostgreSQL en producción. Hoy guarda la instancia, las cuentas, las sesiones, las claves de API, los servidores con sus herramientas, la auditoría, las organizaciones y sus proyectos. Las definiciones aceptadas no se modifican: una revisión nueva es otra fila. Un secreto solo se guarda en una columna `SealedField`, que rechaza texto en claro. Redis o Valkey solo hará falta con varias réplicas, en E6.

### De quién es cada dato

Una organización es un cliente y tiene proyectos. No hay ninguna por defecto: la registra quien instala desde la consola, la API v1 o cada `kronmcp.toml`.

- **Toda tabla con datos de un cliente** hereda de [`OrganizationOwned`](../tenancy/models.py), con organización obligatoria.
- **Consultarla sin decir cuál es un error**, también en producción: `Project.objects.all()` falla y `in_organization(...)` no. Lo que se salta la regla está en una lista con su motivo.
- **Lo de otra organización y lo que no existe dan la misma respuesta**, un 404.
- **Ninguna ruta nueva pasa la CI** hasta que se declare si enseña datos de una organización. Si los enseña, entra con su prueba de cruce.
- **Red acotada por organización** ([network.py](../tenancy/network.py)): cada organización puede restringir sus destinos privados y declarar qué orígenes HTTP (`Origin`) de navegador admite su gateway, siempre dentro de lo que permita la instalación (`KRONMCP_PRIVATE_SERVERS` y `KRONMCP_ALLOWED_ORIGINS`). La intersección se aplica al guardar y en cada petición.

[Las pruebas](../tests/test_tenancy.py) lo comprueban en los dos motores.

## Rendimiento y límites

Medido el **29 de diciembre de 2026** con [benchmark.py](../tests/benchmark.py), sin otra carga paralela en el equipo:

- **Equipo:** Intel Core i7-1165G7 (4 núcleos / 8 hilos), 31,7 GB de RAM, Windows 11 Pro, Python 3.14.4, `mcp` 2.4.1, Agnara 1.0.4.
- **Montaje:** un solo proceso Uvicorn sirviendo el gateway completo (Django, comprobación de clave de API en base de datos, permisos, caché de definiciones, límites, Agnara y cliente upstream) frente a un servidor MCP local en Uvicorn, con **100 herramientas concedidas** a 16 claves y 160 peticiones por escenario (0 errores en las 2.240 peticiones). Para medir el techo del gateway se subieron los topes a 100.000/min y 1.000 a la vez.

### SQLite (WAL, archivo local)

| Escenario | Clientes a la vez | Peticiones/s | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|---:|
| `tools/list` (100 herramientas) | 1 | 43,0 | 22,1 | 35,0 | 52,0 |
| `tools/list` (100 herramientas) | 8 | 53,0 | 147,3 | 206,4 | 235,9 |
| `tools/list` (100 herramientas) | 16 | 48,9 | 314,9 | 450,8 | 557,0 |
| `tools/call` (extremo a extremo) | 1 | 20,9 | 47,0 | 78,3 | 103,2 |
| `tools/call` (extremo a extremo) | 8 | 22,8 | 339,9 | 460,3 | 489,6 |
| `tools/call` (extremo a extremo) | 16 | 23,6 | 649,5 | 883,6 | 951,7 |
| `tools/call` (extremo a extremo) | 32 | 23,6 | 1284,5 | 1736,4 | 1802,0 |

### PostgreSQL 18 (contenedor Docker local)

| Escenario | Clientes a la vez | Peticiones/s | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|---:|
| `tools/list` (100 herramientas) | 1 | 15,7 | 49,5 | 128,8 | 177,6 |
| `tools/list` (100 herramientas) | 8 | 21,1 | 325,2 | 672,8 | 762,7 |
| `tools/list` (100 herramientas) | 16 | 21,2 | 690,2 | 1077,8 | 1169,8 |
| `tools/call` (extremo a extremo) | 1 | 9,9 | 86,0 | 188,6 | 221,9 |
| `tools/call` (extremo a extremo) | 8 | 14,1 | 531,3 | 886,4 | 1085,1 |
| `tools/call` (extremo a extremo) | 16 | 26,4 | 606,8 | 750,9 | 809,8 |
| `tools/call` (extremo a extremo) | 32 | 34,8 | 877,7 | 1130,5 | 1216,0 |

### Límites conocidos

- **Un solo proceso:** en la 0.1 no hay réplicas ni contadores compartidos (llegan en T6-01).
- **Sin pool de conexiones a PostgreSQL:** cada petición abre y cierra su conexión (`connection.close()`). Por eso con 1 cliente SQLite tiene menor latencia (22 ms frente a 50 ms), pero a 16–32 clientes simultáneos en `tools/call` PostgreSQL escala mejor (34,8 frente a 23,6 req/s).
- **Sin sesiones compartidas hacia los servidores:** cada `tools/call` abre su conexión HTTP con IP fijada y compila un plan de Agnara (ADR-10 y ADR-21). Con un servidor remoto real hay que sumar su propia latencia.
- **Límites de protección:** por defecto cada clave queda acotada a 600 peticiones/minuto y 20 a la vez (ADR-24); la memoria de definiciones aceptadas tiene tope de 32 MiB y una petición HTTP no puede pasar de 1 MiB.

## Decisiones

Por qué es así: qué se descartó, qué cuesta y cuándo revisarlo. Para apartarte de una, cámbiala aquí en el mismo cambio. Las que esperan al propietario están en el [roadmap](../ROADMAP.md#pendientes-del-propietario).

### ADR-01. Agnara es el motor de ejecución

Cada herramienta publicada es una capacidad de Agnara 1.0.x. Suyos son el orden de las comprobaciones, el plazo, la cancelación y los errores canónicos. KronMCP usa solo su API pública y declara el paquete como dependencia.

- **Porque** es el encargo, y se comprobó que sirve: admite herramientas dinámicas, no arrastra dependencias y deniega antes de ejecutar.
- **Coste:** una versión menor de Agnara puede obligar a cambios. Todo está en `engine`.
- **Revisar si** Agnara no cubre algo del motor: se propone allí antes de escribirlo aquí.

### ADR-02. Las herramientas dinámicas entran por un adaptador de esquemas

Agnara deduce el esquema de una función con tipos; una herramienta remota llega con un JSON Schema. Se usa `SchemaAdapter`, su punto de extensión, con un único parámetro.

- **Descartado:** generar funciones o modelos a partir del esquema. Es generar código desde datos ajenos.
- **Coste:** los esquemas se validan en KronMCP, no en Agnara.
- **Revisar si** Agnara acepta esquemas ya escritos.

### ADR-03. El protocolo lo habla el SDK oficial de MCP

`gateway` y `upstream` usan `mcp` 2.4.x. No se usa `agnara-mcp`.

- **Porque** `agnara-mcp` 1.0.4 fija `mcp==2.2.0`, solo sirve herramientas de una lista congelada y no tiene cliente. Se comprobó que no se puede instalar con `mcp` 2.4.1.
- **Descartado:** escribir el protocolo, que ya mantiene otro. FastMCP, que añade otra capa con su propio modelo de permisos.
- **Coste:** la parte MCP no pasa por Agnara; la ejecución, sí.
- **Revisar si** se resuelven los puntos 1, 3 y 5 de [lo que falta](#lo-que-falta-en-agnara).

### ADR-04. Django administra y una aplicación ASGI ejecuta

Plano de control: Django 5.2 LTS y DRF. Plano de ejecución: la aplicación Starlette que ya trae el SDK. Sin FastAPI.

- **Porque** Django da usuarios, migraciones y formularios probados, igual que en los demás productos Kron. Para un solo extremo MCP, FastAPI no aporta nada sobre Starlette.
- **Coste:** dos estilos en un repositorio. Los separa la regla de módulos puros.
- **Revisar si** la API de administración necesita algo que DRF no dé.

### ADR-05. Un monolito modular con papeles

Una imagen y un repositorio. El papel se elige al arrancar.

- **Descartado:** microservicios. Un mantenedor, ninguna medida que los pida.
- **Coste:** un fallo del proceso afecta a sus papeles. Se separan con otro contenedor de la misma imagen.
- **Revisar si** una medida demuestra que un módulo necesita escalar solo.

### ADR-06. SQLite para probar, PostgreSQL en producción

La cola de trabajos irá en la base de datos. Redis o Valkey, solo con varias réplicas.

- **Porque** instalarlo en minutos exige no pedir más servicios.
- **Coste:** todo se prueba en los dos motores.
- **Revisar si** la cola en base de datos no da el rendimiento medido.

### ADR-07. Los esquemas se validan con jsonschema-rs

Con expresiones regulares de tiempo lineal, sin red, con tope de tamaño y profundidad.

- **Porque** `jsonschema` de Python se bloquea con un patrón hostil: con `^(a+)+$` y 24 caracteres tardó 4,5 segundos, y crece de forma exponencial; `jsonschema-rs`, menos de 1 ms ([prueba](../tests/test_tools.py)). Por lo mismo se desactiva la validación del cliente del SDK.
- **Coste:** una dependencia compilada, y se rechazan los esquemas cuyos patrones miran hacia delante o hacia atrás.
- **Revisar si** ese rechazo deja fuera servidores que la gente usa.

### ADR-08. La clasificación la decide quien administra

Cada herramienta se publica con sus efectos: leer, escribir, modificar, borrar, ejecutar, financiero, sensible o irreversible. Sin clasificar no se publica. Los cinco últimos piden aprobación salvo renuncia explícita.

- **Porque** MCP dice que las anotaciones de un servidor no son fiables. Las que ven los clientes se calculan de esta clasificación.
- **Coste:** hay que clasificar a mano. La consola podrá sugerir, nunca decidir.
- **Revisar si** nunca: es una regla de seguridad.

### ADR-09. Se publica una definición aceptada, no lo que diga el servidor

Los clientes ven la definición que una persona revisó, identificada por su huella. Si el servidor cambia la suya, se enseña la diferencia y se espera una revisión. Quien acepta indica qué huella leyó, para que un cambio de última hora no se cuele. Cada aceptación es una fila nueva.

- **Porque** cambiar la descripción después de la aprobación es la forma conocida de envenenar una herramienta.
- **Coste:** una mejora legítima también espera.
- **Revisar si** la revisión manual resulta inviable con servidores propios: se admitiría una excepción por servidor, visible.

### ADR-10. El gateway no guarda sesiones

Cada petición se autentica y se decide sola, también para clientes antiguos.

- **Porque** así lo hace la versión vigente, y revocar una clave surte efecto en la petición siguiente.
- **Coste:** los servidores antiguos que guardan estado entre llamadas no funcionan. Se dirá al registrarlos.
- **Revisar si** servidores muy usados lo necesitan.

### ADR-11. Una llamada se envía una vez, salvo declaración explícita

Por defecto (`repeatable = false`), no hay reintentos automáticos y el error distingue si no llegó a enviarse (`upstream_unavailable`, `circuit_open`, `server_busy`) o si **pudo ejecutarse** (`upstream_uncertain`, `timeout`). Solo cuando una persona declara explícitamente una herramienta como repetible al aceptarla —nunca deducido de anotaciones ajenas ni admitido en herramientas `irreversible`— [resilience.py](../engine/resilience.py) reintenta fallos de disponibilidad con espera exponencial acotada.

Además, cada servidor registrado tiene su propia salud (`healthy`, `degraded`, `unhealthy`), su propio cortocircuito (`closed`, `open`, `half_open` con una sola prueba de recuperación) y su propio tope de llamadas en curso identificados por el UUID del servidor: un servidor lento o caído no retrasa ni corta a los demás ni cruza organizaciones.

- **Porque** repetir un pago o un borrado es peor que un fallo, pero una consulta idempotente declarada por una persona puede tolerar cortes breves de red sin romper el flujo.
- **Coste:** el estado del cortocircuito vive en memoria de cada proceso hasta T6-01; marcar mal una herramienta con efectos como repetible queda bajo responsabilidad de quien la acepta.
- **Revisar si** hace falta compartir el estado de salud entre réplicas en T6-01.

### ADR-12. El código ajeno no se ejecuta en KronMCP

Servidores STDIO y funciones de Python correrán en un runner: otro contenedor, sin red por defecto, sin secretos ajenos y con límites. Hasta que exista, STDIO no se admite.

- **Descartado:** intérpretes «restringidos» y subprocesos del gateway. Hay fallos publicados de lo primero.
- **Coste:** STDIO llega más tarde y necesita Docker o Kubernetes.
- **Revisar si** aparece un aislamiento equivalente sin contenedores.

### ADR-13. La interfaz usa KronDesignSystem sin CDN

Una versión fijada, copiada en la imagen. Sin Node en ejecución.

- **Porque** es el estándar de la casa y la instalación debe funcionar sin Internet.
- **Coste:** actualizarlo es un cambio explícito. Hoy es una versión alfa.
- **Revisar si** se publica una estable.

### ADR-14. Primero claves propias; KronIAM, opcional

Hay cuentas locales y claves con alcance. OAuth y KronIAM llegan en E3 por el mismo contrato `Authenticate`. La clave de quien llama nunca se reenvía.

- **Coste:** los clientes que exigen OAuth esperan a la 0.3.
- **Revisar si** la mayoría de clientes deja de admitir una clave en la cabecera.

### ADR-15. Descubrir no es confiar

KronMCP mantiene su propio registro privado por organización (`registry/catalog.py`, `tools/catalog.py`: versiones inmutables, procedencia, historial y retirada con aviso) y puede importar del registro oficial solo si se define `KRONMCP_REGISTRY_URL` (apagado por defecto, siempre a través de `core.net.Guard`). Todo lo importado entra apagado (`disabled`), nunca crea servidores activos y, tras adoptarlo explícitamente, sigue la misma revisión, aceptación y concesión que cualquier otro servidor ([test_catalog.py](../tests/test_catalog.py)).

- **Revisar si** el registro oficial sale de su versión preliminar.

### ADR-16. A2A complementa, no sustituye

Las herramientas van por MCP. A2A se evaluará para agentes que conversan y tardan, cuando haya uno con el que probar (T4-09). KronMCP no define agentes: los publica.

- **Porque** `agnara-a2a` se declara experimental.
- **Revisar si** se estabiliza.

### ADR-17. Un conector es un paquete aparte

Se instala por separado, declara sus destinos, permisos y secretos, y no toca el núcleo. El contrato vive en el paquete independiente `kronmcp-connector` ([packages/kronmcp-connector](../packages/kronmcp-connector)), sin dependencias externas y con su propia suite de conformidad (`run_conformance` / `assert_conformance`); KronMCP lo adapta a `Discovery` e `Invoke` mediante [ConnectorHost](../connectors/host.py) sin modificar `engine`. Los de terceros sin confianza correrán además en el runner (`T3-01`). Antes de escribir uno se mira si ya hay un servidor MCP oficial: entonces basta con registrarlo.

- **Comprobado:** el contrato encaja directamente sobre `Invoke` y `Discovery` sin cambiar el motor ni `core` (salvo `Guard.resolve_host` para destinos TCP).

### ADR-18. La clave maestra es un archivo fuera de la base

Nace en la carpeta de datos la primera vez, o se monta como secreto. De ella se derivan las demás, una por uso. La base guarda su identificador, que no la revela.

- **Porque** una copia robada de la base no debe servir para nada. Y si la clave se pierde, crear otra escondería la pérdida: por eso no se arranca.
- **Descartado:** pedir la clave en una variable de entorno, que se ve en la configuración del contenedor y acaba en registros. Un valor por defecto, que ya fue un fallo grave en otra plataforma.
- **Cifrado:** AES-256-GCM, con cada dato atado a su tabla, fila, columna y organización. Copiado a otro sitio, no se abre. Igual que en KronLLM.
- **Rotación:** dos pasos, para que nada se quede sin su clave. Quien cifra retiene un cerrojo hasta confirmar y quien cambia las claves espera a tenerlo. El archivo se lee en cada operación, así que vale para todos los procesos sin avisarlos.
- **Coste:** hay que copiarla aparte. Sin ella, las credenciales guardadas no se recuperan. Todos los procesos deben ver el mismo archivo.
- **Revisar si** hace falta un gestor de claves externo, en E6.

### ADR-19. Consultar sin organización es un error

El gestor de toda tabla de cliente rechaza cualquier consulta que no diga de qué organización es. Igual que en KronIAM y KronLLM.

- **Porque** un filtro olvidado es la causa habitual de un cruce entre clientes, y así falla en la primera prueba en vez de enseñar datos.
- **Descartado:** una base o un esquema por cliente, que complica migrar y no existe en SQLite. Row Level Security de PostgreSQL, que SQLite tampoco tiene: podrá sumarse, no sustituirlo.
- **Coste:** el SQL directo y el gestor base se la saltan. Se listan en una prueba, y cada uno necesita su motivo. El gestor tampoco sabe si la organización indicada es la de quien pregunta, ni si una fila y su proyecto son de la misma: lo primero lo decide `access`; lo segundo, cada servicio.
- **Revisar si** una consulta legítima obliga a cruzar organizaciones a menudo.

### ADR-20. El primer administrador se crea con un código del registro

El arranque escribe un código aleatorio de 140 bits que sirve una vez y caduca. Quien lee el registro ya controla el servidor. Igual que en KronIAM y KronLLM, que lo dan por terminal; aquí sale también al arrancar, para no necesitarla.

- **Porque** una contraseña por defecto se queda puesta, y dejar que cree la cuenta el primero que llegue entrega la instancia a un extraño.
- **Es el único secreto que va al registro**, y solo mientras no hay administrador. Usado o caducado, no vale nada.
- **Contraseñas** con scrypt y 15 caracteres, lo que pide NIST SP 800-63B-4 sin segundo factor. El segundo factor lo dará KronIAM (ADR-14).
- **Descartado:** limitar los intentos del código. Con 140 bits no se adivina, y un extraño podría agotarlos para impedir la instalación.
- **Coste:** quien conozca un correo puede mantener esa cuenta en espera a base de fallos, hasta 15 minutos cada vez. Se prefiere a permitir pruebas sin fin.
- **Revisar si** ese bloqueo se usa contra alguien de verdad.

### ADR-21. Una clave de API se guarda como SHA-256 y se comprueba en cada petición

Es aleatoria, de 256 bits, y siempre caduca.

- **Porque** una función lenta como scrypt protege secretos que se pueden adivinar, y este no: solo haría lenta cada llamada.
- **Sin límite de intentos**, por lo mismo. Contarlos daría a un extraño una forma de cerrar el paso a los demás.
- **Descartado:** guardar en memoria las claves ya comprobadas. Una revocada seguiría entrando un rato.
- **Lo mismo vale para sus permisos:** se leen a la vez que ella y tampoco se guardan.
- **Sí se guardan las definiciones aceptadas**, ya comprobadas y por organización, hasta 32 MiB de texto. Una revisión no cambia: aceptar otra versión o reclasificar es otra fila, así que se nota en la petición siguiente. El plan de Agnara se compila solo para la herramienta que se llama.
- **Porque** al medirlo pesaba: con 100 herramientas concedidas bajó de 250 ms a 13 ms por petición en un portátil ocupado. La carga repetible y sus límites están en [Rendimiento y límites](#rendimiento-y-límites).
- **Coste:** tres consultas a la base por petición, y sin base no entra nadie. Quien altere una revisión directamente en la base no lo verá hasta reiniciar.
- **Revisar si** se miden más de 300 herramientas por clave.

### ADR-22. La integración se describe en un archivo

Aprobada por el propietario el 26 de diciembre de 2026. Un `kronmcp.toml` en el repositorio del proyecto dice qué servidores hay, qué herramientas se aceptan y qué cliente usa cada una. Cómo se usa, en el [manual](manual.md#4-describe-el-servidor-y-mira-qué-ofrece); su formato, en el [esquema](../manifest/schema.json).

```toml
version = 1
project = "ventas"

[servers.kronflow]
mcp = "http://operational:8001/api/v1/mcp"
credential = { header = "X-KronFlow-Key", file = "/run/secrets/kronflow" }

[servers.kronflow.tools."crm.contact.lookup"]
effects = ["read"]
fingerprint = "1027a3…"   # De lo que se revisó. Un cambio posterior no se publica.

[clients.editor]
tools = ["kronflow__crm_contact_lookup"]
```

- **Porque** un agente escribe y corrige archivos con facilidad, una persona los lee en un diff, y el mismo archivo vale en el equipo, en la CI y en producción. Un panel exige a alguien haciendo clic.
- **Qué cambia:** desde código, y en la consola, cada definición la acepta una persona, una a una ([ADR-08](#adr-08-la-clasificación-la-decide-quien-administra), [ADR-09](#adr-09-se-publica-una-definición-aceptada-no-lo-que-diga-el-servidor)). Con el archivo, quien instala KronMCP con ese archivo da por bueno lo que dice, aunque lo haya redactado un agente. Es la misma confianza que ya tiene su `compose.yaml`.
- **Límites que no se mueven:** el archivo se monta en solo lectura y nada que llegue por MCP puede cambiarlo; `init` lo escribe sin conceder nada; una definición que cambia deja de coincidir con su huella; borrar, ejecutar, lo financiero, sensible o irreversible sigue pidiendo aprobación; los secretos se citan, no se escriben.
- **Coste:** si nadie lee el diff, un agente habrá decidido los permisos. KronMCP no puede impedirlo, solo hacer que el archivo se lea en un minuto.
- **El archivo describe todo su proyecto**, que tiene una organización para él solo. Quitar una línea retira lo que daba: si solo añadiera, revocar exigiría otra herramienta.
- **Ver los cambios es aplicarlos y deshacerlos** en la misma transacción. Un cálculo aparte acabaría diciendo otra cosa.
- **La clave de un cliente no está en el archivo:** la da una orden, una vez.
- **`init` lo escribe en la salida**, no en el disco: la carpeta está montada en solo lectura. Lo que dice cada servidor va en comentarios de una línea, y los efectos quedan vacíos: no los propone, porque una propuesta se acepta sin leer.
- **`connect` tampoco la lleva:** cita la variable de entorno de la que la lee el cliente, así que lo que escribe se puede subir al repositorio. Solo admite clientes probados con su programa real.
- **`doctor` entra con una clave propia de cada cliente**, que revoca al terminar, porque las de verdad no se guardan. No ejecuta herramientas si no se le pide, ni enseña lo que contestan.
- **TOML**, porque Python lo lee sin dependencias.
- **Descartado:** aceptar solo lo que el servidor declare de lectura. Sus anotaciones no son fiables.

### ADR-23. Una API se describe con OpenAPI, pero el documento no decide

Cada operación es una herramienta y pasa por la misma revisión que las de un servidor MCP ([ADR-09](#adr-09-se-publica-una-definición-aceptada-no-lo-que-diga-el-servidor)). El código, en [connectors](../connectors/document.py).

- **El método y la ruta forman parte de lo aceptado**, y de su huella. Si una API cambia un `GET` por un `DELETE` con el mismo nombre, es otra herramienta.
- **El destino lo escribe quien instala.** Los `servers` del documento se ignoran: si contaran, un documento alterado se llevaría la credencial a otro sitio.
- **Un argumento no elige ruta.** Los caracteres que podrían cambiarla se rechazan, aunque vayan codificados: hay servidores que decodifican `%2F` antes de elegir. También los valores que llevan a otra ruta del documento, como `me` en `/certificates/{code}` de KronLearn.
- **El modelo no escribe cabeceras ni cookies.** En muchos servicios internos, una cabecera es la identidad.
- **No se declara esquema de salida.** Muchas API no cumplen el suyo, y rechazar un resultado ya ejecutado sería peor.
- **Un error 4xx se enseña** con su texto, que suele decir qué dato está mal. Uno 5xx, no: suele llevar datos internos, y la operación pudo ejecutarse.
- **Solo JSON.** YAML exige una dependencia, y las herramientas que generan OpenAPI dan los dos.
- **Coste:** una herramienta por operación no siempre es lo que un modelo usa mejor. El manual lo dice.
- **Descartado:** publicar por defecto las de lectura. Un `GET` puede exponer datos personales.

### ADR-24. El uso se limita por clave, en memoria

Cada clave puede hacer 600 peticiones por minuto y tener 20 a la vez. Se cambia con [dos variables](manual.md#configuración); no se puede quitar.

- **Porque** MCP lo exige: un servidor debe limitar las llamadas a herramientas ([especificación 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)). Un agente que entra en bucle es lo más probable.
- **Cuenta todo**, también listar: cuesta lo mismo que llamar. Solo cuentan claves válidas, así que un extraño no gasta lo de nadie (ADR-21).
- **Se contesta 429** con `Retry-After` y, en el cuerpo, un error de JSON-RPC con el motivo: MCP no dice cómo, y así el cliente oficial de Python lo enseña. No se ha ejecutado nada.
- **Las rechazadas por frecuencia no cuentan.** Insistir no alarga la espera.
- **Descartado:** contar en la base. Sería una escritura por petición, y en SQLite van de una en una.
- **Coste:** cada proceso cuenta lo suyo y reiniciar lo pone a cero. Con varias réplicas, el límite se multiplica hasta T6-01.
- **Revisar si** hacen falta límites distintos por cliente o por herramienta.

## Lo que falta en Agnara

Con la versión 1.0.4. **No se ha abierto nada en su repositorio**: requiere autorización (P-06). El reparto: Agnara ejecuta; KronMCP administra, guarda, protege y publica.

| # | Falta | Qué hacemos mientras |
|---|---|---|
| 1 | `agnara-mcp` fija `mcp==2.2.0`: no se puede instalar junto a una versión posterior | SDK oficial directamente |
| 2 | Cliente MCP | `upstream`, sobre el SDK oficial |
| 3 | Herramientas dinámicas: el servidor de `agnara-mcp` congela su lista al arrancar | Se construye otro motor y se sustituye |
| 4 | Declarar una capacidad con un JSON Schema ya escrito | Un `SchemaAdapter` propio: es una extensión pública y basta |
| 5 | Recursos, plantillas, prompts, `outputSchema`, paginación y progreso en MCP | `outputSchema` y paginación ya están; lo demás, en E3 |
| 6 | Clientes MCP anteriores a 2026-07-28 | Los atiende el SDK oficial |
| 7 | Aprobaciones que sobrevivan a un reinicio, y reanudar lo que quedó en espera | KronMCP las guardará en E5; Agnara decide si la prueba vale |
| 8 | Almacén de idempotencia duradero, colas y ejecución durable | Trabajos en base de datos, en E4 |
| 9 | Un `Failure` devuelto por la capacidad cuenta como éxito en la telemetría | El registro de llamadas propio distingue los casos |
| 10 | Tareas y streaming en A2A | Se espera a que sea estable |
