# Investigación

Qué existe, qué falta y qué aporta KronMCP. Comprobado entre el 23 y el 24 de diciembre de 2026; las decisiones que salen de aquí están en [decisiones](decisiones.md).

## Agnara

Versión estudiada: **1.0.4**, la publicada en [PyPI](https://pypi.org/project/agnara/), con su [código](https://github.com/Blandskron/Agnara) y una prueba propia de cada capacidad que usamos.

| Paquete | Qué hace de verdad | Uso en KronMCP |
|---|---|---|
| `agnara` | Capacidades con riesgo, efectos, confirmación e idempotencia; plan compilado; permisos y políticas; plazo y cancelación; inyección de dependencias; errores canónicos. Sin dependencias | **Motor de ejecución** |
| `agnara-mcp` | Publica capacidades como herramientas MCP. Solo herramientas, solo servidor, solo la versión 2026-07-28 | No por ahora ([ADR-03](decisiones.md#adr-03-el-protocolo-lo-habla-el-sdk-oficial-de-mcp)) |
| `agnara-telemetry` | Trazas y métricas de OpenTelemetry sobre la ejecución | En la etapa E2 |
| `agnara-a2a` | Una capacidad por superficie, sin tareas ni streaming. Se declara experimental | Se evalúa en E4 |
| `agnara-http` | HTTP, SSE y OpenAPI para capacidades | No: la administración es de Django |
| `agnara-events` | Nombre reservado, vacío | No existe todavía |

Medido con Agnara 1.0.4 en el equipo de desarrollo: compilar 1000 herramientas dinámicas, 274 ms; una llamada, 0,12 ms de sobrecoste. Es una medida puntual, no un objetivo de rendimiento.

### Lo que falta en Agnara

Propuestas para su roadmap. **No se ha abierto nada en su repositorio**: requiere autorización ([P-06](decisiones.md#pendientes-del-propietario)).

| # | Falta | Qué hacemos mientras |
|---|---|---|
| 1 | `agnara-mcp` fija `mcp==2.2.0`: no se puede instalar junto a una versión posterior | SDK oficial directamente |
| 2 | Cliente MCP | `upstream`, sobre el SDK oficial |
| 3 | Herramientas dinámicas: el servidor de `agnara-mcp` congela su lista al arrancar | Se construye otro motor y se sustituye |
| 4 | Declarar una capacidad con un JSON Schema ya escrito | Un `SchemaAdapter` propio: es una extensión pública y basta |
| 5 | Recursos, plantillas, prompts, `outputSchema`, paginación y progreso en MCP | Llegan a KronMCP en E1 y E2 |
| 6 | Clientes MCP anteriores a 2026-07-28 | Los atiende el SDK oficial |
| 7 | Aprobaciones que sobrevivan a un reinicio, y reanudar lo que quedó en espera | KronMCP las guardará en E5; Agnara decide si la prueba vale |
| 8 | Almacén de idempotencia duradero, colas y ejecución durable | Trabajos en base de datos, en E4 |
| 9 | Un `Failure` devuelto por la capacidad cuenta como éxito en la telemetría | El registro de llamadas propio distingue los casos |
| 10 | Tareas y streaming en A2A | Se espera a que sea estable |

El reparto es el del encargo: Agnara ejecuta; KronMCP administra, guarda, protege y publica. Los puntos 1, 3 y 5 decidirán si el gateway puede apoyarse algún día en `agnara-mcp`.

## MCP

Especificación vigente: [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28) ([cambios](https://modelcontextprotocol.io/specification/2026-07-28/changelog)). Lo que condiciona el diseño:

- **Sin estado.** Desaparecen `initialize` y las sesiones: cada petición lleva su versión y sus capacidades. Un gateway con réplicas ya no necesita afinidad.
- **`server/discover`** es obligatorio. Las novedades se piden con `subscriptions/listen`.
- **Pedir datos a mitad de una llamada** ya no es una petición del servidor: devuelve un resultado incompleto y el cliente repite con la respuesta.
- **Roots, sampling, logging y el registro dinámico de clientes** están obsoletos; HTTP+SSE, también. No se construye nada nuevo sobre ellos.
- **Las tareas largas** son una extensión, no el núcleo.
- **Seguridad exigida:** validar `Origin`, la audiencia del token, no reenviar tokens de clientes, no descargar referencias de esquemas y tratar las anotaciones como no fiables.

Los clientes instalados siguen usando versiones anteriores, así que KronMCP atiende las dos eras. Qué se admite hoy: [matriz de compatibilidad](arquitectura.md#compatibilidad-mcp).

El [registro oficial](https://modelcontextprotocol.io/registry/about) está en versión preliminar, guarda metadatos y no admite servidores privados. Sirve para **encontrar**; aparecer en él no dice nada de si un servidor es de fiar ([ADR-15](decisiones.md#adr-15-descubrir-no-es-confiar)).

## Otras plataformas

Datos de GitHub del 23 y 24 de diciembre de 2026.

| Plataforma | Licencia | Fuerte en | Límite para este encargo |
|---|---|---|---|
| [ContextForge](https://github.com/IBM/mcp-context-forge) (IBM), 1.1.4 | Apache-2.0 | La más completa: MCP, A2A, REST y gRPC, plugins, varios equipos | Superficie muy grande, y varios avisos graves de seguridad |
| [Docker MCP Gateway](https://github.com/docker/mcp-gateway) | MIT | Un contenedor por servidor, catálogo y perfiles | **Repositorio archivado.** Pensado para Docker Desktop, no para varias organizaciones |
| [agentgateway](https://github.com/agentgateway/agentgateway), 1.8.1 | Apache-2.0 | Proxy en Rust para MCP, A2A y modelos; Kubernetes | Es un plano de datos: la administración para personas no es su foco |
| [Microsoft MCP Gateway](https://github.com/microsoft/mcp-gateway), 1.0.1 | MIT | Ciclo de vida de servidores en Kubernetes | Exige Kubernetes, y se orienta a Azure |
| [Azure API Management](https://learn.microsoft.com/en-us/azure/api-management/mcp-server-overview) | Servicio | Convierte API REST en herramientas y reutiliza sus políticas | De pago, en su nube. Lo exportado de una API son solo herramientas |
| [FastMCP](https://github.com/PrefectHQ/fastmcp), 4.2.11 | Apache-2.0 | La forma más cómoda de escribir y componer servidores en Python | Es una biblioteca, no una plataforma administrable |
| [MetaMCP](https://github.com/metatool-ai/metamcp), 2.4.22 | MIT | Agrupar servidores con un panel sencillo | **Repositorio archivado** |

### Qué aporta KronMCP

No es el único gateway MCP, y no se presenta así. El hueco es la suma de cuatro cosas:

1. **Una imagen y minutos**, sin Kubernetes, sin nube y sin cuenta de nadie.
2. **Nada se publica solo.** Una persona acepta cada herramienta y dice qué puede hacer; si el servidor cambia su definición, deja de coincidir con lo aceptado.
3. **Aprobación humana desde el núcleo:** lo peligroso no se ejecuta mientras nadie lo autorice, aunque aún no exista la pantalla para autorizarlo.
4. **Ecosistema Kron opcional**, sin depender de él.

### Lecciones de sus fallos

Avisos publicados, consultados en [OSV](https://osv.dev). Cada uno tiene su control en el [modelo de amenazas](seguridad.md).

| Aviso | Qué pasó | Qué hacemos |
|---|---|---|
| [CVE-2026-53708](https://osv.dev/vulnerability/CVE-2026-53708), [GHSA-c7vv-9h9c-fvj4](https://osv.dev/vulnerability/GHSA-c7vv-9h9c-fvj4) y [CVE-2026-8355](https://osv.dev/vulnerability/CVE-2026-8355) (ContextForge) | Acceso a la red interna por DNS cambiante, redirecciones y la dirección de tokens | Una sola salida de red que fija la IP y no sigue redirecciones |
| [CVE-2026-49857](https://osv.dev/vulnerability/CVE-2026-49857) (auth-fetch-mcp) | Una IPv4 escrita como IPv6 esquivaba el filtro | Se desenvuelve antes de juzgarla |
| [GHSA-vwf3-4xxj-qg6h](https://osv.dev/vulnerability/GHSA-vwf3-4xxj-qg6h) (ContextForge) | Plantillas de prompts que ejecutaban código | Los prompts no pasarán por un motor de plantillas con código |
| [CVE-2026-53710](https://osv.dev/vulnerability/CVE-2026-53710) (ContextForge) | Escape de un Python «restringido» | El código ajeno, en otro contenedor; nunca en el proceso |
| [CVE-2026-53709](https://osv.dev/vulnerability/CVE-2026-53709) (ContextForge) | Secretos de firma por defecto | Sin valor por defecto: no arranca |
| [GHSA-55gx-p285-xw7f](https://osv.dev/vulnerability/GHSA-55gx-p285-xw7f) (ContextForge) | Cruce entre equipos | Consultas acotadas por organización, con pruebas de cruce |
| [GHSA-7xgj-8392-5q4r](https://osv.dev/vulnerability/GHSA-7xgj-8392-5q4r) (FastMCP) | El permiso se aplicaba al listar y no al llamar | La misma decisión en los dos, y Agnara la repite |
| [CVE-2025-69196](https://osv.dev/vulnerability/CVE-2025-69196) (FastMCP) | Un token servía en otro servidor | Audiencia obligatoria, en E2 |
| [CVE-2026-32871](https://osv.dev/vulnerability/CVE-2026-32871) (FastMCP) | Rutas de OpenAPI manipuladas desde los argumentos | Los argumentos se codifican por posición, en E3 |

## Ecosistema Kron

| Producto | Qué se puede usar hoy | Qué no |
|---|---|---|
| KronIAM | Tokens opacos con introspección y audiencia; cuentas de servicio y de agentes | Intercambio de tokens (RFC 8693): sin él no se actúa en nombre de una persona hacia otro servicio |
| KronDesignSystem | Paquete npm `0.1.0-alpha.1` | La marca KronMCP no está en él ([P-04](decisiones.md#pendientes-del-propietario)) |
| KronLLM | Solo una imagen de muestra, `0.0.0` | Todavía no hay servicio con el que integrarse |
| KronRAG | Imagen `0.1.0` con API | — |

## Medidas propias

**Validar un esquema hostil.** Con el patrón `^(a+)+$` y 24 caracteres, el paquete `jsonschema` de Python tardó 4,5 segundos y crece de forma exponencial: un servidor ajeno detendría el gateway. `jsonschema-rs` con expresiones de tiempo lineal tardó menos de 1 ms. La prueba [está en la suite](../tests/test_tools.py).

**Descubrir servidores reales.** El 24 de diciembre de 2026, `kronmcp inspect` leyó las herramientas de cuatro servidores públicos sin credenciales: Microsoft Learn (3), DeepWiki (3), Cloudflare Docs (2) y Hugging Face (3). Los cuatro acordaron la versión 2026-07-28 y ninguna herramienta se rechazó. Solo se listaron; no se ejecutó ninguna. Es una comprobación manual, fuera de la suite.

## Lo que no se ha comprobado

- Las plataformas ajenas se han estudiado por su documentación, su código y sus avisos. **No se han instalado ni comparado en rendimiento.**
- Ningún cliente comercial (Claude, ChatGPT, Copilot, Cursor) se ha conectado todavía a KronMCP: solo el SDK oficial de Python.
- Ninguna herramienta de un servidor real se ha ejecutado a través de KronMCP: las llamadas probadas van a un servidor simulado, por HTTP de verdad.
