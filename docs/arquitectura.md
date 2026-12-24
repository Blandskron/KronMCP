# Arquitectura

Qué hay, qué habrá y cómo encaja. Lo que aún no existe lleva su etapa del [roadmap](../ROADMAP.md). Los motivos están en [decisiones](decisiones.md).

## Estado

**Hoy hay un núcleo probado, no un producto.** Se puede descubrir un servidor MCP, publicar sus herramientas a través de Agnara y consumirlas con un cliente estándar, pero solo desde código: faltan la base de datos, los usuarios y la consola, que son la etapa [E1](../ROADMAP.md#e1-mvp).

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
            net["core.net<br/>salida protegida"]
        end
        subgraph control["Plano de control · E1"]
            console["console y api"]
            registry["registry · access · tenancy · audit"]
        end
        db[("SQLite o<br/>PostgreSQL · E1")]
    end
    runner["runner aislado · E3<br/>STDIO y código"]
    remote["Servidores MCP remotos"]
    client -->|"HTTPS + clave"| gateway --> engine --> agnara --> upstream --> net --> remote
    engine -.-> runner
    admin -.-> console -.-> registry -.-> db
    registry -.->|"instantánea"| engine
```

Las líneas continuas existen y están probadas; las discontinuas están previstas.

- **Dos planos.** El de control escribe; el de ejecución solo lee una instantánea inmutable de lo publicado. Una consola caída no corta las llamadas.
- **Una imagen, varios papeles** (E1): `all` para empezar; `console`, `gateway`, `worker` y `runner` para separarlos sin cambiar nada más.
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
    G->>G: Host, Origin, tamaño y clave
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
| `core` | Errores, secretos y la única salida de red. Puro | — |
| `tools` | Definición, esquema, clasificación, huella y nombre público. Puro, sin red | `core` |
| `engine` | Ejecutar lo publicado, sobre Agnara. Puro | `core`, `tools` |
| `upstream` | Cliente de servidores MCP ajenos. Puro | `core`, `tools` |
| `gateway` | Servidor MCP que ven los clientes. Puro | `core`, `tools`, `engine` |
| `connectors` | API, GraphQL y servicios como herramientas (E3). Puro | `core`, `tools` |
| `runner` | Hablar con el proceso aislado que ejecuta STDIO y código (E3). Puro | `core`, `tools` |
| `audit` | Eventos de administración (E1) | `core` |
| `tenancy` | Organización y proyecto (E1) | `core`, `audit` |
| `access` | Usuarios, sesiones, claves y la decisión de permiso (E1) | `core`, `audit`, `tenancy` |
| `registry` | Servidores, credenciales, versiones, publicaciones y revisiones (E1) | `core`, `tools`, `audit`, `tenancy`, `access` |
| `installation` | Primer arranque, copia y recuperación (E1) | `core`, `tools`, `audit`, `tenancy`, `access`, `registry` |
| `console` | Pantallas (E1) | `core`, `tools`, `audit`, `tenancy`, `access`, `registry`, `installation` |
| `api` | API de administración (E2) | `core`, `tools`, `audit`, `tenancy`, `access`, `registry`, `installation` |

`config` compone la aplicación y ningún módulo lo importa. **Existen** `core`, `tools`, `engine`, `upstream`, `gateway` y `config`; los demás tienen ya su regla, no su código.

Los módulos **puros** no llegan a Django ni a la base de datos. Solo `engine` importa Agnara; solo `upstream` y `gateway`, el SDK de MCP. Cambiar cualquiera de los dos toca un módulo.

### Contratos internos

| Contrato | Dónde | Quién lo cumple |
|---|---|---|
| `Invoke`: publicación y argumentos → resultado | [engine](../engine/engine.py) | `upstream` hoy; `connectors` y `runner` en E3; agentes en E4 |
| `Authenticate`: clave → identidad con sus herramientas | [gateway](../gateway/app.py) | `access` en E1; KronIAM en E2 |
| `Guard`: destino → IP permitida | [core.net](../core/net.py) | Toda salida, sin excepción |
| `Publication`: lo que una persona aceptó | [tools](../tools/model.py) | `registry` la guardará en E1 |

Un origen nuevo de herramientas es otro `Invoke`. Si exige cambiar el motor, el contrato está mal.

## Compatibilidad MCP

**Probado** significa que hay una prueba con el SDK oficial de Python por HTTP real, en [test_end_to_end](../tests/test_end_to_end.py).

| Función | Hacia los clientes | Hacia los servidores |
|---|---|---|
| Versión 2026-07-28, sin estado | Probado | Probado |
| Versión 2025-11-25, con `initialize` | Probado | Probado |
| 2025-06-18, 2025-03-26 y 2024-11-05 | Las negocia el SDK; sin prueba propia | Igual |
| Streamable HTTP | Probado | Probado |
| STDIO | T3-01 | T3-01, solo en el runner |
| HTTP+SSE antiguo | No: obsoleto | T2-14, si hay demanda |
| `tools/list` y `tools/call` | Probado | Probado |
| Contenido estructurado y `outputSchema` | Validado en el motor; sin prueba por HTTP | Igual |
| Paginación | Escrita; T1-13 la prueba | Escrita y acotada; T1-13 |
| Cancelación | Probada en el motor; T1-13 por HTTP | Igual |
| Autorización | Clave en `Authorization`. OAuth, T2-06 | Cabecera fija. OAuth, T2-07 |
| Recursos, plantillas y prompts | T2-03 | T2-03 |
| Avisos de cambios (`subscriptions/listen`) | T2-04 | T2-04 |
| Progreso | T2-04 | T2-04 |
| Pedir datos a la persona (elicitation) | T2-05 | Se rechaza; T2-05 |
| Sampling, roots y logging | No: obsoletos en MCP | No se anuncian |
| Tareas (extensión) | T4-03 | T4-03 |

No hay extensiones propias: un cliente MCP estándar no necesita saber que habla con KronMCP ni que dentro hay Agnara.

## Nombres públicos

`github` y `issues.create` se publican como `github__issues_create`. Es el subconjunto que aceptan los clientes más estrictos: letras, cifras, `_` y `-`, hasta 64 caracteres. Si no cabe, se pide un alias; nunca se recorta. Un identificador de servidor no lleva guion bajo, así que dos servidores no pueden producir el mismo nombre.

## Datos (E1)

Django con SQLite para probar y PostgreSQL en producción. Toda fila de cliente lleva `organization`. Las definiciones aceptadas no se modifican: una revisión nueva es otra fila. Las credenciales se guardan cifradas con una clave maestra externa y con versión. Redis o Valkey solo hará falta con varias réplicas, en E6.

## Tecnología

| Pieza | Elección | Decisión |
|---|---|---|
| Ejecución | Agnara 1.0.x | [ADR-01](decisiones.md#adr-01-agnara-es-el-motor-de-ejecución) |
| Protocolo | SDK oficial `mcp` 2.4.x | [ADR-03](decisiones.md#adr-03-el-protocolo-lo-habla-el-sdk-oficial-de-mcp) |
| Plano de ejecución | Starlette y ASGI | [ADR-04](decisiones.md#adr-04-django-administra-y-una-aplicación-asgi-ejecuta) |
| Plano de control | Django 5.2 LTS y DRF | [ADR-04](decisiones.md#adr-04-django-administra-y-una-aplicación-asgi-ejecuta) |
| Esquemas | `jsonschema-rs` | [ADR-07](decisiones.md#adr-07-los-esquemas-se-validan-con-jsonschema-rs) |
| Interfaz | KronDesignSystem, copiado sin CDN | [ADR-13](decisiones.md#adr-13-la-interfaz-usa-krondesignsystem-sin-cdn) |
