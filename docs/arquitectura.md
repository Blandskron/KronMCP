# Arquitectura

Para quien cambia KronMCP: qué hay y cómo encaja. Lo que aún no existe lleva su tarea del [roadmap](../ROADMAP.md). Los motivos están en [decisiones](decisiones.md); cómo usarlo, en el [manual](manual.md).

## Estado

**Hoy se integra un servidor MCP por HTTP, o una API con OpenAPI, de principio a fin.** Un `kronmcp.toml` dice qué servidor, qué herramientas y qué cliente; `kronmcp apply` lo deja en la base, y el gateway lo sirve. No hay consola para verlo. Lo que falta está en el [roadmap](../ROADMAP.md).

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
| `core` | Configuración, clave maestra, cifrado, errores, secretos y la única salida de red. Puro | — |
| `tools` | Definición, esquema, clasificación, huella y nombre público. Puro, sin red | `core` |
| `engine` | Ejecutar lo publicado, sobre Agnara. Puro | `core`, `tools` |
| `upstream` | Cliente de servidores MCP ajenos. Puro | `core`, `tools` |
| `gateway` | Servidor MCP que ven los clientes. Puro | `core`, `tools`, `engine` |
| `connectors` | API y servicios como herramientas: OpenAPI hoy; el resto, en E4. Puro | `core`, `tools` |
| `runner` | Hablar con el proceso aislado que ejecuta STDIO y código (E4). Puro | `core`, `tools` |
| `audit` | Eventos de administración: quién, qué y cuándo | `core` |
| `vault` | Columnas cifradas: guardar un secreto, leerlo y renovarlo | `core` |
| `tenancy` | Organización y proyecto: de quién es cada dato | `core`, `audit` |
| `access` | Cuentas, sesión, bloqueo de intentos y claves de API | `core`, `audit`, `tenancy` |
| `registry` | Servidores, credenciales, herramientas, revisiones, publicaciones y permisos | `core`, `tools`, `audit`, `vault`, `tenancy`, `access` |
| `manifest` | `kronmcp.toml`: leerlo, comprobarlo y llevar la instancia a lo que dice | `core`, `tools`, `audit`, `tenancy`, `access`, `registry` |
| `installation` | Migrar, crear y rotar la clave maestra, comprobar que se puede arrancar y crear el primer administrador. Copia y restauración (E1) | `core`, `tools`, `audit`, `vault`, `tenancy`, `access`, `registry` |
| `console` | Páginas de alta y de entrada. Las demás pantallas (E2) | `core`, `tools`, `audit`, `tenancy`, `access`, `registry`, `installation` |
| `api` | API de administración (E2) | `core`, `tools`, `audit`, `tenancy`, `access`, `registry`, `installation` |

`config` compone la aplicación y ningún módulo lo importa. **Existen** `core`, `tools`, `engine`, `upstream`, `connectors`, `gateway`, `audit`, `vault`, `tenancy`, `access`, `registry`, `manifest`, `installation`, `console` y `config`; los demás tienen ya su regla, no su código.

Los módulos **puros** no llegan a Django ni a la base de datos. Solo `engine` importa Agnara; solo `upstream` y `gateway`, el SDK de MCP. Cambiar cualquiera de los dos toca un módulo.

### Contratos internos

| Contrato | Dónde | Quién lo cumple |
|---|---|---|
| `Invoke`: publicación y argumentos → resultado | [engine](../engine/engine.py) | `upstream` y `connectors`; `runner` en E4 |
| `Authenticate`: clave → identidad con sus herramientas | [gateway](../gateway/app.py) | `access`; KronIAM en E3 |
| `Guard`: destino → IP permitida | [core.net](../core/net.py) | Toda salida, sin excepción |
| `Publication`: lo que una persona aceptó | [tools](../tools/model.py) | `registry` guarda ya lo aceptado; [publicarlo y concederlo](../registry/publishing.py), también |
| `Discover`: servidor → lo que ofrece | [registry](../registry/services.py) | [config](../config/discovery.py), con `upstream` o `connectors` |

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

## Comportamiento

Cómo se instala y se configura está en el [manual](manual.md#configuración).

### Claves de API

Con ellas entran los clientes MCP, en la cabecera `Authorization: Bearer kronmcp_…`. Se crean y se revocan con `kronmcp client-key` y el archivo, o [desde código](../access/api_keys.py); la pantalla llega con T1-10. Una clave válida entra, pero solo ve lo que se le haya concedido.

- **Se enseña una vez.** Se guardan su resumen y sus cuatro primeros caracteres aleatorios, para reconocerla.
- **Caduca siempre**, entre 1 y 365 días después.
- **Revocar es inmediato y definitivo.** Cada petición consulta la base, sin caché. Una llamada que ya estaba en marcha termina.
- **Es de un proyecto**, no de quien la creó. La gestiona quien administra la instancia o, hasta que haya roles (T2-02), cualquier persona de su organización.
- **Tiene un límite** de peticiones por minuto y a la vez ([ADR-24](decisiones.md#adr-24-el-uso-se-limita-por-clave-en-memoria)). Al pasarse, 429 y no se ejecuta nada.
- **401 y 503 no son lo mismo.** Una clave desconocida, caducada o revocada recibe el mismo 401. Si la base no responde, nadie entra y se contesta 503: la clave puede ser buena.

### Servidores y herramientas

Un servidor ajeno es de una organización. Se gestiona con el archivo o [desde código](../registry/services.py); la pantalla llega con T1-10.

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

Hacen falta las dos cosas. Lo hace [el archivo](decisiones.md#adr-22-la-integración-se-describe-en-un-archivo), con los mismos [servicios](../registry/publishing.py) que usará la consola.

1. **Publicar** da a una herramienta aceptada su nombre público, único en la organización. Un alias sustituye al nombre de la herramienta, nunca al del servidor.
2. **Conceder** la une a una clave. Sin eso, para esa clave no existe.

- **Se lee en cada petición**, junto con la clave: retirar algo se nota en la siguiente. Si la base no responde, nadie entra.
- **Se sirve lo último que se aceptó.** Un cambio del servidor no llega a los clientes hasta aceptarlo. Si deja de ofrecer la herramienta, se deja de servir.
- **Despublicar retira los permisos.** Publicarla otra vez no los devuelve.

### Auditoría de administración

Cada cambio deja un evento con la acción, quién, cuándo, sobre qué y, si es de una, en qué organización. Se escribe **en la transacción del cambio**: si uno falla, el otro tampoco queda.

- **Sin secretos.** El [catálogo](../audit/catalog.py) dice qué detalles admite cada acción. Lo que no esté ahí, un `Secret` o un texto libre se rechaza en vez de taparse. Qué entra en el catálogo lo decide quien lo revisa.
- **Solo se añade.** KronMCP no puede cambiar ni borrar un evento.
- **Un olvido falla en la CI.** [Una prueba](../tests/test_audit.py) recorre el código y no deja pasar una función que escriba en la base o en la clave maestra y no llame al registro. No ve si lo llama en todos los casos: eso lo prueba cada servicio.

Lo que hace una orden consta como `server`: alguien con acceso al servidor, o su arranque. La pantalla para leerlo llega con T1-10.

`/livez` dice que el proceso responde; `/readyz`, que además responde la base de datos. La imagen [pregunta por la segunda](../config/probe.py) para decir si está sana.

## Datos

Django con SQLite para probar y PostgreSQL en producción. Hoy guarda la instancia, las cuentas, las sesiones, las claves de API, los servidores con sus herramientas, la auditoría, las organizaciones y sus proyectos. Las definiciones aceptadas no se modifican: una revisión nueva es otra fila. Un secreto solo se guarda en una columna `SealedField`, que rechaza texto en claro. Redis o Valkey solo hará falta con varias réplicas, en E6.

### De quién es cada dato

Una organización es un cliente y tiene proyectos. No hay ninguna por defecto: la registra quien instala. Cada `kronmcp.toml` crea la suya; la pantalla llega con T1-10.

- **Toda tabla con datos de un cliente** hereda de [`OrganizationOwned`](../tenancy/models.py), con organización obligatoria.
- **Consultarla sin decir cuál es un error**, también en producción: `Project.objects.all()` falla y `in_organization(...)` no. Lo que se salta la regla está en una lista con su motivo.
- **Lo de otra organización y lo que no existe dan la misma respuesta**, un 404.
- **Ninguna ruta nueva pasa la CI** hasta que se declare si enseña datos de una organización. Si los enseña, entra con su prueba de cruce.

[Las pruebas](../tests/test_tenancy.py) lo comprueban en los dos motores.
