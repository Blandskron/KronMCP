# Arquitectura

Qué hay, qué habrá y cómo encaja. Lo que aún no existe lleva su etapa del [roadmap](../ROADMAP.md). Los motivos están en [decisiones](decisiones.md).

## Estado

**Hoy hay un núcleo probado y una instancia en la que se entra, no un producto.** El núcleo descubre un servidor MCP, publica sus herramientas a través de Agnara y las sirve a un cliente estándar, pero solo desde código. `kronmcp serve` prepara la base de datos y escucha: se crea el primer administrador, se registran servidores y se aceptan sus herramientas, y un cliente MCP entra con su clave, pero aún no ve ninguna. Lo que falta es la etapa [E1](../ROADMAP.md#e1-mvp).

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
- **Una imagen, varios papeles:** `all` para empezar; `console` y `gateway` para separarlos sin cambiar nada más. `runner` llegará en E3 y `worker` en E4.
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
| `core` | Configuración, clave maestra, cifrado, errores, secretos y la única salida de red. Puro | — |
| `tools` | Definición, esquema, clasificación, huella y nombre público. Puro, sin red | `core` |
| `engine` | Ejecutar lo publicado, sobre Agnara. Puro | `core`, `tools` |
| `upstream` | Cliente de servidores MCP ajenos. Puro | `core`, `tools` |
| `gateway` | Servidor MCP que ven los clientes. Puro | `core`, `tools`, `engine` |
| `connectors` | API, GraphQL y servicios como herramientas (E3). Puro | `core`, `tools` |
| `runner` | Hablar con el proceso aislado que ejecuta STDIO y código (E3). Puro | `core`, `tools` |
| `audit` | Eventos de administración: quién, qué y cuándo | `core` |
| `vault` | Columnas cifradas: guardar un secreto, leerlo y renovarlo | `core` |
| `tenancy` | Organización y proyecto: de quién es cada dato | `core`, `audit` |
| `access` | Cuentas, sesión, bloqueo de intentos y claves de API. La decisión de permiso (E1) | `core`, `audit`, `tenancy` |
| `registry` | Servidores, credenciales, herramientas y revisiones. Publicaciones (E1) | `core`, `tools`, `audit`, `vault`, `tenancy`, `access` |
| `installation` | Migrar, crear y rotar la clave maestra, comprobar que se puede arrancar y crear el primer administrador. Copia y restauración (E1) | `core`, `tools`, `audit`, `vault`, `tenancy`, `access`, `registry` |
| `console` | Páginas de alta y de entrada. Las demás pantallas (E1) | `core`, `tools`, `audit`, `tenancy`, `access`, `registry`, `installation` |
| `api` | API de administración (E2) | `core`, `tools`, `audit`, `tenancy`, `access`, `registry`, `installation` |

`config` compone la aplicación y ningún módulo lo importa. **Existen** `core`, `tools`, `engine`, `upstream`, `gateway`, `audit`, `vault`, `tenancy`, `access`, `registry`, `installation`, `console` y `config`; los demás tienen ya su regla, no su código.

Los módulos **puros** no llegan a Django ni a la base de datos. Solo `engine` importa Agnara; solo `upstream` y `gateway`, el SDK de MCP. Cambiar cualquiera de los dos toca un módulo.

### Contratos internos

| Contrato | Dónde | Quién lo cumple |
|---|---|---|
| `Invoke`: publicación y argumentos → resultado | [engine](../engine/engine.py) | `upstream` hoy; `connectors` y `runner` en E3; agentes en E4 |
| `Authenticate`: clave → identidad con sus herramientas | [gateway](../gateway/app.py) | `access` en E1; KronIAM en E2 |
| `Guard`: destino → IP permitida | [core.net](../core/net.py) | Toda salida, sin excepción |
| `Publication`: lo que una persona aceptó | [tools](../tools/model.py) | `registry` guarda ya lo aceptado; publicarlo, en T1-08 |
| `Discover`: servidor → lo que ofrece | [registry](../registry/services.py) | [config](../config/discovery.py), con `upstream` |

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

## Configuración

Todo por variables de entorno. Un valor inválido o un nombre desconocido impide arrancar, y el error dice cuál es la variable sin repetir su valor.

| Variable | Qué es | Sin ella |
|---|---|---|
| `KRONMCP_DATA_DIR` | Carpeta de datos, ruta absoluta que exista | No arranca |
| `KRONMCP_DATABASE_URL` | `postgresql://usuario:clave@servidor:puerto/base` | SQLite en la carpeta de datos |
| `KRONMCP_MASTER_KEY_FILE` | Clave maestra montada como secreto. KronMCP la lee; no la crea | `master.key` en la carpeta de datos |
| `KRONMCP_PUBLIC_URL` | Dirección con la que se abre, como `https://mcp.example.com` | Solo contesta en el propio equipo |
| `KRONMCP_ROLE` | `all`, `console` o `gateway` | `all` |
| `KRONMCP_HOST` | IP en la que escucha | `127.0.0.1` |
| `KRONMCP_PORT` | Puerto | `8090` |
| `KRONMCP_PRIVATE_SERVERS` | Destinos de la red propia que se autorizan, como `mcp.lan:8000,10.0.0.5:80`. Sin comodines | Ninguno |

### Arranque

1. `kronmcp serve` con el papel `all` ejecuta antes `kronmcp migrate`: actualiza la base y, **solo la primera vez**, crea la clave maestra. Es para un único proceso.
2. Con los demás papeles no migra. Si la base no está al día, no arranca y lo dice: `kronmcp migrate` se ejecuta una vez por despliegue. Todos comparten la base y la clave maestra.
3. La base recuerda con qué clave maestra nació. Si falta o es otra, no arranca ([ADR-18](decisiones.md#adr-18-la-clave-maestra-es-un-archivo-fuera-de-la-base)).

### Primer administrador y cuentas

No hay cuenta ni contraseña por defecto. Mientras falte quien administre, cada arranque de la consola escribe en el registro una dirección y un **código de un solo uso**, que caduca en 30 minutos y anula el anterior.

| Quieres | Haz |
|---|---|
| Crear el primero desde el navegador | Abre `/setup/` y usa el código del registro |
| Otro código, sin reiniciar | `kronmcp admin code` |
| Crearlo sin navegador | `kronmcp admin create --email ana@example.com` |
| Recuperar el acceso | `kronmcp admin recover`: cambia la contraseña y cierra las sesiones |

La contraseña se pide sin mostrarla o se lee con `--password-file`; nunca va en la orden. Tiene 15 caracteres o más y no puede ser una habitual ni parecerse al correo.

- **Bloqueo progresivo.** Tras 5 fallos seguidos en una cuenta, o 50 desde una dirección, hay que esperar un minuto; cada fallo más dobla la espera, hasta 15 minutos. Un día sin intentos lo olvida.
- **La sesión** dura 12 horas desde que se entra, se use o no.
- **Cada persona pertenece a una organización**, salvo quien administra la instancia, que puede no tener ninguna. Dar de alta a otras personas se hace hoy desde código; la pantalla llega con T1-10.

### Claves de API

Con ellas entran los clientes MCP, en la cabecera `Authorization: Bearer kronmcp_…`. Hoy se crean y se revocan [desde código](../access/api_keys.py); la pantalla llega con T1-10. Una clave válida entra, pero no ve nada hasta que se pueda conceder (T1-08).

- **Se enseña una vez.** Se guardan su resumen y sus cuatro primeros caracteres aleatorios, para reconocerla.
- **Caduca siempre**, entre 1 y 365 días después.
- **Revocar es inmediato y definitivo.** Cada petición consulta la base, sin caché. Una llamada que ya estaba en marcha termina.
- **Es de un proyecto**, no de quien la creó. La gestiona quien administra la instancia o, hasta que haya roles (T2-02), cualquier persona de su organización.
- **401 y 503 no son lo mismo.** Una clave desconocida, caducada o revocada recibe el mismo 401. Si la base no responde, nadie entra y se contesta 503: la clave puede ser buena.

### Servidores y herramientas

Un servidor ajeno es de una organización. Hoy se gestiona [desde código](../registry/services.py); la pantalla llega con T1-10.

1. **Registrar.** Se guardan su identificador, su dirección y su credencial. No se conecta todavía.
2. **Comprobar.** Se le pregunta qué ofrece. Lo que no se puede publicar se devuelve con el motivo y no se guarda. Si no contesta en 60 segundos, no cambia nada.
3. **Revisar y aceptar.** Una persona lee cada definición y la clasifica. Acepta la huella de lo que leyó: si mientras tanto cambió, se le pide que la revise otra vez.
4. **Vigilar.** Al comprobar de nuevo, cada herramienta queda como nueva, aceptada, cambiada o desaparecida. Lo aceptado no se toca, y se enseña cada diferencia, también dentro de los esquemas.

- **Se comprueba cuando alguien lo pide.** Nada lo hace solo todavía.
- **La credencial va cifrada junto con la dirección.** Cambiar la dirección en la base no la envía a otro sitio. Por eso un servidor no cambia de dirección: se registra otro.
- **La dirección no admite `?` ni `#`**, donde suelen ir claves. Un servidor que solo acepte la clave ahí no se puede registrar.
- **Aceptar no publica.** Eso es T1-08.
- **Borrar un servidor** se lleva su credencial, sus herramientas y sus revisiones. En la auditoría queda qué se hizo, no el texto aceptado.

### Rotar la clave maestra

Sin parar nada: cada proceso lee el archivo cuando lo necesita.

1. `kronmcp key rotate` pone una clave nueva delante y pasa a ella todo lo cifrado. La anterior sigue en el archivo.
2. **Copia el archivo nuevo** antes de seguir. Una copia de la base solo se abre con la clave que tenía entonces.
3. `kronmcp key retire` comprueba que la anterior ya no cifra nada y la quita. Reinicia antes la consola, o las sesiones abiertas dejarán de valer.

Si una orden se corta, repítela: `retire` y `kronmcp key renew` terminan lo que quedó a medias. Si algún dato no se puede abrir, se dice cuál y la clave anterior no se quita.

Con la clave **montada desde fuera**, KronMCP no la escribe: `kronmcp key new` da una línea nueva, se pone la primera en el archivo y `kronmcp key retire` renueva y avisa de cuándo quitar las demás.

### Auditoría de administración

Cada cambio deja un evento con la acción, quién, cuándo, sobre qué y, si es de una, en qué organización. Se escribe **en la transacción del cambio**: si uno falla, el otro tampoco queda.

- **Sin secretos.** El [catálogo](../audit/catalog.py) dice qué detalles admite cada acción. Lo que no esté ahí, un `Secret` o un texto libre se rechaza en vez de taparse. Qué entra en el catálogo lo decide quien lo revisa.
- **Solo se añade.** KronMCP no puede cambiar ni borrar un evento.
- **Un olvido falla en la CI.** [Una prueba](../tests/test_audit.py) recorre el código y no deja pasar una función que escriba en la base o en la clave maestra y no llame al registro. No ve si lo llama en todos los casos: eso lo prueba cada servicio.

Hoy se registran preparar y actualizar la instancia; rotar, renovar y retirar la clave; crear una organización o un proyecto; crear, activar, desactivar y recuperar una cuenta; crear y revocar una clave de API; registrar, comprobar y borrar un servidor, y cambiar su credencial; aceptar una herramienta; dar un código, y entrar en la consola. Lo que hace una orden consta como `server`: alguien con acceso al servidor, o su arranque. La pantalla para leerlo llega con T1-10.

`/livez` dice que el proceso responde; `/readyz`, que además responde la base de datos.

## Datos

Django con SQLite para probar y PostgreSQL en producción. Hoy guarda la instancia, las cuentas, las sesiones, las claves de API, los servidores con sus herramientas, la auditoría, las organizaciones y sus proyectos; lo que sigue llega en E1. Las definiciones aceptadas no se modifican: una revisión nueva es otra fila. Un secreto solo se guarda en una columna `SealedField`, que rechaza texto en claro. Redis o Valkey solo hará falta con varias réplicas, en E6.

### De quién es cada dato

Una organización es un cliente y tiene proyectos. No hay ninguna por defecto: la registra quien instala. Hoy se crean desde código; la pantalla llega con T1-10.

- **Toda tabla con datos de un cliente** hereda de [`OrganizationOwned`](../tenancy/models.py), con organización obligatoria.
- **Consultarla sin decir cuál es un error**, también en producción: `Project.objects.all()` falla y `in_organization(...)` no. Lo que se salta la regla está en una lista con su motivo.
- **Lo de otra organización y lo que no existe dan la misma respuesta**, un 404.
- **Ninguna ruta nueva pasa la CI** hasta que se declare si enseña datos de una organización. Si los enseña, entra con su prueba de cruce.

[Las pruebas](../tests/test_tenancy.py) lo comprueban en los dos motores.

## Tecnología

| Pieza | Elección | Decisión |
|---|---|---|
| Ejecución | Agnara 1.0.x | [ADR-01](decisiones.md#adr-01-agnara-es-el-motor-de-ejecución) |
| Protocolo | SDK oficial `mcp` 2.4.x | [ADR-03](decisiones.md#adr-03-el-protocolo-lo-habla-el-sdk-oficial-de-mcp) |
| Plano de ejecución | Starlette y ASGI | [ADR-04](decisiones.md#adr-04-django-administra-y-una-aplicación-asgi-ejecuta) |
| Plano de control | Django 5.2 LTS y DRF | [ADR-04](decisiones.md#adr-04-django-administra-y-una-aplicación-asgi-ejecuta) |
| Esquemas | `jsonschema-rs` | [ADR-07](decisiones.md#adr-07-los-esquemas-se-validan-con-jsonschema-rs) |
| Interfaz | KronDesignSystem, copiado sin CDN | [ADR-13](decisiones.md#adr-13-la-interfaz-usa-krondesignsystem-sin-cdn) |
