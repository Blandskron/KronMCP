# Decisiones

Cada una dice por qué, qué se descartó, qué cuesta y cuándo revisarla. Para apartarte de una, cámbiala aquí en el mismo cambio.

## Pendientes del propietario

Nadie más puede tomarlas.

| # | Decisión | Propuesta | Bloquea |
|---|---|---|---|
| P-01 | Licencia | Apache-2.0 con la marca fuera, como KronLLM. Ya está en el repositorio; falta confirmarla | Publicar |
| P-04 | Añadir la marca KronMCP a KronDesignSystem, que es otro repositorio | Un cambio allí. Mientras, el nombre en texto | Logotipo en T1-10 |
| P-05 | Crear `blandskron/kronmcp` en Docker Hub y autorizar la primera publicación | Con la 0.1.0, firmada desde CI | T1-15 |
| P-06 | Proponer a Agnara lo que [le falta](#lo-que-falta-en-agnara) | Abrir incidencias por los puntos 1, 3, 4 y 7 | Nada |
| P-07 | Activar GitHub Pages | Con la 0.1.0, cuando haya algo que usar | Nada |

## Tomadas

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

### ADR-11. Una llamada se envía una vez

No hay reintentos automáticos. El error dice si no llegó a enviarse o si **pudo ejecutarse**.

- **Porque** repetir un pago o un borrado es peor que un fallo.
- **Coste:** un corte breve llega al cliente.
- **Revisar si** alguien declara una herramienta como repetible: T2-09, solo con esa declaración.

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

KronMCP podrá importar del registro oficial. Lo importado entra apagado y sigue la misma revisión que lo demás. Su catálogo privado es propio.

- **Revisar si** el registro oficial sale de su versión preliminar.

### ADR-16. A2A complementa, no sustituye

Las herramientas van por MCP. A2A se evaluará para agentes que conversan y tardan, cuando haya uno con el que probar (T4-09). KronMCP no define agentes: los publica.

- **Porque** `agnara-a2a` se declara experimental.
- **Revisar si** se estabiliza.

### ADR-17. Un conector es un paquete aparte

Se instala por separado, declara sus destinos, permisos y secretos, y no toca el núcleo. Los de terceros irán en el runner. Antes de escribir uno se mira si ya hay un servidor MCP oficial: entonces basta con registrarlo.

- **Revisar si** el contrato, en T3-06, obliga a cambiar el núcleo.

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
- **Porque** al medirlo pesaba: con 100 herramientas concedidas, 250 ms por petición, y ahora 13. Con 16 clientes a la vez, de 5 a 21 peticiones por segundo. Medido el 27 de diciembre de 2026, con SQLite, en un portátil de 8 núcleos ocupado por otros programas: vale la comparación, no la cifra. La carga publicable es T1-13.
- **Coste:** tres consultas a la base por petición, y sin base no entra nadie. Quien altere una revisión directamente en la base no lo verá hasta reiniciar.
- **Revisar si** se miden más de 300 herramientas por clave.

### ADR-23. El uso se limita por clave, en memoria

Cada clave puede hacer 600 peticiones por minuto y tener 20 a la vez. Se cambia con [dos variables](manual.md#configuración); no se puede quitar.

- **Porque** MCP lo exige: un servidor debe limitar las llamadas a herramientas ([especificación 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)). Un agente que entra en bucle es lo más probable.
- **Cuenta todo**, también listar: cuesta lo mismo que llamar. Solo cuentan claves válidas, así que un extraño no gasta lo de nadie (ADR-21).
- **Se contesta 429** con `Retry-After` y, en el cuerpo, un error de JSON-RPC con el motivo: MCP no dice cómo, y así el cliente oficial de Python lo enseña. No se ha ejecutado nada.
- **Las rechazadas por frecuencia no cuentan.** Insistir no alarga la espera.
- **Descartado:** contar en la base. Sería una escritura por petición, y en SQLite van de una en una.
- **Coste:** cada proceso cuenta lo suyo y reiniciar lo pone a cero. Con varias réplicas, el límite se multiplica hasta T6-01.
- **Revisar si** hacen falta límites distintos por cliente o por herramienta.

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
