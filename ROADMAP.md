# Roadmap de KronMCP

**La meta:** alguien necesita un MCP para su proyecto. Descarga la imagen, le dice a su agente «intégralo» y el agente lo deja funcionando con solo el [manual](docs/manual.md). La persona revisa un archivo y decide qué se puede usar.

**Hoy se puede** si el proyecto tiene un servidor MCP por HTTP o una API con OpenAPI, y construyendo la imagen. Falta escribir el archivo por ti, ayudar a diagnosticar, probarlo con agentes y publicarla: la [E1](#e1-un-archivo-un-mcp).

| Etapa | Versión | Al terminar se puede… | Puntos |
|---|---|---|---|
| [E1](#e1-un-archivo-un-mcp) | 0.1 | Integrar un proyecto con un archivo y un agente, sin abrir un panel | 48 |
| [E2](#e2-personas-y-equipos) | 0.2 | Administrarlo desde una consola, con roles y métricas | 61 |
| [E3](#e3-identidad-y-ecosistema) | 0.3 | Que cada persona use sus propios permisos en KronDocs, KronLearn y otros | 59 |
| [E4](#e4-más-orígenes) | 0.4 | Convertir en MCP lo que no es ni una API ni un servidor remoto | 70 |
| [E5](#e5-gobernanza) | 0.5 | Aprobar, limitar y demostrar cada acción sensible | 55 |
| [E6](#e6-madurez) | 1.0 | Operarlo con réplicas y depender de un contrato estable | 45 |

- **Una tarea por vez**, con sus dependencias hechas. Está hecha cuando cumple su criterio y los [quality gates](#quality-gates).
- **P0:** sin ella la versión no sale. **P1:** debe entrar.
- **Puntos:** tamaño relativo, no días. No hay fechas porque no hay velocidad medida.
- El identificador de una tarea no cambia aunque cambie de etapa.

## Los tres casos que hay que resolver

Salen de mirar el código de tres proyectos reales el 26 de diciembre de 2026. Si KronMCP sirve para los tres, sirve para casi cualquiera.

| Proyecto | Qué tiene | Qué falta aquí |
|---|---|---|
| **KronFlow** | Un servidor MCP en `/api/v1/mcp`, con una clave propia (`X-KronFlow-Key`) | Probarlo con un KronFlow en marcha (T2-15). Es el piloto de la 0.1 |
| **KronLearn** | Ningún MCP. Diez servicios con OpenAPI, que varios desactivan en producción, y una sesión por persona | Credenciales por persona (T2-07). Lo que se llama con su clave interna ya funciona |
| **KronDocs** | Un servidor MCP de solo lectura que exige el token de cada persona, emitido por KronIAM | Credenciales por persona (T2-06 y T2-07) |

El cliente de KronMCP ya descubre y llama a los servidores de KronFlow y KronDocs. Se probó con su código de protocolo real y la entrada simulada; en KronFlow, también con sus herramientas sobre PostgreSQL: **todavía no es una integración.** De KronLearn se leyó el OpenAPI de diez servicios, y se llamó al de evaluación en marcha, con una base vacía.

## Hecho

El núcleo, probado de extremo a extremo: salida de red protegida, modelo de herramienta, motor sobre Agnara, cliente y gateway MCP, `kronmcp inspect`, imagen de prueba y CI. Y sobre él:

| ID | Tarea | Prueba |
|---|---|---|
| T1-01 | Django, configuración por entorno y papeles | [configuración](tests/test_settings.py), [arranque](tests/test_installation.py) |
| T1-02 | Cifrado de credenciales y rotación de la clave | [cifrado](tests/test_core.py), [columnas](tests/test_vault.py) |
| T1-03 | Auditoría de administración | [auditoría](tests/test_audit.py) |
| T1-04 | Organizaciones y proyectos | [organizaciones](tests/test_tenancy.py) |
| T1-05 | Primer administrador y cuentas locales | [cuentas](tests/test_access.py), [primer administrador](tests/test_setup.py) |
| T1-06 | Claves de API | [claves](tests/test_api_keys.py) |
| T1-07 | Registrar y revisar servidores, desde código | [servidores](tests/test_registry.py) |
| T1-08 | Publicar y conceder, desde código, y servirlo en el gateway | [publicaciones](tests/test_publishing.py) |
| T1-16 | Archivo `kronmcp.toml`, con `plan`, `apply`, `client-key` y su [esquema](manifest/schema.json) | [archivo](tests/test_manifest.py) |
| T1-21 | Identificador propio por petición: ningún servidor confunde una llamada con otra | [extremo a extremo](tests/test_end_to_end.py) |
| T3-02 | API con OpenAPI 3.0 o 3.1 como herramientas, desde una dirección o un archivo | [API](tests/test_openapi.py) |

## E1. Un archivo, un MCP

Lo mínimo para cumplir la meta. La consola espera a la E2: un agente no la necesita, y una persona puede leer un archivo. Por qué un archivo y qué límites tiene: [ADR-22](docs/decisiones.md#adr-22-la-integración-se-describe-en-un-archivo).

| ID | Tarea | Prioridad | Depende de | Está hecho cuando | Puntos |
|---|---|---|---|---|---|
| T1-09 | Límites y rendimiento del gateway | P0 | T1-08 | Límites de concurrencia y frecuencia por clave. Hoy cada petición lee sus permisos y compila sus herramientas, unos 60 ms si tiene 100: se mide con carga y, si pesa, se guarda sin que una revocación tarde más en notarse | 8 |
| T1-17 | `kronmcp init` | P0 | T3-02 | Con la dirección de un MCP o un OpenAPI escribe un `kronmcp.toml` con todo sin conceder y dice qué debe decidir una persona. No ejecuta ninguna herramienta | 5 |
| T1-18 | `kronmcp doctor` | P0 | T1-16 | Recorre la integración como un cliente real y, por cada fallo, da un código estable, la causa y la orden siguiente. También en JSON, para agentes | 5 |
| T1-12 | Imagen completa y Compose | P0 | T1-09, T1-16 | Un servicio que se pega en el `compose.yaml` de cualquier proyecto, sin root, en solo lectura y con sonda. Con la imagen descargada, del archivo a listar herramientas en menos de un minuto, medido en CI | 3 |
| T1-20 | `kronmcp connect` | P0 | T1-09 | Da la configuración exacta para cada cliente admitido, sin escribir la clave en el repositorio; cada una, probada con ese cliente de verdad | 3 |
| T1-22 | Plantillas para proyectos sin API | P1 | T1-12 | Un servidor mínimo con el SDK oficial, en Python y en TypeScript, que arranca junto a KronMCP y pasa `doctor` | 3 |
| T1-19 | Manual probado con agentes | P0 | T1-17, T1-18, T1-20 | `kronmcp guide` enseña el manual desde la imagen. Agentes de dos proveedores, con solo el manual, integran un proyecto con MCP, otro con OpenAPI y otro sin nada; se publica cuántos lo logran, cuánto tardan y dónde fallan | 5 |
| T2-15 | Piloto con KronFlow | P0 | T1-12, T1-21 | Contra un KronFlow en marcha: un cliente consulta un contacto, y lo que escribe no se ejecuta sin permiso. Lo que obligue a cambiar KronFlow se propone allí | 3 |
| T1-13 | Compatibilidad y carga | P0 | T1-09 | Paginación y cancelación por HTTP; SDK de TypeScript y dos clientes de escritorio reales; carga publicada con su equipo y sus límites | 5 |
| T1-14 | Copia y recuperación | P0 | T1-12 | Una copia se restaura en otra máquina siguiendo el manual | 3 |
| T1-15 | Publicar la 0.1.0 | P0 | T1-13, T1-14, T1-19, T2-15 | `amd64` y `arm64` firmadas, con SBOM y procedencia, desde CI y **con autorización** ([P-05](docs/decisiones.md#pendientes-del-propietario)) | 5 |

## E2. Personas y equipos

| ID | Tarea | Prioridad | Depende de | Está hecho cuando | Puntos |
|---|---|---|---|---|---|
| T1-10 | Consola | P0 | T1-08 | Todo lo que hace el archivo, en pantalla: servidores, revisión con sus diferencias, permisos, claves, personas y auditoría. Con KronDesignSystem, claro y oscuro, teclado y móvil. Una prueba recorre cada ruta con un usuario de otra organización y obtiene 404 | 13 |
| T1-11 | Probar una herramienta | P0 | T1-10 | Ejecución **real**, avisada como tal, con las mismas reglas que un cliente | 3 |
| T2-01 | Varios gateways por organización, proyecto o aplicación | P0 | T1-09 | Cada uno con su dirección, sus herramientas y sus alias; ninguno ve lo de otro | 8 |
| T2-02 | Roles y permisos finos | P0 | T1-08 | Una sola decisión, por servidor y herramienta; deniega por defecto | 8 |
| T2-08 | Playground | P1 | T1-11 | Formularios desde el esquema, simulación frente a ejecución real, tiempos e historial sin secretos | 5 |
| T2-09 | Resiliencia | P0 | T1-09 | Salud, corte por servidor y reintento **solo** de lo declarado repetible. Un servidor lento no retrasa a los demás | 5 |
| T2-10 | Observabilidad | P0 | T1-09 | Una llamada se sigue de punta a punta con OpenTelemetry; métricas de Prometheus; una prueba busca secretos en trazas y registros | 8 |
| T2-11 | API de administración v1 | P0 | T2-02 | Mismos servicios que la consola y el archivo; OpenAPI; un cambio incompatible hace fallar la CI | 8 |
| T2-13 | Red por organización | P1 | T2-02 | Destinos y orígenes admitidos por organización, dentro de lo que permita la instalación | 3 |

## E3. Identidad y ecosistema

| ID | Tarea | Prioridad | Depende de | Está hecho cuando | Puntos |
|---|---|---|---|---|---|
| T2-06 | OAuth para clientes y KronIAM opcional | P0 | T2-02 | Metadatos RFC 9728; emisor y audiencia obligatorios; probado con un KronIAM real y con otro proveedor OIDC. Sin KronIAM todo sigue igual | 8 |
| T2-07 | Credenciales por persona hacia los servidores | P0 | T2-06 | OAuth por servidor, proyecto o persona; se renuevan y se revocan; la dirección de tokens pasa por la salida protegida. La clave del cliente sigue sin reenviarse | 8 |
| T2-16 | Piloto con KronLearn | P0 | T2-07, T3-02 | Un estudiante consulta sus cursos y su progreso desde un cliente MCP, y no ve los de otro | 5 |
| T2-17 | Piloto con KronDocs | P0 | T2-07 | Dos personas hacen la misma búsqueda y cada una recibe solo sus documentos | 5 |
| T4-07 | KronRAG opcional | P1 | T2-07 | Sus búsquedas como herramientas, con los permisos de la persona | 5 |
| T3-08 | Servicios con servidor MCP propio | P1 | T2-07 | Plantillas probadas para los que lo tengan (GitHub, GitLab, Slack, Notion, Atlassian…): dirección, permisos mínimos y clasificación sugerida | 5 |
| T2-03 | Recursos, plantillas y prompts | P0 | T2-02 | Mismo camino que las herramientas: revisión, permiso, límite y registro | 8 |
| T2-04 | Progreso y avisos de cambios | P1 | T2-03 | Llegan al cliente que los pidió y a ningún otro; nada se guarda en memoria sin tope | 5 |
| T2-05 | Pedir datos a la persona | P1 | T2-03 | El cliente ve qué servidor pregunta; el estado viaja firmado y caduca | 5 |
| T2-12 | Registro privado | P1 | T1-07 | Versiones, procedencia, historial y retirada con aviso; importa del registro oficial, siempre apagado | 5 |

## E4. Más orígenes

| ID | Tarea | Prioridad | Depende de | Está hecho cuando | Puntos |
|---|---|---|---|---|---|
| T3-01 | Runner aislado y STDIO | P0 | T2-09 | Otro contenedor, sin red por defecto, sin root, con topes de CPU, memoria y tiempo. Pruebas de escape: ni archivos, ni secretos, ni red de KronMCP | 13 |
| T3-05 | Funciones de Python | P1 | T3-01 | Solo en el runner, con dependencias fijadas y revisadas | 5 |
| T3-03 | API sin OpenAPI y GraphQL | P1 | T3-02 | REST escrito a mano y consultas GraphQL fijadas al publicar, no por el cliente | 8 |
| T3-04 | Constructor en la consola | P1 | T1-10, T3-02 | Crear, versionar, clonar, exportar e importar; hacerlo público es un paso aparte | 8 |
| T3-06 | Contrato de conectores | P0 | T3-02 | Paquete aparte que declara destinos, permisos y secretos; suite de conformidad y ejemplo de un tercero | 8 |
| T3-07 | Bases de datos con control | P1 | T3-06 | PostgreSQL y MySQL: consultas aprobadas con parámetros, usuario de solo lectura, tope de filas | 5 |
| T3-10 | Webhooks | P1 | T2-11 | Salientes firmados y con reintento; entrantes con firma, fecha y sin repetición | 5 |
| T4-01 | Trabajos y workers | P0 | T2-09 | Cola en la base de datos, cancelación, bandeja de fallidos; un worker muerto no pierde ni repite un trabajo con efectos | 8 |
| T4-02 | Idempotencia | P0 | T4-01 | Repetir con la misma clave devuelve el primer resultado, también tras un reinicio | 5 |
| T4-03 | Tareas largas en MCP | P1 | T4-01 | La extensión oficial de tareas, sin perder permisos entre consultas | 5 |

## E5. Gobernanza

| ID | Tarea | Prioridad | Depende de | Está hecho cuando | Puntos |
|---|---|---|---|---|---|
| T5-01 | Motor de políticas | P0 | T2-02 | Reglas por identidad, efecto, destino, horario y argumento; se prueban sin aplicarlas y explican su decisión | 8 |
| T5-02 | Aprobación humana | P0 | T5-01, T4-01 | Quien pide no aprueba. La aprobación vale para esos argumentos, una vez y con caducidad, y sobrevive a un reinicio | 13 |
| T5-03 | Presupuestos y cuotas | P1 | T2-10 | Por organización, clave y herramienta; se cortan antes de ejecutar | 5 |
| T5-04 | Revocación inmediata | P0 | T5-01 | Un botón corta un servidor, una clave o una herramienta en todas las réplicas; mide cuánto tarda | 3 |
| T5-05 | Inspección de entradas y salidas | P1 | T5-01 | Datos personales, secretos y señales de inyección: avisa, oculta o bloquea. Se publican sus aciertos y fallos | 8 |
| T5-06 | Auditoría verificable | P0 | T1-03 | Una fila alterada se detecta; se exporta a un sistema externo; retención configurable | 5 |
| T5-07 | Alertas e incidentes | P1 | T2-10 | Cambio de definición, errores y picos avisan por webhook o correo | 5 |
| T5-08 | Revisión externa | P0 | T5-02, T3-01 | Alguien ajeno al proyecto ataca permisos, runner y red; todo lo grave queda corregido | 8 |

## E6. Madurez

| ID | Tarea | Prioridad | Depende de | Está hecho cuando | Puntos |
|---|---|---|---|---|---|
| T6-01 | Réplicas | P0 | T2-09 | Matar una réplica no pierde peticiones nuevas; límites compartidos con Valkey, opcional | 8 |
| T6-02 | Kubernetes | P1 | T6-01 | Chart probado en CI con un clúster efímero; runner por contenedor | 8 |
| T6-03 | Rendimiento y resiliencia | P0 | T6-01 | Límites publicados y repetibles; base caída, red lenta y servidores hostiles a la vez | 8 |
| T6-04 | Recuperación ante desastre | P0 | T6-01 | Ensayo completo con tiempos medidos | 5 |
| T6-05 | Actualizar sin sustos | P0 | T6-01 | Desde cada versión menor anterior, con datos reales de prueba y vuelta atrás escrita | 5 |
| T6-08 | Accesibilidad e idiomas | P1 | T1-10 | WCAG 2.2 AA revisada con lector de pantalla; consola y manual en español e inglés | 5 |
| T6-09 | Contrato 1.0 | P0 | T6-03, T5-08 | Archivo, API y conectores congelados; política de soporte escrita | 3 |
| T6-10 | Publicar la 1.0.0 | P0 | T6-09 | Dos versiones menores seguidas sin cambios incompatibles, y autorización | 3 |

## Solo si alguien lo necesita

Sin etapa ni puntos. Entra cuando un caso real lo pida; hasta entonces, no se construye nada pensando en ello.

| ID | Tarea | Qué lo activaría |
|---|---|---|
| T2-14 | HTTP+SSE antiguo, hacia servidores | Un servidor que no se pueda actualizar: MCP lo declara obsoleto |
| T3-09 | Conectores propios (MongoDB, S3, Google, Microsoft 365, CRM…) | Un servicio sin MCP ni OpenAPI. Uno por cambio, tras T3-06 |
| T3-11 | SOAP | Un cliente que lo traiga. Sin entidades XML externas |
| T4-04 | Publicar un agente de Agnara como herramienta, con tope de gasto y de pasos | Un agente que se quiera publicar. Tras T4-01 |
| T4-05 | Delegación entre agentes: nunca pueden más que quien los llama | T4-04, y el intercambio de tokens de KronIAM |
| T4-06 | Agentes de Agnara que consumen el gateway | T4-04. Cualquier agente que hable MCP ya podrá usarlo desde la 0.1 |
| T4-08 | KronLLM | Que tenga una versión utilizable |
| T4-09 | Evaluar A2A | Un agente externo con el que probar |
| T4-10 | Proponer a Agnara lo que [le falta](docs/decisiones.md#lo-que-falta-en-agnara) | La autorización del propietario (P-06) |
| T6-06 | Catálogo de conectores de terceros, firmado y con retirada | Que haya terceros. Tras T3-06 |
| T6-07 | SDK de administración | Que quien integra no tenga bastante con el archivo y la API |

## Quality gates

Un fallo se arregla o se escribe como límite; no se omite.

| Gate | Exige | Hoy |
|---|---|---|
| G1 Código | Formato, análisis estático y tipos sin errores; dependencias en un solo sentido | En CI |
| G2 Pruebas | Unidad, integración y extremo a extremo, en SQLite y en PostgreSQL. Cada criterio, con su prueba | En CI |
| G3 Seguridad | Amenaza nueva con prueba; cruce entre organizaciones; fuga de secretos | Parcial: el cruce se prueba en las consultas; aún no hay rutas con datos |
| G4 Compatibilidad MCP | Las dos eras con el SDK oficial; otros clientes desde T1-13 | Parcial: SDK de Python |
| G5 Contrato | Ningún cambio incompatible sin declarar: el archivo, desde T1-16; la API, desde T2-11 | Pendiente |
| G6 Imagen | `amd64` y `arm64`, sin root, SBOM, ninguna vulnerabilidad crítica sin excepción fechada | En CI, sin publicar |
| G7 Datos | Migra desde la versión anterior; copia y restauración probadas | Desde T1-14 |
| G8 Interfaz | Teclado, contraste y axe, claro y oscuro, móvil y escritorio | Desde T1-10 |
| G9 Rendimiento | No empeora lo publicado | Desde T1-13 |
| G10 Documentación | Enlaces y tareas válidos; `CHANGELOG` al día. Un agente completa el manual sin ayuda, desde T1-19 | Parcial: enlaces y tareas, en CI |
