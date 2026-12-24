# Roadmap de KronMCP

De la investigación a la 1.0. Las etapas E0 a E6 son las fases 0 a 6 del encargo, y cada una desde E1 es una versión menor.

- **Puntos** en escala de Fibonacci: tamaño relativo, no días. No hay fechas porque no hay velocidad medida.
- **Prioridad:** P0, sin ella la versión no sale; P1, debe entrar; P2, puede pasar a la siguiente.
- Una tarea está hecha cuando cumple su criterio **y** los [quality gates](#quality-gates). El identificador no cambia aunque cambie de etapa.
- Se trabaja una tarea por vez, con sus dependencias hechas. Las etapas van en orden; dentro de E3, los conectores se ordenan por demanda.

| Etapa | Versión | Al terminar se puede… | Puntos |
|---|---|---|---|
| [E0](#e0-cimientos) | — | Confiar en la arquitectura: el recorrido completo funciona en pruebas | 45 |
| [E1](#e1-mvp) | 0.1 | Descargar la imagen y publicar las herramientas de un servidor externo en minutos | 81 |
| [E2](#e2-gateway-y-administración) | 0.2 | Dar servicio a varios equipos, con OAuth, permisos finos y observabilidad | 87 |
| [E3](#e3-constructor-e-integraciones) | 0.3 | Convertir API y código en servidores MCP desde el panel | 76 |
| [E4](#e4-agnara-y-agentes) | 0.4 | Publicar agentes de Agnara y ejecutar trabajos largos | 55 |
| [E5](#e5-seguridad-y-gobernanza) | 0.5 | Aprobar, limitar y demostrar cada acción sensible | 55 |
| [E6](#e6-madurez) | 1.0 | Operarlo con réplicas y depender de un contrato estable | 58 |

## E0. Cimientos

El [núcleo](docs/arquitectura.md) existe y está probado. Etapa cerrada.

| ID | Tarea | Prioridad | Depende de | Está hecho cuando | Estado | Puntos |
|---|---|---|---|---|---|---|
| T0-01 | Investigación | P0 | — | [Agnara, MCP y otras plataformas](docs/investigacion.md), con fuentes y fecha | Hecha | 5 |
| T0-02 | Arquitectura, decisiones y amenazas | P0 | T0-01 | Cada decisión con su coste; cada amenaza con su control o su tarea | Hecha | 5 |
| T0-03 | Herramientas, imagen y reglas entre módulos | P0 | T0-02 | Una dependencia prohibida, una acción sin fijar o un enlace roto hacen fallar la suite | Hecha | 3 |
| T0-04 | Salida de red protegida | P0 | T0-02 | [Direcciones internas, DNS cambiante, redirecciones y respuestas sin fin](tests/test_net.py) se cortan | Hecha | 5 |
| T0-05 | Modelo de herramienta | P0 | T0-02 | [Esquemas hostiles, texto invisible y cambios de definición](tests/test_tools.py) se detectan | Hecha | 5 |
| T0-06 | Motor sobre Agnara | P0 | T0-05 | [Permiso, aprobación, validación, plazo y cancelación](tests/test_engine.py), sin fugas de datos | Hecha | 8 |
| T0-07 | Cliente de servidores MCP | P0 | T0-04, T0-05 | [Descubre y llama en las dos eras](tests/test_end_to_end.py), una sola vez por llamada | Hecha | 5 |
| T0-08 | Gateway MCP | P0 | T0-06 | [Un cliente oficial lista y llama](tests/test_end_to_end.py); sin clave, 401 | Hecha | 5 |
| T0-09 | `kronmcp inspect` | P1 | T0-07 | Enseña qué se podría publicar de un servidor, sin ejecutar nada | Hecha | 2 |
| T0-10 | Repositorio | P0 | T0-03 | `develop`, ramas protegidas, avisos privados y CI en verde en GitHub ([reglas](CONTRIBUTING.md#el-camino-de-un-cambio)) | Hecha | 2 |

## E1. MVP

El recorrido de los [criterios de éxito](#criterios-de-éxito), con una organización por persona y claves locales. Los controles de seguridad esenciales entran aquí, no después.

**Hechas:** T1-01 ([configuración](tests/test_settings.py), [arranque](tests/test_installation.py)), T1-02 ([cifrado](tests/test_core.py), [columnas y rotación](tests/test_vault.py)), T1-03 ([auditoría](tests/test_audit.py)), T1-04 ([organizaciones](tests/test_tenancy.py)), T1-05 ([cuentas](tests/test_access.py), [primer administrador](tests/test_setup.py); con páginas sin diseño, que es de T1-10), T1-06 ([claves de API](tests/test_api_keys.py); sin pantalla, que es de T1-10) y T1-07 ([servidores](tests/test_registry.py); revisar y ver las diferencias, desde código: la pantalla es de T1-10). Las demás, no. Recorrer las rutas con un usuario ajeno pasó de T1-04 a T1-10: antes no hay usuarios ni rutas con datos.

| ID | Tarea | Prioridad | Depende de | Está hecho cuando | Puntos |
|---|---|---|---|---|---|
| T1-01 | Django, configuración por entorno y papeles | P0 | T0-03 | Migra en SQLite y PostgreSQL; un valor inválido o un secreto ausente impide arrancar y dice cuál | 5 |
| T1-02 | Cifrado de credenciales | P0 | T1-01 | Con la base robada no se lee ninguna; la clave maestra rota sin parada. Se reutiliza lo hecho en KronLLM | 5 |
| T1-03 | Auditoría de administración | P0 | T1-01 | Todo cambio deja quién, qué y cuándo, sin secretos; una prueba falla si un servicio no lo registra | 3 |
| T1-04 | Organizaciones y proyectos | P0 | T1-03 | Una consulta sin organización falla, también en producción; lo de otra responde como lo que no existe; ninguna ruta entra sin declarar si enseña datos de una | 5 |
| T1-05 | Primer administrador y cuentas locales | P0 | T1-04 | Se crea con un código de un solo uso del registro; sin contraseña por defecto; bloqueo progresivo | 5 |
| T1-06 | Claves de API | P0 | T1-04 | Se enseñan una vez, se guardan como resumen, caducan, y al revocarlas la petición siguiente recibe 401 | 5 |
| T1-07 | Registrar y revisar servidores | P0 | T1-02, T1-04, T0-07 | Se descubre, se revisa cada definición, se clasifica y se acepta. Un cambio posterior se muestra como diferencia y no se publica | 8 |
| T1-08 | Publicar y conceder | P0 | T1-06, T1-07 | Nada es accesible hasta publicarlo y concederlo a una clave | 5 |
| T1-09 | Gateway sobre la base de datos | P0 | T1-08 | Publicar o revocar se nota en segundos sin reiniciar; límites de concurrencia y frecuencia por clave; una base caída no abre el acceso | 8 |
| T1-10 | Consola y asistente inicial | P0 | T1-05, T1-07 | De cero a un extremo publicado con KronDesignSystem, claro y oscuro, teclado y móvil. Marca KronMCP by Blandskron y «Powered by Agnara» visible. Una prueba recorre cada ruta con un usuario de otra organización y obtiene 404. La auditoría se consulta y se filtra: cada organización ve la suya; la de la instancia, quien la administra. Se da de alta a otras personas y cada una cambia su contraseña. Se crean y se revocan claves. Se registra un servidor, se revisa cada definición y se ven sus diferencias | 13 |
| T1-11 | Probar una herramienta | P0 | T1-08, T1-10 | Ejecución **real**, avisada como tal, con las mismas reglas que un cliente | 3 |
| T1-12 | Imagen completa y Compose | P0 | T1-09, T1-10 | Un `docker compose up` arranca con volumen, sondas de vida y disponibilidad, sin root y con el sistema de archivos en solo lectura | 3 |
| T1-13 | Compatibilidad y carga | P0 | T1-09 | Paginación y cancelación por HTTP; SDK de TypeScript y dos clientes de escritorio reales; carga publicada con su equipo y sus límites | 5 |
| T1-14 | Guías, copia y recuperación | P0 | T1-12 | Cada guía se ejecuta contra la imagen; una copia se restaura en otra máquina. Sitio en GitHub Pages si se autoriza | 3 |
| T1-15 | Publicar la 0.1.0 | P0 | T0-10, T1-13, T1-14 | `amd64` y `arm64` firmadas, con SBOM y procedencia, desde CI y **con autorización** ([P-05](docs/decisiones.md#pendientes-del-propietario)) | 5 |

## E2. Gateway y administración

| ID | Tarea | Prioridad | Depende de | Está hecho cuando | Puntos |
|---|---|---|---|---|---|
| T2-01 | Varios gateways por organización, proyecto o aplicación | P0 | T1-09 | Cada uno con su dirección, su selección de herramientas y sus alias; ninguno ve lo de otro | 8 |
| T2-02 | Roles y permisos finos | P0 | T1-04 | Una sola decisión, por servidor, herramienta, recurso y prompt; deniega por defecto | 8 |
| T2-03 | Recursos, plantillas y prompts | P0 | T1-09 | Mismo camino que las herramientas: revisión, permiso, límite y registro | 8 |
| T2-04 | Progreso y avisos de cambios | P1 | T2-03 | Llegan al cliente que los pidió y a ningún otro; nada se guarda en memoria sin tope | 5 |
| T2-05 | Pedir datos a la persona | P1 | T2-03 | El cliente ve qué servidor pregunta; el estado viaja firmado y caduca | 5 |
| T2-06 | OAuth para clientes y KronIAM opcional | P0 | T2-02 | Metadatos RFC 9728; emisor y audiencia obligatorios; probado contra un KronIAM real y contra otro proveedor OIDC. Sin KronIAM todo sigue igual | 8 |
| T2-07 | OAuth hacia los servidores | P0 | T1-02 | Credenciales por servidor, proyecto o persona; se renuevan y se revocan; la dirección de tokens pasa por la salida protegida | 8 |
| T2-08 | Playground | P1 | T1-11, T2-03 | Conexión, formularios desde el esquema, simulación frente a ejecución real, tiempos e historial sin secretos | 5 |
| T2-09 | Resiliencia | P0 | T1-09 | Salud, corte por servidor y reintento **solo** de lo declarado repetible. Un servidor lento no retrasa a los demás | 5 |
| T2-10 | Observabilidad | P0 | T1-09 | Una llamada se sigue de punta a punta con OpenTelemetry; métricas de Prometheus por servidor y herramienta; una prueba busca secretos en trazas y registros | 8 |
| T2-11 | API de administración v1 | P0 | T2-02 | Mismos servicios que la consola; OpenAPI, Swagger y ReDoc; un cambio incompatible hace fallar la CI | 8 |
| T2-12 | Registro privado | P1 | T1-07 | Versiones, procedencia, integridad, historial y retirada con aviso; importa del registro oficial, siempre apagado | 5 |
| T2-13 | Red por organización | P1 | T2-02 | Destinos y orígenes admitidos por organización, dentro de lo que permita la instalación | 3 |
| T2-14 | HTTP+SSE antiguo, hacia servidores | P2 | T2-09 | Solo si alguien lo necesita: MCP lo declara obsoleto | 3 |

## E3. Constructor e integraciones

| ID | Tarea | Prioridad | Depende de | Está hecho cuando | Puntos |
|---|---|---|---|---|---|
| T3-01 | Runner aislado y STDIO | P0 | T2-09 | Otro contenedor, sin red por defecto, sin root, con topes de CPU, memoria y tiempo. Pruebas de escape: ni archivos, ni secretos, ni red de KronMCP | 13 |
| T3-02 | API a MCP desde OpenAPI | P0 | T2-07 | Se eligen operaciones una a una, ninguna por defecto; los argumentos no alteran servidor ni ruta | 8 |
| T3-03 | API a MCP a mano y GraphQL | P1 | T3-02 | REST sin especificación y consultas GraphQL escritas al publicar, no por el cliente | 8 |
| T3-04 | Constructor de servidores | P0 | T3-02 | Crear, versionar, clonar, exportar e importar; hacerlo público es un paso aparte | 8 |
| T3-05 | Funciones de Python | P1 | T3-01, T3-04 | Solo en el runner, con dependencias fijadas y revisadas | 5 |
| T3-06 | Contrato de conectores | P0 | T3-02 | Paquete aparte que declara destinos, permisos y secretos; suite de conformidad y ejemplo de un tercero | 8 |
| T3-07 | Bases de datos con control | P1 | T3-06 | PostgreSQL y MySQL: consultas aprobadas con parámetros, usuario de solo lectura, tope de filas | 5 |
| T3-08 | Servicios con servidor MCP propio | P1 | T2-07 | Plantillas probadas para los que ya lo tengan (GitHub, GitLab, Slack, Notion, Atlassian…): dirección, permisos mínimos y clasificación sugerida | 5 |
| T3-09 | Conectores por demanda | P2 | T3-06 | MongoDB, Redis, S3, Google, Microsoft 365, Teams, CRM y KronFlow, KronDocs o KronLearn cuando publiquen su API. Uno por cambio | 8 |
| T3-10 | Webhooks | P1 | T2-11 | Salientes firmados y con reintento; entrantes con firma, fecha y sin repetición | 5 |
| T3-11 | SOAP | P2 | T3-06 | Conector opcional, sin entidades XML externas | 3 |

## E4. Agnara y agentes

| ID | Tarea | Prioridad | Depende de | Está hecho cuando | Puntos |
|---|---|---|---|---|---|
| T4-01 | Trabajos y workers | P0 | T2-09 | Cola en la base de datos, cancelación, bandeja de fallidos; un worker muerto no pierde ni repite un trabajo con efectos | 8 |
| T4-02 | Idempotencia | P0 | T4-01 | Repetir con la misma clave devuelve el primer resultado, también tras un reinicio | 5 |
| T4-03 | Tareas largas en MCP | P1 | T4-01 | La extensión oficial de tareas, sin perder permisos entre consultas | 5 |
| T4-04 | Agente a MCP | P0 | T4-01 | Un agente de Agnara se publica como herramienta con entrada, salida, tope de gasto y de pasos. KronMCP no define agentes | 8 |
| T4-05 | Identidad de agentes y delegación | P0 | T2-06, T4-04 | Un agente nunca puede más que quien lo llama; se corta la recursión. Depende del intercambio de tokens de KronIAM | 8 |
| T4-06 | Agentes que usan el gateway | P1 | T4-04 | Un agente consume herramientas publicadas con las mismas reglas que cualquier cliente | 5 |
| T4-07 | KronRAG opcional | P1 | T2-07 | Sus búsquedas como herramientas y recursos, con los permisos de la persona | 5 |
| T4-08 | KronLLM opcional | P2 | T4-04 | Los agentes eligen modelo a través de él. Espera a que tenga una versión utilizable | 3 |
| T4-09 | Evaluar A2A | P1 | T4-04 | Una prueba con un agente externo y una decisión escrita, a favor o en contra | 5 |
| T4-10 | Propuestas a Agnara | P1 | T0-01 | Lo que [le falta](docs/investigacion.md#lo-que-falta-en-agnara), propuesto allí con autorización y revisado aquí al resolverse | 3 |

## E5. Seguridad y gobernanza

| ID | Tarea | Prioridad | Depende de | Está hecho cuando | Puntos |
|---|---|---|---|---|---|
| T5-01 | Motor de políticas | P0 | T2-02 | Reglas por identidad, efecto, destino, horario y argumento; se prueban sin aplicarlas y explican su decisión | 8 |
| T5-02 | Aprobación humana | P0 | T5-01, T4-01 | Quien pide no aprueba. La aprobación vale para esos argumentos, una vez y con caducidad, y sobrevive a un reinicio | 13 |
| T5-03 | Presupuestos y cuotas | P1 | T2-10 | Por organización, clave, agente y herramienta; se cortan antes de ejecutar | 5 |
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
| T6-03 | Rendimiento y resiliencia | P0 | T6-01 | Límites publicados y repetibles; pruebas de base caída, red lenta y servidores hostiles a la vez | 8 |
| T6-04 | Copia y recuperación ante desastre | P0 | T6-01 | Ensayo completo con tiempos medidos | 5 |
| T6-05 | Actualizar sin sustos | P0 | T6-01 | Desde cada versión menor anterior, con datos reales de prueba y vuelta atrás escrita | 5 |
| T6-06 | Ecosistema de conectores | P1 | T3-06 | Catálogo de terceros firmado, con retirada | 8 |
| T6-07 | SDK de administración | P2 | T2-11 | Solo si quienes integran lo piden: para consumir herramientas basta cualquier SDK de MCP. Ejemplos en Python, TypeScript, Java, Go y .NET, siempre | 5 |
| T6-08 | Accesibilidad e idiomas | P1 | T1-10 | WCAG 2.2 AA revisada con lector de pantalla; español e inglés | 5 |
| T6-09 | Contrato 1.0 | P0 | T6-03, T5-08 | API, eventos y conectores congelados; política de soporte escrita | 3 |
| T6-10 | Publicar la 1.0.0 | P0 | T6-09 | Dos versiones menores seguidas sin cambios incompatibles, y autorización | 3 |

## Quality gates

Un fallo se arregla o se escribe como límite; no se omite.

| Gate | Exige | Hoy |
|---|---|---|
| G1 Código | Formato, análisis estático y tipos sin errores; dependencias en un solo sentido | En CI |
| G2 Pruebas | Unidad, integración y extremo a extremo, en SQLite y en PostgreSQL. Cada criterio, con su prueba | En CI |
| G3 Seguridad | Amenaza nueva con prueba; cruce entre organizaciones; fuga de secretos | Parcial: el cruce se prueba en las consultas; aún no hay rutas con datos |
| G4 Compatibilidad MCP | Las dos eras con el SDK oficial; otros clientes desde T1-13 | Parcial: SDK de Python |
| G5 Contrato | Ningún cambio incompatible de la API sin declarar | Desde T2-11 |
| G6 Imagen | `amd64` y `arm64`, sin root, SBOM, ninguna vulnerabilidad crítica sin excepción fechada | En CI, sin publicar |
| G7 Datos | Migra desde la versión anterior; copia y restauración probadas | Desde T1-14 |
| G8 Interfaz | Teclado, contraste y axe, claro y oscuro, móvil y escritorio | Desde T1-10 |
| G9 Rendimiento | No empeora lo publicado | Desde T1-13 |
| G10 Documentación | Enlaces y tareas válidos; guías ejecutadas; `CHANGELOG` al día | En CI |

## Criterios de éxito

Lo que una persona ajena debe poder hacer con la 0.1.0, sin ayuda:

| Paso | Tarea |
|---|---|
| Descargar y arrancar la imagen | T1-12, T1-15 |
| Crear el primer administrador | T1-05 |
| Registrar una organización y un proyecto | T1-04, T1-10 |
| Conectar un servidor externo y descubrir sus herramientas | T1-07 |
| Configurar permisos y credenciales | T1-02, T1-08 |
| Probar una herramienta | T1-11 |
| Publicar un extremo y consumirlo desde otro cliente | T1-09, T1-13 |

## Del encargo al roadmap

| Apartado | Dónde |
|---|---|
| 1. Investigación y planificación | T0-01, T0-02 |
| 2. Agnara | T0-06, T4-04, T4-10 |
| 3. Compatibilidad MCP | T0-07, T0-08, T1-13, T2-03, T2-04, T2-05, T3-01, T4-03 |
| 4. Gateway | T1-07, T1-09, T2-01, T2-09 |
| 5. Constructor | T3-04 |
| 6. API a MCP | T3-02, T3-03, T3-05, T3-07, T3-10, T3-11 |
| 7. Agente a MCP | T4-04, T4-05, T4-06, T4-09 |
| 8. Integraciones | T3-06, T3-07, T3-08, T3-09, T6-06 |
| 9. Registro | T1-07, T2-12 |
| 10. Seguridad | T0-04, T0-05, T1-02, T1-04, T1-05, T1-06, T2-02, T2-06, T2-07, T2-13, T5-08 |
| 11. Gobernanza | T0-06, T5-01, T5-02, T5-03, T5-04 |
| 12. Ejecución y aislamiento | T3-01, T4-01, T4-02 |
| 13. KronLLM y KronRAG | T4-07, T4-08 |
| 14. Panel | T1-10, T6-08 |
| 15. Playground | T1-11, T2-08 |
| 16. Observabilidad | T2-10, T5-06, T5-07 |
| 17. Arquitectura | T0-02, T0-03 |
| 18. Distribución | T0-03, T1-12, T1-15, T6-01, T6-02 |
| 19. API | T2-11, T3-10, T6-07 |
| 20. Documentación y calidad | T1-14, T6-03, T6-05 y los [quality gates](#quality-gates) |
| 21. Fases | Esta página |
| 22. Criterios de éxito | [Criterios de éxito](#criterios-de-éxito) |
