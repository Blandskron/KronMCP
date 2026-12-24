# Registro de cambios

Versiones `MAYOR.MENOR.PARCHE`. Hasta la 1.0, una versión menor puede romper el contrato; se dirá aquí.

## Sin publicar

- Servidores MCP ajenos, con su credencial cifrada: se registran, se comprueba qué ofrecen y se acepta cada herramienta. Un cambio posterior se detecta y no altera lo aceptado. Solo desde código.
- Corregido: ante una respuesta mal formada, el texto de un servidor ajeno aparecía en el registro, también con `kronmcp inspect`.
- `KRONMCP_PRIVATE_SERVERS`: autoriza destinos de la red propia.
- Claves de API para los clientes MCP: se enseñan una vez, caducan y se revocan al momento. Se crean solo desde código y todavía no dan acceso a ninguna herramienta.
- Cuentas locales: el primer administrador se crea con un código del registro de arranque, en `/setup/` o con `kronmcp admin create`; `admin code` da otro y `admin recover` recupera el acceso. Bloqueo progresivo de intentos.
- Organizaciones y proyectos, con sus datos separados. Todavía se crean solo desde código.
- Auditoría de administración: preparar o actualizar la instancia y cambiar la clave maestra dejan quién, qué y cuándo. Aún no hay pantalla para leerla.
- Cifrado de secretos en la base y rotación de la clave maestra sin parar: `kronmcp key rotate`, `renew`, `retire` y `new`.
- `kronmcp serve` y `kronmcp migrate`: base de datos en SQLite o PostgreSQL, clave maestra, papeles `all`, `console` y `gateway`, y sondas `/livez` y `/readyz`.
- Investigación, arquitectura, decisiones, modelo de amenazas y roadmap.
- Núcleo: cliente MCP, motor sobre Agnara, gateway sin sesiones y salida de red protegida. Solo se usa desde código.
- `kronmcp inspect`: enseña qué herramientas de un servidor MCP se podrían publicar.
- Herramientas de desarrollo, reglas entre módulos, CI e imagen de prueba.
