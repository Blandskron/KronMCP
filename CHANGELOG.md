# Registro de cambios

Versiones `MAYOR.MENOR.PARCHE`. Hasta la 1.0, una versión menor puede romper el contrato; se dirá aquí.

## Sin publicar

- Cada clave tiene un límite de peticiones por minuto y a la vez: `KRONMCP_CALLS_PER_MINUTE`, 600, y `KRONMCP_CALLS_AT_ONCE`, 20. Al pasarse, el gateway contesta 429 y no ejecuta nada. Con muchas herramientas contesta además varias veces más rápido, sin que retirar un permiso tarde más en notarse.
- `kronmcp init` escribe el primer `kronmcp.toml` de un proyecto con lo que ofrece su servidor MCP o su API, todo sin conceder. `kronmcp doctor` recorre la integración como un cliente real y, por cada fallo, da un código, la causa y qué hacer. En `plan --json`, cada aviso lleva ahora su código.
- Una API con OpenAPI 3.0 o 3.1 en JSON se declara en `kronmcp.toml` con `api` y `openapi`: cada operación que elijas es una herramienta. `plan --json` dice también su método, su ruta y si el nombre cabe.
- Cada petición a un servidor lleva un identificador que no se repite. Antes todas las llamadas llevaban el mismo, y un servidor que lo use para no repetir operaciones, como KronFlow, devolvía el resultado de otra.
- `kronmcp.toml`: describe servidores, herramientas aceptadas y clientes de un proyecto. `kronmcp plan` enseña qué cambiaría, `apply` lo hace, `client-key` da la clave de un cliente y `schema` escribe su formato.
- Publicar una herramienta aceptada y concederla a una clave: el gateway ya la sirve, y retirar el permiso se nota en la petición siguiente.
- [Manual](docs/manual.md) para integrar KronMCP en un proyecto, pensado también para agentes. Roadmap nuevo: primero, la integración con un archivo; la consola pasa a la 0.2.
- Servidores MCP ajenos, con su credencial cifrada: se registran, se comprueba qué ofrecen y se acepta cada herramienta. Un cambio posterior se detecta y no altera lo aceptado.
- Corregido: ante una respuesta mal formada, el texto de un servidor ajeno aparecía en el registro, también con `kronmcp inspect`.
- `KRONMCP_PRIVATE_SERVERS`: autoriza destinos de la red propia.
- Claves de API para los clientes MCP: se enseñan una vez, caducan y se revocan al momento.
- Cuentas locales: el primer administrador se crea con un código del registro de arranque, en `/setup/` o con `kronmcp admin create`; `admin code` da otro y `admin recover` recupera el acceso. Bloqueo progresivo de intentos.
- Organizaciones y proyectos, con sus datos separados.
- Auditoría de administración: preparar o actualizar la instancia y cambiar la clave maestra dejan quién, qué y cuándo. Aún no hay pantalla para leerla.
- Cifrado de secretos en la base y rotación de la clave maestra sin parar: `kronmcp key rotate`, `renew`, `retire` y `new`.
- `kronmcp serve` y `kronmcp migrate`: base de datos en SQLite o PostgreSQL, clave maestra, papeles `all`, `console` y `gateway`, y sondas `/livez` y `/readyz`.
- Arquitectura, decisiones, modelo de amenazas y roadmap.
- Núcleo: cliente MCP, motor sobre Agnara, gateway sin sesiones y salida de red protegida.
- `kronmcp inspect`: enseña qué herramientas de un servidor MCP se podrían publicar.
- Herramientas de desarrollo, reglas entre módulos, CI e imagen de prueba.
