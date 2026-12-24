# Registro de cambios

Versiones `MAYOR.MENOR.PARCHE`. Hasta la 1.0, una versión menor puede romper el contrato; se dirá aquí.

## Sin publicar

- `kronmcp serve` y `kronmcp migrate`: base de datos en SQLite o PostgreSQL, clave maestra, papeles `all`, `console` y `gateway`, y sondas `/livez` y `/readyz`. Aún no hay claves ni páginas, así que nadie puede entrar.
- Investigación, arquitectura, decisiones, modelo de amenazas y roadmap.
- Núcleo: cliente MCP, motor sobre Agnara, gateway sin sesiones y salida de red protegida. Solo se usa desde código.
- `kronmcp inspect`: enseña qué herramientas de un servidor MCP se podrían publicar.
- Herramientas de desarrollo, reglas entre módulos, CI e imagen de prueba.
