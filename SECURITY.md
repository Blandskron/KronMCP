# Seguridad

KronMCP está en construcción: **no hay ninguna versión publicada**, ni nada que deba usarse en producción.

## Avisar de un fallo

**No abras una incidencia pública.** Usa el [formulario privado de GitHub](https://github.com/Blandskron/KronMCP/security/advisories/new): solo lo ve quien mantiene el proyecto.

Cuenta la versión, cómo reproducirlo y qué permitiría hacer. No incluyas claves, argumentos ni datos de personas reales. Lo mantiene una sola persona: no hay un plazo de respuesta garantizado.

## Versiones con soporte

Cuando exista una versión estable, la última recibirá correcciones; las anteriores tendrán que actualizarse. `latest` será para probar.

## Modelo de amenazas

Qué se protege, de quién y con qué. **Hecho** lleva una prueba enlazada; lo demás, su tarea. Ninguna persona ajena al proyecto lo ha revisado.

### En qué se confía

| Quién | Confianza |
|---|---|
| Quien instala | Total: tiene la clave maestra y la base de datos |
| Quien administra una organización | Dentro de su organización. No elige la red de la instalación |
| Cliente con clave | Solo lo que tenga concedido |
| **Servidor MCP o API registrados** | **Ninguna.** Descripciones, anotaciones, esquemas, errores y resultados son datos hostiles |
| Modelo | Ninguna. Que pida algo no lo autoriza |

### Amenazas

| # | Amenaza | Control | Estado |
|---|---|---|---|
| A-01 | Usar una herramienta sin permiso | Se listan y se ejecutan las mismas; Agnara repite la decisión. Lo no concedido y lo inexistente responden igual | Hecho: [motor](tests/test_engine.py), [extremo a extremo](tests/test_end_to_end.py), [publicaciones](tests/test_publishing.py) |
| A-02 | Cruce entre organizaciones | Una consulta sin organización falla; lo ajeno y lo inexistente responden igual; pruebas de cruce por cada ruta | Hecho: [organizaciones](tests/test_tenancy.py), [claves](tests/test_api_keys.py), [gateway](tests/test_publishing.py), [varios gateways](tests/test_gateways.py), [API v1](tests/test_api.py) y [consola](tests/test_console.py) |
| A-03 | Reenviar el token del cliente a un servidor | La credencial del servidor (estática u OAuth por servidor, proyecto o persona) es independiente; la del cliente no sale del gateway | Hecho: [extremo a extremo](tests/test_end_to_end.py), [OAuth](tests/test_oauth.py) y [credenciales hacia servidores](tests/test_upstream_oauth.py) |
| A-04 | Llegar a la red interna o a los metadatos de la nube (SSRF) | Una sola salida: resuelve, comprueba y fija la IP en cada conexión; desenvuelve IPv4 en IPv6; exige HTTPS fuera de la red propia; no sigue redirecciones. Los destinos privados los autoriza la instalación y cada organización puede acotarlos, también en extremos de tokens OAuth | Hecho: [red](tests/test_net.py), [red por organización](tests/test_network_policy.py) y [credenciales hacia servidores](tests/test_upstream_oauth.py) |
| A-05 | Herramienta envenenada desde el principio | Se rechazan caracteres invisibles; una persona lee la definición antes de publicar | Hecho: [filtro](tests/test_tools.py), [revisión](tests/test_registry.py) y [consola](tests/test_console.py) |
| A-06 | Herramienta que cambia después de aceptada | Huella: lo publicado no cambia solo, y la diferencia se detecta | Hecho: [extremo a extremo](tests/test_end_to_end.py) y [diferencias](tests/test_registry.py), al comprobar el servidor. Nadie avisa por su cuenta |
| A-07 | Un servidor se declara inofensivo | La clasificación es de quien administra; las anotaciones ajenas se descartan | Hecho: [herramientas](tests/test_tools.py) |
| A-08 | Acción peligrosa sin que nadie la autorice | Borrar, ejecutar, lo financiero, sensible o irreversible no se ejecuta sin aprobación. Hoy no hay quien la conceda: se bloquea | Hecho el bloqueo: [motor](tests/test_engine.py). Conceder, en T5-02 |
| A-09 | Inyección de instrucciones en un resultado | No se puede impedir del todo. Se limita el daño: permisos mínimos, aprobación y ningún permiso concedido por un texto | Parcial. Inspección, en T5-05 |
| A-10 | Un esquema o una respuesta que agota el proceso | Expresiones de tiempo lineal; topes de tamaño, profundidad, páginas y herramientas; plazo; sin compresión | Hecho: [herramientas](tests/test_tools.py), [red](tests/test_net.py). Concurrencia y frecuencia por clave: [límites](tests/test_limits.py) |
| A-11 | Secretos en registros o errores | Tipo `Secret`; el registro, las trazas OpenTelemetry y las métricas no llevan argumentos, resultados ni credenciales; los errores ajenos no se repiten | Hecho: [motor](tests/test_engine.py), [extremo a extremo](tests/test_end_to_end.py) y [observabilidad](tests/test_observability.py) |
| A-12 | Robo de la base de datos | La clave maestra vive fuera y no se sustituye si falta; las columnas con secretos se cifran con ella, atadas a su fila y organización, y no admiten texto en claro; claves de API como resumen | Hecho: [columnas y rotación](tests/test_vault.py), [clave maestra](tests/test_core.py), [claves de API](tests/test_api_keys.py), [copia y recuperación](tests/test_backup.py) |
| A-13 | Código ajeno en el proceso | No se ejecuta: STDIO y funciones no se admiten hasta el runner aislado | Hecho por ausencia. Runner, en T3-01 |
| A-14 | Dependencias o CI comprometidas | Versiones con hash, imágenes por digest, acciones por SHA, SBOM y escáner; la CI no tiene secretos | Hecho: [suministro](tests/test_supply_chain.py). Firma, en T1-15 |
| A-15 | Una página web usa el gateway desde el navegador | `Host` y `Origin` con lista de admitidos, cerrada por defecto; cada organización solo puede habilitar orígenes dentro del techo de la instalación | Hecho: [extremo a extremo](tests/test_end_to_end.py) y [red por organización](tests/test_network_policy.py) |
| A-16 | Repetir una operación con efectos | Un envío por llamada por defecto; reintento solo si una persona declara la herramienta repetible (nunca `irreversible` ni desde anotaciones ajenas); el error dice si pudo ejecutarse | Hecho: [motor](tests/test_engine.py), [extremo a extremo](tests/test_end_to_end.py) y [resiliencia](tests/test_resilience.py) |
| A-17 | Token de otro servicio o de otro emisor | Audiencia y emisor obligatorios; algoritmos asimétricos en JWKS y verificación estricta en RFC 7662 | Hecho: [OAuth y KronIAM](tests/test_oauth.py) |
| A-18 | Fuerza bruta contra cuentas o claves | Claves aleatorias largas; bloqueo progresivo por cuenta y por dirección; la misma respuesta exista o no la cuenta | Hecho: [cuentas](tests/test_access.py), [claves](tests/test_api_keys.py) |
| A-19 | HTML ajeno en la consola | Todo texto de un servidor se escapa; política de contenido sin código en línea | Hecho: [consola](tests/test_console.py) |
| A-20 | Un nombre suplanta a otra herramienta | Prefijo del servidor sin ambigüedad; los nombres repetidos se rechazan | Hecho: [herramientas](tests/test_tools.py) |
| A-21 | Un administrador niega lo que hizo | Auditoría de cada cambio, que KronMCP no puede alterar; exportable y con integridad verificable | Hecho el registro: [auditoría](tests/test_audit.py). Lo demás, en T5-06 |
| A-22 | Un extraño se hace con una instancia recién instalada | Código de un solo uso que solo ve quien controla el servidor; nace un administrador aunque lo pidan muchos a la vez | Hecho: [primer administrador](tests/test_setup.py) |
| A-23 | Un argumento o un documento OpenAPI lleva la llamada a otro sitio | El destino lo escribe quien instala; método y ruta se aceptan con la herramienta; un dato no puede cambiar de ruta ni escribir cabeceras; la credencial solo va a la dirección declarada | Hecho: [API](tests/test_openapi.py). Una ruta que la API no documenta no se conoce |

#### Fallos ajenos que las justifican

Avisos publicados de otros gateways y bibliotecas MCP: red interna por DNS cambiante, redirecciones o IPv4 escrita como IPv6 (A-04: [CVE-2026-53708](https://osv.dev/vulnerability/CVE-2026-53708), [CVE-2026-49857](https://osv.dev/vulnerability/CVE-2026-49857)); permiso al listar y no al llamar (A-01: [GHSA-7xgj-8392-5q4r](https://osv.dev/vulnerability/GHSA-7xgj-8392-5q4r)); cruce entre equipos (A-02: [GHSA-55gx-p285-xw7f](https://osv.dev/vulnerability/GHSA-55gx-p285-xw7f)); secretos por defecto (A-12: [CVE-2026-53709](https://osv.dev/vulnerability/CVE-2026-53709)); escape de un Python «restringido» (A-13: [CVE-2026-53710](https://osv.dev/vulnerability/CVE-2026-53710)); un token que servía en otro servidor (A-17: [CVE-2025-69196](https://osv.dev/vulnerability/CVE-2025-69196)). Y rutas de OpenAPI alteradas desde los argumentos (A-23: [CVE-2026-32871](https://osv.dev/vulnerability/CVE-2026-32871)).

### Lo que no se resuelve

- **Un servidor autorizado puede mentir** en su resultado o hacer más de lo que dice. Clasificarlo no lo vigila por dentro.
- **Un resultado puede contener instrucciones** para el modelo. KronMCP limita qué se puede hacer después, no lo que el modelo cree.
- **Una descripción maliciosa escrita con caracteres normales** solo la detiene quien la revisa.
- **Sin política de red propia, una organización hereda los destinos privados de la instalación.** Para aislar destinos privados entre organizaciones hay que definir su `NetworkPolicy` (p. ej. vía `/api/v1/organizations/<id>/network/`).
- **Una clave escrita en la ruta de una dirección** se guarda y se enseña en claro: KronMCP no puede distinguirla. Solo rechaza lo que va tras `?` o `#`.
- **Rotar la clave maestra no arregla una fuga.** Quien ya tenga una copia de la base y la clave vieja puede leer aquellas credenciales: hay que cambiarlas también en cada servicio.
- **Quien escribe en la base puede alterar la auditoría** sin que se note, hasta T5-06. Y de quien usa la terminal solo consta que tenía acceso al servidor, no qué persona era.
- **Un corte justo entre migrar y registrarlo** deja la actualización sin evento. En la clave maestra no pasa: la orden siguiente registra la clave nueva.
- **Quien conozca un correo puede bloquear su entrada** a base de fallos, hasta 15 minutos cada vez. Detrás de un proxy, además, todas las personas comparten dirección y también su límite.
- **Quien tenga una clave de API entra con ella** hasta que caduque o se revoque. Desactivar a quien la creó no la revoca: es del proyecto.
- **Sin HTTPS, la contraseña, la sesión y las claves viajan legibles.** KronMCP no lo impide fuera de la propia máquina: hace falta un proxy con certificado y `KRONMCP_PUBLIC_URL` con `https`.
- **Un `kronmcp.toml` que nadie lee** concede lo que escribiera quien lo redactó, también si fue un agente. KronMCP solo asegura que lo peligroso siga bloqueado y que un cambio del servidor no se cuele.
- El registro de llamadas incluye quién usó qué herramienta y cuándo: también es un dato personal.
