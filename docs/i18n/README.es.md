# QAT Shield — interruptor de corte en tiempo de ejecución para agentes de IA y cadena de recibos SHA-256 verificable

**Idiomas:** [índice de idiomas](INDEX.md) · [English](../../README.md) · [العربية](README.ar.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · [Français](README.fr.md) · [Português](README.pt-BR.md)

**Los agentes actúan. QAT deja constancia de la decisión y del recibo.**

**QAT Shield** es el nombre público de **QAT** (قَطّ): un interruptor de corte en tiempo de ejecución para las llamadas a herramientas de agentes de IA, y una cadena de recibos **SHA-256** que cualquiera puede recalcular sin conexión. Sitio canónico: [https://qat.steadywrk.app](https://qat.steadywrk.app). Código: [Yousofalali/qat](https://github.com/Yousofalali/qat). Mantenedor: **Yousof Al-Ali Al-Malkawi** (يوسف العلي الملكاوي), **STEADYWRK** / SteadyWrk.

Este texto está escrito para equipos de ingeniería, seguridad y plataforma que operan agentes de código y servidores MCP. El objetivo es un control previo a la ejecución y una evidencia que un tercero pueda revisar sin depender de la consola del proveedor.

## Qué problema cubre

Un agente de programación convierte la salida del modelo en acciones reales: shell, archivos, red, herramientas MCP. Un prompt no es un límite. Un registro de observabilidad suele estar escrito por el mismo entorno que se quiere auditar.

QAT Shield coloca el control fuera del agente:

- **Denegación por defecto.** Sin un alcance válido no hay acción. Los tokens de capacidad Ed25519 atan operación, destino y TTL, y pueden revocarse antes de la llamada.
- **Puerta stdio MCP.** `qat proxy` decide cada `tools/call`. Una llamada denegada recibe un error JSON-RPC y no llega al proceso hijo.
- **Clientes existentes.** `qat wrap` reescribe el arranque de los servidores stdio MCP detectados para que pasen por `qat proxy`. `qat wrap --undo` restaura los archivos.
- **Solo resúmenes.** El recibo guarda el digest de los argumentos, no los argumentos en claro.
- **Libro y prueba.** El libro del repositorio calcula **BLAKE3** y **SHA-256** sobre la preimagen canónica y firma con Ed25519. `qat proof verify` comprueba un `.qat-proof` Sijill sin conexión. Los recibos de sesión del sitio público forman una cadena de hash SHA-256. Para detectar una reescritura completa del archivo hay que fijar la cabeza de la cadena o exportar una prueba firmada.

El sitio público muestra la ruta del gancho previo a la herramienta: el código `0` permite y el `2` bloquea. El árbol actual de este repositorio es el núcleo abierto: alcance, proxy, libro y verificador. La referencia de comandos es [COMMANDS.md](../COMMANDS.md). En este árbol no existe el comando `qat kill`.

## Arranque

```bash
git clone https://github.com/Yousofalali/qat
cd qat
cargo build --release -p qat-cli --locked
```

Lectura siguiente: [QUICKSTART](../QUICKSTART.md) · [COMMANDS](../COMMANDS.md) · [PROOF SPEC](../QAT_PROOF_SPEC.md) · [MCP](../../mcp/README.md) · [THREAT MODEL](../THREAT_MODEL.md) · [CLAIMS](../CLAIMS.md).

Sitio del producto: [https://qat.steadywrk.app](https://qat.steadywrk.app).

## Límites

- Una herramienta que evita el gancho o el proxy queda fuera de cobertura. El aislamiento fuerte requiere una VM o un contenedor.
- La política mira la forma de los argumentos, no la intención del comando.
- Quien posea las claves de firma puede volver a firmar el historial. Fije la clave pública al verificar con `--public-key`.
- No se afirma madurez de producción, certificación ni posición de mercado. Las mediciones publicadas están en [CLAIMS.md](../CLAIMS.md).
- El runtime Linux / Ring-0 sigue sin verificar en el conjunto de afirmaciones publicado.
- Relacionar un recibo con un marco de control es apoyo de evidencia, no una certificación.

## Licencia

El código original está bajo Apache-2.0. La excepción eBPF figura en [NOTICE](../../NOTICE).

Mantenedor: **Yousof Al-Ali Al-Malkawi** · [https://qat.steadywrk.app](https://qat.steadywrk.app) · [https://github.com/Yousofalali/qat](https://github.com/Yousofalali/qat)
