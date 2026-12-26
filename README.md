# gh-guardian 🛡️

Un guardián local mínimo para Linux que protege tu cuenta de GitHub cuando usas **agentes de IA** (Codex, Claude Code, Gemini, OpenCode, etc.).

En vez de darle a una IA una llave maestra con acceso a todos tus repositorios, `gh-guardian` guarda la clave privada en un usuario de sistema aislado (`0700`) y solo permite acciones **acotadas por repositorio, rama, operación y tiempo** — sin mostrar jamás la clave ni el token al agente.

## ¿Cómo funciona? (explicado simple)

Imagina que tienes una caja fuerte en otra habitación cerrada con llave:
- Tus agentes de IA viven en tu cuarto normal y **no pueden entrar** a la habitación privada.
- Cuando necesitan hacer algo concreto (por ejemplo, leer una rama, subir un archivo o abrir un PR borrador), le pasan una nota por una ventanilla (un socket Unix).
- El guardián revisa si esa nota está permitida, si no está vencida y si no la revocaste.
- Si todo cumple, el guardián pide a GitHub un **permiso de un solo uso**, ejecuta la acción y **lo destruye inmediatamente después** (`DELETE /installation/token`).

## ¿Cuánto dura la autorización?

- **El mandato** (el permiso temporal que tú le das a un proyecto) dura **lo que tú elijas** al concederlo (por ejemplo 10 minutos, 1 hora o hasta **24 horas máximo**). Puedes revocarlo en cualquier momento en menos de un segundo.
- **El token de GitHub** que usa el guardián por dentro dura **solo unos segundos**: se crea justo para la operación y se revoca inmediatamente al terminar (`revoked: true` en auditoría).

## Qué mejora frente a un PAT o `gh` normal

- Cero dependencias externas: solo **Python 3 estándar** + `/usr/bin/openssl`.
- Aislamiento real por **usuario Linux (`UID`)** con `SO_PEERCRED` mutuo.
- Bloquea escrituras sobre `main`/`master` (solo ramas `refs/heads/cc/...` y PRs en borrador).
- Auditoría privada (`audit.jsonl`) con cada intento y resultado, sin guardar tokens ni contenidos sensibles.
- Concurrencia acotada y canal de administración separado para que un cliente lento nunca bloquee un `revoke`.

## ¿Qué NO protege? (sé honesto con el límite)

Consulta [THREAT_MODEL.md](THREAT_MODEL.md). En resumen:
- Si varios agentes corren bajo tu mismo usuario Linux, comparten el mismo `UID` (para aislarlos entre sí se necesita un usuario o contenedor por agente).
- Si tu usuario tiene acceso directo a `root` (ej. `sudo` sin contraseña o grupo `docker`), la separación de usuario no lo frena.

## Versión actual

**`0.2.0`** — Probado en vivo contra un repositorio privado de GitHub con creación de rama, commit atómico (`expectedHeadOid`), apertura de PR borrador, rechazo sobre `main` y revocación inmediata.

Ver historial en [CHANGELOG.md](CHANGELOG.md).

## Licencia

MIT — ver [LICENSE](LICENSE).
