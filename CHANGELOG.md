# Changelog

## `0.3.0`
- Paquete instalable con CLI `gh-guardian`, versión unificada y transporte HTTPS aislado.
- Auditoría de altas, revocaciones y rechazos. Separación de UID por defecto con GitHub App.
- Cierre con espera de diez segundos, reintento de revocación y aviso cuando falta confirmación.
- Claves 0400 o 0600, filtro de secretos ajustado y purga de mandatos vencidos sin reutilizar identificadores.
- Suite pública sin red y guía de instalación con systemd.

## `0.2.0` — 2026-12-26
- Backend real de GitHub App (`GitHubAppScopedWriteBackend`) con firma JWT RS256 mediante `/usr/bin/openssl` y descriptor (`pass_fds`).
- Acciones acotadas: `read_ref`, `push_commit` (1 archivo atómico con `expectedHeadOid` en `refs/heads/cc/...`) y `open_pr` (borrador reutilizando PR abierto).
- Token de instalación efímero por operación, limitado a 1 repositorio y permisos mínimos, con `DELETE /installation/token` en `finally`.
- Auditoría privada (`audit.jsonl`) de intento y resultado antes y después de cada operación.
- Verificado en vivo en Linux con usuario de sistema aislado contra un repositorio privado de prueba (commit, PR borrador, rechazo sobre `main`, `revoke` y cero fugas).

## `0.1.0`
- Motor de política genérico, almacén atómico (`O_NOFOLLOW`, `0700`/`0600`, `fsync`), socket Unix con `SO_PEERCRED` mutuo, canal de administración separado, concurrencia acotada, `flock` y defensa anti-Slowloris.
