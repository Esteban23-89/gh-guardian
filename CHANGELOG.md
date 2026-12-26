# Changelog

## `0.2.0` — 2026-12-26
- Backend real de GitHub App (`GitHubAppScopedWriteBackend`) con firma JWT RS256 mediante `/usr/bin/openssl` y descriptor (`pass_fds`).
- Acciones acotadas: `read_ref`, `push_commit` (1 archivo atómico con `expectedHeadOid` en `refs/heads/cc/...`) y `open_pr` (borrador reutilizando PR abierto).
- Token de instalación efímero por operación, limitado a 1 repositorio y permisos mínimos, con `DELETE /installation/token` en `finally`.
- Auditoría privada (`audit.jsonl`) de intento y resultado antes y después de cada operación.
- Verificado en vivo en Linux con usuario de sistema aislado contra un repositorio privado de prueba (commit, PR borrador, rechazo sobre `main`, `revoke` y cero fugas).

## `0.1.0`
- Motor de política genérico, almacén atómico (`O_NOFOLLOW`, `0700`/`0600`, `fsync`), socket Unix con `SO_PEERCRED` mutuo, canal de administración separado, concurrencia acotada, `flock` y defensa anti-Slowloris.
