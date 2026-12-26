#!/usr/bin/env python3
"""CLI del guardián. Salida: una línea JSON por orden.

Códigos: 0 permitido · 1 denegado · 2 uso incorrecto · 3 conexión, aislamiento o arranque.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import threading
import time
from typing import Any

from . import VERSION
from .core import MAX_WINDOW_SECONDS, STATUS_ACTION, SimulatedGitHubBackend
from .github_app_backend import GitHubAppScopedWriteBackend, audit_file
from .socket_mailbox import (
    DEFAULT_IO_TIMEOUT,
    DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_PER_UID,
    GuardianMailboxClient,
    GuardianService,
)


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, sort_keys=True), flush=True)


def _pair(text: str) -> tuple[str, str]:
    key, sep, value = text.partition("=")
    if not sep or not key:
        raise argparse.ArgumentTypeError("se espera CLAVE=VALOR")
    return key, value


def _metadata_pair(text: str) -> tuple[str, str | int]:
    key, value = _pair(text)
    if value.startswith("int:"):
        try:
            return key, int(value[4:])
        except ValueError as exc:
            raise argparse.ArgumentTypeError("entero inválido tras 'int:'") from exc
    return key, value


def _scope(args: argparse.Namespace) -> dict[str, Any]:
    return {"repo": args.repo, "branches": args.branch, "metadata": dict(args.metadata)}


def _serve(args: argparse.Namespace) -> int:
    os.umask(0o077)
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    backend = SimulatedGitHubBackend()
    if args.backend == "github-app":
        if not all((args.app_id, args.installation_id, args.key_path)):
            raise ValueError("faltan datos de la App")
        backend = GitHubAppScopedWriteBackend(
            allow_same_uid=args.allow_same_uid,
            app_id=args.app_id, installation_id=args.installation_id,
            private_key_path=args.key_path, audit=audit_file(args.private_dir / "audit.jsonl"))
    service = GuardianService(
        args.private_dir,
        args.client_socket,
        backend,
        admin_uid=args.admin_uid,
        group_clients=args.group_clients,
        create_dirs=args.create_dirs,
        max_connections=args.max_connections,
        max_per_uid=args.max_per_uid,
        io_timeout=args.io_timeout,
    )
    service.start()
    _emit({"event": "listo", "version": VERSION, "backend": args.backend, "uid": os.geteuid()})
    alive = True
    while alive and not stop.wait(1.0):
        alive = service.is_alive()
    finished = service.stop()
    _emit({"event": "detenido"})
    return 0 if alive and finished else 3


def _call(socket_path: Path, server_uid: int, payload: dict[str, Any]) -> dict[str, Any]:
    return GuardianMailboxClient(socket_path, expected_server_uid=server_uid).request(payload)


def _finish(response: dict[str, Any]) -> int:
    _emit(response)
    return 0 if response.get("ok") is True else 1


def _admin(args: argparse.Namespace, payload: dict[str, Any]) -> dict[str, Any]:
    server_uid = os.geteuid() if args.server_uid is None else args.server_uid
    return _call(args.admin_socket, server_uid, payload)


def _grant(args: argparse.Namespace) -> int:
    now = int(time.time())
    payload = {
        "op": "grant",
        "mandate_id": args.mandate,
        "scope": _scope(args),
        "not_before": now,
        "not_after": now + args.ttl,
        "uid_grants": {str(uid): args.action for uid in args.uid},
    }
    return _finish(_admin(args, payload))


def _status(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {"op": "status"}
    if args.mandate is not None:
        payload["mandate_id"] = args.mandate
    return _finish(_admin(args, payload))


def _revoke(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {"op": "revoke_mandate", "mandate_id": args.mandate}
    if args.uid is not None:
        payload.update(op="revoke_uid", uid=args.uid)
    response = _admin(args, payload)
    if args.drain and response.get("ok") is True:
        # La revocación ya rige; aquí solo se espera a lo que estaba en curso.
        deadline = time.monotonic() + args.drain
        while response["result"]["in_flight"] and time.monotonic() < deadline:
            time.sleep(0.05)
            status = _admin(args, {"op": "status", "mandate_id": args.mandate})
            if status.get("ok") is not True:
                break
            counts = status["result"]["in_flight"]
            response["result"]["in_flight"] = (
                sum(counts.values()) if args.uid is None else counts.get(str(args.uid), 0)
            )
    return _finish(response)


def _client(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {"mandate_id": args.mandate, "action": args.action}
    if args.repo is not None:
        payload["target"] = _scope(args)
    if args.param:
        payload["params"] = dict(args.param)
    return _finish(_call(args.client_socket, args.server_uid, payload))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gh-guardian", description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command", required=True)

    serve = commands.add_parser("serve", help="inicia el guardián")
    serve.add_argument("--private-dir", type=Path, required=True, help="directorio 0700")
    serve.add_argument("--client-socket", type=Path, required=True)
    serve.add_argument("--admin-uid", type=int, help="por defecto, el UID efectivo")
    serve.add_argument(
        "--group-clients", action="store_true", help="directorio 0750 y socket 0660"
    )
    serve.add_argument("--create-dirs", action="store_true")
    serve.add_argument("--max-connections", type=int, default=DEFAULT_MAX_CONNECTIONS)
    serve.add_argument("--max-per-uid", type=int, default=DEFAULT_MAX_PER_UID)
    serve.add_argument("--io-timeout", type=float, default=DEFAULT_IO_TIMEOUT)
    serve.add_argument("--backend", choices=("simulado", "github-app"), required=True)
    serve.add_argument("--allow-same-uid", action="store_true", help="solo para pruebas aisladas")
    serve.add_argument("--app-id")
    serve.add_argument("--installation-id", type=int)
    serve.add_argument("--key-path", type=Path)
    serve.set_defaults(run=_serve)

    def add_admin(name: str, help_text: str, run: Any) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=help_text)
        sub.add_argument("--admin-socket", type=Path, required=True)
        sub.add_argument("--server-uid", type=int, help="por defecto, el UID efectivo")
        sub.set_defaults(run=run)
        return sub

    def add_scope(sub: argparse.ArgumentParser, required: bool) -> None:
        sub.add_argument("--repo", required=required)
        sub.add_argument("--branch", action="append", required=required, default=None)
        sub.add_argument(
            "--metadata",
            type=_metadata_pair,
            action="append",
            default=[],
            metavar="CLAVE=VALOR",
            help="use CLAVE=int:N para enteros",
        )

    grant = add_admin("grant", "concede un mandato", _grant)
    grant.add_argument("--mandate", required=True)
    add_scope(grant, True)
    grant.add_argument("--uid", type=int, action="append", required=True)
    grant.add_argument("--action", action="append", required=True)
    grant.add_argument(
        "--ttl", type=int, required=True, help=f"segundos, máximo {MAX_WINDOW_SECONDS}"
    )

    status = add_admin("status", "consulta el guardián o un mandato", _status)
    status.add_argument("--mandate")

    revoke = add_admin("revoke", "revoca un mandato o uno de sus UID", _revoke)
    revoke.add_argument("--mandate", required=True)
    revoke.add_argument("--uid", type=int)
    revoke.add_argument(
        "--drain", type=float, default=0, help="segundos de espera a lo que ya estaba en curso"
    )

    def add_client(name: str, help_text: str, scope_required: bool) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=help_text)
        sub.add_argument("--client-socket", type=Path, required=True)
        sub.add_argument(
            "--server-uid", type=int, required=True, help="UID del guardián; se verifica"
        )
        sub.add_argument("--mandate", required=True)
        add_scope(sub, scope_required)
        sub.set_defaults(run=_client, param=[])
        return sub

    client = add_client("client", "envía una acción cualquiera del mandato", False)
    client.add_argument("--action", required=True, help=f"p. ej. read_ref o {STATUS_ACTION}")
    client.add_argument("--param", type=_pair, action="append", metavar="CLAVE=VALOR")

    read_ref = add_client("read-ref", "lee una rama autorizada", True)
    read_ref.set_defaults(action="read_ref")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except (OSError, EOFError, ValueError) as exc:
        _emit({"ok": False, "decision": "error_local", "error": f"{type(exc).__name__}: {exc}"})
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
