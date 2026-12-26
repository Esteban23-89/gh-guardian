import inspect
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from gh_guardian import VERSION, core, github_app_backend as app, socket_mailbox as box

UID = os.geteuid()
CLIENT = UID + 10
REF = "refs/heads/cc/test"
SCOPE = dict(repo="org/demo", branches=[REF], metadata={"base": "main"})
PUSH = dict(expected_head="a" * 40, path="notes.txt", content_b64="YQ==", message="test")


class Protocol(unittest.TestCase):
    def test_cli(self):
        cli = [sys.executable, "-B", "-m", "gh_guardian.guardian_cli"]
        self.assertEqual(subprocess.check_output(cli + ["--version"], text=True).strip(), VERSION)
        with tempfile.TemporaryDirectory() as d:
            args = ["serve", "--backend", "simulado", "--create-dirs",
                    "--private-dir", d + "/p", "--client-socket", d + "/c/s"]
            with subprocess.Popen(cli + args, stdout=subprocess.PIPE, text=True) as proc:
                try:
                    self.assertEqual(json.loads(proc.stdout.readline())["version"], VERSION)
                    status = subprocess.check_output(cli + ["status", "--admin-socket",
                                                            d + "/p/admin.sock"], timeout=3)
                    self.assertEqual(json.loads(status)["result"]["version"], VERSION)
                finally:
                    proc.terminate()
                    self.assertEqual(proc.wait(timeout=3), 0)

    def test_http_worker(self):
        # Sustituye solo HTTPS en el intérprete aislado, antes de ejecutar el archivo real.
        run = subprocess.run
        stub = """
import http.client, runpy, sys
from unittest.mock import Mock
http.client.HTTPSConnection = Mock()
response = http.client.HTTPSConnection.return_value.getresponse.return_value
response.status = 200
response.read.return_value = b'{"ok": true}'
runpy.run_path(sys.argv[1], run_name="__main__")
"""

        def offline(args, **kwargs):
            return run([*args[:-1], "-c", stub, args[-1]], **kwargs)

        with patch.object(subprocess, "run", offline):
            self.assertEqual(app.default_http_json("GET", app.API + "/test", {}, None, 3),
                             [200, {"ok": True}])

    def test_real_start_requires_separation(self):
        with tempfile.TemporaryDirectory() as d:
            cli = [sys.executable, "-B", "-m", "gh_guardian.guardian_cli", "serve",
                   "--backend", "github-app", "--app-id", "1", "--installation-id", "2",
                   "--private-dir", d + "/p", "--client-socket", d + "/c/s",
                   "--key-path", d + "/unused", "--create-dirs"]
            result = subprocess.run(cli, capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 3)
            self.assertIn("--group-clients", json.loads(result.stdout)["error"])
            self.assertFalse((Path(d) / "p").exists())

    def test_frames(self):
        a, b = socket.socketpair()
        with a, b:
            box.send_frame(a, {"a": 1})
            self.assertEqual(box.recv_frame(b, total_timeout=1), {"a": 1})
            a.sendall(struct.pack("!I", box.MAX_FRAME_BYTES + 1))
            with self.assertRaises(box.FrameSizeError):
                box.recv_frame(b, total_timeout=1)
        with self.assertRaises(ValueError):
            box.decode_body(b'{"uid":1,"uid":2}')

    def test_slowloris(self):
        conn = Mock()
        conn.recv.side_effect = [struct.pack("!I", 2), b"{", b"}"]
        with patch.object(box.time, "monotonic", side_effect=[0, 0.2, 0.7, 1.1]):
            with self.assertRaises(TimeoutError):
                box.recv_frame(conn, total_timeout=1)

    def test_secrets(self):
        scope = core.ResourceScope.from_dict(SCOPE)
        for text, reject in [("highs_and_lows", False), ("ghs_" + "x"*36, True),
                             ("github_pat_" + "a"*40, True), ("-----BEGIN PRIVATE KEY", True)]:
            if reject:
                with self.assertRaises(ValueError):
                    core.sanitize_result(dict(title=text))
                with self.assertRaises(app.GitHubAppError):
                    app.validate("push_commit", scope, dict(PUSH, message=text))
            else:
                core.sanitize_result(dict(title=text))
                app.validate("push_commit", scope, dict(PUSH, message=text))

    def test_key_modes(self):
        with tempfile.TemporaryDirectory() as d, patch.object(app.subprocess, "run") as run:
            key = Path(d) / "key"
            key.write_bytes(b"fixture")
            run.return_value.stdout = b"signature"
            for mode in (0o400, 0o600):
                key.chmod(mode)
                app.sign_rs256_jwt(1, key)
            key.chmod(0o640)
            with self.assertRaises(app.GitHubAppError):
                app.sign_rs256_jwt(1, key)

    @patch.object(core, "MAX_MANDATES", 1)
    def test_expiration_and_capacity(self):
        with tempfile.TemporaryDirectory() as d:
            store = core.SafeJsonStore(Path(d) / "state")
            engine = core.GuardianPolicyEngine(store, lambda: now)
            scope = core.ResourceScope.from_dict(SCOPE)
            now = 1

            def grant(mid):
                engine.register_mandate(mid, scope, now, now + 1, {CLIENT: {"read_ref"}})

            grant("first")
            ticket, _ = engine.begin_dispatch(core.PeerCredentials(1, CLIENT, 1),
                                              "first", "read_ref", scope)
            with self.assertRaises(ValueError):
                grant("second")
            now = 2
            with self.assertRaises(ValueError):
                grant("second")
            engine.finish_dispatch(ticket)
            grant("second")
            self.assertEqual(engine.admin_status()["mandate_ids"], ["second"])
            now = 3
            with self.assertRaisesRegex(ValueError, "duplicado"):
                grant("first")


class Service(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.log = root / "p/audit.jsonl"
        self.http = Mock()
        self.backend = app.GitHubAppScopedWriteBackend(
            app_id=1, installation_id=2, private_key_path=root / "unused",
            signer=lambda *a, **kw: "fixture", http_json=self.http,
            audit=app.audit_file(self.log), allow_same_uid=True)
        self.service = box.GuardianService(root / "p", root / "c/s", self.backend,
                                           create_dirs=True, client_peercred=self.peer)
        self.uid = CLIENT
        self.service.start()
        self.addCleanup(self.service.stop)
        self.admin = box.GuardianMailboxClient(self.service.admin_socket, expected_server_uid=UID)
        self.client = box.GuardianMailboxClient(self.service.client_socket, expected_server_uid=UID)
        now = int(time.time())
        self.grant = dict(op="grant", mandate_id="m", scope=SCOPE, not_before=now,
                          not_after=now + 60, uid_grants={str(CLIENT): list(app.FIELDS)})
        self.read = dict(mandate_id="m", action="read_ref", target=SCOPE)

    def peer(self, conn):
        self.actual = box.get_peer_credentials(conn)
        return core.PeerCredentials(self.actual.pid, self.uid, self.actual.gid)

    def events(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_mutual_peercred(self):
        self.assertFalse(self.client.request(dict(self.read, uid=CLIENT))["ok"])
        self.assertEqual((self.actual.pid, self.actual.uid), (os.getpid(), UID))
        self.assertEqual(self.events()[-1]["uid"], CLIENT)
        with self.assertRaises(core.IsolationError):
            box.GuardianMailboxClient(self.service.client_socket,
                                      expected_server_uid=CLIENT).request(self.read)

    def test_grant_requires_audit(self):
        self.backend.audit = Mock(side_effect=OSError())
        self.assertFalse(self.admin.request(self.grant)["ok"])
        self.assertEqual(self.service.engine.admin_status()["mandates"], 0)

    def test_isolation(self):
        self.backend.allow_same_uid = False
        with self.assertRaises(ValueError):
            self.backend.validate_service(False)
        for uid in (0, UID):
            grant = dict(self.grant, uid_grants={str(uid): ["read_ref"]})
            self.assertFalse(self.admin.request(grant)["ok"])

    def test_audit_policy_and_revoke(self):
        main = dict(SCOPE, branches=["refs/heads/main"])
        self.assertFalse(self.admin.request(dict(self.grant, scope=main))["ok"])
        self.assertEqual(self.events()[-1]["branch"], "refs/heads/main")
        self.assertTrue(self.admin.request(self.grant)["ok"])
        self.uid += 1
        self.assertFalse(self.client.request(self.read)["ok"])
        self.assertEqual(self.events()[-1]["uid"], self.uid)
        self.uid = CLIENT
        secret = "ghp_" + "q"*36
        for changes in [dict(path=".github/workflows/x.yml"), dict(force=True),
                        dict(base="dev"), dict(message=secret)]:
            req = dict(self.read, action="push_commit", params=dict(PUSH, **changes))
            self.assertFalse(self.client.request(req)["ok"])
        self.assertFalse(self.client.request(dict(self.read, target=main))["ok"])
        self.assertTrue(self.admin.request(dict(op="revoke_uid", mandate_id="m", uid=CLIENT))["ok"])
        self.assertTrue(self.admin.request(dict(op="revoke_mandate", mandate_id="m"))["ok"])
        rows = self.events()
        self.assertTrue({"concedido", "revocado", "ruta_invalida"} <= {r["result"] for r in rows})
        self.assertEqual(rows[-1]["branch"], REF)
        self.assertTrue(all({"uid", "mandate", "action", "repo", "branch", "result"} <= r.keys()
                            for r in rows))
        self.assertNotIn(secret, self.log.read_text())
        self.http.assert_not_called()

    def prepare_read(self, delete):
        self.assertTrue(self.admin.request(self.grant)["ok"])

        def http(method, url, headers, body, timeout):
            self.assertEqual(headers["User-Agent"], "gh-guardian/" + VERSION)
            if method == "POST":
                return 201, dict(token="fixture", permissions={"contents": "read"},
                                 repositories=[dict(full_name=SCOPE["repo"])])
            if method == "GET":
                return 200, dict(ref=REF, object=dict(type="commit", sha="a"*40))
            return delete()

        self.http.side_effect = http

    def test_delete_warning(self):
        delete = Mock(side_effect=[TimeoutError(), (500, {})])
        self.prepare_read(delete)
        reply = self.client.request(self.read)
        self.assertTrue(reply["ok"])
        self.assertEqual(delete.call_count, 2)
        self.assertEqual(reply["result"]["warning"], "revocacion_no_confirmada")
        self.assertFalse(self.events()[-1]["revoked"])

    def test_stop_waits_for_retry(self):
        entered, release = threading.Event(), threading.Event()

        def finish():
            entered.set()
            release.wait(2)
            return 204, {}

        responses = iter([lambda: (503, {}), finish])
        self.prepare_read(lambda: next(responses)())
        self.assertGreater(inspect.signature(self.service.stop).parameters["grace"].default, 8)
        client = threading.Thread(target=self.client.request, args=(self.read,))
        client.start()
        self.assertTrue(entered.wait(2))
        stopper = threading.Thread(target=self.service.stop)
        stopper.start()
        stopper.join(0.1)
        self.assertTrue(stopper.is_alive())
        release.set()
        stopper.join(2)
        client.join(2)
        self.assertFalse(stopper.is_alive())
        self.assertTrue(self.events()[-1]["revoked"])
