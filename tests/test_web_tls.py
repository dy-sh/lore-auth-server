"""The web listener over TLS: a client that connects and says nothing must not hold up the others."""

import datetime
import ipaddress
import socket
import ssl
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from lore_auth_server import web
from lore_auth_server.config import Config
from lore_auth_server.service import Authority
from lore_auth_server.store import Store
from lore_auth_server.tokens import TokenIssuer

from .test_flow import free_port


def certificate(folder: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
        .sign(key, hashes.SHA256())
    )
    (folder / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return folder / "cert.pem", folder / "key.pem"


class SilentClientsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        folder = Path(self.tmp.name)
        cert, key = certificate(folder)
        self.port = free_port()
        config = Config(
            public_grpc_url="https://localhost:1", public_web_url=f"https://127.0.0.1:{self.port}",
            audience=["localhost"], web_listen=f"127.0.0.1:{self.port}", data_dir=folder,
            tls_cert=str(cert), tls_key=str(key),
        )
        self.store = Store(config.db_path)
        self.client = ssl.create_default_context(cafile=str(cert))
        self.sockets = []
        self.server = web.start_web_server(Authority(config, self.store, TokenIssuer(config)))

    def tearDown(self):
        for s in self.sockets:
            s.close()
        # Hung here too: a stop waited for the silent client.
        stopping = threading.Thread(target=self.server.shutdown, daemon=True)
        stopping.start()
        stopping.join(5)
        self.assertFalse(stopping.is_alive(), "the listener does not stop")
        self.server.server_close()
        self.store.close()
        self.tmp.cleanup()

    def silent(self, data: bytes = b"") -> socket.socket:
        s = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        if data:
            s.sendall(data)
        self.sockets.append(s)
        return s

    def health(self) -> bytes:
        with urllib.request.urlopen(f"https://127.0.0.1:{self.port}/health", timeout=5, context=self.client) as r:
            return r.read()

    def test_silent_and_broken_clients_do_not_hold_up_others(self):
        for _ in range(40):
            self.silent()
        self.silent(b"\x16\x03\x01\x02\x00\x01")   # the start of a handshake, then nothing
        self.silent(b"GET / HTTP/1.1\r\n\r\n")     # not TLS at all
        secure = self.client.wrap_socket(self.silent(), server_hostname="127.0.0.1")
        self.sockets.append(secure)
        secure.sendall(b"GET /health HTT")         # half a request
        started = time.monotonic()
        for _ in range(5):
            self.assertIn(b"ok", self.health())
        self.assertLess(time.monotonic() - started, 4)

    def test_a_silent_client_is_let_go(self):
        with mock.patch.object(web, "CLIENT_TIMEOUT", 0.5):
            s = self.silent()
            self.assertEqual(s.recv(1), b"")
            self.assertIn(b"ok", self.health())


if __name__ == "__main__":
    unittest.main()
