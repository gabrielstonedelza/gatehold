"""Systems on this computer that take what Gatehold sends."""

import datetime
import ipaddress
import json
import socket
import socketserver
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def wait_until(check: Callable[[], Any], seconds: float = 15) -> Any:
    deadline = time.monotonic() + seconds
    while not (result := check()):
        assert time.monotonic() < deadline, "nothing happened"
        time.sleep(0.02)
    return result


@dataclass
class Request:
    path: str
    headers: dict[str, str]
    body: bytes

    @property
    def json(self) -> Any:
        return json.loads(self.body)


@dataclass
class HttpReceiver:
    url: str = ""
    requests: list[Request] = field(default_factory=list)
    location: str = "http://127.0.0.1:1/elsewhere"
    answer: Callable[[Request], tuple[int, dict[str, Any]]] = lambda _: (200, {})

    @property
    def items(self) -> list[dict[str, Any]]:
        return [item for request in self.requests for item in request.json["items"]]


@contextmanager
def http_receiver(tls: "Certificate | None" = None) -> Iterator[HttpReceiver]:
    receiver = HttpReceiver()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["content-length"]))
            names = {name.lower(): value for name, value in self.headers.items()}
            request = Request(self.path, names, body)
            status, answer = receiver.answer(request)
            if status == 200:
                receiver.requests.append(request)
            content = json.dumps(answer).encode()
            self.send_response(status)
            if status in (301, 302, 307, 308):
                self.send_header("Location", receiver.location)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, *_: object) -> None:
            pass

    class Server(ThreadingHTTPServer):
        def handle_error(self, *_: object) -> None:  # such as a refused certificate
            pass

    server = Server(("127.0.0.1", 0), Handler)
    if tls:
        server.socket = tls.context().wrap_socket(server.socket, server_side=True)
    receiver.url = f"{'https' if tls else 'http'}://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    try:
        yield receiver
    finally:
        server.shutdown()
        server.server_close()


@dataclass
class LineReceiver:
    port: int = 0
    lines: list[str] = field(default_factory=list)


@contextmanager
def line_receiver(tls: "Certificate | None" = None) -> Iterator[LineReceiver]:
    receiver = LineReceiver()

    class Handler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            receiver.lines.extend(line.decode().removesuffix("\n") for line in self.rfile)

    class Server(socketserver.ThreadingTCPServer):
        def handle_error(self, *_: object) -> None:
            pass

    server = Server(("127.0.0.1", 0), Handler)
    if tls:
        server.socket = tls.context().wrap_socket(server.socket, server_side=True)
    receiver.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    try:
        yield receiver
    finally:
        server.shutdown()
        server.server_close()


@contextmanager
def udp_receiver() -> Iterator[LineReceiver]:
    receiver = LineReceiver()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listening:
        listening.bind(("127.0.0.1", 0))
        listening.settimeout(0.1)
        receiver.port = listening.getsockname()[1]
        stopped = threading.Event()

        def run() -> None:
            while not stopped.is_set():
                try:
                    receiver.lines.append(listening.recv(65536).decode())
                except TimeoutError:
                    continue

        thread = threading.Thread(target=run)
        thread.start()
        try:
            yield receiver
        finally:
            stopped.set()
            thread.join()


@dataclass
class Certificate:
    """Signed by itself, for 127.0.0.1 or for another name."""

    path: Path
    pem: str

    def context(self) -> ssl.SSLContext:
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(self.path)
        return context


def certificate(directory: Path, *, right_name: bool = True) -> Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "receiver")])
    today = datetime.datetime.now(datetime.UTC)
    address = ipaddress.ip_address("127.0.0.1" if right_name else "192.0.2.1")
    made = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(today - datetime.timedelta(days=1))
        .not_valid_after(today + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(address)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = made.public_bytes(serialization.Encoding.PEM)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    path = directory / f"receiver-{right_name}.pem"
    path.write_bytes(private + pem)
    return Certificate(path, pem.decode())
