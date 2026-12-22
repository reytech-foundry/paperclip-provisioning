#!/usr/bin/env python3
"""Host-free F1 regression: verification HTTP never exposes tokens in process args."""
import datetime
import importlib.util
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parent.parent
BEARER_SENTINEL = "sentinel-bearer-token-7f3a9c"
ASSERTION_SENTINEL = "sentinel-client-assertion-4c1e2b"
SCOPE_SENTINEL = "target:echo"


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def make_tls_material(hostname, directory):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_path = directory / "server-key.pem"
    cert_path = directory / "server-cert.pem"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key_path, cert_path


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    requests = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length)
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/token":
            form = urllib.parse.parse_qs(body.decode("utf-8"))
            Handler.requests.append({"path": parsed.path, "form": form, "headers": {k.lower(): v for k, v in self.headers.items()}})
            valid = (
                form.get("grant_type") == ["client_credentials"]
                and form.get("client_assertion_type")
                == ["urn:ietf:params:oauth:client-assertion-type:jwt-bearer"]
                and form.get("client_assertion") == [ASSERTION_SENTINEL]
                and form.get("scope") == [SCOPE_SENTINEL]
            )
            payload = {"access_token": "issued-access-token"} if valid else {"error": "invalid_client"}
            self._respond(200 if valid else 401, json.dumps(payload))
        elif parsed.path == "/mcp":
            Handler.requests.append(
                {"path": parsed.path, "body": body.decode("utf-8"), "headers": {k.lower(): v for k, v in self.headers.items()}}
            )
            valid = self.headers.get("authorization") == "Bearer " + BEARER_SENTINEL
            self._respond(200 if valid else 401, "data: {}\n\n")
        else:
            self._respond(404, "{}")

    def _respond(self, status, text):
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def start_server(cert_path=None, key_path=None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if cert_path is not None:
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def run_without_processes(fn):
    recorded = []

    def forbidden_run(*args, **kwargs):
        recorded.append([str(a) for a in (args[0] if isinstance(args[0], (list, tuple)) else [args[0]])])
        raise AssertionError("unexpected subprocess.run during verification HTTP")

    def forbidden_popen(*args, **kwargs):
        recorded.append([str(a) for a in (args[0] if isinstance(args[0], (list, tuple)) else [args[0]])])
        raise AssertionError("unexpected subprocess.Popen during verification HTTP")

    original_run = subprocess.run
    original_popen = subprocess.Popen
    subprocess.run = forbidden_run
    subprocess.Popen = forbidden_popen
    try:
        result = fn()
    finally:
        subprocess.run = original_run
        subprocess.Popen = original_popen
    return result, recorded


def assert_no_secret_in_argv(recorded):
    for argv in recorded:
        for item in argv:
            assert BEARER_SENTINEL not in item, argv
            assert ASSERTION_SENTINEL not in item, argv
            assert "curl" != item, argv


def test_http_verification_uses_in_memory_requests_without_process_args():
    Handler.requests = []
    server, thread = start_server()
    try:
        port = server.server_address[1]
        verify = load_module("f1_verify_profile_a_http", "scripts/verify_profile_a.py")
        token_url = f"http://127.0.0.1:{port}/token"
        gateway_url = f"http://127.0.0.1:{port}/mcp"

        (code, body), recorded = run_without_processes(
            lambda: verify.token_request(token_url, ASSERTION_SENTINEL, SCOPE_SENTINEL, False, "")
        )
        assert code == 200 and body == {"access_token": "issued-access-token"}, (code, body)
        assert recorded == [], recorded
        assert_no_secret_in_argv(recorded)

        (gateway_code, gateway_body), recorded = run_without_processes(
            lambda: verify.gateway_mcp_initialize(gateway_url, BEARER_SENTINEL, False, "")
        )
        assert gateway_code == 200 and gateway_body == "data: {}\n\n", (gateway_code, gateway_body)
        assert recorded == [], recorded
        assert_no_secret_in_argv(recorded)

        token_requests = [r for r in Handler.requests if r["path"] == "/token"]
        assert token_requests[-1]["form"] == {
            "grant_type": ["client_credentials"],
            "client_assertion_type": ["urn:ietf:params:oauth:client-assertion-type:jwt-bearer"],
            "client_assertion": [ASSERTION_SENTINEL],
            "scope": [SCOPE_SENTINEL],
        }, token_requests[-1]["form"]
        mcp_requests = [r for r in Handler.requests if r["path"] == "/mcp"]
        assert mcp_requests[-1]["headers"].get("authorization") == "Bearer " + BEARER_SENTINEL
        assert mcp_requests[-1]["headers"].get("host") == f"127.0.0.1:{port}"

        (bad_code, bad_body), recorded = run_without_processes(
            lambda: verify.token_request(token_url, "wrong-assertion", SCOPE_SENTINEL, False, "")
        )
        assert bad_code == 401 and bad_body == {"error": "invalid_client"}, (bad_code, bad_body)
        (bad_gateway_code, _), recorded = run_without_processes(
            lambda: verify.gateway_mcp_initialize(gateway_url, "wrong-token", False, "")
        )
        assert bad_gateway_code == 401, bad_gateway_code
        assert recorded == [], recorded
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_https_staging_resolves_pinned_hostname_without_dns_or_argv_secrets():
    Handler.requests = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        key_path, cert_path = make_tls_material("keycloak.example", tmp)
        server, thread = start_server(cert_path, key_path)
        try:
            port = server.server_address[1]
            verify = load_module("f1_verify_profile_a_https", "scripts/verify_profile_a.py")
            token_url = f"https://keycloak.example:{port}/token"
            (code, body), recorded = run_without_processes(
                lambda: verify.token_request(
                    token_url, ASSERTION_SENTINEL, SCOPE_SENTINEL, True, str(cert_path)
                )
            )
            assert code == 200 and body == {"access_token": "issued-access-token"}, (code, body)
            assert recorded == [], recorded
            assert_no_secret_in_argv(recorded)
            token_requests = [r for r in Handler.requests if r["path"] == "/token"]
            assert token_requests[-1]["headers"].get("host") == f"keycloak.example:{port}"
            assert token_requests[-1]["form"]["client_assertion"] == [ASSERTION_SENTINEL]
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


def main():
    test_http_verification_uses_in_memory_requests_without_process_args()
    test_https_staging_resolves_pinned_hostname_without_dns_or_argv_secrets()
    print("verify_profile_a_token_argv=pass")


if __name__ == "__main__":
    main()
