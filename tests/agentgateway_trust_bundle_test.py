#!/usr/bin/env python3
"""Host-free Agentgateway staging trust-bundle tests (REYA-541)."""
import datetime
import importlib.util
import socket
import ssl
import sys
import tempfile
import threading
from pathlib import Path

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parent.parent
STAGING_CA = ROOT / "roles/podman_environment/files/staging-ca-roots.pem"
SYSTEM_CA_PATH = "/etc/ssl/certs/ca-certificates.crt"


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


DISABLED = load_module("agentgateway_trust_disabled_features", "tests/disabled_features_test.py")


def task_by_name(tasks, name):
    for task in tasks:
        if isinstance(task, dict) and task.get("name") == name:
            return task
    raise AssertionError("task not found: " + name)


def test_render_declares_combined_staging_bundle_and_production_system_roots():
    defaults = yaml.safe_load(
        (ROOT / "roles/agentgateway/defaults/main.yml").read_text(encoding="utf-8")
    )
    assert defaults["agentgateway_system_ca_bundle"] == SYSTEM_CA_PATH

    tasks = yaml.safe_load(
        (ROOT / "roles/agentgateway/tasks/main.yml").read_text(encoding="utf-8")
    )
    staging_when = "(letsencrypt_environment | default(\"staging\")) == \"staging\""
    fragment_dir = task_by_name(tasks, "Ensure the Agentgateway staging CA fragment directory exists")
    system_fragment = task_by_name(
        tasks, "Stage the public system CA roots as a trust bundle fragment"
    )
    staging_fragment = task_by_name(
        tasks, "Stage the Let's Encrypt staging CA roots as a trust bundle fragment"
    )
    assemble = task_by_name(
        tasks, "Assemble the staging CA trust bundle from public and staging roots"
    )
    for task in (fragment_dir, system_fragment, staging_fragment, assemble):
        assert task.get("when") == staging_when, task.get("name")

    assert fragment_dir["ansible.builtin.file"]["path"] == "{{ agentgateway_conf_dir }}/staging-ca.d"
    assert fragment_dir["ansible.builtin.file"]["state"] == "directory"

    system_copy = system_fragment["ansible.builtin.copy"]
    assert system_copy["src"] == "{{ agentgateway_system_ca_bundle }}"
    assert system_copy["remote_src"] is True
    assert system_copy["dest"] == "{{ agentgateway_conf_dir }}/staging-ca.d/10-system-ca-roots.pem"
    assert system_copy["mode"] == "0640"

    staging_copy = staging_fragment["ansible.builtin.copy"]
    assert staging_copy["src"].endswith("/roles/podman_environment/files/staging-ca-roots.pem")
    assert "remote_src" not in staging_copy
    assert staging_copy["dest"] == "{{ agentgateway_conf_dir }}/staging-ca.d/20-staging-ca-roots.pem"
    assert staging_copy["mode"] == "0640"

    assembly = assemble["ansible.builtin.assemble"]
    assert assembly["src"] == "{{ agentgateway_conf_dir }}/staging-ca.d"
    assert assembly["dest"] == "{{ agentgateway_conf_dir }}/staging-ca-roots.pem"
    assert assembly["delimiter"] == "\n"
    assert assembly["mode"] == "0640"
    for task in (system_fragment, staging_fragment, assemble):
        assert task.get("notify") == "Restart agentgateway", task.get("name")

    staging_service, _ = DISABLED.render(
        "agentgateway", "agentgateway.service.j2", {"letsencrypt_environment": "staging"}
    )
    assert (
        "Environment=SSL_CERT_FILE=/etc/agentgateway/staging-ca-roots.pem" in staging_service
    ), staging_service
    prod_service, _ = DISABLED.render(
        "agentgateway", "agentgateway.service.j2", {"letsencrypt_environment": "production"}
    )
    assert "SSL_CERT_FILE" not in prod_service, prod_service

    validate_task = task_by_name(
        tasks, "Validate the rendered configuration with the pinned Agentgateway binary"
    )
    staging_ctx = DISABLED.merged_context(
        "agentgateway",
        {
            "agentgateway_env_secrets_map": {},
            "letsencrypt_environment": "staging",
        },
    )
    staging_env = yaml.safe_load(
        DISABLED.env.from_string(validate_task["environment"]).render(**staging_ctx)
    )
    assert staging_env["SSL_CERT_FILE"] == "/etc/agentgateway/staging-ca-roots.pem"
    prod_ctx = DISABLED.merged_context(
        "agentgateway",
        {
            "agentgateway_env_secrets_map": {},
            "letsencrypt_environment": "production",
        },
    )
    prod_env = yaml.safe_load(
        DISABLED.env.from_string(validate_task["environment"]).render(**prod_ctx)
    )
    assert "SSL_CERT_FILE" not in prod_env


def _certificate(*, common_name, issuer_name, public_key, signer_key, ca):
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
        )
    return builder.sign(signer_key, hashes.SHA256())


def test_assemble_composition_covers_public_roots_and_staging_ca_offline():
    staging_pem = STAGING_CA.read_bytes()
    staging_certs = x509.load_pem_x509_certificates(staging_pem)
    assert len(staging_certs) == 2
    for cert in staging_certs:
        assert "(STAGING)" in cert.issuer.rfc4514_string()

    root_key = ec.generate_private_key(ec.SECP256R1())
    root_cert = _certificate(
        common_name="Fixture Public Root CA",
        issuer_name=x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "Fixture Public Root CA")]
        ),
        public_key=root_key.public_key(),
        signer_key=root_key,
        ca=True,
    )
    root_pem = root_cert.public_bytes(serialization.Encoding.PEM)
    root_der = root_cert.public_bytes(serialization.Encoding.DER)
    assert any(
        cert.public_bytes(serialization.Encoding.DER) == root_der
        for cert in x509.load_pem_x509_certificates(root_pem)
    )

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = _certificate(
        common_name="localhost",
        issuer_name=root_cert.subject,
        public_key=leaf_key.public_key(),
        signer_key=root_key,
        ca=False,
    )

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        system_fragment = tmp / "10-system-ca-roots.pem"
        staging_fragment = tmp / "20-staging-ca-roots.pem"
        system_fragment.write_bytes(root_pem)
        staging_fragment.write_bytes(staging_pem)
        fragments = sorted(tmp.glob("*.pem"))
        combined = "\n".join(path.read_text(encoding="utf-8") for path in fragments)
        bundle = tmp / "staging-ca-roots.pem"
        bundle.write_text(combined, encoding="utf-8")

        loaded = x509.load_pem_x509_certificates(bundle.read_bytes())
        loaded_der = {cert.public_bytes(serialization.Encoding.DER) for cert in loaded}
        assert root_der in loaded_der
        for cert in staging_certs:
            assert cert.public_bytes(serialization.Encoding.DER) in loaded_der

        client_ctx = ssl.create_default_context(cafile=str(bundle))
        client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        trusted_der = set(client_ctx.get_ca_certs(binary_form=True))
        assert root_der in trusted_der
        for cert in staging_certs:
            assert cert.public_bytes(serialization.Encoding.DER) in trusted_der

        cert_file = tmp / "server.pem"
        key_file = tmp / "server.key"
        cert_file.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
        key_file.write_bytes(
            leaf_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        server_ctx.load_cert_chain(str(cert_file), str(key_file))
        client_sock, server_sock = socket.socketpair()

        def serve():
            with server_ctx.wrap_socket(server_sock, server_side=True) as tls:
                assert tls.recv(1) == b"x"
                tls.sendall(b"ok")

        worker = threading.Thread(target=serve)
        worker.start()
        try:
            with client_ctx.wrap_socket(client_sock, server_hostname="localhost") as tls:
                tls.sendall(b"x")
                assert tls.recv(2) == b"ok"
        finally:
            client_sock.close()
            worker.join(timeout=5)
        assert not worker.is_alive()


def main():
    test_render_declares_combined_staging_bundle_and_production_system_roots()
    test_assemble_composition_covers_public_roots_and_staging_ca_offline()
    print("agentgateway_trust_bundle_tests=pass")


if __name__ == "__main__":
    main()
