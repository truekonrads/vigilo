"""Public ToolNet TLS capability: real local controls, no scanner or outside IO."""
from __future__ import annotations

import asyncio
import json
import ssl
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from src.greybox_web.netcap import ToolNet
from src.greybox_web.netguard import BudgetExhausted, RunCancelled
from tests.greybox_web.test_policy_network import FakeResolver, _net, _scope

HOST = "tls.localhost"


@pytest.fixture
async def endpoint(tmp_path, monkeypatch, request):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    cp, kp = tmp_path / "cert.pem", tmp_path / "key.pem"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                   serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cp, kp)
    context.minimum_version = context.maximum_version = getattr(
        ssl.TLSVersion, getattr(request, "param", "TLSv1_2"))
    context.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
    seen, data = [], []
    context.set_servername_callback(lambda obj, name, ctx: seen.append(name))

    async def handler(reader, writer):
        try:
            data.append(await reader.read(1))
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=context)
    port = server.sockets[0].getsockname()[1]
    monkeypatch.setenv("SSL_CERT_FILE", str(cp))
    yield port, seen, data
    server.close()
    await server.wait_closed()
    kp.unlink()
    cp.unlink()


def capability(port, *, resolver=None, proxy=None):
    scope = _scope({"targets": [HOST, "other.lab.test", "127.0.0.1"],
                    "ports": [port], "rate_per_s": 20})
    net, rec, client = _net(scope, resolver=resolver or FakeResolver({
        HOST: ["127.0.0.1"]}), proxy=proxy)
    return ToolNet(net, {"tool": "tls.control"}), rec, client


TLS12 = {"minimum_version": "TLSv1.2", "maximum_version": "TLSv1.2"}


async def test_exact_offer_trusted_control_and_legacy_default(endpoint):
    port, seen, data = endpoint
    net, rec, client = capability(port)
    try:
        result = await net.tls(HOST, port, **TLS12,
                               ciphers=["ECDHE-ECDSA-AES128-GCM-SHA256"])
        assert result.state == "ok" and result.trusted is True
        assert result.protocol == "TLSv1.2"
        assert result.cipher == "ECDHE-ECDSA-AES128-GCM-SHA256"
        assert result.offered["ciphers"] == [result.cipher]
        assert result.offered["client_hello_available"] is True
        assert seen == [HOST] * 2
        assert client.budget.used == 2
        assert rec.rows[0].resolved_ip == "127.0.0.1"
        assert json.loads(rec.rows[0].response_body)["offered"] == result.offered
        assert rec.rows[0].tool == "tls.control"
        assert b"PRIVATE KEY" not in rec.rows[0].response_body
        legacy = await net.tls(HOST, port)
        assert legacy.state == "ok" and legacy.trusted is True
        assert legacy.certificate["dns_names"] == [HOST]
        assert client.budget.used == 4
        assert all(chunk == b"" for chunk in data)
    finally:
        await client.aclose()


@pytest.mark.parametrize("options", [
    {"minimum_version": "TLSv1.3", "maximum_version": "TLSv1.2"},
    {"minimum_version": "SSLv9"}, {"minimum_version": []},
    {"ciphers": []}, {"ciphers": "ALL"}, {"ciphers": ["ALL:@SECLEVEL=0"]},
    {"ciphers": ["X"] * 17}, {"ciphers": ["X" * 81]},
])
async def test_invalid_input_never_connects_or_echoes_configuration(endpoint, options):
    port, seen, _ = endpoint
    net, rec, client = capability(port)
    try:
        result = await net.tls(HOST, port, **options)
        assert result.state == "invalid"
        assert result.reason == "invalid_negotiation_options"
        assert seen == [] and client.budget.used == 1
        assert rec.rows[0].error == result.reason
        assert "SECLEVEL" not in rec.rows[0].response_body.decode()
    finally:
        await client.aclose()


@pytest.mark.parametrize("options,reason", [
    ({**TLS12, "ciphers": ["NOT-A-CIPHER"]}, "client_cipher_unavailable"),
    ({**TLS12, "ciphers": ["ECDHE-ECDSA-AES128-GCM-SHA256", "NOT-A-CIPHER"]},
     "client_cipher_unavailable"),
    ({"ciphers": ["TLS_AES_128_GCM_SHA256"]}, "tls13_cipher_selection_unavailable"),
    ({"minimum_version": "TLSv1", "maximum_version": "TLSv1"},
     "client_negotiation_unavailable"),
])
async def test_client_unavailable_is_not_server_rejection(endpoint, options, reason):
    port, seen, _ = endpoint
    net, rec, client = capability(port)
    try:
        result = await net.tls(HOST, port, **options)
        assert result.state == "unsupported" and result.reason == reason
        assert result.offered["client_hello_available"] is False
        assert seen == [] and client.budget.used == 1
        assert rec.rows[0].error == reason
    finally:
        await client.aclose()


@pytest.mark.parametrize("options", [
    {"minimum_version": "TLSv1.3", "maximum_version": "TLSv1.3"},
    {**TLS12, "ciphers": ["ECDHE-ECDSA-AES256-GCM-SHA384"]},
])
async def test_real_remote_negotiation_refusal_is_not_client_unavailable(endpoint, options):
    port, _, _ = endpoint
    net, rec, client = capability(port)
    try:
        result = await net.tls(HOST, port, **options)
        assert result.state in {"not_tls", "error"}
        assert result.offered["client_hello_available"] is True
        assert result.offered["ciphers"]
        assert result.trusted is None and client.budget.used == 1
        assert rec.rows[0].error == result.state
    finally:
        await client.aclose()


@pytest.mark.parametrize("sni,reason", [
    ("outside.test", "server_name_not_in_scope"),
    ("", "invalid_server_name"), ("..lab.test", "invalid_server_name"),
    ("secret\nvalue", "invalid_server_name"), ("x" * 254, "invalid_server_name"),
    ("tls.localhost..", "invalid_server_name"), (" 127.0.0.1", "invalid_server_name"),
])
async def test_sni_requires_scoped_bounded_name(endpoint, sni, reason):
    port, seen, _ = endpoint
    net, rec, client = capability(port)
    try:
        result = await net.tls("127.0.0.1", port, server_name=sni)
        assert result.state == "blocked" and result.reason == reason
        assert rec.rows[0].blocked and seen == []
        assert rec.rows[0].response_body is None
    finally:
        await client.aclose()


async def test_explicit_scoped_sni_and_wrong_hostname_control(endpoint):
    port, seen, _ = endpoint
    net, _, client = capability(port)
    try:
        result = await net.tls("127.0.0.1", port, server_name=HOST, **TLS12)
        assert result.state == "ok" and result.trusted is True
        wrong = await net.tls("127.0.0.1", port, server_name="other.lab.test", **TLS12)
        assert wrong.state == "ok" and wrong.trusted is False
        assert wrong.trust_error.startswith("certificate_verify_failed:")
        assert seen == [HOST] * 2 + ["other.lab.test"] * 2
    finally:
        await client.aclose()


@pytest.mark.parametrize("kind", ["outside", "port", "proxy", "metadata", "rebound", "mixed"])
async def test_endpoint_dns_and_proxy_refusals_are_audited(endpoint, kind):
    port, seen, _ = endpoint
    resolver = FakeResolver({HOST: ["127.0.0.1"]})
    net, rec, client = capability(port, resolver=resolver,
                                   proxy=object() if kind == "proxy" else None)
    try:
        host, target_port = HOST, port
        if kind == "outside":
            host = "outside.test"
        if kind == "port":
            target_port = port + 1
        if kind == "metadata":
            resolver.table[host] = ["169.254.169.254"]
        if kind == "rebound":
            first = await net.tls(host, port, **TLS12)
            assert first.state == "ok"
            resolver.table[host] = ["169.254.169.254"]
            seen.clear()
        if kind == "mixed":
            resolver.table[host] = ["127.0.0.1", "169.254.169.254"]
        result = await net.tls(host, target_port, **TLS12)
        assert result.state == "blocked" and seen == []
        assert rec.rows[-1].blocked and rec.rows[-1].block_reason == result.reason
    finally:
        await client.aclose()


@pytest.mark.parametrize("kind", ["cancelled", "budget", "between_handshakes", "paced_cancel"])
async def test_cancellation_and_each_connection_budget(endpoint, kind, monkeypatch):
    port, seen, _ = endpoint
    net, rec, client = capability(port)
    expected = RunCancelled
    if kind == "cancelled":
        client.budget.cancelled = True
    elif kind in {"budget", "between_handshakes"}:
        client.budget.max_requests = 0 if kind == "budget" else 1
        expected = BudgetExhausted
    else:
        async def cancel():
            client.budget.cancelled = True
        monkeypatch.setattr(net._net._rate, "acquire", cancel)
    try:
        with pytest.raises(expected):
            await net.tls(HOST, port, **TLS12)
        assert len(seen) == (1 if kind == "between_handshakes" else 0)
        assert rec.rows[-1].blocked
        assert rec.rows[-1].block_reason in {"run_cancelled", "budget_exhausted"}
        assert client.budget.used <= 1
    finally:
        await client.aclose()


@pytest.mark.parametrize("endpoint", ["TLSv1_3"], indirect=True)
async def test_tls13_exact_protocol_uses_default_suites_without_false_cipher_control(endpoint):
    port, _, _ = endpoint
    net, _, client = capability(port)
    try:
        result = await net.tls(HOST, port, minimum_version="TLSv1.3",
                               maximum_version="TLSv1.3")
        assert result.state == "ok" and result.protocol == "TLSv1.3"
        assert result.trusted is True
        assert result.cipher in result.offered["ciphers"]
        assert all(c.startswith("TLS_") for c in result.offered["ciphers"])
        assert result.offered["tls13_cipher_selection"] is False
    finally:
        await client.aclose()


async def test_default_trust_store_rejects_untrusted_local_chain(endpoint, monkeypatch):
    port, _, _ = endpoint
    net, _, client = capability(port)
    monkeypatch.delenv("SSL_CERT_FILE")
    try:
        result = await net.tls(HOST, port, **TLS12)
        assert result.state == "ok" and result.trusted is False
        assert result.trust_error.startswith("certificate_verify_failed:")
        assert result.certificate["self_signed"] is True
    finally:
        await client.aclose()


async def test_task_cancellation_while_paced_is_audited_without_connection(endpoint, monkeypatch):
    port, seen, _ = endpoint
    net, rec, client = capability(port)
    waiting = asyncio.Event()

    async def pause():
        waiting.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(net._net._rate, "acquire", pause)
    task = asyncio.create_task(net.tls(HOST, port, **TLS12))
    try:
        await asyncio.wait_for(waiting.wait(), timeout=2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert seen == [] and client.budget.used == 1
        assert rec.rows[-1].blocked and rec.rows[-1].block_reason == "run_cancelled"
    finally:
        task.cancel()
        await client.aclose()
