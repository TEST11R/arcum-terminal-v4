#!/usr/bin/env python3
"""Run a disposable Arcum Auth authority and native Bridge HTTP smoke."""

import argparse
import base64
from contextlib import closing, contextmanager
import hashlib
import http.client
import http.server
import json
import os
import pathlib
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("auth_bin", type=pathlib.Path)
parser.add_argument("ssdb_bin", type=pathlib.Path)
parser.add_argument("test_bin", type=pathlib.Path)
parser.add_argument("lab_parent", type=pathlib.Path)
parser.add_argument("--auth-ssdb-bin", type=pathlib.Path,
                    help="provision a private SSDB rack for Auth and restart Auth before the Bridge smoke")
args = parser.parse_args()
lab = pathlib.Path(tempfile.mkdtemp(prefix="bridge-real-auth.", dir=args.lab_parent.resolve(strict=True)))
os.umask(0o077)
with socket.socket() as port:
    port.bind(("127.0.0.1", 0))
    backend_port = port.getsockname()[1]

class Proxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        if self.path != "/v1/oauth/introspect":
            self.send_error(404)
            return
        upstream = http.client.HTTPConnection("127.0.0.1", backend_port, timeout=4)
        try:
            upstream.request("POST", self.path, self.rfile.read(int(self.headers["Content-Length"])),
                             {"Content-Type": "application/json", "Authorization": self.headers["Authorization"]})
            response = upstream.getresponse()
            body = response.read()
            self.send_response(response.status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        finally:
            upstream.close()

def post(path, body, bearer=None):
    # Fixture provisioning may make multiple paced durable writes. Keep the
    # shorter HTTPS introspection deadline used by the Bridge test unchanged.
    timeout = 35 if args.auth_ssdb_bin is not None else 10
    conn = http.client.HTTPConnection("127.0.0.1", backend_port, timeout=timeout)
    try:
        headers = {"Content-Type": "application/json"}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        conn.request("POST", path, json.dumps(body), headers)
        response = conn.getresponse()
        data = response.read()
        if response.status != 200:
            raise RuntimeError(f"{path} returned HTTP {response.status}")
        return json.loads(data)
    except TimeoutError as error:
        raise RuntimeError(f"{path} exceeded the {timeout}s fixture setup deadline") from error
    finally:
        conn.close()

def secret_json(path, data):
    with path.open("x") as stream:
        json.dump(data, stream)

cert, key = lab / "ca.pem", lab / "tls.key"
subprocess.run(["openssl", "req", "-new", "-x509", "-nodes", "-days", "1",
                "-newkey", "rsa:2048", "-subj", "/CN=localhost", "-addext",
                "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert],
               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
leaf_key, leaf_csr, leaf_cert = lab / "leaf.key", lab / "leaf.csr", lab / "leaf.pem"
extensions = lab / "leaf.ext"
extensions.write_text("basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n")
subprocess.run(["openssl", "req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=localhost",
                "-keyout", leaf_key, "-out", leaf_csr], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
subprocess.run(["openssl", "x509", "-req", "-in", leaf_csr, "-CA", cert, "-CAkey", key, "-CAcreateserial",
                "-days", "1", "-extfile", extensions, "-out", leaf_cert], check=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.minimum_version = ssl.TLSVersion.TLSv1_3
tls.load_cert_chain(leaf_cert, leaf_key)
proxy.socket = tls.wrap_socket(proxy.socket, server_side=True)
thread = threading.Thread(target=proxy.serve_forever, daemon=True)
thread.start()
origin = f"https://localhost:{proxy.server_port}"
environment = {key: value for key, value in os.environ.items() if not key.startswith("ARCUM_")}
environment.update(
    ARCUM_BIND=f"127.0.0.1:{backend_port}",
    ARCUM_DATA=str(lab / "auth"),
    ARCUM_ISSUER=origin,
    ARCUM_WORKLOAD_SOCKET=str(lab / "workload.sock"),
)
def stop(process):
    if process.poll() is None:
        process.terminate()
        process.wait(timeout=10)


@contextmanager
def auth_rack():
    if args.auth_ssdb_bin is None:
        yield
        return
    binary = args.auth_ssdb_bin.resolve(strict=True)
    rack = lab / "auth-rack"
    subprocess.run([binary, "init", rack], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([binary, "enroll", rack, "auth", "private", "wake_window_ms=60000",
                    "wake_maximum=1000", "records=4096", "request_bytes=16384",
                    "output_bytes=65536"], check=True, stdout=subprocess.DEVNULL)
    connection = rack / "apps" / "auth" / "connection"
    if not connection.is_file():
        raise RuntimeError("Auth SSDB connection file missing")
    environment["ARCUM_SSDB_CONNECTION"] = str(connection)
    with (lab / "auth-ssdb.log").open("x") as logfile:
        engine = subprocess.Popen([binary, "serve", rack], stdout=logfile, stderr=logfile)
        try:
            deadline = time.monotonic() + 10
            while not any(path.is_socket() for path in rack.rglob("*.sock")):
                if engine.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("Auth SSDB engine did not start")
                time.sleep(0.05)
            yield
        finally:
            stop(engine)


def wait_authority(authority):
    deadline = time.monotonic() + 15
    while True:
        if authority.poll() is not None or time.monotonic() > deadline:
            raise RuntimeError("authority did not start")
        try:
            with socket.create_connection(("127.0.0.1", backend_port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)


print(f"Fixture directory: {lab}", flush=True)
with auth_rack(), (lab / "authority.log").open("x") as logfile:
    def start_authority():
        return subprocess.Popen([args.auth_bin.resolve(strict=True)], env=environment,
                                stdout=logfile, stderr=logfile)

    authority = start_authority()
    try:
        wait_authority(authority)
        user = "bridge-smoke"
        password = secrets.token_urlsafe(30)
        operator = post("/v1/bootstrap", {"name": user, "password": password})
        service = operator["access_token"]
        redirect = "http://127.0.0.1/callback"
        client = post("/v1/oauth/register", {"name": "bridge-smoke", "redirect_uris": [redirect], "public": True}, service)
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        audience = "https://bridge.example"

        def mint(resource):
            issued = post("/v1/oauth/authorize", {"client_id": client["client_id"], "redirect_uri": redirect,
                          "code_challenge": challenge, "scope": "openid", "consent": True, "resource": [resource]}, service)
            return post("/v1/oauth/token", {"grant_type": "authorization_code", "client_id": client["client_id"],
                        "code": issued["code"], "redirect_uri": redirect, "code_verifier": verifier}, None)["access_token"]
        revoked = mint(audience)
        post("/v1/oauth/revoke", {"token": revoked}, service)
        if args.auth_ssdb_bin is not None:
            # Mint the tokens exercised after restart with fresh operator
            # authority. Durable provisioning can outlast a bootstrap token.
            service = post("/v1/refresh", {
                "refresh_token": operator["refresh_token"],
            })["access_token"]
        wrong = mint("https://another.example")
        access = mint(audience)
        if args.auth_ssdb_bin is not None:
            stop(authority)
            authority = start_authority()
            wait_authority(authority)
            with closing(http.client.HTTPConnection("127.0.0.1", backend_port, timeout=10)) as conn:
                conn.request("GET", "/health")
                health_response = conn.getresponse()
                if health_response.status != 200 or json.loads(health_response.read()).get("storage") != "ssdb-grid":
                    raise RuntimeError("restarted Auth did not confirm native SSDB storage")
        metadata = post("/v1/oauth/introspect", {"token": access}, service)
        secret_json(lab / "credential.json", {"access_token": service})
        secret_json(lab / "ca.json", {"certificate_pem": cert.read_text()})
        secret_json(lab / "bridge.json", {"access": access, "wrong_audience": wrong, "revoked": revoked,
                    "config": {"origin": origin, "tenant": metadata["tenant"], "audience": audience, "scope": "openid",
                    "credential_file": str(lab / "credential.json"), "ca_certificate_file": str(lab / "ca.json"),
                    "accounts": [{"principal": metadata["principal_id"]}]}})
        state = lab / "ship-state"
        state.mkdir(mode=0o700)
        test_environment = dict(environment, ARCUM_AUTH_HTTP_FIXTURE=str(lab / "bridge.json"),
                                ARCUM_MAP_LAB=str(state),
                                ARCUM_SSDB_BIN=str(args.ssdb_bin.resolve(strict=True)))
        subprocess.run([args.test_bin.resolve(strict=True),
                        "--ignored", "--exact", "native_external_auth_http_flow", "--nocapture"],
                       env=test_environment, check=True)
    finally:
        stop(authority)
        proxy.shutdown()
        proxy.server_close()
