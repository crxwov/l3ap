#!/usr/bin/env python3
"""Loopback-isolated Hysteria 2 vs l3ap/2 A/B benchmark.

The runnable benchmark is Linux-only because it uses disposable network
namespaces and applies netem only to their private veth pair. The self-test is
portable and uses only localhost.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import http.server
import ipaddress
import json
import math
import os
import secrets
import signal
import shutil
import socket
import socketserver
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


ORIGIN_PORT = 18080
L3AP_SERVER_PORT = 18443
HY2_SERVER_PORT = 18444
L3AP_SOCKS_PORT = 10808
HY2_SOCKS_PORT = 10809
L3AP_PATH = "/api/v1/sync"
MAX_TRANSFER_BYTES = 128 * 1024 * 1024
BODY_CHUNK = b"L3AP-HY2-AB-" * 5461


class OriginHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LocalBench"
    sys_version = ""

    def log_message(self, _format: str, *_args: object) -> None:
        return

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/health" or parsed.path == "/latency":
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return
        if parsed.path != "/download":
            self.send_error(404)
            return
        try:
            count = int(parse_qs(parsed.query).get("bytes", ["0"])[0])
        except ValueError:
            self.send_error(400)
            return
        if count < 0 or count > MAX_TRANSFER_BYTES:
            self.send_error(413)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(count))
        self.send_header("Connection", "close")
        self.end_headers()
        left = count
        block = b"D" * (64 * 1024)
        while left:
            chunk = block[: min(left, len(block))]
            self.wfile.write(chunk)
            left -= len(chunk)

    def do_POST(self) -> None:
        if urlsplit(self.path).path != "/upload":
            self.send_error(404)
            return
        try:
            left = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            left = -1
        if left < 0 or left > MAX_TRANSFER_BYTES:
            self.send_error(413)
            return
        received = 0
        while received < left:
            block = self.rfile.read(min(64 * 1024, left - received))
            if not block:
                self.send_error(400)
                return
            received += len(block)
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()


class ThreadedHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def read_exact(sock: socket.socket, count: int) -> bytes:
    out = bytearray()
    while len(out) < count:
        block = sock.recv(count - len(out))
        if not block:
            raise ConnectionError("socket closed early")
        out.extend(block)
    return bytes(out)


def socks_connect(proxy: tuple[str, int], target: tuple[str, int], timeout: float = 10.0) -> socket.socket:
    sock = socket.create_connection(proxy, timeout=timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        if read_exact(sock, 2) != b"\x05\x00":
            raise ConnectionError("SOCKS5 no-auth negotiation failed")
        host, port = target
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            encoded = host.encode("idna")
            if len(encoded) > 255:
                raise ValueError("target hostname too long")
            req = b"\x05\x01\x00\x03" + bytes([len(encoded)]) + encoded
        else:
            atyp = b"\x01" if addr.version == 4 else b"\x04"
            req = b"\x05\x01\x00" + atyp + addr.packed
        sock.sendall(req + port.to_bytes(2, "big"))
        head = read_exact(sock, 4)
        if head[0] != 5 or head[1] != 0:
            raise ConnectionError("SOCKS5 CONNECT failed")
        if head[3] == 1:
            read_exact(sock, 4)
        elif head[3] == 3:
            read_exact(sock, 1 + read_exact(sock, 1)[0])
        elif head[3] == 4:
            read_exact(sock, 16)
        else:
            raise ConnectionError("SOCKS5 returned an unknown address type")
        read_exact(sock, 2)
        return sock
    except Exception:
        sock.close()
        raise


def http_request(
    proxy: tuple[str, int],
    target: tuple[str, int],
    method: str,
    path: str,
    body_bytes: int = 0,
    timeout_sec: float = 10.0,
) -> int:
    sock = socks_connect(proxy, target, timeout=timeout_sec)
    response: http.client.HTTPResponse | None = None
    try:
        headers = [f"{method} {path} HTTP/1.1", f"Host: {target[0]}:{target[1]}", "Connection: close"]
        if method == "POST":
            headers.append(f"Content-Length: {body_bytes}")
        sock.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii"))
        start = time.perf_counter()
        if method == "POST":
            left = body_bytes
            while left:
                chunk = BODY_CHUNK[: min(left, len(BODY_CHUNK))]
                sock.sendall(chunk)
                left -= len(chunk)
        response = http.client.HTTPResponse(sock)
        response.begin()
        if method == "GET" and path.startswith("/download"):
            received = 0
            while True:
                block = response.read(64 * 1024)
                if not block:
                    break
                received += len(block)
            if received != int(parse_qs(urlsplit(path).query)["bytes"][0]):
                raise IOError("download byte count mismatch")
        else:
            response.read()
            received = body_bytes if method == "POST" else 2
        elapsed = max(time.perf_counter() - start, 1e-9)
        if method == "POST" and response.status != 204:
            raise IOError("upload request failed")
        if method == "GET" and response.status != 200:
            raise IOError("GET request failed")
        return received
    finally:
        if response is not None:
            response.close()
        sock.close()


def percentile(values: list[float], percentile_value: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("percentile needs samples")
    index = max(0, math.ceil(percentile_value * len(ordered)) - 1)
    return ordered[min(index, len(ordered) - 1)]


def latency_p95_equals_max(sample_count: int) -> bool:
    return sample_count > 0 and math.ceil(0.95 * sample_count) == sample_count


def one_download(
    proxy: tuple[str, int], target: tuple[str, int], count: int, timeout_sec: float = 10.0,
) -> tuple[float, int]:
    started = time.perf_counter()
    received = http_request(proxy, target, "GET", f"/download?bytes={count}", timeout_sec=timeout_sec)
    elapsed = max(time.perf_counter() - started, 1e-9)
    return (received * 8 / elapsed / 1_000_000, received)


def run_workloads(
    proxy: tuple[str, int],
    target: tuple[str, int],
    latency_requests: int,
    download_bytes: int,
    upload_bytes: int,
    streams: int,
    warmup_bytes: int,
    timeout_sec: float = 10.0,
) -> dict[str, float | int]:
    if download_bytes % streams:
        raise ValueError("download size must divide evenly across streams")
    one_download(proxy, target, warmup_bytes, timeout_sec)
    http_request(proxy, target, "POST", "/upload", warmup_bytes, timeout_sec)

    latency_samples: list[float] = []
    for _ in range(latency_requests):
        started = time.perf_counter()
        http_request(proxy, target, "GET", "/latency", timeout_sec=timeout_sec)
        latency_samples.append((time.perf_counter() - started) * 1000)

    down_mbps, down_bytes = one_download(proxy, target, download_bytes, timeout_sec)

    upload_started = time.perf_counter()
    up_bytes = http_request(proxy, target, "POST", "/upload", upload_bytes, timeout_sec)
    upload_elapsed = max(time.perf_counter() - upload_started, 1e-9)
    up_mbps = up_bytes * 8 / upload_elapsed / 1_000_000

    each_stream = download_bytes // streams
    multi_started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=streams) as pool:
        multi_results = list(pool.map(lambda _: one_download(proxy, target, each_stream, timeout_sec), range(streams)))
    multi_elapsed = max(time.perf_counter() - multi_started, 1e-9)
    multi_bytes = sum(item[1] for item in multi_results)
    if multi_bytes != download_bytes:
        raise IOError("multi-stream byte count mismatch")

    return {
        "latency_p50_ms": round(percentile(latency_samples, 0.50), 3),
        "latency_p95_ms": round(percentile(latency_samples, 0.95), 3),
        "download_mbps": round(down_mbps, 3),
        "download_bytes": down_bytes,
        "upload_mbps": round(up_mbps, 3),
        "upload_bytes": up_bytes,
        "multistream_mbps": round(multi_bytes * 8 / multi_elapsed / 1_000_000, 3),
        "multistream_bytes": multi_bytes,
    }


def summarize_samples(
    rows: list[dict[str, object]], loss_pct: float, metric_names: tuple[str, ...],
) -> dict[str, dict[str, object]]:
    by_transport: dict[str, dict[str, object]] = {}
    for arm in ("l3ap2", "hysteria2"):
        attempts = [row for row in rows if row.get("loss_pct") == loss_pct and row.get("transport") == arm]
        successful = [row for row in attempts if row.get("status") == "ok" and isinstance(row.get("metrics"), dict)]
        medians = {
            metric: round(statistics.median(float(row["metrics"][metric]) for row in successful), 3)
            if successful else None
            for metric in metric_names
        }
        by_transport[arm] = {
            "attempts": len(attempts),
            "successes": len(successful),
            "failures": len(attempts) - len(successful),
            **medians,
        }
    return by_transport


class DirectSocksHandler(socketserver.StreamRequestHandler):
    """Minimal localhost-only SOCKS5 CONNECT server used by --self-test."""

    def handle(self) -> None:
        try:
            version, method_count = read_exact(self.request, 2)
            if version != 5:
                return
            read_exact(self.request, method_count)
            self.request.sendall(b"\x05\x00")
            version, command, _reserved, atyp = read_exact(self.request, 4)
            if version != 5 or command != 1:
                return
            if atyp == 1:
                host = socket.inet_ntop(socket.AF_INET, read_exact(self.request, 4))
            elif atyp == 3:
                host = read_exact(self.request, read_exact(self.request, 1)[0]).decode("idna")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, read_exact(self.request, 16))
            else:
                return
            port = int.from_bytes(read_exact(self.request, 2), "big")
            upstream = socket.create_connection((host, port), timeout=5)
            self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            with upstream:
                sockets = [self.request, upstream]
                while True:
                    readable, _, _ = __import__("select").select(sockets, [], [], 5)
                    if not readable:
                        return
                    for source in readable:
                        data = source.recv(64 * 1024)
                        if not data:
                            return
                        (upstream if source is self.request else self.request).sendall(data)
        except (ConnectionError, OSError, ValueError):
            return


class ThreadedSocksServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def self_test() -> None:
    origin = ThreadedHTTPServer(("127.0.0.1", 0), OriginHandler)
    origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
    origin_thread.start()
    socks = ThreadedSocksServer(("127.0.0.1", 0), DirectSocksHandler)
    socks_thread = threading.Thread(target=socks.serve_forever, daemon=True)
    socks_thread.start()
    try:
        target = ("127.0.0.1", origin.server_address[1])
        metrics = run_workloads(
            ("127.0.0.1", socks.server_address[1]), target,
            latency_requests=3, download_bytes=128 * 1024, upload_bytes=64 * 1024,
            streams=2, warmup_bytes=8 * 1024, timeout_sec=5,
        )
        assert metrics["download_bytes"] == 128 * 1024
        assert metrics["upload_bytes"] == 64 * 1024
        assert metrics["multistream_bytes"] == 128 * 1024
        assert float(metrics["download_mbps"]) > 0
        assert float(metrics["latency_p95_ms"]) >= float(metrics["latency_p50_ms"])
        assert latency_p95_equals_max(12)
        assert not latency_p95_equals_max(20)
        assert parse_args(["--timeout-sec", "600"]).timeout_sec == 600
        summary = summarize_samples([
            {"loss_pct": 0.0, "transport": "l3ap2", "status": "ok", "metrics": {"download_mbps": 10.0}},
            {"loss_pct": 0.0, "transport": "l3ap2", "status": "error"},
            {"loss_pct": 0.0, "transport": "hysteria2", "status": "ok", "metrics": {"download_mbps": 20.0}},
        ], 0.0, ("download_mbps",))
        assert summary["l3ap2"]["attempts"] == 2
        assert summary["l3ap2"]["successes"] == 1
        assert summary["l3ap2"]["failures"] == 1
        assert summary["l3ap2"]["download_mbps"] == 10.0
        assert summary["hysteria2"]["attempts"] == 1
        assert result_exit_code({"samples": [{"status": "ok"}, {"status": "ok"}]}) == 0
        assert result_exit_code({"samples": [{"status": "error"}, {"status": "error"}]}) == 1
        assert result_exit_code({"samples": []}) == 1
    finally:
        socks.shutdown()
        socks.server_close()
        origin.shutdown()
        origin.server_close()
    print("self-test: localhost workload, timeout, sample counts, p95 labeling, and error exit code passed")


def parse_losses(raw: str) -> list[float]:
    try:
        values = [float(part.strip()) for part in raw.split(",")]
    except ValueError as exc:
        raise argparse.ArgumentTypeError("loss values must be comma-separated percentages") from exc
    if not values or len(values) > 8 or any(value < 0 or value > 50 for value in values):
        raise argparse.ArgumentTypeError("use 1 to 8 loss percentages in the range 0..50")
    if len(set(values)) != len(values):
        raise argparse.ArgumentTypeError("loss percentages must be unique")
    return values


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="fair local Hysteria 2 vs l3ap/2 A/B benchmark")
    parser.add_argument("--hysteria-bin", type=Path, help="local Hysteria 2 executable")
    parser.add_argument("--l3ap-bin", type=Path, help="local l3ap CLI executable")
    parser.add_argument("--loss-pct", type=parse_losses, default=parse_losses("0,5,10,15"), help="symmetric veth loss, e.g. 0,5,10,15")
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--latency-requests", type=int, default=12)
    parser.add_argument("--download-mib", type=int, default=8)
    parser.add_argument("--upload-mib", type=int, default=4)
    parser.add_argument("--streams", type=int, default=4)
    parser.add_argument("--warmup-kib", type=int, default=256)
    parser.add_argument("--timeout-sec", type=int, default=900,
                        help="per-arm wall-clock budget and socket operation timeout (60..7200 seconds)")
    parser.add_argument("--json-out", type=Path, help="write result JSON here instead of stdout")
    parser.add_argument("--self-test", action="store_true", help="run a localhost-only workload check")
    return parser.parse_args(argv)


def minimal_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C",
        "LC_ALL": "C",
    }
    if extra:
        env.update(extra)
    return env


def run_checked(command: list[str], *, env: dict[str, str] | None = None) -> None:
    result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            env=minimal_env() if env is None else env, check=False)
    if result.returncode != 0:
        raise RuntimeError("local namespace setup command failed")


def private_write(path: Path, contents: str) -> None:
    fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(contents)


class LocalNamespaces:
    def __init__(self) -> None:
        suffix = secrets.token_hex(3)
        self.client_ns = "l3ac" + suffix
        self.server_ns = "l3as" + suffix
        self.client_if = "lac" + suffix
        self.server_if = "las" + suffix
        subnet_octet = int(suffix[-2:], 16)
        base = ipaddress.ip_network(f"10.253.{subnet_octet}.0/30")
        addresses = list(base.hosts())
        self.client_ip = str(addresses[0])
        self.server_ip = str(addresses[1])
        self.created: list[str] = []
        self.ip: str | None = None
        self.tc: str | None = None
        self.host_veth_created = False

    def create(self) -> None:
        ip = shutil.which("ip")
        tc = shutil.which("tc")
        if not ip or not tc:
            raise RuntimeError("Linux iproute2 (ip and tc) is required")
        self.ip = ip
        self.tc = tc
        run_checked([ip, "netns", "add", self.client_ns])
        self.created.append(self.client_ns)
        run_checked([ip, "netns", "add", self.server_ns])
        self.created.append(self.server_ns)
        run_checked([ip, "link", "add", self.client_if, "type", "veth", "peer", "name", self.server_if])
        self.host_veth_created = True
        run_checked([ip, "link", "set", self.client_if, "netns", self.client_ns])
        run_checked([ip, "link", "set", self.server_if, "netns", self.server_ns])
        self._ip(self.client_ns, "addr", "add", f"{self.client_ip}/30", "dev", self.client_if)
        self._ip(self.server_ns, "addr", "add", f"{self.server_ip}/30", "dev", self.server_if)
        for namespace, interface in ((self.client_ns, self.client_if), (self.server_ns, self.server_if)):
            self._ip(namespace, "link", "set", "lo", "up")
            self._ip(namespace, "link", "set", interface, "up")

    def _ip(self, namespace: str, *args: str) -> None:
        run_checked([self.ip, "-n", namespace, *args])

    def set_loss(self, loss_pct: float) -> None:
        if loss_pct == 0:
            for namespace, interface in ((self.client_ns, self.client_if), (self.server_ns, self.server_if)):
                subprocess.run([self.ip, "netns", "exec", namespace, self.tc, "qdisc", "del", "dev", interface, "root"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=minimal_env(), check=False)
            return
        for namespace, interface in ((self.client_ns, self.client_if), (self.server_ns, self.server_if)):
            run_checked([self.ip, "netns", "exec", namespace, self.tc, "qdisc", "replace", "dev", interface,
                         "root", "netem", "loss", f"{loss_pct:g}%"])

    def exec(self, namespace: str, command: list[str]) -> list[str]:
        return [self.ip, "netns", "exec", namespace, *command]

    def cleanup(self) -> None:
        cleanup_errors: list[str] = []
        if self.ip is not None and self.host_veth_created:
            for interface in (self.client_if, self.server_if):
                present = subprocess.run([self.ip, "link", "show", "dev", interface],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                         env=minimal_env(), check=False)
                if present.returncode == 0:
                    removed = subprocess.run([self.ip, "link", "del", "dev", interface],
                                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                             env=minimal_env(), check=False)
                    if removed.returncode != 0:
                        cleanup_errors.append("test veth")
            self.host_veth_created = False
        for namespace in reversed(self.created):
            if self.ip is None:
                break
            removed = subprocess.run([self.ip, "netns", "del", namespace], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, env=minimal_env(), check=False)
            if removed.returncode != 0:
                cleanup_errors.append("test namespace")
        self.created.clear()
        if cleanup_errors:
            raise RuntimeError("could not remove one or more isolated local test resources")


def wait_for_port(namespaces: LocalNamespaces, port: int, process: subprocess.Popen[bytes], timeout: float = 10.0) -> None:
    script = str(Path(__file__).resolve())
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"client process exited with status {process.returncode}")
        result = subprocess.run(
            namespaces.exec(namespaces.client_ns, [sys.executable, script, "--port-check", namespaces.client_ip, str(port)]),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=minimal_env(), check=False,
        )
        if result.returncode == 0:
            return
        time.sleep(0.1)
    raise TimeoutError("local SOCKS listener did not start")


def port_check(host: str, port: int) -> int:
    try:
        with socket.create_connection((host, port), timeout=0.25):
            return 0
    except OSError:
        return 1


def start_process(command: list[str], env: dict[str, str] | None = None) -> subprocess.Popen[bytes]:
    return subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=minimal_env() if env is None else env)


def stop_process(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


class SampleFailure(Exception):
    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


def workload_worker(argv: list[str]) -> int:
    if len(argv) != 10:
        print(json.dumps({"status": "error", "error_type": "InvalidWorkerArguments"}))
        return 2
    proxy = (argv[0], int(argv[1]))
    target = (argv[2], int(argv[3]))
    latency_requests, download_bytes, upload_bytes, streams, warmup_bytes, timeout_sec = map(int, argv[4:])
    deadline = time.monotonic() + min(timeout_sec, 60)
    while True:
        try:
            http_request(proxy, target, "GET", "/latency", timeout_sec=timeout_sec)
            break
        except Exception as exc:
            if time.monotonic() >= deadline:
                print(json.dumps({"status": "error", "error_type": type(exc).__name__}))
                return 1
            time.sleep(0.1)
    try:
        metrics = run_workloads(proxy, target, latency_requests, download_bytes, upload_bytes,
                                streams, warmup_bytes, timeout_sec)
    except Exception as exc:
        print(json.dumps({"status": "error", "error_type": type(exc).__name__}))
        return 1
    print(json.dumps({"status": "ok", "metrics": metrics}))
    return 0


def run_workload_in_namespace(
    namespaces: LocalNamespaces,
    proxy: tuple[str, int],
    target: tuple[str, int],
    latency_requests: int,
    download_bytes: int,
    upload_bytes: int,
    streams: int,
    warmup_bytes: int,
    timeout_sec: int,
) -> dict[str, float | int]:
    command = namespaces.exec(
        namespaces.client_ns,
        [sys.executable, str(Path(__file__).resolve()), "--workload-worker",
         proxy[0], str(proxy[1]), target[0], str(target[1]), str(latency_requests),
         str(download_bytes), str(upload_bytes), str(streams), str(warmup_bytes), str(timeout_sec)],
    )
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=minimal_env(), check=False, timeout=timeout_sec, text=True)
    except subprocess.TimeoutExpired as exc:
        raise SampleFailure("TimeoutError") from exc
    try:
        payload = json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        raise SampleFailure("WorkloadWorkerFailed") from exc
    if result.returncode != 0 or payload.get("status") != "ok" or not isinstance(payload.get("metrics"), dict):
        kind = payload.get("error_type") if isinstance(payload, dict) else None
        if not isinstance(kind, str) or not kind.isidentifier():
            kind = "WorkloadWorkerFailed"
        raise SampleFailure(kind)
    return payload["metrics"]


def run_local_benchmark(args: argparse.Namespace) -> dict[str, object]:
    if sys.platform != "linux":
        raise RuntimeError("the full benchmark requires Linux network namespaces")
    if os.geteuid() != 0:
        raise RuntimeError("run the full benchmark with local root privileges for disposable namespaces")
    if args.hysteria_bin is None or args.l3ap_bin is None:
        raise RuntimeError("both --hysteria-bin and --l3ap-bin are required")
    hy2_bin = args.hysteria_bin.resolve()
    l3ap_bin = args.l3ap_bin.resolve()
    for binary in (hy2_bin, l3ap_bin):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError("both local protocol executables must exist and be executable")
    if args.repetitions < 1 or args.repetitions > 20:
        raise RuntimeError("repetitions must be in the range 1..20")
    if args.latency_requests < 1 or args.latency_requests > 100:
        raise RuntimeError("latency-requests must be in the range 1..100")
    if any(value < 1 or value > 128 for value in (args.download_mib, args.upload_mib)):
        raise RuntimeError("transfer sizes must be in the range 1..128 MiB")
    if args.streams < 1 or args.streams > 16 or args.download_mib * 1024 * 1024 % args.streams:
        raise RuntimeError("streams must be 1..16 and divide the download byte count")
    if args.warmup_kib < 1 or args.warmup_kib > 4096:
        raise RuntimeError("warmup-kib must be in the range 1..4096")
    if args.timeout_sec < 60 or args.timeout_sec > 7200:
        raise RuntimeError("timeout-sec must be in the range 60..7200")

    ip = shutil.which("ip")
    tc = shutil.which("tc")
    openssl = shutil.which("openssl")
    if not ip or not tc or not openssl:
        raise RuntimeError("Linux iproute2 and openssl are required")

    download_bytes = args.download_mib * 1024 * 1024
    upload_bytes = args.upload_mib * 1024 * 1024
    warmup_bytes = args.warmup_kib * 1024
    namespaces = LocalNamespaces()
    children: list[subprocess.Popen[bytes]] = []
    rows: list[dict[str, object]] = []
    try:
        namespaces.create()
        with tempfile.TemporaryDirectory(prefix="l3ap-hy2-ab-") as temp_raw:
            temp = Path(temp_raw)
            cert = temp / "local-cert.pem"
            key = temp / "local-key.pem"
            run_checked([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                         "-keyout", str(key), "-out", str(cert), "-days", "1", "-nodes", "-subj", "/CN=localhost",
                         "-addext", "subjectAltName=DNS:localhost"])
            os.chmod(key, 0o600)
            l3ap_psk = secrets.token_hex(32)
            hy2_auth = secrets.token_urlsafe(24)

            l3ap_config = {
                "listen_host": namespaces.server_ip,
                "listen_port": L3AP_SERVER_PORT,
                "tunnel_path": L3AP_PATH,
                "psk_hex": l3ap_psk,
                "cert_path": str(cert),
                "key_path": str(key),
                "allow_any_lane": False,
                "shape_streams": True,
            }
            l3ap_config_path = temp / "l3ap-server.json"
            private_write(l3ap_config_path, json.dumps(l3ap_config))

            hy2_server_config = "\n".join([
                f"listen: {json.dumps(f'{namespaces.server_ip}:{HY2_SERVER_PORT}')}",
                "tls:",
                f"  cert: {json.dumps(str(cert))}",
                f"  key: {json.dumps(str(key))}",
                "auth:",
                "  type: password",
                f"  password: {json.dumps(hy2_auth)}",
                "",
            ])
            hy2_server_config_path = temp / "hysteria-server.yaml"
            private_write(hy2_server_config_path, hy2_server_config)
            hy2_client_config = "\n".join([
                f"server: {json.dumps(f'{namespaces.server_ip}:{HY2_SERVER_PORT}')}",
                f"auth: {json.dumps(hy2_auth)}",
                "tls:",
                "  sni: localhost",
                "  insecure: true",
                "socks5:",
                f"  listen: {json.dumps(f'{namespaces.client_ip}:{HY2_SOCKS_PORT}')}",
                "  disableUDP: true",
                "",
            ])
            hy2_client_config_path = temp / "hysteria-client.yaml"
            private_write(hy2_client_config_path, hy2_client_config)

            origin_command = namespaces.exec(
                namespaces.server_ns,
                [sys.executable, str(Path(__file__).resolve()), "--origin-worker", namespaces.server_ip, str(ORIGIN_PORT)],
            )
            children.append(start_process(origin_command))
            server_commands = [
                namespaces.exec(namespaces.server_ns, [str(l3ap_bin), "server", "--config", str(l3ap_config_path)]),
                namespaces.exec(namespaces.server_ns, [str(hy2_bin), "server", "-c", str(hy2_server_config_path)]),
            ]
            for command in server_commands:
                children.append(start_process(command))
            time.sleep(0.35)
            for child in children:
                if child.poll() is not None:
                    raise RuntimeError(f"local server process exited with status {child.returncode}")

            arm_ports = {"l3ap2": L3AP_SOCKS_PORT, "hysteria2": HY2_SOCKS_PORT}
            for loss_index, loss_pct in enumerate(args.loss_pct):
                namespaces.set_loss(loss_pct)
                for repetition in range(args.repetitions):
                    order = ["l3ap2", "hysteria2"] if (loss_index + repetition) % 2 == 0 else ["hysteria2", "l3ap2"]
                    for order_index, arm in enumerate(order):
                        client_process: subprocess.Popen[bytes] | None = None
                        stage = "start-client"
                        try:
                            if arm == "l3ap2":
                                env = minimal_env({"L3AP_PSK": l3ap_psk})
                                client_command = namespaces.exec(
                                    namespaces.client_ns,
                                    [str(l3ap_bin), "client", "--server", f"{namespaces.server_ip}:{L3AP_SERVER_PORT}",
                                     "--sni", "localhost", "--path", L3AP_PATH, "--lane", "h3", "--frag=true",
                                     "--insecure", "--socks", f"{namespaces.client_ip}:{L3AP_SOCKS_PORT}"],
                                )
                                client_process = start_process(client_command, env)
                            else:
                                client_command = namespaces.exec(
                                    namespaces.client_ns,
                                    [str(hy2_bin), "client", "-c", str(hy2_client_config_path)],
                                )
                                client_process = start_process(client_command)
                            stage = "wait-for-socks"
                            wait_for_port(namespaces, arm_ports[arm], client_process)
                            target = (namespaces.server_ip, ORIGIN_PORT)
                            proxy = (namespaces.client_ip, arm_ports[arm])
                            stage = "workloads"
                            metrics = run_workload_in_namespace(
                                namespaces, proxy, target, args.latency_requests, download_bytes,
                                upload_bytes, args.streams, warmup_bytes, args.timeout_sec,
                            )
                            rows.append({
                                "loss_pct": loss_pct,
                                "repetition": repetition + 1,
                                "order_index": order_index + 1,
                                "transport": arm,
                                "status": "ok",
                                "metrics": metrics,
                            })
                        except Exception as exc:
                            error_type = exc.kind if isinstance(exc, SampleFailure) else type(exc).__name__
                            rows.append({
                                "loss_pct": loss_pct,
                                "repetition": repetition + 1,
                                "order_index": order_index + 1,
                                "transport": arm,
                                "status": "error",
                                "error_stage": stage,
                                "error_type": error_type,
                            })
                        finally:
                            stop_process(client_process)

            summary: dict[str, object] = {}
            metric_names = ("latency_p50_ms", "latency_p95_ms", "download_mbps", "upload_mbps", "multistream_mbps")
            for loss_pct in args.loss_pct:
                summary[f"{loss_pct:g}%"] = summarize_samples(rows, loss_pct, metric_names)
            return {
                "method": "same local HTTP origin through two SOCKS5 clients; H3/UDP for both; balanced sequential A/B",
                "settings": {
                    "loss_pct_symmetric": args.loss_pct,
                    "repetitions": args.repetitions,
                    "latency_requests": args.latency_requests,
                    "download_bytes": download_bytes,
                    "upload_bytes": upload_bytes,
                    "multistream_total_bytes": download_bytes,
                    "streams": args.streams,
                    "warmup_bytes_each_direction": warmup_bytes,
                    "timeout_sec_per_sample_and_socket_operation": args.timeout_sec,
                    "latency_p95_method": "nearest-rank",
                    "latency_p95_equals_max": latency_p95_equals_max(args.latency_requests),
                },
                "summary_median": summary,
                "samples": rows,
                "notes": [
                    "all protocol servers, clients, and the HTTP origin run in disposable local namespaces with no default route",
                    "netem loss is applied symmetrically only to the client/server veth pair",
                    "metrics are application payload throughput; protocol wire overhead is not measured",
                    "this compares product defaults and does not isolate congestion-control or pacing differences",
                    "summary medians use successful samples only; compare attempts and successes before interpretation",
                    "latency p95 uses nearest-rank; with fewer than 20 requests it equals the maximum observed sample",
                    "client startup and protocol authentication happen before the measured workload",
                ],
            }
    finally:
        for child in reversed(children):
            stop_process(child)
        namespaces.cleanup()


def origin_worker(host: str, port: int) -> int:
    server = ThreadedHTTPServer((host, port), OriginHandler)
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
    return 0


def result_exit_code(result: dict[str, object]) -> int:
    rows = result.get("samples", [])
    if not isinstance(rows, list) or not rows:
        return 1
    return 0 if all(isinstance(row, dict) and row.get("status") == "ok" for row in rows) else 1


def interrupt_on_sigterm(_signum: int, _frame: object) -> None:
    raise KeyboardInterrupt()


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "--workload-worker":
        return workload_worker(raw_argv[1:])
    if len(raw_argv) == 3 and raw_argv[0] == "--port-check":
        return port_check(raw_argv[1], int(raw_argv[2]))
    if len(raw_argv) == 3 and raw_argv[0] == "--origin-worker":
        return origin_worker(raw_argv[1], int(raw_argv[2]))
    args = parse_args(raw_argv)
    if args.self_test:
        self_test()
        return 0
    signal.signal(signal.SIGTERM, interrupt_on_sigterm)
    try:
        result = run_local_benchmark(args)
    except KeyboardInterrupt:
        print("benchmark interrupted; local namespace cleanup attempted", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"benchmark failed: {type(exc).__name__}", file=sys.stderr)
        return 2
    rendered = json.dumps(result, indent=2)
    if args.json_out:
        args.json_out.write_text(rendered + "\n", encoding="utf-8")
        print(f"wrote benchmark summary to {args.json_out}")
    else:
        print(rendered)
    return result_exit_code(result)


if __name__ == "__main__":
    raise SystemExit(main())
