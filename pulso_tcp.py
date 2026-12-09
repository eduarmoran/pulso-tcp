#!/usr/bin/env python3
"""Pulso TCP · Diseñada y construida por Cristian Maureira."""
import argparse
import base64
import contextlib
import dataclasses
import datetime as dt
import functools
import hashlib
import hmac
import http.server
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlsplit

VERSION = "1.1.1"
PROTOCOL = b"pulso-tcp/1"
CHUNK = 1024 * 1024
GIB = 1024 ** 3
MAX_FRAME = 8192
MAX_STREAMS = 64
TEMPLATE = Path(__file__).with_name("panel.html")
FONT = Path(__file__).with_name("LiberationSerif-Regular.ttf")
FONT_LICENSE = Path(__file__).with_name("FONT-LICENSE.txt")


class TransferError(Exception):
    pass


def write_frame(conn, data):
    payload = json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode()
    if len(payload) > MAX_FRAME:
        raise TransferError("Mensaje de control demasiado grande.")
    conn.sendall(struct.pack("!I", len(payload)) + payload)


def read_exact(conn, count):
    result = bytearray(count)
    view = memoryview(result)
    offset = 0
    while offset < count:
        received = conn.recv_into(view[offset:])
        if not received:
            raise TransferError("El extremo remoto cerró la conexión.")
        offset += received
    return bytes(result)


def read_frame(conn):
    length, = struct.unpack("!I", read_exact(conn, 4))
    if not 0 < length <= MAX_FRAME:
        raise TransferError("Longitud de mensaje de control inválida.")
    data = json.loads(read_exact(conn, length))
    if not isinstance(data, dict):
        raise TransferError("El mensaje de control debe ser un objeto.")
    return data


def expect(conn, key):
    message = read_frame(conn)
    if key not in message:
        raise TransferError(str(message.get("error", "Respuesta inesperada del receptor.")))
    return message[key]


def proof(key, role, *parts):
    return hmac.new(key, b"\0".join((PROTOCOL, role, *parts)), "sha256").digest()


def authenticate_client(conn, key):
    nonce = read_exact(conn, 32)
    challenge = secrets.token_bytes(32)
    conn.sendall(challenge + proof(key, b"sender", nonce, challenge))
    if not hmac.compare_digest(read_exact(conn, 32), proof(key, b"receiver", nonce, challenge)):
        raise TransferError("El receptor no pudo autenticarse. Revisa la clave.")


def authenticate_receiver(conn, key):
    nonce = secrets.token_bytes(32)
    conn.sendall(nonce)
    message = read_exact(conn, 64)
    challenge, signature = message[:32], message[32:]
    if not hmac.compare_digest(signature, proof(key, b"sender", nonce, challenge)):
        raise TransferError("Clave de sesión incorrecta.")
    conn.sendall(proof(key, b"receiver", nonce, challenge))


def region(size, streams, index):
    start = size * index // streams
    return start, size * (index + 1) // streams - start


def file_hash(fd):
    with os.fdopen(os.dup(fd), "rb") as file:
        digest = hashlib.sha256()
        for block in iter(functools.partial(file.read, 4 * CHUNK), b""):
            digest.update(block)
        return digest.hexdigest()


def file_version(fd):
    info = os.fstat(fd)
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns


def safe_name(name):
    if (not isinstance(name, str) or name in ("", ".", "..") or
            "/" in name or "\\" in name or any(ord(ch) < 32 for ch in name) or
            len(os.fsencode(name)) > 255):
        raise TransferError("El nombre de destino debe ser un nombre de archivo simple.")
    return name


def data_size(value):
    match = re.fullmatch(r"([1-9][0-9]{0,9})([MGT])(?:IB)?", value.upper())
    if not match:
        raise argparse.ArgumentTypeError("usa un entero positivo con M, G o T, por ejemplo 1G, 1T o 2T")
    amount, unit = match.groups()
    size = int(amount) * {"M": CHUNK, "G": GIB, "T": GIB * 1024}[unit]
    if size > 1_000_000 * GIB:
        raise argparse.ArgumentTypeError("el tamaño supera el máximo de 1.000.000 GiB")
    return size


def generate_file(args):
    requested = Path(args.archivo).expanduser()
    target = requested.parent.resolve() / requested.name
    if os.path.lexists(target):
        raise TransferError("El archivo de prueba ya existe. Reúsalo o indica otro nombre.")
    if not target.parent.is_dir():
        raise TransferError(f"La carpeta de destino debe existir: {target.parent}")
    size = args.tamano
    available = shutil.disk_usage(target.parent).free
    if size > available:
        raise TransferError(f"Espacio insuficiente en {target.parent}: {available / GIB:.2f} GiB disponibles "
                            f"para {size / GIB:.2f} GiB de datos.")
    fd, name = tempfile.mkstemp(dir=target.parent, prefix=".pulso-generando-", suffix=".part")
    temp = Path(name)
    try:
        print(f"Generando {target.name} · {size:,} bytes de datos aleatorios", flush=True)
        written = 0
        next_update = time.monotonic() + 1
        with os.fdopen(fd, "wb") as file:
            while written < size:
                written += file.write(os.urandom(min(8 * CHUNK, size - written)))
                now = time.monotonic()
                if now >= next_update:
                    print(f"{100 * written / size:5.1f}% · {written / GIB:.2f} GiB escritos", flush=True)
                    next_update = now + 1
            file.flush()
            os.fsync(file.fileno())
        os.link(temp, target)
        temp.unlink()
        directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temp.unlink(missing_ok=True)
    print(f"Archivo listo · {target} · {size:,} bytes", flush=True)
    print("Usa esta misma ruta en ambas corridas.", flush=True)
    return 0


def read_key(args):
    key = Path(args.clave_archivo).read_bytes().strip() if args.clave_archivo else os.environ.get(
        "PULSO_CLAVE", ""
    ).encode()
    if not 16 <= len(key) <= 4096:
        raise TransferError("Configura una clave de al menos 16 bytes con --clave-archivo o PULSO_CLAVE.")
    return key


def received_ttl(conn):
    """Read the incoming handshake TTL Linux stores on an accepted TCP socket."""
    if conn.family == socket.AF_INET6:
        if conn.getpeername()[0].startswith("::ffff:"):
            family, recv_option, options, message = socket.IPPROTO_IP, 12, 9, socket.IP_TTL
        else:
            family, recv_option, options, message = socket.IPPROTO_IPV6, 51, 6, 52
    else:
        family, recv_option, options, message = socket.IPPROTO_IP, 12, 9, socket.IP_TTL
    # The legacy PKTOPTIONS getsockopt returns native cmsghdr records.
    header = struct.Struct("@Nii")
    align = struct.calcsize("@N")
    try:
        conn.setsockopt(family, recv_option, 1)
        try:
            data = conn.getsockopt(family, options, 128)
        finally:
            conn.setsockopt(family, recv_option, 0)
    except OSError:
        return None
    position = 0
    while position + header.size <= len(data):
        length, level, kind = header.unpack_from(data, position)
        if length < header.size or position + length > len(data):
            break
        if (level, kind) == (family, message) and length >= header.size + 4:
            ttl, = struct.unpack_from("=i", data, position + header.size)
            return ttl if 1 <= ttl <= 255 else None
        position += (length + align - 1) // align * align
    return None


@dataclasses.dataclass(frozen=True)
class TCPInfo:
    acked: int | None = None
    segments: int | None = None
    rtt_ms: float | None = None
    pmtu: int | None = None
    mss: int | None = None
    retransmits: int | None = None


def tcp_info(conn):
    try:
        data = conn.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
    except OSError:
        return TCPInfo()

    def get(offset, fmt="I"):
        if offset + struct.calcsize(fmt) <= len(data):
            return struct.unpack_from("=" + fmt, data, offset)[0]
        return None

    # Linux UAPI struct tcp_info. New fields are appended by the kernel.
    rtt = get(68)
    return TCPInfo(get(120, "Q"), get(156), rtt / 1000 if rtt else None,
                   get(60) or None, get(16) or None, get(100))


def send_file(conn, fd, start, count, timeout, stop, progress):
    conn.setblocking(False)
    offset = start
    deadline = time.monotonic() + timeout
    try:
        while offset < start + count:
            if stop.is_set():
                raise TransferError("Envío cancelado.")
            try:
                sent = os.sendfile(conn.fileno(), fd, offset, min(8 * CHUNK, start + count - offset))
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("El socket de datos dejó de avanzar.")
                select.select([], [conn], [], min(remaining, 0.25))
                continue
            if not sent:
                raise TransferError("El archivo de origen se acortó durante la transferencia.")
            offset += sent
            progress.sent = offset - start
            deadline = time.monotonic() + timeout
    finally:
        conn.settimeout(timeout)


def receive_file(conn, fd, start, count):
    offset = start
    buffer = memoryview(bytearray(min(CHUNK, count))) if count else memoryview(b"")
    while offset < start + count:
        received = conn.recv_into(buffer[:min(len(buffer), start + count - offset)])
        if not received:
            raise TransferError("La conexión se cerró antes de recibir el rango completo.")
        pending = buffer[:received]
        while pending:
            written = os.pwrite(fd, pending, offset)
            if not written:
                raise TransferError("La escritura en destino no avanzó.")
            offset += written
            pending = pending[written:]


class Incoming:
    def __init__(self, root, name, size, streams, first, timeout, verify_timeout):
        self.final = root / name
        if os.path.lexists(self.final):
            raise TransferError("El archivo de destino ya existe.")
        self.fd, temp = tempfile.mkstemp(dir=root, prefix=".pulso-", suffix=".part")
        self.temp = Path(temp)
        try:
            os.ftruncate(self.fd, size)
        except BaseException:
            os.close(self.fd)
            self.temp.unlink(missing_ok=True)
            raise
        self.size = size
        self.streams = streams
        self.timeout = timeout
        self.verify_timeout = verify_timeout
        self.ident = secrets.token_hex(24)
        self.condition = threading.Condition()
        self.claimed = {0}
        self.connections = {0: first}
        self.finished = set()
        self.error = None
        self.closed = threading.Event()

    def join(self, index, conn):
        with self.condition:
            if self.error:
                raise TransferError(self.error)
            if type(index) is not int or not 1 <= index < self.streams or index in self.claimed:
                raise TransferError("Índice de flujo inválido o duplicado.")
            self.claimed.add(index)
            self.connections[index] = conn
            self.condition.notify_all()

    def abort(self, message, keep=None):
        with self.condition:
            if self.error is None:
                self.error = str(message)
            for conn in self.connections.values():
                if conn is not keep:
                    with contextlib.suppress(OSError):
                        conn.shutdown(socket.SHUT_RDWR)
            self.condition.notify_all()

    def detach(self, index):
        with self.condition:
            self.connections.pop(index)
            self.condition.notify_all()

    def handle_payload(self, conn, index):
        start, count = region(self.size, self.streams, index)
        timeout = self.timeout
        conn.settimeout(timeout)
        receive_file(conn, self.fd, start, count)
        write_frame(conn, {"received": count})
        with self.condition:
            self.finished.add(index)
            self.condition.notify_all()

    def finish(self, conn):
        with self.condition:
            ready = self.condition.wait_for(
                lambda: len(self.claimed) == self.streams or self.error, timeout=self.timeout)
            if not ready:
                raise TransferError("Faltan flujos para completar el archivo.")
            self.condition.wait_for(lambda: len(self.finished) == self.streams or self.error)
            if self.error:
                raise TransferError(self.error)
        conn.settimeout(self.verify_timeout)
        begin = time.monotonic()
        os.fsync(self.fd)
        actual = file_hash(self.fd)
        expected = expect(conn, "sha256")
        if not isinstance(expected, str) or not expected.isascii() or not hmac.compare_digest(actual, expected):
            raise TransferError("SHA-256 no coincide. El archivo temporal se descartó.")
        # A hard link publishes under the final name atomically and cannot replace it.
        os.link(self.temp, self.final)
        self.temp.unlink()
        directory = os.open(self.final.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        write_frame(conn, {"verified": {"sha256": actual, "seconds": time.monotonic() - begin,
                                       "name": self.final.name}})

    def cleanup(self):
        with self.condition:
            self.condition.wait_for(lambda: not self.connections)
        try:
            os.close(self.fd)
            self.temp.unlink(missing_ok=True)
        finally:
            self.closed.set()


def listener(host, port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    conn = socket.socket(family, socket.SOCK_STREAM)
    try:
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            conn.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, int(host != "::"))
        conn.bind((host, port))
        conn.listen(MAX_STREAMS * 2)
        return conn
    except BaseException:
        conn.close()
        raise


def serve(args, key):
    root = Path(args.destino).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    lock = threading.Lock()
    handshakes = threading.BoundedSemaphore(MAX_STREAMS * 2)
    active = None

    def connection(conn, address):
        nonlocal active
        session = None
        index = None
        try:
            conn.settimeout(min(15, args.timeout))
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            authenticate_receiver(conn, key)
            request = read_frame(conn)
            ttl = received_ttl(conn)
            if request.get("operation") == "start":
                name = safe_name(request.get("name"))
                size, streams = request.get("size"), request.get("streams")
                if type(size) is not int or not 0 <= size <= args.max_gib * GIB:
                    raise TransferError("El archivo supera el límite configurado o su tamaño es inválido.")
                if type(streams) is not int or not 1 <= streams <= min(MAX_STREAMS, max(1, size)):
                    raise TransferError("Cantidad de flujos inválida para este archivo.")
                with lock:
                    if active:
                        raise TransferError("El receptor ya está ejecutando una transferencia.")
                    session = active = Incoming(root, name, size, streams, conn, args.timeout,
                                                args.timeout_verificacion)
                index = 0
                print(f"{address[0]} → {name} · {size:,} bytes · {streams} flujo(s)", flush=True)
                write_frame(conn, {"ready": {"id": session.ident, "ttl": ttl}})
            elif request.get("operation") == "join":
                with lock:
                    candidate = active
                    if candidate is None or request.get("id") != candidate.ident:
                        raise TransferError("Sesión inexistente.")
                    position = request.get("index")
                    candidate.join(position, conn)
                    session, index = candidate, position
                write_frame(conn, {"ready": {"ttl": ttl}})
            else:
                raise TransferError("Operación desconocida.")

            session.handle_payload(conn, index)
            if index == 0:
                session.finish(conn)
                print(f"Verificado · {session.final}", flush=True)
        except (OSError, TransferError, ValueError, UnicodeError) as error:
            if session:
                session.abort(error, keep=conn)
            with contextlib.suppress(OSError, TransferError):
                conn.settimeout(2)
                write_frame(conn, {"error": str(error)[:1000]})
            if index == 0:
                print(f"Transferencia fallida · {error}", file=sys.stderr, flush=True)
        finally:
            conn.close()
            handshakes.release()
            if session:
                session.detach(index)
                if index == 0:
                    try:
                        session.cleanup()
                    finally:
                        with lock:
                            active = None

    def interrupt(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    try:
        with listener(args.escuchar, args.puerto) as sock:
            print(f"Pulso TCP · receptor en {sock.getsockname()[0]} puerto {sock.getsockname()[1]}",
                  f"Destino · {root}", sep="\n", flush=True)
            while True:
                conn, address = sock.accept()
                if handshakes.acquire(blocking=False):
                    threading.Thread(target=connection, args=(conn, address), daemon=True).start()
                else:
                    conn.close()
    finally:
        with lock:
            unfinished = active
            if unfinished:
                unfinished.abort("El receptor se está deteniendo.")
        if unfinished:
            unfinished.closed.wait(timeout=5)


@dataclasses.dataclass
class Flow:
    conn: socket.socket
    ttl: int | None
    peer: tuple
    local: tuple
    length: int
    sent: int = 0
    done_at: float | None = None
    baseline: TCPInfo | None = None
    last: TCPInfo | None = None
    last_acked: int = 0
    last_segments: int | None = None
    final_info: TCPInfo | None = None


def median(values):
    values = sorted(v for v in values if v is not None)
    if not values:
        return None
    middle = len(values) // 2
    return values[middle] if len(values) % 2 else (values[middle - 1] + values[middle]) / 2


def minimum(values):
    return min((v for v in values if v is not None), default=None)


def counter_delta(value, before):
    if value is None or before is None:
        return None
    return (value - before) % (2**32)


def display_address(address):
    return f"[{address[0]}]:{address[1]}" if ":" in address[0] else f"{address[0]}:{address[1]}"


def is_loopback(address):
    ip = ipaddress.ip_address(address[0].split("%", 1)[0])
    return (getattr(ip, "ipv4_mapped", None) or ip).is_loopback


class Run:
    def __init__(self, args, source, name, size):
        self.lock = threading.Lock()
        self.samples = []
        self.data = {
            "version": VERSION, "file": source.name, "target": name, "size": size,
            "streams": args.flujos, "peer": f"{args.host}:{args.puerto}", "start": dt.datetime.now(
                dt.timezone.utc).isoformat(timespec="seconds"), "state": "preparing",
            "error": None, "duration": None, "peak_bps": None, "average_bps": None,
            "sha256": None, "verify_seconds": None, "destination": None, "flows": [],
            "interval": args.intervalo, "loopback": False,
            "copy_started_utc": None, "copy_ended_utc": None,
        }

    def change(self, **kwargs):
        with self.lock:
            self.data.update(kwargs)

    def view(self, after=0):
        with self.lock:
            return {**self.data, "samples": self.samples[after:], "sample_count": len(self.samples)}

    def monitor(self, flows, start, now, final=False):
        seconds = now - start
        current = []
        acked_now = []
        segments = []
        rows = []
        for index, flow in enumerate(flows):
            info = flow.final_info or tcp_info(flow.conn)
            base = flow.baseline
            received = flow.length if flow.done_at is not None else None
            if received is None and info.acked is not None and base.acked is not None:
                received = min(flow.length, flow.sent, max(0, info.acked - base.acked))
            if received is not None:
                flow.last_acked = max(flow.last_acked, received)
            acked_now.append(flow.last_acked if received is not None or flow.last_acked else None)
            current.append(info)
            segments.append(counter_delta(info.segments, flow.last_segments))
            total_segments = counter_delta(info.segments, base.segments)
            flow.last_segments = info.segments
            flow.last = info
            rows.append({
                "index": index + 1, "source": display_address(flow.local),
                "peer": display_address(flow.peer), "length": flow.length, "acked": acked_now[-1],
                "ttl": flow.ttl, "rtt_ms": info.rtt_ms, "pmtu": info.pmtu, "mss": info.mss,
                "segments": total_segments,
                "retransmits": counter_delta(info.retransmits, base.retransmits),
            })
        total_acked = sum(acked_now) if all(value is not None for value in acked_now) else None
        with self.lock:
            before = self.samples[-1] if self.samples else None
            elapsed = seconds - (before["t"] if before else 0)
            if elapsed <= 0:
                return
            previous_bytes = before["bytes"] if before else 0
            throughput = None
            if total_acked is not None and previous_bytes is not None:
                throughput = max(0, total_acked - previous_bytes) * 8 / elapsed
            pps = sum(segments) / elapsed if all(value is not None for value in segments) else None
            ttls = [flow.ttl for flow in flows]
            available_ttl = [value for value in ttls if value is not None]
            sample = {
                "t": seconds, "bytes": total_acked, "bps": throughput, "pps": pps,
                "rtt": median(info.rtt_ms for info in current),
                "ttl": median(available_ttl),
                "ttl_low": min(available_ttl, default=None),
                "ttl_high": max(available_ttl, default=None),
                "pmtu": minimum(info.pmtu for info in current),
            }
            self.samples.append(sample)
            self.data["flows"] = rows
            peak = self.data["peak_bps"]
            if throughput is not None and (peak is None or throughput > peak):
                self.data["peak_bps"] = throughput
            if final:
                self.data["duration"] = seconds
                self.data["average_bps"] = self.data["size"] * 8 / seconds
                self.data["state"] = "verifying"
            return sample


def dashboard(run, template, port):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            # The dashboard is intended for localhost and SSH local forwarding.
            host = self.headers.get("Host", "")
            if host not in {f"127.0.0.1:{self.server.server_port}",
                            f"localhost:{self.server.server_port}"}:
                self.send_error(403)
                return
            url = urlsplit(self.path)
            try:
                if url.path == "/":
                    body = make_page(template, run.view(), live=True).encode()
                    mime = "text/html; charset=utf-8"
                elif url.path == "/estado":
                    after = int(parse_qs(url.query).get("desde", [0])[0])
                    if after < 0:
                        raise ValueError()
                    body = json.dumps(run.view(after), ensure_ascii=True).encode()
                    mime = "application/json; charset=utf-8"
                else:
                    self.send_error(404)
                    return
            except ValueError:
                self.send_error(400)
                return
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.15}, daemon=True)
    thread.start()
    return server


def make_page(template, data, live=False):
    payload = json.dumps({"live": live, "run": data}, ensure_ascii=True, allow_nan=False)
    payload = payload.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return template.replace("/*__PULSO_DATA__*/", payload, 1)


def save_report(path, template, run):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".pulso-report-", suffix=".tmp")
    temp = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(make_page(template, run.view()))
        os.link(temp, path)
    finally:
        temp.unlink(missing_ok=True)


class ReportReader(HTMLParser):
    def __init__(self):
        super().__init__()
        self.reading_data = False
        self.data = None

    def handle_starttag(self, tag, attrs):
        if tag == "script" and dict(attrs).get("id") == "pulso-data":
            self.reading_data = True

    def handle_endtag(self, tag):
        if tag == "script":
            self.reading_data = False

    def handle_data(self, data):
        if self.reading_data:
            self.data = data


def report_result(path):
    reader = ReportReader()
    reader.feed(Path(path).expanduser().read_text(encoding="utf-8"))
    reader.close()
    try:
        result = json.loads(reader.data or "")["run"]
        if result["state"] != "verified":
            raise TransferError(f"{path} no registra una copia verificada.")
        if (not re.fullmatch(r"[0-9a-f]{64}", result["sha256"]) or
                type(result["size"]) is not int or result["size"] < 0 or
                type(result["streams"]) is not int or not 1 <= result["streams"] <= MAX_STREAMS or
                not isinstance(result["peer"], str) or
                not all(type(result[key]) in (float, int) and math.isfinite(result[key]) and result[key] >= 0
                        for key in ("average_bps", "duration", "verify_seconds"))):
            raise ValueError
    except (KeyError, TypeError, ValueError, OverflowError):
        raise TransferError(f"{path} no contiene un resultado válido de Pulso TCP.") from None
    return result


def compare_reports(args):
    base, sample = map(report_result, (args.base, args.prueba))
    if (base["sha256"], base["size"]) != (sample["sha256"], sample["size"]):
        raise TransferError("Los informes corresponden a archivos distintos (tamaño o SHA-256 diferente).")
    print(f"Mismo archivo verificado · {base['size']:,} bytes · SHA-256 {base['sha256']}")
    if base["peer"] != sample["peer"]:
        print(f"Receptores distintos · base {base['peer']} · prueba {sample['peer']}")
    else:
        print(f"Receptor TCP · {base['peer']}")
    print(f"{'Métrica':<24}{'Base':>15}{'Prueba':>15}")
    print(f"{'Flujos TCP':<24}{base['streams']:>15}{sample['streams']:>15}")
    for label, key, scale in (("Throughput medio Gb/s", "average_bps", 1e9),
                              ("Tiempo de copia s", "duration", 1),
                              ("Verificación s", "verify_seconds", 1)):
        print(f"{label:<24}{base[key] / scale:>15.3f}{sample[key] / scale:>15.3f}")
    if base["average_bps"]:
        print(f"Relación de throughput · {sample['average_bps'] / base['average_bps']:.2f}×")
    return 0


def open_flow(args, key, name, size, index, peer=None, ident=None):
    conn = socket.create_connection(
        (peer or args.host, args.puerto), timeout=min(15, args.timeout),
        source_address=(args.origen, 0) if args.origen else None,
    )
    try:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        authenticate_client(conn, key)
        if index == 0:
            message = {"operation": "start", "name": name, "size": size, "streams": args.flujos}
        else:
            message = {"operation": "join", "id": ident, "index": index}
        write_frame(conn, message)
        reply = expect(conn, "ready")
        return Flow(conn, reply["ttl"], conn.getpeername(), conn.getsockname(),
                    region(size, args.flujos, index)[1]), reply.get("id")
    except BaseException:
        conn.close()
        raise


def display_progress(sample, size):
    if not sample:
        return

    def value(key, scale, fmt, unit):
        number = sample[key]
        return f"{number / scale:{fmt}} {unit}" if number is not None else "s/d"

    copied = sample["bytes"]
    percentage = f"{(100 * copied / size if size else 100):5.1f}%" if copied is not None else "  s/d "
    line = (f"{sample['t']:7.2f}s {percentage} · {value('bps', 1e9, '6.2f', 'Gb/s')} · "
            f"{value('rtt', 1, '.2f', 'ms')} RTT · {value('pps', 1, ',.0f', 'seg/s')} · "
            f"{value('ttl', 1, 'g', 'TTL')} · {value('pmtu', 1, '.0f', 'B PMTU')}")
    if sys.stdout.isatty():
        print("\r" + line + "\033[K", end="", flush=True)
    else:
        print(line, flush=True)


def transfer(args, key, fd, name, run, original):
    size = original[0]
    stop = threading.Event()
    flows = []
    with contextlib.ExitStack() as stack:
        primary, ident = open_flow(args, key, name, size, 0)
        stack.callback(primary.conn.close)
        flows.append(primary)
        if args.flujos > 1:
            peer = primary.peer[0]
            if len(primary.peer) == 4 and primary.peer[3]:
                peer = f"{peer}%{primary.peer[3]}"
            with ThreadPoolExecutor(args.flujos - 1) as pool:
                futures = [pool.submit(open_flow, args, key, name, size, i, peer, ident)
                           for i in range(1, args.flujos)]
                failure = None
                for future in futures:
                    try:
                        flow, _ = future.result()
                        flows.append(flow)
                        stack.callback(flow.conn.close)
                    except Exception as error:
                        failure = failure or error
                if failure:
                    raise failure

        if file_version(fd) != original:
            raise TransferError("El archivo de origen cambió durante la preparación.")
        for flow in flows:
            flow.baseline = tcp_info(flow.conn)
            flow.last_segments = flow.baseline.segments
        start_gate = threading.Event()

        def send_part(index, flow):
            start, count = region(size, len(flows), index)
            start_gate.wait()
            try:
                send_file(flow.conn, fd, start, count, args.timeout, stop, flow)
                if expect(flow.conn, "received") != count:
                    raise TransferError("El receptor confirmó una longitud distinta.")
                flow.final_info = tcp_info(flow.conn)
                flow.done_at = time.monotonic()
            except BaseException:
                stop.set()
                for entry in flows:
                    with contextlib.suppress(OSError):
                        entry.conn.shutdown(socket.SHUT_RDWR)
                raise

        def sample_periodically():
            while not stop.wait(args.intervalo):
                now = time.monotonic()
                if all(flow.done_at is not None for flow in flows):
                    return
                display_progress(run.monitor(flows, started, now), size)

        print("Origen por flujo · " + " · ".join(
            f"{index}: {display_address(flow.local)}" for index, flow in enumerate(flows, start=1)
        ), flush=True)
        with ThreadPoolExecutor(len(flows)) as pool:
            pending = [pool.submit(send_part, index, flow) for index, flow in enumerate(flows)]
            wall_start = dt.datetime.now(dt.timezone.utc)
            started = time.monotonic()
            run.change(state="copying", peer=display_address(primary.peer), loopback=is_loopback(primary.peer),
                       copy_started_utc=wall_start.isoformat(timespec="milliseconds"))
            start_gate.set()
            sampler = threading.Thread(target=sample_periodically, daemon=True)
            sampler.start()
            try:
                print(f"Inicio de copia UTC · {wall_start.isoformat(timespec='milliseconds')}", flush=True)
                for operation in pending:
                    operation.result()
            except KeyboardInterrupt:
                for flow in flows:
                    with contextlib.suppress(OSError):
                        flow.conn.shutdown(socket.SHUT_RDWR)
                raise
            finally:
                stop.set()
                sampler.join()
        ended = max(flow.done_at for flow in flows)
        wall_end = wall_start + dt.timedelta(seconds=ended - started)
        run.change(copy_ended_utc=wall_end.isoformat(timespec="milliseconds"))
        sample = run.monitor(flows, started, ended, final=True)
        # A periodic sample may have landed on the same tick as the last acknowledgement.
        if sample is None:
            elapsed = ended - started
            run.change(duration=elapsed, average_bps=size * 8 / elapsed, state="verifying")
        else:
            display_progress(sample, size)
        if sys.stdout.isatty():
            print()
        print(f"Fin de copia UTC · {wall_end.isoformat(timespec='milliseconds')}", flush=True)
        print("Verificando SHA-256 y persistencia en destino…", flush=True)
        primary.conn.settimeout(args.timeout_verificacion)
        verify_start = ended
        if file_version(fd) != original:
            raise TransferError("El archivo de origen cambió durante la copia.")
        digest = file_hash(fd)
        if file_version(fd) != original:
            raise TransferError("El archivo de origen cambió durante la verificación.")
        write_frame(primary.conn, {"sha256": digest})
        result = expect(primary.conn, "verified")
        if result.get("sha256") != digest:
            raise TransferError("La confirmación final contiene un SHA-256 inesperado.")
        run.change(state="verified", sha256=digest, verify_seconds=time.monotonic() - verify_start,
                   destination=result.get("name"))


def copy(args, key):
    source = Path(args.archivo).expanduser().resolve()
    if not source.is_file():
        raise TransferError("El origen debe ser un archivo regular.")
    name = safe_name(args.nombre or Path(args.archivo).name)
    font_data = base64.b64encode(FONT.read_bytes()).decode("ascii")
    font_license = FONT_LICENSE.read_text(encoding="utf-8").replace("--", "–")
    template = (TEMPLATE.read_text(encoding="utf-8")
                .replace("/*__PULSO_FONT__*/", font_data, 1)
                .replace("__PULSO_FONT_LICENSE__", font_license, 1))
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    report = Path(args.informe or f"pulso-{stamp}-{secrets.token_hex(3)}.html").expanduser().resolve()
    if report.suffix.lower() != ".html":
        raise TransferError("El informe debe usar la extensión .html.")
    if os.path.lexists(report):
        raise TransferError("El informe ya existe. Elige otro nombre.")
    if args.sin_panel and args.mantener_panel:
        raise TransferError("--mantener-panel requiere que el panel esté habilitado.")
    with source.open("rb") as file:
        fd = file.fileno()
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise TransferError("El origen debe ser un archivo regular.")
        original = file_version(fd)
        if args.flujos > max(1, original[0]):
            raise TransferError("La cantidad de flujos supera los bytes del archivo. Usa menos flujos.")
        run = Run(args, source, name, original[0])
        server = None
        try:
            if not args.sin_panel:
                server = dashboard(run, template, args.panel)
                print(f"Panel en vivo · http://127.0.0.1:{server.server_port}/", flush=True)
            print(f"{source.name} · {original[0]:,} bytes · {args.flujos} flujo(s)", flush=True)
            if args.esperar:
                print(f"El envío comienza en {args.esperar:g} s.", flush=True)
                time.sleep(args.esperar)
            transfer(args, key, fd, name, run, original)
        except (OSError, TransferError, ValueError, KeyboardInterrupt) as error:
            message = str(error) or "Operación interrumpida."
            run.change(state="failed", error=message)
            print(f"Transferencia fallida · {message}", file=sys.stderr, flush=True)
        finally:
            try:
                save_report(report, template, run)
                print(f"Informe HTML · {report}", flush=True)
                result = run.view()
                if result["state"] == "verified":
                    print(f"Copia verificada · {result['average_bps'] / 1e9:.3f} Gb/s de media · "
                          f"{result['duration']:.3f} s de copia · {result['verify_seconds']:.3f} s de verificación",
                          flush=True)
                    print(f"SHA-256 · {result['sha256']}", flush=True)
                if server and args.mantener_panel:
                    print("Panel disponible hasta Ctrl+C.", flush=True)
                    try:
                        threading.Event().wait()
                    except KeyboardInterrupt:
                        pass
            finally:
                if server:
                    server.shutdown()
                    server.server_close()
    return 0 if run.view()["state"] == "verified" else 1


def number_between(low, high, cast):
    def parse(text):
        try:
            number = cast(text)
        except ValueError:
            raise argparse.ArgumentTypeError("ingresa un número válido") from None
        if not math.isfinite(number) or not low <= number <= high:
            raise argparse.ArgumentTypeError(f"ingresa un valor entre {low} y {high}")
        return number
    return parse


class PulsoArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, add_help=False,
                         formatter_class=argparse.RawDescriptionHelpFormatter, **kwargs)
        self.add_argument("-h", "-help", "--help", action="help",
                          help="muestra esta ayuda y termina")


def main():
    parser = PulsoArgumentParser(
        description="Pulso TCP · copia de archivos y medición de flujos TCP en Linux.",
        epilog=(
            "Genera un archivo de prueba si lo necesitas. Puedes usar un respaldo existente.\n"
            "  python3 pulso_tcp.py generar prueba.bin --tamano 1G\n\n"
            "Levanta el receptor en Azure.\n"
            "  python3 pulso_tcp.py servidor --destino ./recibidos --clave-archivo pulso.clave\n\n"
            "Envía el archivo desde el datacenter. Sustituye IP_AZURE por la IP del receptor.\n"
            "  python3 pulso_tcp.py cliente IP_AZURE prueba.bin --clave-archivo pulso.clave --flujos 1\n\n"
            "Usa la misma clave en ambos equipos. Usa -help después de un comando para ver sus opciones.\n"
            "Diseñada y construida por Cristian Maureira."
        ),
    )
    parser.add_argument("--version", action="version", version=f"Pulso TCP {VERSION}")
    commands = parser.add_subparsers(dest="mode", required=True)
    receiver = commands.add_parser(
        "servidor", help="recibir archivos y validar su SHA-256",
        description="Levanta el receptor TCP en el equipo donde se guardarán las copias.",
        epilog=(
            "Ejecuta en Azure.\n"
            "  python3 pulso_tcp.py servidor --destino ./recibidos --clave-archivo pulso.clave\n\n"
            "Usa la misma clave y el mismo puerto en cliente y servidor.\n"
            "Para recibir un archivo de 2 TiB, agrega --max-gib 2048."
        ),
    )
    sender = commands.add_parser(
        "cliente", help="enviar un archivo y generar el informe HTML",
        description="Copia un archivo existente a un receptor de Pulso TCP.",
        epilog=(
            "Para comparar una y ocho conexiones, reutiliza el archivo de origen.\n"
            "  python3 pulso_tcp.py cliente IP_AZURE prueba.bin --clave-archivo pulso.clave \\\n"
            "    --flujos 1 --nombre prueba-1f.bin --informe uno.html\n"
            "  python3 pulso_tcp.py cliente IP_AZURE prueba.bin --clave-archivo pulso.clave \\\n"
            "    --flujos 8 --nombre prueba-8f.bin --informe ocho.html\n\n"
            "Sustituye IP_AZURE por la IP del receptor."
        ),
    )
    generator = commands.add_parser(
        "generar", help="crear un archivo real de prueba en disco",
        description="Crea un archivo de datos aleatorios que puedes usar en varias transferencias.",
        epilog=(
            "Elige un tamaño y usa ese mismo archivo en ambas corridas.\n"
            "  python3 pulso_tcp.py generar prueba-1g.bin --tamano 1G\n"
            "  python3 pulso_tcp.py generar prueba-1t.bin --tamano 1T\n"
            "  python3 pulso_tcp.py generar prueba-2t.bin --tamano 2T\n\n"
            "G y T representan GiB y TiB. El archivo ocupa espacio real en disco."
        ),
    )
    comparator = commands.add_parser(
        "comparar", help="comparar dos informes del mismo archivo verificado",
        description="Compara tiempos y throughput de dos copias con el mismo SHA-256.",
        epilog="  python3 pulso_tcp.py comparar uno.html ocho.html",
    )
    generator.add_argument("archivo", help="ruta del nuevo archivo de prueba; la carpeta debe existir")
    generator.add_argument("--tamano", type=data_size, required=True,
                           help="tamaño binario, por ejemplo 1G, 1T, 2T o 64G (M/G/T = MiB/GiB/TiB)")
    comparator.add_argument("base", help="primer informe HTML verificado, por ejemplo el de 1 flujo")
    comparator.add_argument("prueba", help="segundo informe HTML verificado, por ejemplo el de 8 flujos")
    for command in (receiver, sender):
        command.add_argument("--puerto", type=number_between(1, 65535, int), default=5501,
                             help="puerto TCP de la transferencia (5501)")
        command.add_argument("--clave-archivo",
                             help="ruta del archivo con la clave compartida en ambos equipos; alternativa: PULSO_CLAVE")
        command.add_argument("--timeout", type=number_between(2, 3600, float), default=60,
                             help="máximo de inactividad de socket en segundos (60)")
        command.add_argument("--timeout-verificacion", type=number_between(2, 86400, float), default=1800,
                             help="espera de la confirmación final en segundos (1800)")
    receiver.add_argument("--escuchar", default="0.0.0.0", help="IP local del receptor (0.0.0.0)")
    receiver.add_argument("--destino", required=True, help="carpeta donde guardar los archivos")
    receiver.add_argument("--max-gib", type=number_between(1, 1_000_000, int), default=1024,
                          help="tamaño permitido por archivo en GiB (1024); usa 2048 para 2T")
    sender.add_argument("host", help="dirección IPv4, IPv6 o nombre DNS del receptor")
    sender.add_argument("archivo", help="archivo local que se copiará")
    sender.add_argument("--flujos", type=number_between(1, MAX_STREAMS, int), default=1,
                        help="conexiones TCP de datos en paralelo (1 a 64)")
    sender.add_argument("--nombre", help="nombre de destino, útil para comparar corridas")
    sender.add_argument("--origen", help="IP local para las conexiones de datos")
    sender.add_argument("--intervalo", type=number_between(0.1, 60, float), default=0.5,
                        help="intervalo de muestreo en segundos (0.5)")
    sender.add_argument("--panel", type=number_between(0, 65535, int), default=0,
                        help="puerto HTTP de loopback, 0 elige uno libre")
    sender.add_argument("--sin-panel", action="store_true", help="solo terminal e informe")
    sender.add_argument("--mantener-panel", action="store_true", help="mantener el panel hasta Ctrl+C")
    sender.add_argument("--esperar", type=number_between(0, 600, float), default=0,
                        help="segundos antes de iniciar la transferencia")
    sender.add_argument("--informe", help="ruta del informe HTML")
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.exit(2, "Pulso TCP requiere Linux.\n")
    try:
        if args.mode == "generar":
            return generate_file(args)
        if args.mode == "comparar":
            return compare_reports(args)
        key = read_key(args)
        if args.mode == "servidor":
            serve(args, key)
        else:
            return copy(args, key)
    except KeyboardInterrupt:
        return 130
    except (OSError, TransferError, UnicodeError) as error:
        print(f"Pulso TCP · {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
