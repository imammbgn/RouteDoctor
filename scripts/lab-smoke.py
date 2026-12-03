#!/usr/bin/env python3
"""Local Rust end-to-end check; requires permission to open loopback sockets."""
import argparse
import hashlib
import http.server
import os
from pathlib import Path
import queue
import shlex
import socket
import ssl
import subprocess
import threading
import time


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def read_exact(sock, size):
    result = b""
    while len(result) < size:
        part = sock.recv(size - len(result))
        if not part:
            raise RuntimeError("unexpected EOF")
        result += part
    return result


def drain(process, lines):
    for line in process.stdout:
        lines.put(line.rstrip("\r\n"))
    lines.put(None)


def wait_line(lines, prefix, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            line = lines.get(timeout=0.25)
        except queue.Empty:
            continue
        if line is None:
            raise RuntimeError(f"process exited before {prefix}")
        if line.startswith(prefix):
            return line
        if line.startswith("[ERROR]"):
            raise RuntimeError(line)
    raise TimeoutError(f"did not receive {prefix}")


class Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"routedoctor-rust-ok!\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/routedoctor"))
    args = parser.parse_args()
    binary = str(args.binary.resolve())
    processes = []
    target = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    control, socks = free_port(), free_port()
    while socks == control:
        socks = free_port()
    env = {**os.environ, "NO_COLOR": "1", "ROUTEDOCTOR_NO_BANNER": "1"}

    def launch(arguments):
        process = subprocess.Popen([binary, *arguments], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, bufsize=1, env=env)
        processes.append(process)
        lines = queue.Queue()
        threading.Thread(target=drain, args=(process, lines), daemon=True).start()
        return process, lines

    try:
        attack_process, attack_lines = launch(["attack", "--advertise", "127.0.0.1", "--listen", f"127.0.0.1:{control}",
                                               "--socks-port", str(socks), "--probe", f"127.0.0.1:{target.server_port}"])
        pairing = wait_line(attack_lines, "[pivot] routedoctor pivot ")
        # Pairing credentials remain in memory and are not printed by this script.
        arguments = shlex.split(pairing.removeprefix("[pivot] "))[1:]
        invalid = arguments.copy()
        invalid[invalid.index("--token") + 1] = "invalid"
        rejected, rejected_lines = launch(invalid)
        rejected.wait(timeout=10)
        assert rejected.returncode != 0, "invalid pairing token accepted"
        wait_line(rejected_lines, "[ERROR] pairing response:")
        wait_line(attack_lines, "[REJECTED] unpaired connection rejected or handshake timed out")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with context.wrap_socket(socket.create_connection(("127.0.0.1", control), timeout=5),
                                 server_hostname="routedoctor.local") as stalled:
            fingerprint = arguments[arguments.index("--fingerprint") + 1]
            if hashlib.sha256(stalled.getpeercert(binary_form=True)).hexdigest().upper() != fingerprint:
                raise RuntimeError("stalled connection fingerprint mismatch")
            pivots = [launch(arguments), launch(arguments)]
            deadline = time.monotonic() + 15
            ready = []
            ended = [False, False]
            while not ready and time.monotonic() < deadline:
                for index, (_, lines) in enumerate(pivots):
                    if ended[index]:
                        continue
                    try:
                        line = lines.get(timeout=0.1)
                    except queue.Empty:
                        continue
                    if line is None:
                        ended[index] = True
                    elif line.startswith("[READY]"):
                        ready.append(index)
            if len(ready) != 1:
                raise RuntimeError("no pivot became ready")
            winner = ready[0]
            pivot_process = pivots[winner][0]
            other, other_lines = pivots[1 - winner]
            other.wait(timeout=20)
            assert other.returncode != 0, "second pivot unexpectedly succeeded"
            while not ended[1 - winner]:
                line = other_lines.get(timeout=5)
                if line is None:
                    ended[1 - winner] = True
                else:
                    assert not line.startswith("[READY]"), "second pivot became ready"
        wait_line(attack_lines, "[OK] pivot ready")
        with socket.create_connection(("127.0.0.1", socks), timeout=10) as client:
            client.settimeout(25)
            client.sendall(b"\x05\x01\x00")
            assert read_exact(client, 2) == b"\x05\x00", "SOCKS greeting failed"
            client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + target.server_port.to_bytes(2, "big"))
            assert read_exact(client, 10)[1] == 0, "SOCKS connect rejected"
            client.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            client.shutdown(socket.SHUT_WR)
            response = b""
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                response += chunk
            assert b"routedoctor-rust-ok!" in response, "HTTP payload did not cross tunnel"
        with socket.create_connection(("127.0.0.1", socks), timeout=10) as client:
            client.settimeout(10)
            client.sendall(b"\x05\x01\x00")
            assert read_exact(client, 2) == b"\x05\x00"
            client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + target.server_port.to_bytes(2, "big"))
            assert read_exact(client, 10)[1] == 0
            pivot_process.terminate()
            pivot_process.wait(timeout=5)
            wait_line(attack_lines, "[ERROR] pivot control connection closed:", seconds=10)
            attack_process.wait(timeout=10)
            assert attack_process.returncode != 0, "attack did not fail after control disconnect"
            assert not client.recv(1), "active stream stayed open after control disconnect"
        print("PASS: two Rust processes paired; SOCKS5 request and HTTP response crossed TLS; half-close preserved.")
    finally:
        for process in reversed(processes):
            process.terminate()
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        target.shutdown()
        target.server_close()


if __name__ == "__main__":
    try:
        main()
    except PermissionError as error:
        raise SystemExit(f"Socket test could not run: {error}. Run on a host that permits loopback sockets.") from None
