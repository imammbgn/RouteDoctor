#!/usr/bin/env python3
"""Local Rust end-to-end check; requires permission to open loopback sockets."""
import argparse
import http.server
import os
from pathlib import Path
import queue
import shlex
import socket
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


def wait_line(lines, prefix, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            line = lines.get(timeout=0.25)
        except queue.Empty:
            continue
        if line.startswith("[ERROR]"):
            raise RuntimeError(line)
        if line.startswith(prefix):
            return line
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
        _, attack_lines = launch(["attack", "--advertise", "127.0.0.1", "--listen", f"127.0.0.1:{control}",
                                  "--socks-port", str(socks), "--probe", f"127.0.0.1:{target.server_port}"])
        pairing = wait_line(attack_lines, "[pivot] routedoctor pivot ")
        # Pairing credentials remain in memory and are not printed by this script.
        _, pivot_lines = launch(shlex.split(pairing.removeprefix("[pivot] "))[1:])
        wait_line(pivot_lines, "[READY]")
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
