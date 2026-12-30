"""Bounded loopback-only HTTP and DNS exercise. Only matching EVE alerts go to stdout."""
import json
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def exchange(http_path, name, tcp_port=8080, udp_port=53):
    host = "127.0.0.1"
    with socket.socket() as server, socket.socket() as client:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, tcp_port))
        server.listen(1)
        client.settimeout(3)
        client.connect(server.getsockname())
        with server.accept()[0] as peer:
            peer.settimeout(3)
            request = f"GET {http_path} HTTP/1.1\r\nHost: minisoc.test\r\nConnection: close\r\n\r\n".encode()
            client.sendall(request)
            if peer.recv(2048) != request:
                raise ValueError("HTTP request mismatch")
            peer.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            if not client.recv(1024).startswith(b"HTTP/1.1 204"):
                raise ValueError("HTTP response mismatch")
    with socket.socket(type=socket.SOCK_DGRAM) as dns, socket.socket(type=socket.SOCK_DGRAM) as client:
        dns.settimeout(3)
        client.settimeout(3)
        dns.bind((host, udp_port))
        qname = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"
        question = qname + struct.pack("!HH", 1, 1)
        query = struct.pack("!6H", 140, 256, 1, 0, 0, 0) + question
        client.sendto(query, dns.getsockname())
        data, addr = dns.recvfrom(512)
        if data != query:
            raise ValueError("DNS question mismatch")
        response = struct.pack("!6H", 140, 0x8183, 1, 0, 0, 0) + question
        dns.sendto(response, addr)
        if client.recv(512) != response:
            raise ValueError("DNS response mismatch")


def run(directory, path, name):
    directory.mkdir()
    command = ["suricata", "-c", "/etc/suricata/suricata.yaml", "-S", "/lab/local.rules",
               "--pcap=lo", "--runmode=single", "-k", "none", "-l", str(directory),
               "--set", "unix-command.enabled=no", "--set", "pcap.0.promisc=no"]
    process = subprocess.Popen(command, stdout=sys.stderr, stderr=sys.stderr)
    try:
        for _ in range(150):
            if process.poll() is not None:
                raise RuntimeError("Suricata stopped during initialization")
            log = directory / "suricata.log"
            if log.exists() and "engine started" in log.read_text().lower():
                break
            time.sleep(0.1)
        else:
            raise TimeoutError("Suricata did not report readiness")
        exchange(path, name)
        time.sleep(2)
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=20)
    if process.returncode:
        raise RuntimeError("Suricata capture failed")
    events = [json.loads(line) for line in (directory / "eve.json").read_text().splitlines()]
    if not any(e.get("event_type") == "flow" for e in events):
        raise RuntimeError("No captured flows. Control is inconclusive.")
    return [e for e in events if e["event_type"] == "alert"]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        if run(Path(tmp) / "control", "/minisoc/health-extra", "control.minisoc.test"):
            raise RuntimeError("Control generated an alert")
        alerts = run(Path(tmp) / "positive", "/minisoc/health", "probe.minisoc.test")
        if {a["alert"]["signature_id"] for a in alerts} != {9901401, 9901402}:
            raise RuntimeError("Missing HTTP or DNS signature")
        for alert in alerts:
            print(json.dumps(alert, separators=(",", ":")))


if __name__ == "__main__":
    main()
