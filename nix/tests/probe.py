"""Echo server and client for the VM tests.

probe.py serve PORT                   echo TCP and UDP on every address
probe.py KIND,ADDRESS,PORT ...        try each target at once, print those that answer as JSON;
                                      KIND is tcp, udp or ping
probe.py late PORT SECONDS            answer one datagram after a delay
probe.py ask ADDRESS PORT SECONDS     exit 0 if one datagram is answered in time
probe.py flood ADDRESS PORT COUNT     send one datagram from each of COUNT ports
"""

import json
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

PATIENCE = 1.0


def serve_tcp(port: int) -> None:
    listener = socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True)
    while True:
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(PATIENCE)
            try:
                connection.sendall(connection.recv(64))
            except OSError:
                pass


def serve_udp(port: int) -> None:
    server = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
    server.bind(("::", port))
    while True:
        data, received, _, peer = server.recvmsg(64, 128)
        # Answer from the address that was asked, but let routing choose the interface.
        reply = [(level, kind, value[:16] + bytes(4)) for level, kind, value in received]
        try:
            server.sendmsg([data], reply, 0, peer)
        except OSError:
            pass


def answers(target: str) -> bool:
    protocol, address, port = target.split(",")
    if protocol == "ping":
        command = ["ping", "-c3", "-i0.2", f"-W{PATIENCE}", address]
        return subprocess.run(command, stdout=subprocess.DEVNULL, check=False).returncode == 0
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, kind) as client:
        client.settimeout(PATIENCE)
        try:
            client.connect((address, int(port)))
            client.sendall(b"ping")
            return client.recv(64) == b"ping"
        except OSError:
            return False


def flood(address: str, port: int, count: int) -> None:
    clients = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(count)]
    for client in clients:
        client.sendto(b"ping", (address, port))


if sys.argv[1] == "serve":
    threading.Thread(target=serve_tcp, args=(int(sys.argv[2]),), daemon=True).start()
    serve_udp(int(sys.argv[2]))
elif sys.argv[1] == "late":
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("0.0.0.0", int(sys.argv[2])))
        data, peer = server.recvfrom(64)
        time.sleep(float(sys.argv[3]))
        server.sendto(data, peer)
elif sys.argv[1] == "ask":
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(float(sys.argv[4]))
        client.sendto(b"ping", (sys.argv[2], int(sys.argv[3])))
        client.recvfrom(64)
elif sys.argv[1] == "flood":
    flood(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
else:
    targets = sys.argv[1:]
    with ThreadPoolExecutor(len(targets)) as pool:
        print(json.dumps([target for target, ok in zip(targets, pool.map(answers, targets)) if ok]))
