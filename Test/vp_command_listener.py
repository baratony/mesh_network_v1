#!/usr/bin/env python3
"""vp_command_listener.py -- the "separate program" on the other end.

A node that has been bewitched (its virtual-port access was granted) opens a
TCP server on its own W5500 at port 5000 - the node's static IP is
192.168.12.200, so commands arrive at 192.168.12.200:5000. Every decrypted
command that travels the mesh and reaches that node is delivered here as one
line of plain text.

This script is the example listener: connect, print each command, and act on
it however you like. Run it on any machine that can reach the node:

    python3 Test/vp_command_listener.py            # default node address
    python3 Test/vp_command_listener.py 192.168.12.201

Replace print_command() with whatever the real action should be.
"""

import os
import socket
import sys

NODE_IP = "192.168.12.200"
COMMAND_PORT = 5000

def print_command(command: str) -> None:
    """Do something with one decrypted command line.

    This example only prints it. Whatever you put here runs with the
    privileges of THIS machine, not of the node - keep that in mind.
    """
    print(f"[command] {command}")

def main() -> None:
    address = sys.argv[1] if len(sys.argv) > 1 else NODE_IP

    # Security_Audit finding 13: if the node was built with a listener token
    # (VP_PORT_TOKEN in Website/site_secret.h), it suppresses every command
    # until the connected client proves who it is by sending that token as
    # its first line. Set MESH_VP_TOKEN (or pass it as the second argument)
    # to the same value the node uses.
    token = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("MESH_VP_TOKEN", "")

    connection = socket.create_connection((address, COMMAND_PORT))
    connection.settimeout(None)
    if token:
        connection.sendall((token + "\n").encode("utf-8"))
        print(f"Sent the listener token; waiting for the node to accept...")
    print(f"Connected to {address}:{COMMAND_PORT}; waiting for commands...")

    buffer = b""
    while True:
        data = connection.recv(1024)
        if not data:
            print("The node closed the connection.")
            return

        buffer += data
        while b"\n" in buffer:
            line, buffer = buffer.split(b"\n", 1)
            text = line.decode("utf-8", errors="replace")
            if text:
                print_command(text)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
