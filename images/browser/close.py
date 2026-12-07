"""Ask Chromium to close itself over its DevTools protocol, as a person closing the window does: the
profile is shut in order and its cookies written. MEASURED: on SIGTERM headless Chromium exited
without writing the cookies of the last half minute (it writes them every 30 s or so), so a login
made just before a stop was gone from a kept profile.

Standard library only (the image has no WebSocket client): one handshake and one masked text frame.
Exit 0 once the request is sent; the caller waits for the process to end."""
import base64, json, os, socket, sys, urllib.request

port = int(sys.argv[1]) if len(sys.argv) > 1 else 9223
try:
    ver = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=2))
    path = "/" + ver["webSocketDebuggerUrl"].split("/", 3)[3]
    s = socket.create_connection(("127.0.0.1", port), timeout=2)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(
        f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n"
        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
    )
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = s.recv(4096)
        if not chunk:
            sys.exit(1)
        head += chunk
    if b" 101 " not in head.split(b"\r\n", 1)[0]:
        sys.exit(1)
    payload = json.dumps({"id": 1, "method": "Browser.close"}).encode()
    mask = os.urandom(4)
    frame = bytearray([0x81])
    n = len(payload)
    frame += bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + n.to_bytes(2, "big")
    frame += mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    s.sendall(frame)
    sys.exit(0)
except Exception:
    sys.exit(1)
