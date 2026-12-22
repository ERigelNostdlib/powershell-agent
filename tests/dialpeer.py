#!/usr/bin/env python3
"""A loopback stand-in for a content network's edge AND for the listener behind it, for the
dial-order checks in tests/test-net.ps1 and tests/test-agent.ps1 (stdlib only).

    python dialpeer.py <port> <scenario> <report-file>

It listens on ONE port on six loopback addresses. Five of them (127.0.0.1 ... 127.0.0.5)
play the edge addresses the agent tries first; the sixth (127.0.0.9) plays the listener a
resolver would hand out - a connection there shows the caller came through the resolver.
Every connection is appended to the report file at once, one JSON object a line, so a
caller can read the log while a run is still going:

    {"n": 1, "addr": "127.0.0.1", "event": "connect"}
    {"n": 2, "addr": "127.0.0.1", "event": "request", "first": "GET /x HTTP/1.1",
     "host": "panel.test:41234", "upgrade": "websocket", "version": "13",
     "origin": "http://panel.test", "probe": "a"}
    {"n": 3, "addr": "127.0.0.1", "event": "answer", "status": 404}
    {"n": 4, "addr": "127.0.0.1", "event": "refused"}

An edge address that falls short of an HTTP answer logs no "request" (the client closed
first, or the connection was never made - the peer cannot see that at all). A client that
speaks TLS to this plain peer (the agent dialling wss://) logs "not-http": its first byte is
a TLS record, not an HTTP request line.

Scenarios:
  refuse  every edge address refuses the name, each in its own way - closed at once, a 404,
          closed after the request was read, a 301. The listener address answers 101 and
          waits for the client to close.
  reject  every edge address reads the request and answers a complete 404: the edge was
          reached and does not serve the name. The listener address as in `refuse`.
  accept  127.0.0.1 takes the FIRST dial it gets (101, then it waits); every later
          connection to it, and every other edge address, refuses. The listener address as
          in `refuse`.
  exit    as `accept`, but after its 101 the peer plays the panel on that first
          connection: it sends one Exit command (0x0A) and expects the reply
          [status 0][corrId]; the connection must then go away by itself.

A "<report-file>.ready" file appears once the listeners are up and holds the port number:
pass 0 as the port and the operating system picks a free one (a fixed one can be reserved
or taken on any given machine). The peer ends by itself when nothing happened for 25 s -
right after its conversation, in the `exit` scenario.
"""
import base64
import hashlib
import json
import select
import socket
import struct
import sys
import threading
import time

EDGE = ['127.0.0.%d' % i for i in range(1, 6)]      # the addresses the agent tries first
LISTENER = '127.0.0.9'                             # what a resolver would hand out
IDLE_SECONDS = 25
CORR = 4242
TLS = 'TLS'                                        # read_request: a TLS record, not HTTP


def recv_exact(conn, n):
    out = b''
    while len(out) < n:
        chunk = conn.recv(n - len(out))
        if not chunk:
            raise EOFError('peer closed')
        out += chunk
    return out


def read_frame(conn):
    """One (masked or not) frame -> (fin, opcode, payload)."""
    b1, b2 = recv_exact(conn, 2)
    ln = b2 & 0x7F
    if ln == 126:
        ln = struct.unpack('>H', recv_exact(conn, 2))[0]
    elif ln == 127:
        ln = struct.unpack('>Q', recv_exact(conn, 8))[0]
    mask = recv_exact(conn, 4) if (b2 & 0x80) else None
    data = bytearray(recv_exact(conn, ln))
    if mask:
        for i in range(ln):
            data[i] ^= mask[i & 3]
    return (bool(b1 & 0x80), b1 & 0x0F, bytes(data))


def send_frame(conn, opcode, payload):
    hdr = bytes([0x80 | opcode]) + (bytes([len(payload)]) if len(payload) <= 125
                                    else bytes([126]) + struct.pack('>H', len(payload)))
    conn.sendall(hdr + payload)


class Log(object):
    """The report file: one JSON object a line, on disk before the call returns."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.last = time.time()
        self.n = 0

    def add(self, addr, event, **what):
        with self.lock:
            self.n += 1
            self.last = time.time()
            rec = dict(n=self.n, addr=addr, event=event)
            rec.update(what)
            with open(self.path, 'a') as f:
                f.write(json.dumps(rec) + '\n')


def read_request(conn):
    """The opening handshake's request head -> (first line, headers); None when the client
    closed first; TLS when the client speaks TLS to this plain peer."""
    req = b''
    while b'\r\n\r\n' not in req and len(req) < 16384:
        try:
            req += recv_exact(conn, 1)
        except (EOFError, OSError):
            return None
        if req[:1] == b'\x16':                      # a TLS handshake record
            return TLS
    lines = req.decode('iso-8859-1').split('\r\n\r\n')[0].split('\r\n')
    headers = {}
    for ln in lines[1:]:
        if ':' in ln:
            k, v = ln.split(':', 1)
            headers[k.strip().lower()] = v.strip()
    return lines[0], headers


def answer101(conn, headers):
    accept = base64.b64encode(hashlib.sha1((headers.get('sec-websocket-key', '') +
                                            '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
    conn.sendall(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                  'Sec-WebSocket-Accept: %s\r\n\r\n' % accept).encode())


def wait_for_close(conn, log, addr):
    """Nothing more to say: wait until the client closes (any frame it sends is ignored)."""
    try:
        while True:
            if not conn.recv(4096):
                break
    except (EOFError, OSError):
        pass
    log.add(addr, 'closed')


def play_exit(conn, log, addr):
    """The panel's side of an Exit: the command, its acknowledgement, the socket going away."""
    try:
        send_frame(conn, 2, bytes([10]) + struct.pack('<I', CORR))
        fin, op, data = read_frame(conn)
        if op == 2 and data[:8] == struct.pack('<II', 0, CORR):
            log.add(addr, 'exit-ack')
        else:
            log.add(addr, 'error', why='the Exit reply is opcode %d, payload %r' % (op, data[:16]))
            return
        while True:
            if not conn.recv(4096):
                break
        log.add(addr, 'closed')
    except (EOFError, OSError) as e:
        log.add(addr, 'error', why='%s before the Exit was acknowledged' % type(e).__name__)


def serve(conn, addr, scenario, first_dial, log):
    """One connection, the way this address answers in this scenario."""
    conn.settimeout(120)
    served = False                                   # this connection got the upgrade's 101

    def request():
        """The client's request head, logged - or None (the log already says what came)."""
        req = read_request(conn)
        if req is None:
            log.add(addr, 'closed')
        elif req is TLS:
            log.add(addr, 'not-http')
        else:
            log.add(addr, 'request', first=req[0], host=req[1].get('host'), upgrade=req[1].get('upgrade'),
                    version=req[1].get('sec-websocket-version'), origin=req[1].get('origin'), probe=req[1].get('x-probe'))
        return req if (req is not None and req is not TLS) else None

    def refuse(status):
        """A complete HTTP answer that is not the upgrade's 101."""
        conn.sendall(b'HTTP/1.1 %d\r\nContent-Length: 0\r\n\r\n' % status)
        log.add(addr, 'answer', status=status)

    try:
        if addr == LISTENER:
            req = request()
            if req is None:
                return
            served = True
            answer101(conn, req[1])
            log.add(addr, 'answer', status=101)
            return wait_for_close(conn, log, addr)
        # an edge address
        if first_dial:
            req = request()
            if req is None:
                return
            served = True
            answer101(conn, req[1])
            log.add(addr, 'answer', status=101)
            return play_exit(conn, log, addr) if scenario == 'exit' else wait_for_close(conn, log, addr)
        if scenario == 'reject':
            # the edge was reached and answers: it does not serve the name
            if request() is not None:
                refuse(404)
            return
        # a refusal, a different one per address: closed at once / 404 / closed after the
        # request / 301 / closed at once
        style = EDGE.index(addr) if addr in EDGE else 0
        if style == 0 or style == 4:
            return                                  # closed at once: nothing is read
        if request() is None:
            return
        if style == 1:
            refuse(404)
        elif style == 3:
            conn.sendall(b'HTTP/1.1 301 Moved Permanently\r\nLocation: https://elsewhere.invalid/\r\n'
                         b'Content-Length: 0\r\n\r\n')
            log.add(addr, 'answer', status=301)
    except (EOFError, OSError) as e:                  # noqa: BLE001 - reported to the caller
        log.add(addr, 'error', why='%s: %s' % (type(e).__name__, e))
    finally:
        try:
            conn.close()
        except OSError:
            pass
        if addr in EDGE and not served:
            log.add(addr, 'refused')


def main():
    port, scenario, report = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    log = Log(report)
    listeners = []
    first = socket.socket()
    first.bind((EDGE[0], port))
    first.listen(8)
    port = first.getsockname()[1]                     # the caller may ask for 0 = any free port
    listeners.append((EDGE[0], first))
    for addr in EDGE[1:] + [LISTENER]:
        # the same port on the other loopback addresses: distinct addresses, so no reuse flag
        s = socket.socket()
        try:
            s.bind((addr, port))
        except OSError as e:
            sys.stderr.write('cannot listen on %s:%d - %s\n' % (addr, port, e))
            sys.stderr.flush()
            with open(report + '.ready', 'w') as f:
                f.write('FAIL: cannot listen on %s:%d - %s' % (addr, port, e))
            sys.exit(2)
        s.listen(8)
        listeners.append((addr, s))
    with open(report + '.ready', 'w') as f:
        f.write(str(port))
    by_socket = dict((s, addr) for addr, s in listeners)
    taken = False                                     # EDGE[0] took its one accepted dial
    try:
        while True:
            readable, _, _ = select.select(list(by_socket), [], [], 1.0)
            for s in readable:
                try:
                    conn, peer = s.accept()
                except OSError:
                    continue
                addr = by_socket[s]
                log.add(addr, 'connect')
                first_dial = addr == EDGE[0] and scenario in ('accept', 'exit') and not taken
                if first_dial:
                    taken = True
                threading.Thread(target=serve, args=(conn, addr, scenario, first_dial, log), daemon=True).start()
            if time.time() - log.last > IDLE_SECONDS:
                break
    except KeyboardInterrupt:
        pass
    finally:
        for _, s in listeners:
            s.close()


if __name__ == '__main__':
    main()
