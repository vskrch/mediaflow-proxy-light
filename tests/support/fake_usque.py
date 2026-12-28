#!/usr/bin/env python3
"""Fake `usque` for tests/warp_mode.rs.  Python 3 standard library only.

It never talks to the real network: a SOCKS CONNECT succeeds only when the
requested target is listed in the control file's `map`, and every address in
that map is a loopback listener owned by the test process.

The supervisor clears our environment, so everything is driven by files in the
directory `ctl/` next to this script:

  ctl/control.json   (read, replaced atomically by the test, may change live)
      register         list of outcomes, one per `register` call; the last one
                       repeats: ok | fail (network error) | garbage | empty |
                       an HTTP status line the API refuses with, e.g.
                       "429 Too Many Requests"
      tunnel           {"quic": MODE, "http2": MODE, "quic6": MODE} where MODE is
                         ok        connects to mapped targets
                         hang      port is open, CONNECT never gets an answer
                                   (what blocked UDP looks like)
                         refuse    port is open, CONNECT is answered with an error
                         nolisten  process runs, port never opens
                         exit:N    process ends at once with status N
      map              {"host:port": "127.0.0.1:port"}
      noisy            print the secrets we know to stdout and stderr
      ignore_sigterm   survive SIGTERM
  ctl/exit_now       (read, then removed) the running tunnel exits with the
                     status written in it
  ctl/events.jsonl   (appended) argv, environment, SOCKS targets, ...
"""
import base64
import json
import os
import signal
import socket
import stat
import sys
import threading
import time

CTL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ctl")
CONTROL = os.path.join(CTL, "control.json")
EVENTS = os.path.join(CTL, "events.jsonl")
EXIT_NOW = os.path.join(CTL, "exit_now")

IDENTITY_FIELDS = (
    "private_key", "endpoint_v4", "endpoint_v6", "endpoint_h2_v4",
    "endpoint_h2_v6", "endpoint_pub_key", "id", "access_token", "ipv4", "ipv6",
)
VALUE_FLAGS = {
    "-c": "config", "--config": "config",
    "-n": "name", "--name": "name", "-l": "locale", "--locale": "locale",
    "-m": "model_or_mtu", "--model": "model", "--jwt": "jwt",
    "-b": "bind", "--bind": "bind", "-p": "port", "--port": "port",
    "-P": "connect_port", "--connect-port": "connect_port",
    "-d": "dns", "--dns": "dns", "-t": "dns_timeout", "--dns-timeout": "dns_timeout",
    "-s": "sni", "--sni-address": "sni", "-k": "keepalive", "--keepalive-period": "keepalive",
    "--mtu": "mtu", "-i": "ips", "--initial-packet-size": "ips",
    "-r": "reconnect_delay", "--reconnect-delay": "reconnect_delay",
    "-u": "username", "--username": "username", "-w": "password", "--password": "password",
}
ORPHAN_GRACE = 20.0


def event(ev, **fields):
    fields.update(ev=ev, pid=os.getpid(), t=time.time())
    fd = os.open(EVENTS, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, (json.dumps(fields) + "\n").encode())
    finally:
        os.close(fd)


def control():
    try:
        with open(CONTROL) as f:
            return json.load(f)
    except FileNotFoundError:
        os._exit(99)  # the test is over and removed its directory


def die(code, message, **fields):
    print(message, file=sys.stderr, flush=True)
    event("exit", code=code, message=message, **fields)
    os._exit(code)


def parse(argv):
    """Split argv into (subcommand, options, switches) the way pflag would."""
    command, options, switches = None, {}, []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if not arg.startswith("-"):
            if command is None:
                command = arg
            i += 1
            continue
        if arg.startswith("--") and "=" in arg:
            name, value = arg.split("=", 1)
            if name in VALUE_FLAGS:
                options.setdefault(VALUE_FLAGS[name], []).append(value)
            else:
                switches.append(arg)
        elif arg in VALUE_FLAGS:
            i += 1
            if i >= len(argv):
                die(1, "Error: flag needs an argument: " + arg)
            options.setdefault(VALUE_FLAGS[arg], []).append(argv[i])
        elif not arg.startswith("--") and arg[:2] in VALUE_FLAGS:
            options.setdefault(VALUE_FLAGS[arg[:2]], []).append(arg[2:])
        else:
            switches.append(arg)
        i += 1
    return command, options, switches


def secret(label, n):
    return base64.b64encode(("%s-%d-" % (label, n)).encode() + os.urandom(48)).decode()


def new_identity(n):
    return {
        "private_key": secret("fake-private", n),
        "endpoint_v4": "162.159.198.1",
        "endpoint_v6": "2606:4700:103::1",
        "endpoint_h2_v4": "162.159.198.2",
        "endpoint_h2_v6": "2606:4700:103::2",
        "endpoint_pub_key": (
            "-----BEGIN PUBLIC KEY-----\n"
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE6mUNDbp16fo85VyyC+I4Gn511xcH\n"
            "Ap8kebN5o3CANp9a1A05ICBH2wDfbvHPYan0Drzs6J12TTI7uveRkCR0bA==\n"
            "-----END PUBLIC KEY-----\n"
        ),
        "id": "00000000-0000-4000-8000-%012d" % n,
        "access_token": secret("fake-access", n),
        "ipv4": "172.16.0.2",
        "ipv6": "2606:4700:110:8a36:df92:102a:9602:fa18",
    }


def say_secrets(*secrets):
    for value in secrets:
        print("DEBUG secret in use:", value, flush=True)
        print("ERROR request failed with secret", value, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# register
# --------------------------------------------------------------------------

def register(options, switches):
    n = 1
    while True:  # count calls across processes
        try:
            os.close(os.open(os.path.join(CTL, "register.%d" % n), os.O_CREAT | os.O_EXCL))
            break
        except FileExistsError:
            n += 1
    path = options.get("config", ["config.json"])[-1]
    prompted = os.path.exists(path) or not ({"-a", "--accept-tos"} & set(switches))
    event("register", n=n, path=path, prompted=prompted, jwt=options.get("jwt"))
    if prompted:
        print("You already have a config / must accept the TOS. Continue? (y/n) ", end="", flush=True)
        if sys.stdin.readline().strip().lower() not in ("y", "yes"):
            die(1, "Aborted")

    cfg = control()
    outcomes = cfg.get("register", ["ok"])
    outcome = outcomes[min(n, len(outcomes)) - 1]
    identity = new_identity(n)
    if cfg.get("noisy"):
        say_secrets(*options.get("jwt", []))
    if outcome == "fail":
        die(1, "Failed to register: Post \"https://api.cloudflareclient.com\": dial tcp: i/o timeout")
    if outcome[:1].isdigit():
        die(1, "Failed to register: failed to register: " + outcome)
    if outcome == "garbage":
        with open(path, "w") as f:
            f.write('{"private_key": "cut sho')
        return
    if outcome == "empty":
        with open(path, "w"):
            return
    with open(path, "w") as f:
        json.dump(identity, f, indent=2)
    event("registered", n=n, identity=identity)
    print("Successful registration. Config saved to", path, flush=True)


# --------------------------------------------------------------------------
# socks
# --------------------------------------------------------------------------

class Tunnel:
    def __init__(self, transport):
        self.transport = transport

    def mode(self):
        return control().get("tunnel", {}).get(self.transport, "ok")

    def watch(self):
        """Live control: exit on request, never outlive the test."""
        parent = os.getppid()
        orphaned = None
        while True:
            mode = self.mode()
            if mode.startswith("exit:"):
                die(int(mode[5:]), "tunnel lost")
            try:
                with open(EXIT_NOW) as f:
                    code = int(f.read())
                os.remove(EXIT_NOW)
                die(code, "asked to exit")
            except (FileNotFoundError, ValueError):
                pass
            if orphaned is None and os.getppid() != parent:
                orphaned = time.time()
                event("orphaned")
            if orphaned and time.time() - orphaned > ORPHAN_GRACE:
                die(98, "orphaned for too long")
            time.sleep(0.03)

    def handle(self, client):
        upstream = None
        try:
            client.settimeout(30)
            version, count = recv_exact(client, 2)
            methods = recv_exact(client, count)
            if version != 5 or 0 not in methods:
                client.sendall(b"\x05\xff")
                return
            client.sendall(b"\x05\x00")
            _, command, _, atyp = recv_exact(client, 4)
            if atyp == 1:
                host = socket.inet_ntop(socket.AF_INET, recv_exact(client, 4))
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, recv_exact(client, 16))
            else:
                host = recv_exact(client, recv_exact(client, 1)[0]).decode()
            port = int.from_bytes(recv_exact(client, 2), "big")
            mode, mapped = self.mode(), control().get("map", {}).get("%s:%d" % (host, port))
            event("connect", host=host, port=port, atyp=atyp, mode=mode,
                  mapped=mapped, transport=self.transport)
            if command != 1:
                client.sendall(b"\x05\x07\x00\x01" + bytes(6))
                return
            if mode == "hang":
                client.settimeout(None)
                while client.recv(4096):
                    pass
                return
            if mode != "ok" or mapped is None:
                client.sendall(b"\x05\x04\x00\x01" + bytes(6))
                return
            address, _, mapped_port = mapped.rpartition(":")
            assert address == "127.0.0.1", "the fake only connects to loopback"
            upstream = connect_loopback(int(mapped_port))
            client.sendall(b"\x05\x00\x00\x01" + bytes(6))
            client.settimeout(None)
            upstream.settimeout(None)
            other = threading.Thread(target=self.pump, args=(upstream, client), daemon=True)
            other.start()
            self.pump(client, upstream)
            other.join()
        except (OSError, EOFError, ValueError):
            pass
        finally:
            for sock in (client, upstream):
                if sock is not None:
                    sock.close()

    def pump(self, source, sink):
        try:
            while True:
                data = source.recv(65536)
                if not data:
                    break
                while self.mode() == "hang":
                    time.sleep(0.05)
                if self.mode() != "ok":
                    source.shutdown(socket.SHUT_RDWR)
                    break
                sink.sendall(data)
        except OSError:
            pass
        try:
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def connect_loopback(port):
    """Busy machines lose a loopback SYN now and then; do not wait for the
    kernel's slow retransmission."""
    for _ in range(10):
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=1)
        except TimeoutError:
            pass
    raise TimeoutError


def recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def socks(options, switches):
    path = options.get("config", ["config.json"])[-1]
    transport = "http2" if "--http2" in switches else (
        "quic6" if {"-6", "--ipv6"} & set(switches) else "quic")
    tunnel = Tunnel(transport)
    cfg = control()
    bind = options.get("bind", ["0.0.0.0"])[-1]
    port = int(options.get("port", ["1080"])[-1])
    try:
        with open(path) as f:
            identity = json.load(f)
        missing = [k for k in IDENTITY_FIELDS if not isinstance(identity.get(k), str) or not identity[k]]
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except (OSError, ValueError, AttributeError) as e:
        die(1, "Failed to load config: %s" % e, bad_config=True)
    if missing:
        die(1, "Config lacks %s" % missing, bad_config=True)
    event("socks", transport=transport, bind=bind, port=port, path=path, config_mode=mode,
          identity=identity, always_reconnect="--always-reconnect" in switches)
    if cfg.get("noisy"):
        say_secrets(identity["private_key"], identity["access_token"])

    mode = tunnel.mode()
    if mode.startswith("exit:"):
        used = " with key " + identity["private_key"] if cfg.get("noisy") else ""
        die(int(mode[5:]), "tunnel failed to start" + used)
    threading.Thread(target=tunnel.watch, daemon=True).start()
    while tunnel.mode() == "nolisten":
        time.sleep(0.03)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind((bind, port))
    except OSError as e:
        die(1, "Failed to start SOCKS proxy: %s" % e)
    listener.listen(128)
    event("listening", port=listener.getsockname()[1])
    print("SOCKS proxy listening on %s:%d" % (bind, port), flush=True)
    while True:
        client, _ = listener.accept()
        threading.Thread(target=tunnel.handle, args=(client,), daemon=True).start()


def main():
    command, options, switches = parse(sys.argv[1:])
    event("start", command=command, argv=sys.argv[1:], env=dict(os.environ), cwd=os.getcwd())
    if control().get("ignore_sigterm"):
        signal.signal(signal.SIGTERM, lambda *_: event("sigterm_ignored"))
    if command == "register":
        register(options, switches)
    elif command == "socks":
        socks(options, switches)
    else:
        die(1, "Error: unknown command %r" % command)


if __name__ == "__main__":
    main()
