# SPDX-License-Identifier: MIT OR Apache-2.0
"""Lab for the v0.9.0 measurements: veerd on veer/v3 over real kernel WireGuard in namespaces.

Root, Linux, Python 3.9+ with `cryptography`. Needs no `wg` tool. Every namespace is named
srv6-lab-r2m-<tag>-n<id> and removed on exit. Adds nothing to the root namespace: each veth pair is
created inside one namespace and its other end moved to the peer.
"""
import ctypes, os, re, shutil, socket, struct, subprocess, time, zlib
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization as ser

PSK = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
_libc = ctypes.CDLL(None, use_errno=True)


def sh(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)


def in_netns(ns, make):
    """Runs `make` inside namespace `ns`; sockets it opens stay there."""
    own = os.open("/proc/self/ns/net", os.O_RDONLY)
    dst = os.open(f"/run/netns/{ns}", os.O_RDONLY)
    try:
        if _libc.setns(dst, 0x40000000):
            raise OSError(ctypes.get_errno(), "setns")
        return make()
    finally:
        _libc.setns(own, 0x40000000)
        os.close(own)
        os.close(dst)


def _attr(kind, data):
    n = 4 + len(data)
    return struct.pack("=HH", n, kind) + data + b"\0" * (-n % 4)


def _genl(sock, family, cmd, attrs, flags=5):
    body = struct.pack("=BBH", cmd, 1, 0) + attrs
    sock.send(struct.pack("=IHHII", 16 + len(body), family, flags, 1, 0) + body)
    reply = sock.recv(8192)
    if struct.unpack_from("=H", reply, 4)[0] == 2:
        err = struct.unpack_from("=i", reply, 16)[0]
        if err:
            raise OSError(-err, f"genetlink: {os.strerror(-err)}")
    return reply


def _wg_config(ns, iface, private, port, peer_public, endpoint, peer_port):
    sock = in_netns(ns, lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16))
    # Without NLM_F_ACK: its ACK would be read as the answer to the next request.
    reply = _genl(sock, 16, 3, _attr(2, b"wireguard\0"), flags=1)
    off, family = 20, None
    while off + 4 <= len(reply):
        n, kind = struct.unpack_from("=HH", reply, off)
        if kind == 1:
            family = struct.unpack_from("=H", reply, off + 4)[0]
        off += (n + 3) & ~3
    allowed = b"".join(
        _attr(0x8000, _attr(1, struct.pack("=H", fam)) + _attr(2, bytes(size)) + _attr(3, b"\0"))
        for fam, size in ((socket.AF_INET, 4), (socket.AF_INET6, 16)))
    sockaddr = struct.pack("=H", socket.AF_INET) + struct.pack("!H", peer_port) \
        + socket.inet_aton(endpoint) + bytes(8)
    peer = _attr(1, peer_public) + _attr(4, sockaddr) + _attr(0x8009, allowed)
    _genl(sock, family, 1, _attr(2, iface.encode() + b"\0") + _attr(3, private)
          + _attr(6, struct.pack("=H", port)) + _attr(0x8008, _attr(0x8000, peer)))
    sock.close()


def _wg_key():
    key = X25519PrivateKey.generate()
    return (key.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()),
            key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw))


class Lab:
    def __init__(self, tag, nodes, links, work, veerd, veerctl, netem=None, capacity=1000.0,
                 policies=None, extra=""):
        """`links` are (a, b) node id pairs; link L uses wg<peer> on inner 10.98.L.0/30.
        `policies` is {node: [(endpoint, count)]} of Color 30 policies with S-BFD."""
        self.tag, self.nodes, self.links = tag, list(range(1, nodes + 1)), links
        self.work, self.veerd, self.veerctl = work, veerd, veerctl
        self.netem, self.capacity, self.extra = netem, capacity, extra
        self.policies = policies or {}
        self.procs = {}
        # veerd binds the API in the caller's namespace, so every node needs its own port.
        self.port = 21000 + zlib.crc32(tag.encode()) % 400 * 60
        if not re.fullmatch(r"[a-z0-9]{1,12}", tag):
            raise ValueError(f"tag {tag!r}: lower-case letters and digits, 12 at most")
        # keygen refuses to overwrite, so an earlier lab goes; anything else stays.
        if os.path.isdir(work) and os.listdir(work):
            if not os.path.exists(f"{work}/registry.unsigned.toml"):
                raise RuntimeError(f"{work} is not empty and not an earlier lab")
            shutil.rmtree(work)
        os.makedirs(work, mode=0o700, exist_ok=True)

    def ns(self, node):
        return f"srv6-lab-r2m-{self.tag}-n{node}"

    def neighbours(self, node):
        """[(peer, link number, own host part)]"""
        out = []
        for number, (a, b) in enumerate(self.links, 1):
            if node in (a, b):
                out.append((b if node == a else a, number, 1 if node == a else 2))
        return out

    def build(self):
        self.close()
        for n in self.nodes:
            ns = self.ns(n)
            sh("ip", "netns", "add", ns)
            sh("ip", "-n", ns, "link", "set", "lo", "up")
            sysctls = ["net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0",
                       "net.ipv4.conf.default.rp_filter=0"]
            sh("ip", "netns", "exec", ns, "sysctl", "-qw", *sysctls)
            # The backend wants the SR device to exist.
            sh("ip", "-n", ns, "link", "add", "sr0", "type", "dummy")
            sh("ip", "-n", ns, "link", "set", "sr0", "up")
            if self.policies:
                self._vrf(n, ns)
        keys = {}
        for number, (a, b) in enumerate(self.links, 1):
            keys = {a: _wg_key(), b: _wg_key()}
            sh("ip", "-n", self.ns(a), "link", "add", f"u{b}", "type", "veth", "peer", "name",
               f"u{a}", "netns", self.ns(b))
            for me, peer, host in ((a, b, 1), (b, a, 2)):
                ns = self.ns(me)
                sh("ip", "-n", ns, "addr", "add", f"10.200.{number}.{host}/30", "dev", f"u{peer}")
                sh("ip", "-n", ns, "link", "set", f"u{peer}", "up")
                if self.netem:
                    sh("tc", "-n", ns, "qdisc", "replace", "dev", f"u{peer}", "root", "netem",
                       *self.netem.split())
            for me, peer, host in ((a, b, 1), (b, a, 2)):
                ns, iface, other = self.ns(me), f"wg{peer}", 3 - host
                sh("ip", "-n", ns, "link", "add", iface, "type", "wireguard")
                _wg_config(ns, iface, keys[me][0], 51800 + number, keys[peer][1],
                           f"10.200.{number}.{other}", 51800 + number)
                sh("ip", "-n", ns, "addr", "add", f"10.98.{number}.{host}/30", "dev", iface)
                sh("ip", "-n", ns, "-6", "addr", "add", f"fd7e:98:{number}::{host}/64", "nodad",
                   "dev", iface)
                sh("ip", "-n", ns, "link", "set", iface, "mtu", "1420", "up")
                if self.policies:
                    sh("ip", "-n", ns, "link", "set", iface, "master", "vrf-c10")
                    sh("ip", "-n", ns, "route", "replace", f"10.99.{peer}.1/32", "via",
                       f"10.98.{number}.{other}", "dev", iface, "table", "1030", "proto", "4")
        self._configs()

    def _vrf(self, n, ns):
        """The VRF the S-BFD sockets bind to. Plain IPv4 routes only: a kernel without
        CONFIG_LWTUNNEL cannot hold the seg6 routes, so veerd's own installs fail and S-BFD runs
        unencapsulated over these. A multi-hop backup therefore takes the direct link too."""
        ip = ("ip", "-n", ns)
        if subprocess.run([*ip, "-6", "route", "add", "fd7e:7eff::1/128", "encap", "seg6local",
                           "action", "End", "dev", "sr0"], stderr=subprocess.DEVNULL).returncode == 0:
            raise RuntimeError("this kernel has seg6 routes: veerd would use them, and this lab has "
                               "no SRv6 underlay, so every S-BFD probe would be lost")
        sh(*ip, "link", "add", "vrf-c10", "type", "vrf", "table", "1030")
        sh(*ip, "link", "set", "vrf-c10", "up")
        sh(*ip, "link", "add", "svc30", "type", "dummy")
        sh(*ip, "link", "set", "svc30", "master", "vrf-c10", "up")
        sh(*ip, "addr", "add", f"10.99.{n}.1/24", "dev", "svc30")

    def _keygen(self, name):
        out = subprocess.run([self.veerctl, "mesh", "keygen", "--out", f"{self.work}/{name}.key"],
                             check=True, capture_output=True, text=True).stdout
        return [l.split('"')[1] for l in out.splitlines() if l.startswith("ed25519_pk")][0]

    def _configs(self):
        admin = self._keygen("admin")
        registry = 'generation = 1\nadmin_sig = ""\n'
        for n in self.nodes:
            registry += (f'\n[[nodes]]\nnode_id = {n}\ned25519_pk = "{self._keygen(f"n{n}")}"\n'
                         'roles = ["node"]\nrevoked = false\n')
        with open(f"{self.work}/registry.unsigned.toml", "w") as f:
            f.write(registry)
        sh(self.veerctl, "mesh", "sign-registry", "--admin-key", f"{self.work}/admin.key",
           "--in", f"{self.work}/registry.unsigned.toml", "--out", f"{self.work}/registry.toml")
        for n in self.nodes:
            mine = self.policies.get(n, [])
            cfg = f'''execution_mode = "{"apply" if self.policies else "observe"}"
default_backend = "srv6-usid"
route_proto = 199
vrf_name = "vrf-c10"
sr_dev = "sr0"
usid_prefix = "fd7e:7e00"
full_prefix = "fd7e:7e0f"
service_func = 53264
{self.extra}
'''
            if self.policies:
                cfg += f'''manage_fwmark_rules = true
manage_locator_routes = false
fast_probe_port = 52020
fast_probe_reflector_ip = "10.99.{n}.1"
'''
            cfg += f'''
[probe]
node_id = {n}
node_name = "n{n}"
netns = "{self.ns(n)}"
probe_port = 52010
probe_bind = "0.0.0.0"
metrics_bind = "127.0.0.1:{self.port + n}"
psk_hex = "{PSK}"
allow_nonzero_nf_hooks = true

[identity]
mode = "enforce"
node_key_path = "{self.work}/n{n}.key"
registry_path = "{self.work}/registry.toml"
registry_state_path = "{self.work}/n{n}.reg.gen"
mesh_admin_pk = "{admin}"
wire_epoch = "auto"
'''
            index = 0
            for endpoint, count in mine:
                # Nested prefixes of one address give distinct policies to one reflector.
                for i in range(count):
                    bits = 8 + i  # up to 25 policies per endpoint
                    mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
                    addr = struct.unpack("!I", socket.inet_aton(f"10.99.{endpoint}.1"))[0]
                    prefix = socket.inet_ntoa(struct.pack("!I", addr & mask))
                    base = 2000 + index * 3
                    cfg += f'''
[[policies]]
name = "c30-{endpoint}-{i}"
endpoint = {endpoint}
color = 30
objective = "disjoint-pair"
dst_prefix = "{prefix}/{bits}"
table_id = {base}
primary_probe_table = {base + 1}
backup_probe_table = {base + 2}
fast_probe_src = "10.99.{n}.1"
fast_probe_dst = "10.99.{endpoint}.1"
'''
                    index += 1
            for peer, number, host in self.neighbours(n):
                cfg += f'''
[[probe.adjacencies]]
peer_id = {peer}
peer_name = "n{peer}"
iface = "wg{peer}"
local_addr = "10.98.{number}.{host}"
remote_addr = "10.98.{number}.{3 - host}"
remote_port = 52010
configured_mtu = 1420
capacity_mbps = {self.capacity}
'''
            with open(f"{self.work}/n{n}.toml", "w") as f:
                f.write(cfg)
            os.chmod(f"{self.work}/n{n}.toml", 0o600)

    def start(self, node):
        log = open(f"{self.work}/n{node}.log", "a")
        self.procs[node] = subprocess.Popen(
            [self.veerd, "--config", f"{self.work}/n{node}.toml"], stdout=log, stderr=log)

    def stop(self, node):
        p = self.procs.pop(node, None)
        if p:
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()

    def check_alive(self):
        dead = [n for n, p in self.procs.items() if p.poll() is not None]
        if dead:
            raise RuntimeError(f"veerd of node(s) {dead} exited, see {self.work}/n*.log")

    def metrics(self, node):
        """{'name{labels}': float}; empty while the daemon is not answering."""
        try:
            s = socket.socket()
            s.settimeout(2)
            s.connect(("127.0.0.1", self.port + node))
            s.sendall(b"GET /metrics HTTP/1.0\r\nHost: x\r\n\r\n")
            data = b""
            while chunk := s.recv(65536):
                data += chunk
            s.close()
        except OSError:
            return {}
        out = {}
        for line in data.split(b"\r\n\r\n", 1)[-1].decode().splitlines():
            if line and not line.startswith("#"):
                key, _, value = line.rpartition(" ")
                out[key] = float(value)
        return out

    def wait_v3(self, timeout=90):
        end = time.time() + timeout
        while time.time() < end:
            if all(self.metrics(n).get('te_wire_epoch{epoch="v3"}') == 1 for n in self.nodes):
                return
            time.sleep(1)
        raise RuntimeError(f"veer/v3 not reached, see {self.work}/n*.log")

    def counters(self, node):
        """{iface: (rx_bytes, rx_packets, tx_bytes, tx_packets)} of the node's namespace."""
        sock = in_netns(self.ns(node), lambda: open("/proc/thread-self/net/dev"))
        with sock as f:
            rows = f.read().splitlines()[2:]
        out = {}
        for row in rows:
            name, _, values = row.partition(":")
            v = [int(x) for x in values.split()]
            out[name.strip()] = (v[0], v[1], v[8], v[9])
        return out

    def close(self):
        for n in list(self.procs):
            self.stop(n)
        for n in self.nodes:
            subprocess.run(["ip", "netns", "del", self.ns(n)], stderr=subprocess.DEVNULL)
