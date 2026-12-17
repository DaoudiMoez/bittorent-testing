import hashlib
import os
import random
import socket
import struct
import sys
import urllib.parse

import requests

BLOCK_SIZE = 16 * 1024          # standard request size for a piece "block"
MAX_PIPELINE = 5                # how many block requests we keep in flight
PEER_ID = b"-PY0001-" + bytes(random.randrange(256) for _ in range(12))  # 20 bytes


# --------------------------------------------------------------------------
# 1. Bencode: decoding
# --------------------------------------------------------------------------

def _decode(data, i):
    c = data[i:i + 1]
    if c == b"i":
        end = data.index(b"e", i)
        return int(data[i + 1:end]), end + 1
    if c == b"l":
        i += 1
        items = []
        while data[i:i + 1] != b"e":
            value, i = _decode(data, i)
            items.append(value)
        return items, i + 1
    if c == b"d":
        i += 1
        result = {}
        while data[i:i + 1] != b"e":
            key, i = _decode(data, i)
            if not isinstance(key, bytes):
                raise ValueError("dictionary keys must be strings")
            value, i = _decode(data, i)
            result[key.decode()] = value        # keys -> str, values stay bytes
        return result, i + 1
    if c.isdigit():
        colon = data.index(b":", i)
        length = int(data[i:colon])
        start = colon + 1
        if start + length > len(data):
            raise ValueError("string runs past end of data")
        return data[start:start + length], start + length
    raise ValueError(f"invalid bencoded value at byte {i}")


def decode_bencode(data):
    value, end = _decode(data, 0)
    if end != len(data):
        raise ValueError("trailing data after bencoded value")
    return value


def raw_info_bytes(data):
    """Return the *exact original bytes* of the top-level 'info' dictionary.
    The info hash must be computed over these bytes, not over a re-encoding."""
    if data[:1] != b"d":
        raise ValueError("torrent must be a dictionary")
    i = 1
    while data[i:i + 1] != b"e":
        key, i = _decode(data, i)
        start = i
        _, i = _decode(data, i)
        if key == b"info":
            return data[start:i]
    raise ValueError("missing 'info' dictionary")


def format_as_bytes(data):
    if isinstance(data, (bytes, str)):
        return repr(data if isinstance(data, bytes) else data.encode())
    if isinstance(data, list):
        return "[" + ", ".join(format_as_bytes(x) for x in data) + "]"
    if isinstance(data, dict):
        return "{" + ", ".join(f"{k!r}: {format_as_bytes(v)}" for k, v in data.items()) + "}"
    return str(data)


# --------------------------------------------------------------------------
# 2. Bencode: encoding
# --------------------------------------------------------------------------

def bencode(value):
    if isinstance(value, int):
        return f"i{value}e".encode()
    if isinstance(value, str):
        value = value.encode()
    if isinstance(value, bytes):
        return f"{len(value)}:".encode() + value          # note the colon!
    if isinstance(value, list):
        return b"l" + b"".join(bencode(v) for v in value) + b"e"
    if isinstance(value, dict):
        items = sorted((k.encode() if isinstance(k, str) else k, v) for k, v in value.items())
        return b"d" + b"".join(bencode(k) + bencode(v) for k, v in items) + b"e"
    raise TypeError(f"cannot bencode {type(value)}")


def calc_info_hash(info_dict):
    """Re-encoding version (works if the torrent was canonically encoded)."""
    return hashlib.sha1(bencode(info_dict)).digest()


# --------------------------------------------------------------------------
# 3. Torrent metadata
# --------------------------------------------------------------------------

def extract_torrent_info(meta):
    """Returns (announce_url_bytes, total_length). Handles multi-file torrents."""
    if not isinstance(meta, dict):
        raise ValueError("expected dictionary")
    info = meta.get("info")
    if not info:
        raise ValueError("missing 'info' dictionary")
    if "length" in info:
        length = info["length"]
    elif "files" in info:
        length = sum(f["length"] for f in info["files"])
    else:
        length = None
    return meta.get("announce"), length


class Torrent:
    def __init__(self, raw):
        meta = decode_bencode(raw)
        info = meta["info"]
        self.info_hash = hashlib.sha1(raw_info_bytes(raw)).digest()
        self.name = info["name"].decode()
        self.piece_length = info["piece length"]
        pieces = info["pieces"]
        if len(pieces) % 20:
            raise ValueError("'pieces' length is not a multiple of 20")
        self.piece_hashes = [pieces[i:i + 20] for i in range(0, len(pieces), 20)]

        if "files" in info:                                   # multi-file torrent
            self.files = []
            for f in info["files"]:
                parts = [p.decode() for p in f["path"]]
                if any(p in ("", ".", "..") or "/" in p or "\\" in p for p in parts):
                    raise ValueError(f"unsafe path in torrent: {parts}")
                self.files.append((os.path.join(self.name, *parts), f["length"]))
        else:                                                 # single-file torrent
            self.files = [(self.name, info["length"])]
        self.length = sum(n for _, n in self.files)

        # trackers: announce-list tiers flattened, then announce, no duplicates
        urls = []
        for tier in meta.get("announce-list", []):
            urls += [u.decode() for u in tier]
        if "announce" in meta:
            urls.append(meta["announce"].decode())
        self.trackers = list(dict.fromkeys(urls))

    @classmethod
    def from_file(cls, path):
        with open(path, "rb") as f:
            return cls(f.read())

    def piece_size(self, index):
        """Every piece is piece_length bytes, except the last (shorter) one."""
        return min(self.piece_length, self.length - index * self.piece_length)


class Storage:
    """Maps the torrent's single continuous byte stream onto its files."""

    def __init__(self, torrent, out_dir):
        self.spans = []                       # (path, start_offset, length)
        offset = 0
        for rel, length in torrent.files:
            path = os.path.join(out_dir, rel)
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            with open(path, "wb") as f:
                f.truncate(length)            # pre-allocate
            self.spans.append((path, offset, length))
            offset += length

    def write(self, offset, data):
        end = offset + len(data)
        for path, start, length in self.spans:
            lo, hi = max(offset, start), min(end, start + length)
            if lo < hi:                       # this chunk overlaps this file
                with open(path, "r+b") as f:
                    f.seek(lo - start)
                    f.write(data[lo - offset:hi - offset])


# --------------------------------------------------------------------------
# 4. Talking to trackers (HTTP and UDP)
# --------------------------------------------------------------------------

def parse_peers(peers):
    """Compact format: 6 bytes per peer = 4 bytes IP + 2 bytes big-endian port."""
    result = []
    for i in range(0, len(peers) - len(peers) % 6, 6):
        ip = ".".join(str(b) for b in peers[i:i + 4])
        port = int.from_bytes(peers[i + 4:i + 6], "big")
        result.append((ip, port))
    return result


def announce_http(url, torrent, peer_id):
    params = {
        "info_hash": torrent.info_hash,      # raw bytes: requests percent-encodes it ONCE
        "peer_id": peer_id,
        "port": 6881,
        "uploaded": 0,
        "downloaded": 0,
        "left": torrent.length,
        "compact": 1,
    }
    r = requests.get(url, params=params, timeout=10)
    r.raise_for_status()
    resp = decode_bencode(r.content)
    if "failure reason" in resp:
        raise RuntimeError(resp["failure reason"].decode(errors="replace"))
    peers = resp.get("peers", b"")
    if isinstance(peers, list):              # non-compact response
        return [(p["ip"].decode(), p["port"]) for p in peers]
    return parse_peers(peers)


def announce_udp(url, torrent, peer_id):
    """BEP 15: connect handshake, then announce."""
    u = urllib.parse.urlparse(url)
    addr = (u.hostname, u.port)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        tx = random.getrandbits(32)
        s.sendto(struct.pack(">QII", 0x41727101980, 0, tx), addr)       # connect
        action, rtx, conn_id = struct.unpack(">IIQ", s.recvfrom(16)[0][:16])
        if action != 0 or rtx != tx:
            raise RuntimeError("bad connect response")

        tx = random.getrandbits(32)
        s.sendto(struct.pack(">QII20s20sQQQIIIiH", conn_id, 1, tx,        # announce
                             torrent.info_hash, peer_id,
                             0, torrent.length, 0, 0, 0,
                             random.getrandbits(32), -1, 6881), addr)
        data = s.recvfrom(4096)[0]
        action, rtx = struct.unpack(">II", data[:8])
        if action == 3:
            raise RuntimeError(data[8:].decode(errors="replace"))
        if action != 1 or rtx != tx:
            raise RuntimeError("bad announce response")
        return parse_peers(data[20:])


def get_peers(torrent, peer_id=PEER_ID):
    """Try every tracker until one returns peers."""
    for url in torrent.trackers:
        scheme = urllib.parse.urlparse(url).scheme
        try:
            if scheme in ("http", "https"):
                peers = announce_http(url, torrent, peer_id)
            elif scheme == "udp":
                peers = announce_udp(url, torrent, peer_id)
            else:
                continue
            if peers:
                return peers
        except Exception as e:
            print(f"tracker {url} failed: {e}", file=sys.stderr)
    raise RuntimeError("no tracker returned any peers")


# --------------------------------------------------------------------------
# 5. Peer wire protocol
# --------------------------------------------------------------------------


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed the connection")
        buf += chunk
    return buf


class Peer:
    def __init__(self, ip, port, torrent, peer_id=PEER_ID, timeout=10):
        self.torrent = torrent
        self.sock = socket.create_connection((ip, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.bitfield = bytearray()
        self.choked = True
        self.sock.sendall(b"\x13BitTorrent protocol" + bytes(8) + torrent.info_hash + peer_id)
        reply = recv_exact(self.sock, 68)
        if reply[1:20] != b"BitTorrent protocol" or reply[28:48] != torrent.info_hash:
            raise ConnectionError("bad handshake")
        self.remote_id = reply[48:68]

    def close(self):
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def send(self, msg_id, payload=b""):
        self.sock.sendall(struct.pack(">IB", len(payload) + 1, msg_id) + payload)

    def read_msg(self):
        length = struct.unpack(">I", recv_exact(self.sock, 4))[0]
        if length == 0:
            return None, b""                         # keep-alive
        if length > 4 * 1024 * 1024:
            raise ValueError("message too large")
        data = recv_exact(self.sock, length)
        return data[0], data[1:]

    def _handle_state(self, msg_id, payload):
        if msg_id == 0:
            self.choked = True
        elif msg_id == 1:
            self.choked = False
        elif msg_id == 4:
            index = struct.unpack(">I", payload)[0]
            need = index // 8 + 1
            self.bitfield.extend(bytes(max(0, need - len(self.bitfield))))
            self.bitfield[index // 8] |= 0x80 >> (index % 8)
        elif msg_id == 5:
            self.bitfield = bytearray(payload)

    def prepare(self):
        """Say we're interested and wait until the peer unchokes us."""
        self.send(2)
        while self.choked:
            msg_id, payload = self.read_msg()
            if msg_id is not None:
                self._handle_state(msg_id, payload)

    def has_piece(self, index):
        byte = index // 8
        return byte < len(self.bitfield) and bool(self.bitfield[byte] & (0x80 >> (index % 8)))

    def download_piece(self, index):
        size = self.torrent.piece_size(index)
        buf = bytearray(size)
        pending = list(range(0, size, BLOCK_SIZE))
        inflight = received = 0
        while received < size:
            while pending and inflight < MAX_PIPELINE:       # keep the pipe full
                begin = pending.pop(0)
                self.send(6, struct.pack(">III", index, begin, min(BLOCK_SIZE, size - begin)))
                inflight += 1
            msg_id, payload = self.read_msg()
            if msg_id == 7:
                idx, begin = struct.unpack(">II", payload[:8])
                block = payload[8:]
                if idx != index or begin + len(block) > size:
                    raise ValueError("unexpected block")
                buf[begin:begin + len(block)] = block
                received += len(block)
                inflight -= 1
            elif msg_id is not None:
                self._handle_state(msg_id, payload)
                if self.choked:
                    raise ConnectionError("peer choked us mid-piece")
        if hashlib.sha1(buf).digest() != self.torrent.piece_hashes[index]:
            raise ValueError(f"piece {index} failed hash check")
        return bytes(buf)


# --------------------------------------------------------------------------
# 6. Download loop
# --------------------------------------------------------------------------

def download(torrent, out_dir, peers, rounds=3):
    storage = Storage(torrent, out_dir)
    remaining = list(range(len(torrent.piece_hashes)))
    total = len(remaining)
    for _ in range(rounds):
        for ip, port in peers:
            if not remaining:
                break
            try:
                peer = Peer(ip, port, torrent)
            except OSError as e:
                print(f"{ip}:{port} unreachable ({e})", file=sys.stderr)
                continue
            with peer:
                try:
                    peer.prepare()
                    for idx in list(remaining):
                        if not peer.has_piece(idx):
                            continue
                        data = peer.download_piece(idx)
                        storage.write(idx * torrent.piece_length, data)
                        remaining.remove(idx)
                        print(f"piece {total - len(remaining)}/{total}", end="\r", flush=True)
                except (OSError, ValueError) as e:
                    print(f"\n{ip}:{port} dropped ({e})", file=sys.stderr)
        if not remaining:
            break
    if remaining:
        raise RuntimeError(f"{len(remaining)} pieces could not be downloaded")
    print(f"\ndone -> {os.path.join(out_dir, torrent.name)}")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    command, arg = sys.argv[1], sys.argv[2]

    if command == "decode":
        print("decoded value:", format_as_bytes(decode_bencode(arg.encode())))
        return

    torrent = Torrent.from_file(arg)
    if command == "torrent_info":
        print(f"name         : {torrent.name}")
        print(f"trackers     : {len(torrent.trackers)} (first: {torrent.trackers[0]})")
        print(f"total length : {torrent.length} bytes in {len(torrent.files)} file(s)")
        print(f"piece length : {torrent.piece_length}")
        print(f"pieces       : {len(torrent.piece_hashes)}")
    elif command == "info_hash":
        print(f"info hash: {torrent.info_hash.hex()}")
    elif command == "get_peers":
        for ip, port in get_peers(torrent):
            print(f"{ip}:{port}")
    elif command == "handshake":
        ip, port = sys.argv[3].rsplit(":", 1)
        with Peer(ip, int(port), torrent) as peer:
            print(f"peer id: {peer.remote_id.hex()}")
    elif command == "download":
        out_dir = sys.argv[3] if len(sys.argv) > 3 else "."
        download(torrent, out_dir, get_peers(torrent))
    else:
        raise NotImplementedError(f"unknown command {command}")


if __name__ == "__main__":
    main()