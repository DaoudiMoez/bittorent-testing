import hashlib
import os
import socket
import struct
import tempfile
import threading
import unittest

from app.main import (Peer, Storage, Torrent, bencode, calc_info_hash, decode_bencode,
                  download, extract_torrent_info, format_as_bytes, parse_peers,
                  raw_info_bytes, recv_exact)


class TestDecodeBencode(unittest.TestCase):
    def test_decode_string(self):
        self.assertEqual(decode_bencode(b"5:hello"), b"hello")

    def test_decode_integer(self):
        self.assertEqual(decode_bencode(b"i52e"), 52)

    def test_decode_negative_integer(self):
        self.assertEqual(decode_bencode(b"i-52e"), -52)

    def test_decode_list(self):
        self.assertEqual(decode_bencode(b"l5:helloi52ee"), [b"hello", 52])

    def test_decode_nested_list(self):          # was broken: returned only the last item
        self.assertEqual(decode_bencode(b"ll1:ae1:be"), [[b"a"], b"b"])

    def test_decode_dict(self):
        self.assertEqual(decode_bencode(b"d3:foo3:bar5:helloi52ee"),
                         {"foo": b"bar", "hello": 52})

    def test_decode_nested(self):
        self.assertEqual(decode_bencode(b"d1:ald1:bi1eeee"), {"a": [{"b": 1}]})

    def test_invalid(self):
        for bad in (b"", b"x", b"5:hi", b"i5", b"l1:a", b"i1eXX"):
            with self.assertRaises(ValueError):
                decode_bencode(bad)


class TestBencodeEncode(unittest.TestCase):
    def test_str_has_colon(self):               # was broken: b"2hi"
        self.assertEqual(bencode("hi"), b"2:hi")

    def test_roundtrip(self):
        value = {"a": [1, b"xyz", {"b": -3}], "c": b"\x00\xff"}
        self.assertEqual(decode_bencode(bencode(value)), value)

    def test_dict_keys_sorted(self):
        self.assertEqual(bencode({"b": 1, "a": 2}), b"d1:ai2e1:bi1ee")


class TestFormat(unittest.TestCase):
    def test_format(self):
        self.assertEqual(format_as_bytes([b"a", 1]), "[b'a', 1]")


class TestTorrentInfo(unittest.TestCase):
    def test_single_file(self):
        meta = {"announce": b"http://t/announce",
                "info": {"length": 123045, "name": b"f.txt", "piece length": 16384, "pieces": b"..."}}
        self.assertEqual(extract_torrent_info(meta), (b"http://t/announce", 123045))

    def test_multi_file_length_is_summed(self):
        meta = {"info": {"files": [{"length": 10, "path": [b"a"]}, {"length": 5, "path": [b"b"]}]}}
        self.assertEqual(extract_torrent_info(meta)[1], 15)

    def test_missing_info(self):
        with self.assertRaises(ValueError):
            extract_torrent_info({"announce": b"x"})


class TestInfoHash(unittest.TestCase):
    def test_raw_slice_matches_reencode(self):
        info = {"name": b"x", "length": 3, "piece length": 16384, "pieces": b"A" * 20}
        raw = bencode({"announce": b"http://t", "info": info})
        self.assertEqual(hashlib.sha1(raw_info_bytes(raw)).digest(), calc_info_hash(info))

    @unittest.skipUnless(os.path.exists("harvest.torrent"), "no harvest.torrent here")
    def test_real_torrent_hash(self):
        t = Torrent.from_file("harvest.torrent")
        self.assertEqual(t.info_hash.hex(), "6b8bee9043aef5479d6b78b5211c5983b79f2fad")


class TestParsePeers(unittest.TestCase):
    def test_parse(self):
        data = bytes([192, 168, 1, 2]) + (6881).to_bytes(2, "big") + bytes([10, 0, 0, 1]) + (51413).to_bytes(2, "big")
        self.assertEqual(parse_peers(data), [("192.168.1.2", 6881), ("10.0.0.1", 51413)])


# ---------------------------------------------------------------- loopback test
def make_torrent(files, piece_length):
    """files: list of (name, bytes). Returns (Torrent, full_data)."""
    data = b"".join(c for _, c in files)
    pieces = b"".join(hashlib.sha1(data[i:i + piece_length]).digest()
                      for i in range(0, len(data), piece_length))
    info = {"name": "demo", "piece length": piece_length, "pieces": pieces,
            "files": [{"length": len(c), "path": [n.encode()]} for n, c in files]}
    return Torrent(bencode({"announce": b"http://x/announce", "info": info})), data


def fake_seeder(server, torrent, data):
    conn, _ = server.accept()
    with conn:
        recv_exact(conn, 68)
        conn.sendall(b"\x13BitTorrent protocol" + bytes(8) + torrent.info_hash + b"S" * 20)
        n = len(torrent.piece_hashes)
        bits = bytearray((n + 7) // 8)
        for i in range(n):
            bits[i // 8] |= 0x80 >> (i % 8)
        conn.sendall(struct.pack(">IB", 1 + len(bits), 5) + bytes(bits))
        try:
            while True:
                length = struct.unpack(">I", recv_exact(conn, 4))[0]
                if length == 0:
                    continue
                msg = recv_exact(conn, length)
                if msg[0] == 2:                       # interested -> unchoke
                    conn.sendall(struct.pack(">IB", 1, 1))
                elif msg[0] == 6:                     # request -> piece
                    index, begin, ln = struct.unpack(">III", msg[1:13])
                    block = data[index * torrent.piece_length + begin:][:ln]
                    conn.sendall(struct.pack(">IBII", 9 + len(block), 7, index, begin) + block)
        except ConnectionError:
            pass


class TestLoopbackDownload(unittest.TestCase):
    def test_download_multifile_across_piece_boundaries(self):
        a, b = os.urandom(50_000), os.urandom(20_000)
        torrent, data = make_torrent([("a.bin", a), ("b.bin", b)], piece_length=32768)
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        threading.Thread(target=fake_seeder, args=(server, torrent, data), daemon=True).start()
        with tempfile.TemporaryDirectory() as out:
            download(torrent, out, [("127.0.0.1", server.getsockname()[1])])
            self.assertEqual(open(os.path.join(out, "demo", "a.bin"), "rb").read(), a)
            self.assertEqual(open(os.path.join(out, "demo", "b.bin"), "rb").read(), b)
        server.close()

    def test_corrupt_piece_rejected(self):
        torrent, data = make_torrent([("a.bin", os.urandom(40_000))], piece_length=32768)
        bad = bytearray(data)
        bad[5] ^= 0xFF
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        threading.Thread(target=fake_seeder, args=(server, torrent, bytes(bad)), daemon=True).start()
        with Peer("127.0.0.1", server.getsockname()[1], torrent) as peer:
            peer.prepare()
            with self.assertRaises(ValueError):
                peer.download_piece(0)
        server.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)