import json
import struct
import unittest
import zlib

from scout.protocol import FrameStream, MAX_DEPTH, MAX_PAYLOAD


def server_frame(protocol, payload, encoding=2, prefix=False, key=0x98, gbk=False):
    raw = (payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)).encode("gbk" if gbk else "utf-8")
    if encoding == 3:
        plain_len = len(raw)
        raw = zlib.compress(raw)
        if prefix:
            raw = struct.pack(">I", plain_len) + raw
    elif prefix:
        raw = struct.pack(">I", len(raw)) + raw
    if encoding == 5:
        raw = bytes(b ^ key for b in raw)
    return struct.pack(">III", len(raw) + 9, protocol, 0) + bytes([encoding]) + raw


def client_frame(protocol, payload, encoding=5, key=55):
    raw = json.dumps(payload, ensure_ascii=False).encode()
    if encoding == 3:
        raw = struct.pack(">I", len(raw)) + zlib.compress(raw)
    if encoding == 5:
        raw = bytes(b ^ key for b in raw)
    header = bytearray(57)
    struct.pack_into(">I", header, 0, len(raw) + 53)
    header[12:44] = b"0123456789ABCDEF0123456789abcdef"
    struct.pack_into(">I", header, 44, protocol)
    header[55], header[56] = key, encoding
    return bytes(header) + raw


class ProtocolTests(unittest.TestCase):
    def test_client_fragmentation_and_coalescing_all_encodings(self):
        for encoding in (2, 3, 5):
            with self.subTest(encoding=encoding):
                raw = client_frame(21, [123, 456], encoding) + client_frame(21, [1, 2000])
                stream = FrameStream("client")
                out = []
                for offset in range(0, len(raw), 7):
                    out.extend(stream.feed(raw[offset:offset + 7]))
                self.assertEqual(out, [(21, [123, 456]), (21, [1, 2000])])

    def test_server_compressed_with_optional_length_and_xor_keys(self):
        frames = [server_frame(5026, ["战情", {"1": 2}], 3, prefix=prefix) for prefix in (True, False)]
        frames.extend(server_frame(92, {"battle_id": 1}, 5, key=key) for key in (0x98, 92))
        stream = FrameStream("server")
        out = []
        raw = b"".join(frames)
        for byte in raw:
            out.extend(stream.feed(bytes([byte])))
        self.assertEqual(out, [(5026, ["战情", {"1": 2}])] * 2 + [(92, {"battle_id": 1})] * 2)

    def test_gbk_unquoted_integer_keys_and_escaped_strings(self):
        stream = FrameStream("server")
        raw = server_frame(5026, '[{12:["曹操", "literal {3: and \\\"quote\\\""],-4:0}]', gbk=True)
        self.assertEqual(stream.feed(raw), [(5026, [{"12": ["曹操", 'literal {3: and "quote"'], "-4": 0}])])

    def test_malformed_evidence_drops_and_resynchronizes(self):
        stream = FrameStream("server")
        good = server_frame(21, [1, 2])
        raw = b"\xffgarbage" + server_frame(92, "not json") + good
        self.assertEqual(stream.feed(raw), [(21, [1, 2])])
        self.assertEqual(FrameStream("server").feed(server_frame(21, [4, 5], prefix=True)), [(21, [4, 5])])

    def test_depth_and_decompression_bomb_limits(self):
        stream = FrameStream("server")
        deep = "[" * (MAX_DEPTH + 1) + "0" + "]" * (MAX_DEPTH + 1)
        bomb = " " * (MAX_PAYLOAD + 1)
        good = server_frame(21, [8, 9])
        self.assertEqual(stream.feed(server_frame(92, deep) + server_frame(92, bomb, 3) + good), [(21, [8, 9])])
        self.assertLess(len(stream._buffer), 13)

    def test_invalid_direction_rejected(self):
        with self.assertRaises(ValueError):
            FrameStream("upstream")

    def test_false_incomplete_header_cannot_pin_following_frames(self):
        fake = struct.pack(">III", 4_000_000, 5026, 0) + b"\x03garbage"
        self.assertEqual(FrameStream("server").feed(fake + server_frame(21, [1, 2])), [(21, [1, 2])])

    def test_xor_compressed_and_plain_length_prefix_fragmentation(self):
        body = struct.pack(">I", 7) + zlib.compress(b"[1,2,3]")
        encoded = bytes(b ^ 0x98 for b in body)
        wire = struct.pack(">III", len(encoded) + 9, 92, 0) + b"\x05" + encoded
        stream = FrameStream("server")
        out = []
        for byte in wire + server_frame(21, [9, 8], prefix=True):
            out.extend(stream.feed(bytes([byte])))
        self.assertEqual(out, [(92, [1, 2, 3]), (21, [9, 8])])

    def test_every_supported_zlib_window_fragmented_after_first_byte(self):
        for window in range(9, 16):
            encoder = zlib.compressobj(wbits=window)
            body = encoder.compress(b'[1,2,3]') + encoder.flush()
            wire = struct.pack('>III', len(body) + 9, 92, 0) + b'\x03' + body
            stream = FrameStream('server')
            with self.subTest(window=window):
                self.assertEqual(stream.feed(wire[:14]), [])
                self.assertEqual(stream.feed(wire[14:]), [(92, [1,2,3])])
