"""Bounded, test-peer-only AES-128; no application crypto or external dependency.

This is a resident Python adapter, not a process, device helper, or production
backend. Each complete frame gets a fresh key schedule and mode state. NIST
known answers and the separate OpenSSL executable are the offline oracles.
Python immutable objects cannot promise cryptographic memory erasure.
"""
import threading
import time


SBOX = bytes.fromhex(
    '637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0'
    'b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275'
    '09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf'
    'd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2'
    'cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb'
    'e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08'
    'ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e'
    'e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16')


def xtime(x):
    return ((x << 1) ^ (0x11b if x & 128 else 0)) & 255


def expand_key(key):
    expanded = bytearray(key)
    rcon = 1
    while len(expanded) < 176:
        word = expanded[-4:]
        if len(expanded) % 16 == 0:
            word = bytearray(SBOX[x] for x in word[1:] + word[:1])
            word[0] ^= rcon
            rcon = xtime(rcon)
        for x in word:
            expanded.append(expanded[-16] ^ x)
    return expanded


def encrypt_block(block, expanded):
    state = bytearray(x ^ y for x, y in zip(block, expanded[:16]))
    for round_number in range(1, 11):
        state = bytearray(SBOX[x] for x in state)
        state = bytearray(state[4 * ((column + row) % 4) + row]
                          for column in range(4) for row in range(4))
        if round_number < 10:
            for at in range(0, 16, 4):
                a, b, c, d = state[at:at + 4]
                total = a ^ b ^ c ^ d
                state[at:at + 4] = bytes((a ^ total ^ xtime(a ^ b),
                    b ^ total ^ xtime(b ^ c), c ^ total ^ xtime(c ^ d),
                    d ^ total ^ xtime(d ^ a)))
        offset = round_number * 16
        state = bytearray(x ^ y for x, y in zip(state, expanded[offset:offset + 16]))
    return bytes(state)


class PeerCryptoError(RuntimeError):
    """Fixed error token only; callers must not render arbitrary exceptions."""


class PeerCrypto:
    MAX_BYTES = 65536
    MAX_EVENTS = 256

    def __init__(self):
        self._closed = threading.Event()
        self._busy = threading.Lock()
        self.events = []
        self.operations = 0
        self.dropped_events = 0

    @property
    def closed(self):
        return self._closed.is_set()

    def close(self):
        # Never wait for a callback/reentrant operation. In-flight work checks
        # cancellation between blocks and again before returning any result.
        self._closed.set()

    def transform(self, mode, data, key, iv, *, decrypt=False):
        if self.closed:
            raise PeerCryptoError('peer-crypto-closed')
        if not self._busy.acquire(blocking=False):
            self.close()
            raise PeerCryptoError('peer-crypto-reentrant-or-concurrent')
        start = time.monotonic_ns()
        expanded = bytearray()
        ok, blocks = False, 0
        try:
            if (type(mode) is not str or mode not in ('cfb', 'ctr') or type(data) is not bytes or
                    type(key) is not bytes or len(key) != 16 or
                    type(iv) is not bytes or len(iv) != 16 or
                    type(decrypt) is not bool or len(data) > self.MAX_BYTES):
                raise PeerCryptoError('peer-crypto-invalid-input')
            expanded = expand_key(key)
            state = iv
            output = bytearray()
            for offset in range(0, len(data), 16):
                if self.closed:
                    raise PeerCryptoError('peer-crypto-cancelled')
                stream = encrypt_block(state, expanded)
                blocks += 1
                chunk = data[offset:offset + 16]
                result = bytes(x ^ y for x, y in zip(chunk, stream))
                output.extend(result)
                state = ((chunk if decrypt else result) if mode == 'cfb' else
                         ((int.from_bytes(state, 'big') + 1) % (1 << 128)).to_bytes(16, 'big'))
            if self.closed:
                raise PeerCryptoError('peer-crypto-cancelled')
            ok = True
            return bytes(output)
        except BaseException:
            # Failure is sticky, including reentrant/concurrent cancellation.
            self.close()
            raise
        finally:
            expanded[:] = bytes(len(expanded))
            self.operations += 1
            event = dict(mode=mode if type(mode) is str and mode in ('cfb', 'ctr') else 'invalid',
                decrypt=decrypt if type(decrypt) is bool else False,
                size=len(data) if type(data) is bytes else -1, blocks=blocks,
                start_ns=start, end_ns=time.monotonic_ns(), ok=ok)
            if len(self.events) < self.MAX_EVENTS:
                self.events.append(event)
            else:
                self.dropped_events += 1
            self._busy.release()

    def snapshot(self):
        # Read after the peer thread is stopped, not as a synchronization oracle.
        return dict(closed=self.closed, operations=self.operations,
                    dropped_events=self.dropped_events, events=list(self.events))


class ResidentWire:
    """Explicit dependency for the synthetic CID peer; no global monkeypatch."""
    def __init__(self, wire, crypto):
        self.wire, self.crypto = wire, crypto

    def __getattr__(self, name):
        return getattr(self.wire, name)

    def encrypted_frame(self, *args, **kwargs):
        return self.wire.encrypted_frame(*args, crypto=self.crypto, **kwargs)

    def decode_frame(self, *args, **kwargs):
        return self.wire.decode_frame(*args, crypto=self.crypto, **kwargs)

    def aes_ctr(self, data, key, nonce):
        return self.crypto.transform('ctr', data, key, nonce)

    def prepare_handshake_request(self, timing):
        return self.wire.prepare_handshake_request(timing, crypto=self.crypto)

    def drive_peer(self, *args, **kwargs):
        return self.wire.drive_peer(*args, crypto=self.crypto, **kwargs)
