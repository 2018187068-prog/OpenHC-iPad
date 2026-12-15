import hashlib
import io
import runpy
import struct
import tarfile
import unittest

AUDIT = runpy.run_path('scripts/wifid-ap-read-audit.py')


def ar_member(name, payload):
    header = (f'{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(payload):<10}`\n').encode('ascii')
    assert len(header) == 60
    return header + payload + (b'\n' if len(payload) % 2 else b'')


def make_tar(pax=False):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.PAX_FORMAT if pax else tarfile.USTAR_FORMAT) as tar:
        member = tarfile.TarInfo('file')
        member.size = 1
        member.mode = 0o644
        member.uid = member.gid = 0
        if pax:
            member.pax_headers = {'mtime': '1.25'}
        tar.addfile(member, io.BytesIO(b'x'))
    return stream.getvalue()


def code_directory(code):
    ident = b'test\0'
    hash_offset = 44 + len(ident)
    hash_offset = (hash_offset + 3) & ~3
    cd_length = hash_offset + 32
    cd = bytearray(cd_length)
    struct.pack_into('>10I', cd, 0, 0xFADE0C02, cd_length, 0x20001, 2,
                     hash_offset, 44, 0, 1, len(code), 0)
    struct.pack_into('>4B', cd, 36, 32, 2, 0, 0)
    cd[44:44 + len(ident)] = ident
    cd[hash_offset:hash_offset + 32] = hashlib.sha256(code).digest()
    return bytes(cd)


def superblob(cd):
    at = 20
    length = at + len(cd)
    return struct.pack('>3I2I', 0xFADE0CC0, length, 1, 0, at) + cd


class WifidAuditTests(unittest.TestCase):
    def test_exact_deb_members_required(self):
        good = b'!<arch>\n' + ar_member('debian-binary', b'2.0\n') + ar_member('control.tar.xz', b'c') + ar_member('data.tar.xz', b'dd')
        self.assertEqual(AUDIT['read_deb'](good), (b'c', b'dd'))
        bad = b'!<arch>\n' + ar_member('debian-binary', b'2.0\n') + ar_member('control.tar.xz', b'c') + ar_member('data.tar.bad', b'dd')
        with self.assertRaises(Exception):
            AUDIT['read_deb'](bad)

    def test_pax_metadata_rejected(self):
        AUDIT['read_tar'](make_tar())
        with self.assertRaises(Exception):
            AUDIT['read_tar'](make_tar(pax=True))

    def test_code_directory_hashes_checked(self):
        code = b'actual signed Mach-O bytes'
        blob = superblob(code_directory(code))
        AUDIT['audit_signature'](blob, code)
        corrupted = bytearray(blob)
        corrupted[-1] ^= 1
        with self.assertRaises(Exception):
            AUDIT['audit_signature'](bytes(corrupted), code)
        with self.assertRaises(Exception):
            AUDIT['audit_signature'](blob, b'X' + code[1:])


if __name__ == '__main__':
    unittest.main()
