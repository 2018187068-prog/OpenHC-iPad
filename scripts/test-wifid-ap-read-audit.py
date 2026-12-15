import hashlib
import io
import runpy
import struct
import tarfile
import unittest

AUDIT = runpy.run_path('scripts/wifid-ap-read-audit.py')
INVALID_ARCHIVE = AUDIT['archive']['InvalidArchive']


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


def code_directory(code, page_size=0, *, version=0x20001, header_size=44):
    ident = b'test\0'
    hash_offset = header_size + len(ident)
    hash_offset = (hash_offset + 3) & ~3
    page_bytes = (1 << page_size) if page_size else len(code)
    hashes = b''.join(hashlib.sha256(code[at:at + page_bytes]).digest()
                      for at in range(0, len(code), page_bytes))
    cd_length = hash_offset + len(hashes)
    cd = bytearray(cd_length)
    struct.pack_into('>10I', cd, 0, 0xFADE0C02, cd_length, version, 2,
                     hash_offset, header_size, 0, len(hashes) // 32, len(code), 0)
    struct.pack_into('>4B', cd, 36, 32, 2, 0, page_size)
    cd[header_size:header_size + len(ident)] = ident
    cd[hash_offset:] = hashes
    return bytes(cd)


def superblob(cd):
    at = 20
    length = at + len(cd)
    return struct.pack('>3I2I', 0xFADE0CC0, length, 1, 0, at) + cd


def with_requirements(code, *, contents=struct.pack('>3I', 0xFADE0C01, 12, 0)):
    cd = bytearray(code_directory(code, version=0x20400, header_size=88))
    offset = struct.unpack_from('>I', cd, 16)[0]
    cd[offset:offset] = hashlib.sha256(contents).digest() + bytes(32)
    struct.pack_into('>I', cd, 4, len(cd))
    struct.pack_into('>I', cd, 16, offset + 64)
    struct.pack_into('>I', cd, 24, 2)
    at = 28 + len(cd)
    return struct.pack('>7I', 0xFADE0CC0, at + len(contents), 2, 0, 28, 2, at) + cd + contents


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

    def test_directory_version_requires_complete_header(self):
        code = b'header bounds'
        # A complete old directory is still shorter than the new fixed header.
        short = bytearray(code_directory(code))
        AUDIT['audit_signature'](superblob(short), code)
        self.assertLess(len(short), 88)
        struct.pack_into('>I', short, 8, 0x20400)
        with self.assertRaisesRegex(INVALID_ARCHIVE, '^CODE_DIRECTORY_HEADER$'):
            AUDIT['audit_signature'](superblob(short), code)

        # Change just one offset in an otherwise valid directory.
        valid = code_directory(code, version=0x20400, header_size=88)
        AUDIT['audit_signature'](superblob(valid), code)
        for field, reason in ((16, 'CODE_DIRECTORY_HASH_OFFSET'),
                              (20, 'CODE_DIRECTORY_IDENTIFIER')):
            with self.subTest(field=field):
                cd = bytearray(valid)
                struct.pack_into('>I', cd, field, 87)
                with self.assertRaisesRegex(INVALID_ARCHIVE, '^' + reason + '$'):
                    AUDIT['audit_signature'](superblob(cd), code)

    def test_extended_code_limit_must_agree_with_coverage(self):
        code = b'full coverage'
        cd = bytearray(code_directory(code, version=0x20400, header_size=88))
        for limit in (0, len(code)):
            struct.pack_into('>Q', cd, 56, limit)
            AUDIT['audit_signature'](superblob(cd), code)
        for limit in (len(code) - 1, len(code) + 1):
            with self.subTest(limit=limit):
                struct.pack_into('>Q', cd, 56, limit)
                with self.assertRaisesRegex(INVALID_ARCHIVE, '^CODE_LIMIT_64$'):
                    AUDIT['audit_signature'](superblob(cd), code)

    def test_empty_requirements_integrity_and_package_policy(self):
        code = b'offline integrity'
        blob = with_requirements(code)
        self.assertEqual(AUDIT['verify_signature_integrity'](blob, code), {0, 2})
        # Integrity alone is not package authorization.
        with self.assertRaisesRegex(INVALID_ARCHIVE, '^CODE_DIRECTORY_SPECIAL_SLOTS$'):
            AUDIT['audit_signature'](blob, code)
        for distance, reason in ((64, 'REQUIREMENTS_HASH'), (32, 'UNEXPECTED_INFO_HASH')):
            with self.subTest(distance=distance):
                bad = bytearray(blob)
                offset = struct.unpack_from('>I', bad, 28 + 16)[0]
                bad[28 + offset - distance] ^= 1
                with self.assertRaisesRegex(INVALID_ARCHIVE, '^' + reason + '$'):
                    AUDIT['verify_signature_integrity'](bad, code)
        nonempty = struct.pack('>3I', 0xFADE0C01, 12, 1)
        with self.assertRaisesRegex(INVALID_ARCHIVE, '^REQUIREMENTS_CONTENT$'):
            AUDIT['verify_signature_integrity'](with_requirements(code, contents=nonempty), code)
        with self.assertRaisesRegex(INVALID_ARCHIVE, '^CODE_DIRECTORY_SPECIAL_SLOTS$'):
            AUDIT['verify_signature_integrity'](superblob(blob[28:-12]), code)

    def test_reject_hidden_wrapper_and_nonzero_padding(self):
        code = b'signature boundaries'
        blob = superblob(code_directory(code))
        AUDIT['audit_signature'](blob + bytes(8), code)
        with self.assertRaisesRegex(INVALID_ARCHIVE, '^SIGNATURE_PADDING$'):
            AUDIT['audit_signature'](blob + bytes(7) + b'X', code)
        bad = bytearray(with_requirements(code))
        struct.pack_into('>I', bad, 20, 9)
        struct.pack_into('>I', bad, len(bad) - 12, 0xFADE0B01)
        with self.assertRaisesRegex(INVALID_ARCHIVE, '^ENTITLEMENTS_OR_CMS$'):
            AUDIT['audit_signature'](bad, code)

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

    def test_code_directory_checks_partial_last_page_and_exact_coverage(self):
        code = b'A' * 4096 + b'B' * 4096 + b'partial page'
        blob = superblob(code_directory(code, page_size=12))
        AUDIT['audit_signature'](blob, code)
        with self.assertRaisesRegex(INVALID_ARCHIVE, '^CODE_PAGE_HASH$'):
            AUDIT['audit_signature'](blob, code[:-1] + b'!')
        with self.assertRaisesRegex(INVALID_ARCHIVE, '^CODE_LIMIT$'):
            AUDIT['audit_signature'](blob, code + b'!')


if __name__ == '__main__':
    unittest.main()
