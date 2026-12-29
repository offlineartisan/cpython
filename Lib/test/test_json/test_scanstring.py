import sys
from test.test_json import PyTest, CTest


class TestScanstring:
    def test_scanstring(self):
        scanstring = self.json.decoder.scanstring
        self.assertEqual(
            scanstring('"z\U0001d120x"', 1, True),
            ('z\U0001d120x', 5))

        self.assertEqual(
            scanstring('"\\u007b"', 1, True),
            ('{', 8))

        self.assertEqual(
            scanstring('"A JSON payload should be an object or array, not a string."', 1, True),
            ('A JSON payload should be an object or array, not a string.', 60))

        self.assertEqual(
            scanstring('["Unclosed array"', 2, True),
            ('Unclosed array', 17))

        self.assertEqual(
            scanstring('["extra comma",]', 2, True),
            ('extra comma', 14))

        self.assertEqual(
            scanstring('["double extra comma",,]', 2, True),
            ('double extra comma', 21))

        self.assertEqual(
            scanstring('["Comma after the close"],', 2, True),
            ('Comma after the close', 24))

        self.assertEqual(
            scanstring('["Extra close"]]', 2, True),
            ('Extra close', 14))

        self.assertEqual(
            scanstring('{"Extra comma": true,}', 2, True),
            ('Extra comma', 14))

        self.assertEqual(
            scanstring('{"Extra value after close": true} "misplaced quoted value"', 2, True),
            ('Extra value after close', 26))

        self.assertEqual(
            scanstring('{"Illegal expression": 1 + 2}', 2, True),
            ('Illegal expression', 21))

        self.assertEqual(
            scanstring('{"Illegal invocation": alert()}', 2, True),
            ('Illegal invocation', 21))

        self.assertEqual(
            scanstring('{"Numbers cannot have leading zeroes": 013}', 2, True),
            ('Numbers cannot have leading zeroes', 37))

        self.assertEqual(
            scanstring('{"Numbers cannot be hex": 0x14}', 2, True),
            ('Numbers cannot be hex', 24))

        self.assertEqual(
            scanstring('[[[[[[[[[[[[[[[[[[[["Too deep"]]]]]]]]]]]]]]]]]]]]', 21, True),
            ('Too deep', 30))

        self.assertEqual(
            scanstring('{"Missing colon" null}', 2, True),
            ('Missing colon', 16))

        self.assertEqual(
            scanstring('{"Double colon":: null}', 2, True),
            ('Double colon', 15))

        self.assertEqual(
            scanstring('{"Comma instead of colon", null}', 2, True),
            ('Comma instead of colon', 25))

        self.assertEqual(
            scanstring('["Colon instead of comma": false]', 2, True),
            ('Colon instead of comma', 25))

        self.assertEqual(
            scanstring('["Bad value", truth]', 2, True),
            ('Bad value', 12))

    def test_surrogates(self):
        scanstring = self.json.decoder.scanstring
        def assertScan(given, expect):
            self.assertEqual(scanstring(given, 1, True),
                             (expect, len(given)))

        assertScan('"z\\ud834\\u0079x"', 'z\ud834yx')
        assertScan('"z\\ud834\\udd20x"', 'z\U0001d120x')
        assertScan('"z\\ud834\\ud834\\udd20x"', 'z\ud834\U0001d120x')
        assertScan('"z\\ud834x"', 'z\ud834x')
        assertScan('"z\\ud834\udd20x12345"', 'z\ud834\udd20x12345')
        assertScan('"z\\udd20x"', 'z\udd20x')
        assertScan('"z\ud834\udd20x"', 'z\ud834\udd20x')
        assertScan('"z\ud834\\udd20x"', 'z\ud834\udd20x')
        assertScan('"z\ud834x"', 'z\ud834x')

    def test_bad_escapes(self):
        scanstring = self.json.decoder.scanstring
        bad_escapes = [
            '"\\"',
            '"\\x"',
            '"\\u"',
            '"\\u0"',
            '"\\u01"',
            '"\\u012"',
            '"\\uz012"',
            '"\\u0z12"',
            '"\\u01z2"',
            '"\\u012z"',
            '"\\u0x12"',
            '"\\u0X12"',
            '"\\u{0}"'.format("\uff10" * 4),
            '"\\u 123"',
            '"\\u-123"',
            '"\\u+123"',
            '"\\u1_23"',
            '"\\ud834\\"',
            '"\\ud834\\u"',
            '"\\ud834\\ud"',
            '"\\ud834\\udd"',
            '"\\ud834\\udd2"',
            '"\\ud834\\uzdd2"',
            '"\\ud834\\udzd2"',
            '"\\ud834\\uddz2"',
            '"\\ud834\\udd2z"',
            '"\\ud834\\u0x20"',
            '"\\ud834\\u0X20"',
            '"\\ud834\\u{0}"'.format("\uff10" * 4),
            '"\\ud834\\u 123"',
            '"\\ud834\\u-123"',
            '"\\ud834\\u+123"',
            '"\\ud834\\u1_23"',
            # Truncated or non-hex \uXXXX escape at end of input.
            '"\\u004',
            '"\\uXYZW',
        ]
        for s in bad_escapes:
            with self.assertRaises(self.JSONDecodeError, msg=s):
                scanstring(s, 1, True)

    def test_overflow(self):
        with self.assertRaises(OverflowError):
            self.json.decoder.scanstring("xxx", sys.maxsize+1)

    def test_chunk_boundaries_1byte(self):
        scanstring = self.json.decoder.scanstring
        # Cover every lane offset across 8/16/32-byte chunk boundaries,
        # unaligned starts, high Latin-1 bytes (0x80..0xff), and tails.
        for pad in ('a', '\x7f', '\x80', '\x9f', '\xa2', '\xdc', '\xff'):
            for pos in (0, 1, 7, 8, 15, 16, 17, 31, 32, 33):
                prefix = pad * pos
                suffix = pad * 20
                # Closing quote at pos
                s = f'"{prefix}"{suffix}'
                self.assertEqual(scanstring(s, 1, True), (prefix, pos + 2))
                self.assertEqual(scanstring(s, 1, False), (prefix, pos + 2))
                # Backslash escape at pos
                s_esc = f'"{prefix}\\n{suffix}"'
                self.assertEqual(scanstring(s_esc, 1, True),
                                 (prefix + '\n' + suffix, len(s_esc)))
                self.assertEqual(scanstring(s_esc, 1, False),
                                 (prefix + '\n' + suffix, len(s_esc)))
                # Control chars at pos (0x00, 0x0a, 0x1f) rejected in strict
                # mode at exact pos, accepted in non-strict mode
                for ctrl in ('\x00', '\n', '\x1f'):
                    s_ctrl = f'"{prefix}{ctrl}{suffix}"'
                    with self.assertRaises(self.JSONDecodeError) as cm:
                        scanstring(s_ctrl, 1, True)
                    self.assertEqual(cm.exception.pos, pos + 1)
                    self.assertEqual(scanstring(s_ctrl, 1, False),
                                     (prefix + ctrl + suffix, len(s_ctrl)))
                # Unterminated string of length pos
                with self.assertRaises(self.JSONDecodeError) as cm:
                    scanstring(f'"{prefix}', 1, True)
                self.assertEqual(cm.exception.pos, 0)
                with self.assertRaises(self.JSONDecodeError) as cm:
                    scanstring(f'"{prefix}', 1, False)
                self.assertEqual(cm.exception.pos, 0)

        # Unaligned start indices across chunk boundaries
        for start in range(1, 20):
            lead = 'x' * (start - 1) + '"'
            for n in (0, 1, 7, 8, 15, 16, 17, 32):
                s = lead + ('b' * n) + '"' + ('z' * 20)
                self.assertEqual(scanstring(s, start, True), ('b' * n, start + n + 1))

        # Earliest special character within a single 16-byte chunk wins
        s_q_before_ctrl = '"' + ('a' * 5) + '"' + '\x01' + ('a' * 20) + '"'
        self.assertEqual(scanstring(s_q_before_ctrl, 1, True), ('a' * 5, 7))
        s_ctrl_before_q = '"' + ('a' * 5) + '\x1f' + '"' + ('a' * 20)
        with self.assertRaises(self.JSONDecodeError) as cm:
            scanstring(s_ctrl_before_q, 1, True)
        self.assertEqual(cm.exception.pos, 6)
        self.assertEqual(scanstring(s_ctrl_before_q, 1, False), ('a' * 5 + '\x1f', 8))
        s_bs_before_ctrl = '"' + ('a' * 4) + '\\"' + '\x00' + ('a' * 20) + '"'
        with self.assertRaises(self.JSONDecodeError) as cm:
            scanstring(s_bs_before_ctrl, 1, True)
        self.assertEqual(cm.exception.pos, 7)

    def test_chunk_boundaries_2byte_and_4byte(self):
        scanstring = self.json.decoder.scanstring
        # Include code points whose low/high bytes match '"' (0x22), '\\' (0x5c),
        # or 0x00 to ensure byte-level false positives never occur on UCS-2/UCS-4.
        cases = [
            ('\u4e2d', ('\u0100', '\u011f', '\u0122', '\u015c', '\u2200', '\u5c00', '\uffff')),
            ('\U0001f600', ('\U00010000', '\U0001001f', '\U00010022', '\U0001005c', '\U0010ffff')),
        ]
        for pad, decoys in cases:
            # Decoy characters must never terminate or fail scanning
            decoy_str = ''.join(decoys) * 4
            s_decoy = f'"{decoy_str}"' + (pad * 12)
            self.assertEqual(scanstring(s_decoy, 1, True), (decoy_str, len(decoy_str) + 2))
            self.assertEqual(scanstring(s_decoy, 1, False), (decoy_str, len(decoy_str) + 2))

            for pos in (0, 1, 3, 4, 7, 8, 9, 15, 16, 17):
                prefix = pad * pos
                suffix = pad * 12
                s = f'"{prefix}"{suffix}'
                self.assertEqual(scanstring(s, 1, True), (prefix, pos + 2))
                self.assertEqual(scanstring(s, 1, False), (prefix, pos + 2))

                s_esc = f'"{prefix}\\t{suffix}"'
                self.assertEqual(scanstring(s_esc, 1, True),
                                 (prefix + '\t' + suffix, len(s_esc)))
                self.assertEqual(scanstring(s_esc, 1, False),
                                 (prefix + '\t' + suffix, len(s_esc)))

                for ctrl in ('\x00', '\x1f'):
                    s_ctrl = f'"{prefix}{ctrl}{suffix}"'
                    with self.assertRaises(self.JSONDecodeError) as cm:
                        scanstring(s_ctrl, 1, True)
                    self.assertEqual(cm.exception.pos, pos + 1)
                    self.assertEqual(scanstring(s_ctrl, 1, False),
                                     (prefix + ctrl + suffix, len(s_ctrl)))

                with self.assertRaises(self.JSONDecodeError) as cm:
                    scanstring(f'"{prefix}', 1, True)
                self.assertEqual(cm.exception.pos, 0)


class TestPyScanstring(TestScanstring, PyTest): pass
class TestCScanstring(TestScanstring, CTest): pass
