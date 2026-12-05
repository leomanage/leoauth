"""Regression tests for the public LeoAuth authentication API."""

import base64, itertools, random, string, unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from urllib.parse import urlparse, parse_qs, unquote

import leoauth

# Public test fixtures. Never use these values as live credentials.
OTP_SECRET = base64.b32encode(b"12345678901234567890").decode("ascii")
LEO_SECRET = "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT"
LEO_RAK = "CQKRMFYYDENBWHA5DYPSAIJCEMSCKJRH"
LEO_CREDENTIAL = f":{LEO_SECRET}:{LEO_RAK}:LUI16:"


class TOTPTests(unittest.TestCase):

    def test_rfc6238_sha1_vectors(self):
        # Appendix B uses eight digits; this API returns the final six digits.
        vectors = {59: "287082", 1111111109: "081804", 1111111111: "050471",
                   1234567890: "005924", 2000000000: "279037", 20000000000: "353130"}
        for timestamp, expected in vectors.items():
            with self.subTest(timestamp=timestamp):
                self.assertEqual(leoauth.otp.at(OTP_SECRET, timestamp), expected)
                self.assertTrue(leoauth.otp.verify(OTP_SECRET, expected, timestamp=timestamp))
                self.assertTrue(leoauth.auto_verify(secret=OTP_SECRET, otp=expected, timestamp=timestamp))

    def test_padding_and_case(self):
        for size in range(10, 81):
            with self.subTest(size=size):
                padded = base64.b32encode(bytes(range(size))).decode("ascii")
                unpadded = padded.rstrip("=")
                expected = leoauth.otp.at(padded, 59)
                for value in (padded, unpadded, padded.lower(), unpadded.lower()):
                    self.assertTrue(leoauth.otp.validate_secret(value))
                    self.assertEqual(leoauth.otp.at(value, 59), expected)
                    self.assertTrue(leoauth.otp.verify(value, expected, timestamp=59))

    def test_invalid_secrets(self):
        noncanonical = base64.b32encode(bytes(16)).decode("ascii").rstrip("=")[:-1] + "B"
        partial_padding = base64.b32encode(bytes(16)).decode("ascii")[:-1]
        for value in (None, b"A" * 32, "", "A" * 15, "A" * 136, "A" * 31 + "1",
                      "A" * 32 + "=", "A" * 32 + "\n", "é" * 32,
                      noncanonical, partial_padding, ":" * 1000):
            with self.subTest(value_type=type(value)):
                self.assertFalse(leoauth.otp.validate_secret(value))
                with self.assertRaises((ValueError, TypeError)):
                    leoauth.otp.at(value, 59)

    def test_secret_generation(self):
        for length in range(32, 129, 8):
            secret = leoauth.otp.generate_secret(length)
            self.assertEqual(len(secret), length)
            self.assertTrue(leoauth.otp.validate_secret(secret))
        for length in (31, 33, 136, 32.0, True, None):
            with self.assertRaises((ValueError, TypeError)):
                leoauth.otp.generate_secret(length)

    def test_invalid_otp_types_and_format(self):
        for otp in (None, 123456, b"123456", True, [], "１２３４５６", "12345", "1234567", "ABCDEF", "12345\n"):
            with self.subTest(value_type=type(otp)):
                self.assertFalse(leoauth.otp.verify(OTP_SECRET, otp))
                self.assertIsNone(leoauth.otp.verify_and_get_timecode(OTP_SECRET, otp))

    def test_otp_provisioning_uri(self):
        secret = base64.b32encode(bytes(range(16))).decode("ascii").lower()
        uri = urlparse(leoauth.otp.provisioning_uri(secret, "a/b + @test", "Example Co"))
        self.assertEqual((uri.scheme, uri.netloc), ("otpauth", "totp"))
        self.assertEqual(unquote(uri.path[1:]), "Example Co:a/b + @test")
        self.assertEqual(parse_qs(uri.query), {"secret": [secret.upper().rstrip("=")],
                         "algorithm": ["SHA1"], "digits": ["6"], "period": ["30"], "issuer": ["Example Co"]})


class LeoAuthTests(unittest.TestCase):

    def test_v1_regression_vectors(self):
        # Captured from the original uploaded implementation before modifying it.
        vectors = [("LUI16", 0, "uZD2Sju2XhJO0tKU"), ("LUI16", 29, "uZD2Sju2XhJO0tKU"),
                   ("LUI16", 30, "hgi1jIVXuB5twQZA"), ("LUI16", 59, "hgi1jIVXuB5twQZA"),
                   ("LUI16", 1700000000, "SUbz1zzOefXwCcbj"),
                   ("UI6", 0, "E7WTCI"), ("I3", 0, "010"), ("ULI3", 0, "Xy0"),
                   ("L30", 0, "kskjxlxvnaabflkiuwullnyzdkaxgr"),
                   ("LUI30", 1700000000, "Q02N5D0ev59OUdnDy5XTmg47RCsTj5"), ("U8", 30, "NCKDASUT")]
        for policy, timestamp, expected in vectors:
            with self.subTest(policy=policy, timestamp=timestamp):
                secret = f":{LEO_SECRET}:{LEO_RAK}:{policy}:"
                self.assertEqual(leoauth.leo.at(secret, timestamp), expected)
                self.assertTrue(leoauth.leo.verify(secret, expected, timestamp=timestamp))
                self.assertTrue(leoauth.auto_verify(secret=secret, otp=expected, timestamp=timestamp))
        secret = f":{base64.b32encode(bytes(range(80))).decode()}:{base64.b32encode(bytes(range(80, 160))).decode()}:LUI30:"
        self.assertEqual(leoauth.leo.at(secret, 1700000000), "wWzACNOPh9HzHsiSBZrB6tnJ80hyJw")

    def test_all_password_policies_and_lengths(self):
        criteria = {"L": string.ascii_lowercase, "U": string.ascii_uppercase, "I": string.digits}
        for count in (1, 2, 3):
            for flags in itertools.permutations("LUI", count):
                for length in range(3, 31):
                    with self.subTest(flags=flags, length=length):
                        secret = f":{LEO_SECRET}:{LEO_RAK}:{''.join(flags)}{length}:"
                        password = leoauth.leo.at(secret, 1700000000)
                        self.assertEqual(len(password), length)
                        self.assertTrue(set(password) <= set(''.join(criteria[f] for f in flags)))
                        self.assertTrue(all(any(c in criteria[f] for c in password) for f in flags))

    def test_custom_secret_lengths(self):
        for a in range(32, 129, 8):
            for b in range(32, 129, 8):
                secret = leoauth.leo.generate_secret(secret_length=a, rak_length=b)
                _, key, rak, policy, _ = secret.split(":")
                self.assertEqual((len(key), len(rak)), (a, b))
                self.assertNotEqual(key, rak)
                self.assertEqual(policy, "UI6")
                self.assertTrue(leoauth.leo.validate_secret(secret))
                self.assertEqual(len(leoauth.leo.at(secret, 59)), 6)

    def test_invalid_generation_parameters(self):
        for parameters in ({"length": 2}, {"length": 31}, {"length": True}, {"secret_length": 33},
                           {"rak_length": 136}, {"rak_length": 16}, {"integers": 1},
                           {"lower_case_letters": False, "upper_case_letters": False, "integers": False}):
            with self.assertRaises((ValueError, TypeError)):
                leoauth.leo.generate_secret(**parameters)

    def test_invalid_credentials(self):
        values = (None, "", OTP_SECRET, LEO_CREDENTIAL[1:], LEO_CREDENTIAL[:-1], LEO_CREDENTIAL + ":",
                  f":{LEO_SECRET}:{LEO_SECRET}:LUI16:", f":{LEO_SECRET.lower()}:{LEO_RAK}:LUI16:",
                  f":{LEO_SECRET}A:{LEO_RAK}:LUI16:", f":{LEO_SECRET}:{LEO_RAK}:LLI16:",
                  f":{LEO_SECRET}:{LEO_RAK}:X16:", f":{LEO_SECRET}:{LEO_RAK}:L2:",
                  f":{LEO_SECRET}:{LEO_RAK}:I31:", f":{LEO_SECRET}:{LEO_RAK}:L03:",
                  f":{LEO_SECRET}:{LEO_RAK}:16:", ":" * 100000)
        for value in values:
            self.assertFalse(leoauth.leo.validate_secret(value))
            with self.assertRaises((ValueError, TypeError)):
                leoauth.leo.at(value, 59)

    def test_invalid_passwords(self):
        for password in (None, 123456, b"ABCDEF", [], "A!b", "éab", "ab", "a" * 31, "ab\n"):
            self.assertFalse(leoauth.leo.verify(LEO_CREDENTIAL, password))
            self.assertIsNone(leoauth.leo.verify_and_get_timecode(LEO_CREDENTIAL, password))
        self.assertFalse(leoauth.leo.verify(LEO_CREDENTIAL, "A" * 16, timestamp=0))

    def test_leo_provisioning_uri(self):
        uri = urlparse(leoauth.leo.provisioning_uri(LEO_CREDENTIAL, "a/b + @test", "Example Co"))
        self.assertEqual((uri.scheme, uri.netloc), ("leoauth", "rak"))
        self.assertEqual(unquote(uri.path[1:]), "Example Co:a/b + @test")
        self.assertEqual(parse_qs(uri.query), {"secret": [LEO_CREDENTIAL], "algorithm": ["SHA256"],
                         "version": ["1"], "period": ["30"], "issuer": ["Example Co"]})

    def test_determinism_and_no_global_prng_mutation(self):
        before = random.getstate()
        with ThreadPoolExecutor(max_workers=8) as executor:
            values = list(executor.map(lambda _: leoauth.leo.at(LEO_CREDENTIAL, 59), range(64)))
        self.assertEqual(set(values), {"hgi1jIVXuB5twQZA"})
        self.assertEqual(before, random.getstate())


class SharedTests(unittest.TestCase):

    def test_invalid_timestamps(self):
        for module, secret in ((leoauth.otp, OTP_SECRET), (leoauth.leo, LEO_CREDENTIAL)):
            for value in (-1, -0.1, 253402300800, float("nan"), float("inf"), float("-inf"), True, "59", None):
                with self.subTest(module=module.__name__, timestamp=value):
                    with self.assertRaises((TypeError, ValueError)):
                        module.at(secret, value)
                    if value is not None:
                        with self.assertRaises((TypeError, ValueError)):
                            module.now(secret, timestamp=value)
                        with self.assertRaises((TypeError, ValueError)):
                            module.verify(secret, module.at(secret, 59), timestamp=value)

    def test_time_window_boundaries(self):
        for module, secret in ((leoauth.otp, OTP_SECRET), (leoauth.leo, LEO_CREDENTIAL)):
            self.assertEqual(module.at(secret, 0), module.at(secret, 29.999))
            self.assertEqual(module.at(secret, 30), module.at(secret, 59.999))
            self.assertEqual(module.at(secret, 253402300799), module.at(secret, 253402300799.5))
            with patch("time.time", return_value=59.0):
                self.assertEqual(module.now(secret), module.at(secret, 59))
                self.assertTrue(module.verify(secret, module.now(secret)))
                self.assertTrue(leoauth.auto_verify(secret, module.now(secret)))

    def test_timecode_and_valid_window(self):
        for module, secret in ((leoauth.otp, OTP_SECRET), (leoauth.leo, LEO_CREDENTIAL)):
            with patch("time.time", return_value=300):
                self.assertEqual(module.verify_and_get_timecode(secret, module.at(secret, 300)), 10)
                self.assertIsNone(module.verify_and_get_timecode(secret, module.at(secret, 270)))
                self.assertEqual(module.verify_and_get_timecode(secret, module.at(secret, 270), valid_window=1), 9)
                self.assertEqual(module.verify_and_get_timecode(secret, module.at(secret, 330), valid_window=1), 11)
                for window in (-1, 3, 1.0, True, None):
                    with self.assertRaises(ValueError):
                        module.verify_and_get_timecode(secret, module.at(secret, 300), valid_window=window)
            with patch("time.time", return_value=0):
                self.assertEqual(module.verify_and_get_timecode(secret, module.at(secret, 0), valid_window=2), 0)
                self.assertIsNone(module.verify_and_get_timecode(secret, "000000", valid_window=2))
            with patch("time.time", return_value=253402300799):
                self.assertEqual(module.verify_and_get_timecode(secret, module.at(secret, 253402300799), valid_window=2), 8446743359)

    def test_colliding_codes_choose_latest_timecode(self):
        # A real adjacent-window collision using a deliberately weak test policy.
        secret = f":{LEO_SECRET}:{LEO_RAK}:I3:"
        self.assertEqual(leoauth.leo.at(secret, 921 * 30), "129")
        self.assertEqual(leoauth.leo.at(secret, 922 * 30), "129")
        with patch("time.time", return_value=921 * 30):
            self.assertEqual(leoauth.leo.verify_and_get_timecode(secret, "129", valid_window=1), 922)
        # The application must store/check the returned timecode atomically.

    def test_auto_verify_invalid_secret_and_no_fallback(self):
        with self.assertRaises(TypeError):
            leoauth.auto_verify(None, "123456")
        for secret in ("not base32", LEO_CREDENTIAL[:-1], ":" * 1000):
            with self.assertRaises(ValueError):
                leoauth.auto_verify(secret, "123456")
        with patch.object(leoauth.otp, "verify", side_effect=AssertionError("wrong module")):
            self.assertFalse(leoauth.auto_verify(LEO_CREDENTIAL, "000000", timestamp=59))

    def test_invalid_provisioning_labels(self):
        for module, secret in ((leoauth.otp, OTP_SECRET), (leoauth.leo, LEO_CREDENTIAL)):
            for name, issuer in ((None, None), (123, None), ("", None), ("a:b", None), ("a", 123), ("a", "b:c")):
                with self.assertRaises((ValueError, TypeError)):
                    module.provisioning_uri(secret, name, issuer)


if __name__ == "__main__":
    unittest.main()
