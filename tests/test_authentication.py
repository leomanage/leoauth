"""Regression tests for the public LeoAuth authentication API."""

import base64, hashlib, itertools, random, string, unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from urllib.parse import urlparse, parse_qs, unquote

import leoauth

# Public test fixtures. Never use these values as live credentials.
OTP_SECRET = base64.b32encode(b"12345678901234567890").decode("ascii")
LEO_SECRET = "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT"
LEO_RAK = "CQKRMFYYDENBWHA5DYPSAIJCEMSCKJRH"

def make_leo_credential(policy="LUI16", interval=30, epoch=0, secret=LEO_SECRET, rak=LEO_RAK):
    # Construct a deterministic public fixture, including its checksum.
    payload = f":{secret}:{rak}:{policy}:{interval}:{epoch}:"
    checksum = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:8]
    return f"{payload}{checksum}:"


LEO_CREDENTIAL = make_leo_credential()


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
        # Fixed vectors for v1 with interval and epoch bound into the RAK HMAC.
        # Cross-checked against a separate reference implementation.
        vectors = [("LUI16", 0, "pZM7ZBs4m3R9Qyvo"), ("LUI16", 29, "pZM7ZBs4m3R9Qyvo"),
                   ("LUI16", 30, "6scA6l75RRpGkl9B"), ("LUI16", 59, "6scA6l75RRpGkl9B"),
                   ("LUI16", 1700000000, "joFTQOYKvvNd3qeg"),
                   ("UI6", 0, "HJA9NL"), ("I3", 0, "230"), ("ULI3", 0, "fM2"),
                   ("L30", 0, "dimyyalhjucxmlqzoffhztjmtzebzu"),
                   ("LUI30", 1700000000, "ntbtPi3WaoNUhe3YbHnjpFcSNHHP4W"), ("U8", 30, "TNARBMYH")]
        for policy, timestamp, expected in vectors:
            with self.subTest(policy=policy, timestamp=timestamp):
                secret = make_leo_credential(policy)
                self.assertEqual(leoauth.leo.at(secret, timestamp), expected)
                self.assertTrue(leoauth.leo.verify(secret, expected, timestamp=timestamp))
                self.assertTrue(leoauth.auto_verify(secret=secret, otp=expected, timestamp=timestamp))
        secret = make_leo_credential("LUI30", secret=base64.b32encode(bytes(range(80))).decode(),
                                     rak=base64.b32encode(bytes(range(80, 160))).decode())
        self.assertEqual(leoauth.leo.at(secret, 1700000000), "FyyLbiilDesZCXztxaCCsWO9tNu8MT")

    def test_all_password_policies_and_lengths(self):
        criteria = {"L": string.ascii_lowercase, "U": string.ascii_uppercase, "I": string.digits}
        for count in (1, 2, 3):
            for flags in itertools.permutations("LUI", count):
                for length in range(3, 31):
                    with self.subTest(flags=flags, length=length):
                        secret = make_leo_credential(f"{''.join(flags)}{length}")
                        password = leoauth.leo.at(secret, 1700000000)
                        self.assertEqual(len(password), length)
                        self.assertTrue(set(password) <= set(''.join(criteria[f] for f in flags)))
                        self.assertTrue(all(any(c in criteria[f] for c in password) for f in flags))

    def test_custom_secret_lengths(self):
        for a in range(32, 129, 8):
            for b in range(32, 129, 8):
                secret = leoauth.leo.generate_secret(secret_length=a, rak_length=b)
                _, key, rak, policy, interval, epoch, checksum, _ = secret.split(":")
                self.assertEqual((interval, epoch), ("30", "0"))
                self.assertEqual(secret, make_leo_credential(policy, secret=key, rak=rak))
                self.assertEqual((len(key), len(rak)), (a, b))
                self.assertNotEqual(key, rak)
                self.assertEqual(policy, "UI6")
                self.assertTrue(leoauth.leo.validate_secret(secret))
                self.assertEqual(len(leoauth.leo.at(secret, 59)), 6)
                self.assertTrue(leoauth.auto_verify(secret, leoauth.leo.at(secret, 59), timestamp=59))

    def test_invalid_generation_parameters(self):
        for parameters in ({"length": 2}, {"length": 31}, {"length": True}, {"secret_length": 33},
                           {"rak_length": 136}, {"rak_length": 16}, {"integers": 1},
                           {"interval": 9}, {"interval": 31536001}, {"interval": True},
                           {"interval": 30.0}, {"interval": "30"}, {"epoch": -1},
                           {"epoch": True}, {"epoch": 0.0}, {"epoch": "0"}, {"epoch": 253402300800},
                           {"lower_case_letters": False, "upper_case_letters": False, "integers": False}):
            with self.assertRaises((ValueError, TypeError)):
                leoauth.leo.generate_secret(**parameters)

    def test_invalid_credentials(self):
        values = (None, "", OTP_SECRET, LEO_CREDENTIAL[1:], LEO_CREDENTIAL[:-1], LEO_CREDENTIAL + ":",
                  make_leo_credential(secret=LEO_SECRET, rak=LEO_SECRET),
                  make_leo_credential(secret=LEO_SECRET.lower()),
                  make_leo_credential(secret=LEO_SECRET + "A"),
                  *(make_leo_credential(policy) for policy in ("LLI16", "X16", "L2", "I31", "L03", "16")),
                  *(make_leo_credential(interval=interval) for interval in (9, 31536001, "030", "+30", "３０")),
                  *(make_leo_credential(epoch=epoch) for epoch in (-1, "00", "-0", "０", 253402300800)),
                  f":{LEO_SECRET}:{LEO_RAK}:LUI16:", ":" * 100000)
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
                         "version": ["1"], "period": ["30"], "epoch": ["0"], "issuer": ["Example Co"]})

    def test_determinism_and_no_global_prng_mutation(self):
        before = random.getstate()
        with ThreadPoolExecutor(max_workers=8) as executor:
            values = list(executor.map(lambda _: leoauth.leo.at(LEO_CREDENTIAL, 59), range(64)))
        self.assertEqual(set(values), {"6scA6l75RRpGkl9B"})
        self.assertEqual(before, random.getstate())


    def test_custom_interval_and_epoch_vectors(self):
        vectors = [(10, 0, 10, "Hi6nSt1NcDjxeXrW"),
                   (31536000, 0, 31536000, "w72tybq9nwEryPIC"),
                   (864000, 1700000000, 1700000000, "F2Ny51KbOgnLd03k"),
                   (864000, 1700000000, 1700863999, "F2Ny51KbOgnLd03k"),
                   (864000, 1700000000, 1700864000, "3mhbHzCDu3Qmx4LS")]
        for interval, epoch, timestamp, expected in vectors:
            with self.subTest(interval=interval, epoch=epoch, timestamp=timestamp):
                secret = make_leo_credential(interval=interval, epoch=epoch)
                self.assertEqual(leoauth.leo.at(secret, timestamp), expected)
                self.assertTrue(leoauth.auto_verify(secret, expected, timestamp=timestamp))

    def test_custom_timecode_and_valid_window(self):
        for interval in (10, 30, 60, 864000, 31536000):
            for epoch in (0, 1700000000):
                with self.subTest(interval=interval, epoch=epoch):
                    secret = make_leo_credential(interval=interval, epoch=epoch)
                    # Use a fixed clock and an entire rotation interval, not a 30-second step.
                    start = epoch + 2 * interval
                    current = leoauth.leo.at(secret, start)
                    previous = leoauth.leo.at(secret, start - interval)
                    following = leoauth.leo.at(secret, start + interval)
                    with patch("time.time", return_value=start + interval - 0.001):
                        self.assertEqual(leoauth.leo.now(secret), current)
                        self.assertEqual(leoauth.leo.verify_and_get_timecode(secret, current), 2)
                        self.assertIsNone(leoauth.leo.verify_and_get_timecode(secret, previous))
                        self.assertEqual(leoauth.leo.verify_and_get_timecode(secret, previous, 1), 1)
                        self.assertEqual(leoauth.leo.verify_and_get_timecode(secret, following, 1), 3)
                    with patch("time.time", return_value=epoch):
                        self.assertEqual(leoauth.leo.verify_and_get_timecode(secret, leoauth.leo.at(secret, epoch), 2), 0)
                    if epoch:
                        with self.assertRaises(ValueError):
                            leoauth.leo.at(secret, epoch - 1)

    def test_checksum_and_timing_fields(self):
        secret = make_leo_credential(interval=864000, epoch=1700000000)
        # Modify a field without updating the checksum.
        for changed in (secret.replace(":864000:", ":864001:"),
                        secret.replace(":1700000000:", ":1700000001:"),
                        secret.replace(":LUI16:", ":LUI17:"),
                        secret[:-2] + ("0" if secret[-2] != "0" else "1") + ":"):
            self.assertFalse(leoauth.leo.validate_secret(changed))
            with self.assertRaises(ValueError):
                leoauth.auto_verify(changed, "A" * 16)
        query = parse_qs(urlparse(leoauth.leo.provisioning_uri(secret, "Example")).query)
        self.assertEqual(query["secret"], [secret])
        self.assertEqual(query["period"], ["864000"])
        self.assertEqual(query["epoch"], ["1700000000"])

    def test_credential_length_boundaries(self):
        minimum = make_leo_credential("I3", 10)
        self.assertEqual(len(minimum), 84)
        self.assertTrue(leoauth.leo.validate_secret(minimum))
        maximum = make_leo_credential("LUI30", 31536000, 253402300799,
                                      base64.b32encode(bytes(range(80))).decode(),
                                      base64.b32encode(bytes(range(80, 160))).decode())
        self.assertEqual(len(maximum), 296)
        with patch("time.time", return_value=253402300799):
            self.assertTrue(leoauth.leo.validate_secret(maximum))
            password = leoauth.leo.now(maximum)
            self.assertTrue(leoauth.auto_verify(maximum, password))
            self.assertEqual(leoauth.leo.verify_and_get_timecode(maximum, password, 2), 0)

    def test_timing_policy_binding(self):
        # These credentials have equal timecodes (zero), but different timing policies.
        timestamp = 1700000000
        a = make_leo_credential(interval=30, epoch=timestamp)
        b = make_leo_credential(interval=60, epoch=timestamp)
        c = make_leo_credential(interval=30, epoch=timestamp - 1)
        passwords = {leoauth.leo.at(secret, timestamp) for secret in (a, b, c)}
        self.assertEqual(len(passwords), 3)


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
        secret = make_leo_credential("I3")
        self.assertEqual(leoauth.leo.at(secret, 87 * 30), "918")
        self.assertEqual(leoauth.leo.at(secret, 88 * 30), "918")
        with patch("time.time", return_value=87 * 30):
            self.assertEqual(leoauth.leo.verify_and_get_timecode(secret, "918", valid_window=1), 88)
        # The application must store/check the returned timecode atomically.

    def test_auto_verify_invalid_secret_and_no_fallback(self):
        with self.assertRaises(TypeError):
            leoauth.auto_verify(None, "123456")
        for secret in ("not base32", LEO_CREDENTIAL[:-1], ":" * 1000):
            with self.assertRaises(ValueError):
                leoauth.auto_verify(secret, "123456")
        with patch("leoauth._OTP.verify.verify_otp_func", side_effect=AssertionError("wrong module")):
            self.assertFalse(leoauth.auto_verify(LEO_CREDENTIAL, "000000", timestamp=59))

    def test_invalid_provisioning_labels(self):
        for module, secret in ((leoauth.otp, OTP_SECRET), (leoauth.leo, LEO_CREDENTIAL)):
            for name, issuer in ((None, None), (123, None), ("", None), ("a:b", None), ("a", 123), ("a", "b:c")):
                with self.assertRaises((ValueError, TypeError)):
                    module.provisioning_uri(secret, name, issuer)


if __name__ == "__main__":
    unittest.main()
