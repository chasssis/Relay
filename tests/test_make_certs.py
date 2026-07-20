import pathlib
import unittest
from unittest.mock import patch

from certs.make_certs import resolve_openssl, subject_alt_name


class TestOpenSSLResolution(unittest.TestCase):
    @patch("certs.make_certs.shutil.which", return_value="/usr/bin/openssl")
    def test_prefers_path(self, _which):
        self.assertEqual(resolve_openssl(), "/usr/bin/openssl")

    @patch("certs.make_certs.sys.platform", "win32")
    @patch("certs.make_certs.pathlib.Path.is_file")
    @patch("certs.make_certs.shutil.which", return_value=None)
    def test_finds_git_for_windows_openssl(self, _which, is_file):
        target = pathlib.Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe")
        is_file.return_value = True

        self.assertEqual(resolve_openssl(), str(target))

    @patch("certs.make_certs.sys.platform", "win32")
    @patch("certs.make_certs.pathlib.Path.is_file", return_value=False)
    @patch("certs.make_certs.shutil.which", return_value=None)
    def test_missing_openssl_gives_actionable_guidance(self, _which, _is_file):
        with self.assertRaisesRegex(SystemExit, "PATH.*Git for Windows"):
            resolve_openssl()


class TestSubjectAltName(unittest.TestCase):
    def test_includes_local_and_multi_host_names(self):
        result = subject_alt_name(
            ["localhost", "relay-lab.local"],
            ["127.0.0.1", "192.168.1.50"],
        )
        self.assertEqual(
            result,
            "DNS:localhost,DNS:relay-lab.local,"
            "IP:127.0.0.1,IP:192.168.1.50",
        )

    def test_invalid_names_and_addresses_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "invalid DNS"):
            subject_alt_name(["not a host"], [])
        with self.assertRaisesRegex(ValueError, "invalid IP"):
            subject_alt_name([], ["999.1.1.1"])


if __name__ == "__main__":
    unittest.main()
