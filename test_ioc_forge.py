import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from ioc_forge import classify, normalize, refang


class IOCForgeTests(unittest.TestCase):
    def test_classifies_common_indicators(self):
        self.assertEqual(classify("203.0.113.10"), "ipv4")
        self.assertEqual(classify("hxxps://bad[.]example/a"), "url")
        self.assertEqual(classify("user@example.org"), "email")

    def test_normalizes_and_defangs_url(self):
        result = normalize("HXXPS://Bad[.]Example/path")
        self.assertEqual(result["canonical"], "https://bad.example/path")
        self.assertIn("[.]", result["defanged"])

    def test_refang_is_idempotent_for_plain_input(self):
        self.assertEqual(refang("example.org"), "example.org")


if __name__ == "__main__":
    unittest.main()
