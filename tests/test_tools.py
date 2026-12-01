"""Tests for tools/npub_to_hex.py."""
import subprocess
import sys
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parent.parent / "tools" / "npub_to_hex.py"


def run(arg):
    return subprocess.run([sys.executable, str(TOOL), arg], capture_output=True, text=True)


class NpubTests(unittest.TestCase):
    # npub and hex from the NIP-19 specification examples
    NPUB = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg"
    HEX = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e"

    def test_known_value(self):
        r = run(self.NPUB)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, self.HEX))

    def test_typo_is_rejected(self):
        r = run(self.NPUB[:-1] + "q")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("checksum", r.stderr)

    def test_not_an_npub(self):
        self.assertNotEqual(run("nsec1abc").returncode, 0)
        self.assertNotEqual(run("hello").returncode, 0)


if __name__ == "__main__":
    unittest.main()
