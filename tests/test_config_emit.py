import json
import tempfile
import unittest
from pathlib import Path

from ferret.config_emit import emit_config


class ConfigEmitTests(unittest.TestCase):
    def test_exports_only_unique_executable_virtual_addresses(self):
        results = [
            {"name": "good", "matches": [{
                "virtual_address_hex": "0x1234", "executable_segment": True
            }]},
            {"name": "data", "matches": [{
                "virtual_address_hex": "0x2345", "executable_segment": False
            }]},
            {"name": "old-result", "matches": [{
                "virtual_address_hex": "0x3456"
            }]},
            {"name": "ambiguous", "matches": [
                {"virtual_address_hex": "0x4567", "executable_segment": True},
                {"virtual_address_hex": "0x5678", "executable_segment": True},
            ]},
        ]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "offsets.json"
            count = emit_config(results, str(output))
            self.assertEqual(1, count)
            self.assertEqual({"good": "0x1234"}, json.loads(output.read_text()))


if __name__ == "__main__":
    unittest.main()
