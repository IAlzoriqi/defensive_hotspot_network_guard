import unittest
import sys
import tempfile
import os
import yaml
from dhng.config import load_config

class TestConfigGuard(unittest.TestCase):
    def setUp(self):
        self.temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=".yaml", mode='w')
        
    def tearDown(self):
        os.unlink(self.temp_file.name)
        
    def test_unauthorized_config_fails(self):
        # Write config with unauthorized network
        config_data = {
            "authorized_network": False,
            "owner_acknowledgement": False,
            "profile": "test"
        }
        yaml.dump(config_data, self.temp_file)
        self.temp_file.close()
        
        # Expect SystemExit because the safety gate blocks execution
        with self.assertRaises(SystemExit):
            load_config(self.temp_file.name)
            
    def test_authorized_config_succeeds(self):
        config_data = {
            "authorized_network": True,
            "owner_acknowledgement": True,
            "profile": "test"
        }
        yaml.dump(config_data, self.temp_file)
        self.temp_file.close()
        
        cfg = load_config(self.temp_file.name)
        self.assertTrue(cfg["authorized_network"])
        self.assertTrue(cfg["owner_acknowledgement"])

if __name__ == "__main__":
    unittest.main()
