"""The test that keeps the rules of the controller from refusing the connection of its own playbook."""
import importlib.util
import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
spec = importlib.util.spec_from_file_location("network", os.path.join(ROOT, "roles", "rules", "test_plugins", "network.py"))
network = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(network)
contains = network.TestModule().tests()["contains_address"]


class ContainsAddress(unittest.TestCase):
    def test_prefix(self):
        self.assertTrue(contains("10.1.0.0/23", "10.1.1.231"))
        self.assertFalse(contains("10.1.0.0/24", "10.1.1.1"))

    def test_single_address(self):
        self.assertTrue(contains("198.51.100.7", "198.51.100.7"))
        self.assertFalse(contains("198.51.100.7/32", "198.51.100.8"))

    def test_host_bits_in_the_prefix(self):
        self.assertTrue(contains("203.0.113.9/28", "203.0.113.1"))

    def test_families(self):
        self.assertTrue(contains("2001:db8::/32", "2001:db8::1"))
        self.assertFalse(contains("0.0.0.0/0", "2001:db8::1"))
        self.assertFalse(contains("::/0", "192.0.2.1"))

    def test_invalid_address(self):
        with self.assertRaises(ValueError):
            contains("192.0.2.0/24", "controller")


if __name__ == "__main__":
    unittest.main()
