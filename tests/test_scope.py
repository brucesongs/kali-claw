import unittest

from kali_claw.scope import ScopeError, is_target_in_scope, validate_scope_entries


class ScopeMatcherTests(unittest.TestCase):
    def test_exact_host_and_url_host_are_equivalent(self):
        scope = ["example.com"]
        self.assertTrue(is_target_in_scope("example.com", scope))
        self.assertTrue(is_target_in_scope("https://example.com/login", scope))
        self.assertFalse(is_target_in_scope("www.example.com", scope))

    def test_wildcard_matches_subdomains_but_not_apex(self):
        scope = ["*.example.com"]
        self.assertTrue(is_target_in_scope("www.example.com", scope))
        self.assertTrue(is_target_in_scope("https://api.example.com", scope))
        self.assertFalse(is_target_in_scope("example.com", scope))

    def test_cidr_matches_addresses(self):
        scope = ["10.0.0.0/24"]
        self.assertTrue(is_target_in_scope("10.0.0.10", scope))
        self.assertFalse(is_target_in_scope("10.0.1.10", scope))

    def test_exclusion_overrides_include(self):
        scope = ["10.0.0.0/24", "!10.0.0.1"]
        self.assertFalse(is_target_in_scope("10.0.0.1", scope))
        self.assertTrue(is_target_in_scope("10.0.0.2", scope))

    def test_scope_entries_are_deduplicated(self):
        self.assertEqual(validate_scope_entries(["example.com", "example.com"]), ["example.com"])

    def test_invalid_cidr_is_rejected(self):
        with self.assertRaises(ScopeError):
            validate_scope_entries(["10.0.0.0/999"])

    def test_invalid_wildcard_is_rejected(self):
        with self.assertRaises(ScopeError):
            validate_scope_entries(["*.example.*"])
