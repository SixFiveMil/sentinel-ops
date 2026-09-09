"""Unit tests for sanitization and privacy redaction."""

import unittest
from sentinel_ops.core.sanitization import Sanitizer


class TestSanitizer(unittest.TestCase):
    def setUp(self):
        self.sanitizer = Sanitizer()

    def test_mask_guid(self):
        guid1 = "12345678-1234-1234-1234-123456789abc"
        guid2 = "87654321-4321-4321-4321-cba987654321"

        masked1 = self.sanitizer.mask_guid(guid1, prefix="SUB")
        masked1_repeat = self.sanitizer.mask_guid(guid1, prefix="SUB")
        masked2 = self.sanitizer.mask_guid(guid2, prefix="SUB")

        self.assertEqual(masked1, "SUB-001")
        self.assertEqual(masked1_repeat, "SUB-001")
        self.assertEqual(masked2, "SUB-002")

    def test_mask_email(self):
        email = "joshua.smith@contoso.corp"
        masked = self.sanitizer.mask_email(email)
        self.assertEqual(masked, "jo***@contoso.corp")

    def test_sanitize_text(self):
        text = "Contact admin@corp.com or view sub 12345678-1234-1234-1234-123456789abc"
        sanitized = self.sanitizer.sanitize_text(text)
        self.assertNotIn("admin@corp.com", sanitized)
        self.assertNotIn("12345678-1234-1234-1234-123456789abc", sanitized)
        self.assertIn("ad***@corp.com", sanitized)
        self.assertIn("ID-001", sanitized)

    def test_sanitize_dict(self):
        data = {
            "sub_id": "12345678-1234-1234-1234-123456789abc",
            "nested": {
                "email": "user@example.com",
                "count": 42,
            },
        }
        res = self.sanitizer.sanitize_dict(data)
        self.assertEqual(res["sub_id"], "ID-001")
        self.assertEqual(res["nested"]["email"], "us***@example.com")
        self.assertEqual(res["nested"]["count"], 42)


if __name__ == "__main__":
    unittest.main()
