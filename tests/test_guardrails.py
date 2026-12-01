import unittest

from app.services.guardrails import (
    SensitiveCredentialError,
    contains_credential,
    protect_user_input,
    redact_sensitive_text,
    redact_phone_numbers,
)


class GuardrailsTests(unittest.TestCase):
    def test_rejects_explicit_password_and_api_key_values(self):
        for text in ("My password is hunter2", "API key: abc123"):
            with self.subTest(text=text):
                with self.assertRaises(SensitiveCredentialError):
                    protect_user_input(text)

    def test_allows_password_help_without_a_credential_value(self):
        for text in (
            "How do I reset my password?",
            "My password is not working",
        ):
            with self.subTest(text=text):
                self.assertEqual(protect_user_input(text), text)

    def test_redacts_phone_numbers_but_not_iso_dates(self):
        text = "Call +1 (415) 555-2671 or 2026-12-01"
        self.assertEqual(
            redact_phone_numbers(text),
            "Call [PHONE] or 2026-12-01",
        )

    def test_redacts_sensitive_values_in_output(self):
        self.assertEqual(
            redact_sensitive_text("Password: hunter2. Call 415-555-2671."),
            "Password=[REDACTED]. Call [PHONE].",
        )


if __name__ == "__main__":
    unittest.main()
