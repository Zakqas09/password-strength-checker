
"""Automated tests for the password analyser."""

import unittest

from password_checker.analyser import analyse_password


class PasswordAnalyzerTests(unittest.TestCase):

    def test_empty_password_is_rejected(self):

        with self.assertRaises(ValueError):
            analyse_password("")

    def test_non_string_is_rejected(self):

        with self.assertRaises(TypeError):
            analyse_password(None)

    def test_common_password_is_very_weak(self):

        report = analyse_password("password")

        self.assertEqual(report.score, 0)
        self.assertEqual(report.label, "Very weak")

    def test_long_password_has_good_strength(self):

        report = analyse_password(
            "Violet!Comet7-River$Lantern92"
        )

        self.assertGreaterEqual(report.score, 3)

    def test_repeated_characters_are_detected(self):

        report = analyse_password(
            "Abc!1111xyzSomething"
        )

        self.assertFalse(
            report.checks["No long repeated character runs"]
        )

    def test_sequences_are_detected(self):

        report = analyse_password(
            "MyVeryLongPassword!abc789"
        )

        self.assertFalse(
            report.checks["No obvious sequences"]
        )

    def test_security_checks_are_returned(self):

        report = analyse_password(
            "A-long-example!Password-47"
        )

        self.assertIn(
            "At least 12 characters",
            report.checks
        )

        self.assertIn(
            "Contains symbols",
            report.checks
        )

    def test_report_contains_feedback_list(self):

        report = analyse_password("password123")

        self.assertIsInstance(report.feedback, list)


if __name__ == "__main__":

    unittest.main()
