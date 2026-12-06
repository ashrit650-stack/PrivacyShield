import unittest

from scanner import (
    calculate_email_risk,
    is_supported_scan_file,
    remediation_recommendations,
    safe_file_name,
    scan_text_for_leaks,
)


class AdvancedScannerTests(unittest.TestCase):
    def test_detects_common_pii_and_masks_each_value(self) -> None:
        content = "\n".join(
            [
                "contact = alex@example.test",
                "phone = +91 9876543210",
                "aadhaar = 1234 5678 9012",
                "pan = ABCDE1234F",
                "card = 4111 1111 1111 1111",
            ]
        )

        result = scan_text_for_leaks(content, file_name="report.txt")

        detected = {finding["type"] for finding in result["findings"]}
        self.assertTrue(
            {"Email", "Phone_IN", "Aadhaar_Number", "PAN_Card", "Credit_Card"}.issubset(detected)
        )
        self.assertEqual({finding["file_name"] for finding in result["findings"]}, {"report.txt"})
        for finding in result["findings"]:
            self.assertNotIn(finding["masked_value"], content)
            self.assertTrue(finding["explanation"])
            self.assertTrue(finding["remediation"])
            self.assertIn(finding["severity"], {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"})

    def test_detects_secret_assignments_and_private_markers_without_returning_values(self) -> None:
        secret = "SyntheticKeyValue_123456"
        content = "\n".join(
            [
                f'api_key = "{secret}"',
                'password = "NotARealPassword-123"',
                'access_token: "NotARealAccessToken-456"',
                'AUTH_TOKEN = "NotARealAuthToken-789"',
                'DB_PASSWORD = "NotARealDatabasePassword-789"',
                'SERVICE_API_KEY = "AnotherSyntheticKey_456789"',
                '-----BEGIN PRIVATE KEY-----',
                'DATABASE_URL="postgresql://user:NotARealDbPassword@db.internal/app"',
            ]
        )

        result = scan_text_for_leaks(content, file_name="settings.py")
        findings = result["findings"]
        kinds = {finding["type"] for finding in findings}

        self.assertTrue(
            {
                "API_Key",
                "Hardcoded_Password",
                "Access_Token",
                "Authentication_Token",
                "Private_Key_Indicator",
                "Database_Connection_String",
            }.issubset(kinds)
        )
        self.assertEqual(findings[0]["line_number"], 1)
        self.assertEqual({finding["file_name"] for finding in findings}, {"settings.py"})
        for raw_value in (
            secret,
            "NotARealPassword-123",
            "NotARealAuthToken-789",
            "NotARealDatabasePassword-789",
            "AnotherSyntheticKey_456789",
            "NotARealDbPassword",
        ):
            self.assertNotIn(raw_value, repr(findings))
        for finding in findings:
            self.assertNotEqual(finding["masked_value"], content)

    def test_recognizes_known_token_formats_without_claiming_validation(self) -> None:
        github_token = "ghp_" + ("A" * 36)
        jwt_like = "eyJ" + ("A" * 8) + "." + ("B" * 8) + "." + ("C" * 8)
        aws_id = "AKIA1234567890ABCDEF"
        result = scan_text_for_leaks(
            f"github = {github_token}\nauth = {jwt_like}\naws_id = {aws_id}\n"
            "aws_example = AKIAIOSFODNN7EXAMPLE"
        )

        explanations = {finding["type"]: finding["explanation"] for finding in result["findings"]}
        self.assertIn("GitHub_Access_Token", explanations)
        self.assertIn("JWT_Token", explanations)
        self.assertIn("AWS_Access_Key_ID", explanations)
        self.assertTrue(all("not validated" in text.lower() or "not checked" in text.lower() for text in explanations.values()))
        example_result = scan_text_for_leaks("aws = AKIAIOSFODNN7EXAMPLE")
        self.assertEqual(example_result["findings"], [])

    def test_bearer_scheme_is_not_reported_as_the_token(self) -> None:
        token = "SyntheticBearerTokenValue_123456"

        result = scan_text_for_leaks(f"Authorization: Bearer {token}")

        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["type"], "Authentication_Token")
        self.assertNotEqual(result["findings"][0]["masked_value"], "Bearer")
        self.assertNotIn(token, repr(result))

    def test_ignores_environment_references_placeholders_and_invalid_card_numbers(self) -> None:
        content = "\n".join(
            [
                'api_key = os.getenv("API_KEY")',
                'password = "YOUR_PASSWORD"',
                "token = ${ACCESS_TOKEN}",
                "card = 4111 1111 1111 1112",
                "address = 999.1.1.1",
            ]
        )

        result = scan_text_for_leaks(content)

        self.assertEqual(result["findings"], [])
        self.assertEqual(result["risk_score"], 0)

    def test_reports_line_numbers_severity_bands_and_safe_filename(self) -> None:
        content = "first@example.test\nserver = 10.1.2.3\n-----BEGIN PUBLIC KEY-----"

        result = scan_text_for_leaks(content, file_name=r"..\private\source.ts")

        self.assertEqual(result["file_name"], "source.ts")
        self.assertEqual(
            [(finding["type"], finding["line_number"], finding["severity"]) for finding in result["findings"]],
            [
                ("Email", 1, "MEDIUM"),
                ("IP_Address", 2, "LOW"),
                ("Public_Key_Indicator", 3, "INFORMATIONAL"),
            ],
        )

    def test_email_risk_and_remediation_reflect_severity_and_exposure_types(self) -> None:
        breaches = [
            {"severity": "HIGH", "leaked_data": ["Password", "Email"]},
        ]

        self.assertEqual(calculate_email_risk(breaches, public_mention_count=1), 40)
        self.assertEqual(
            calculate_email_risk(
                [{"severity": "CRITICAL"}, {"severity": "CRITICAL"}],
                public_mention_count=3,
            ),
            100,
        )
        recommendations = remediation_recommendations(breaches, mention_count=1)
        self.assertTrue(any("password" in item.lower() and "rotate" in item.lower() for item in recommendations))
        self.assertTrue(any("public repositories" in item.lower() for item in recommendations))
        self.assertTrue(any("revoke and rotate" in item.lower() for item in recommendations))

    def test_empty_input_and_supported_file_types(self) -> None:
        result = scan_text_for_leaks("", file_name="empty.json")

        self.assertEqual(result["findings"], [])
        self.assertEqual(result["total_leaks_found"], 0)
        self.assertEqual(result["file_name"], "empty.json")
        for file_name in (
            "app.py", "Main.java", "app.jsx", "app.tsx", "settings.json",
            "index.html", "styles.css", "notes.txt", ".env", ".env.local",
            "export.csv", "server.log",
        ):
            self.assertTrue(is_supported_scan_file(file_name), file_name)
        for file_name in ("archive.zip", "image.png", "../secrets.env.exe", ""):
            self.assertFalse(is_supported_scan_file(file_name), file_name)
        self.assertEqual(safe_file_name(r"..\secrets\app.py"), "app.py")


if __name__ == "__main__":
    unittest.main()
