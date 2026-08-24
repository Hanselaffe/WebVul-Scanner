from __future__ import annotations

import socket
import unittest
from unittest.mock import Mock, patch

from app import create_app
from scanner import baseline, directory_traversal, sql_injection, xss


class BaselineTests(unittest.TestCase):
    def test_validate_url_blocks_localhost(self) -> None:
        with self.assertRaises(ValueError):
            baseline.validate_url("http://127.0.0.1/")
        with self.assertRaises(ValueError):
            baseline.validate_url("http://localhost/")

    def test_validate_url_allows_public_https_hostname(self) -> None:
        self.assertEqual(baseline.validate_url("https://example.com/path"), "https://example.com/path")

    def test_resolution_blocks_hostname_resolving_private(self) -> None:
        with patch(
            "scanner.baseline.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
        ):
            with self.assertRaises(ValueError):
                baseline._assert_public_resolution("https://example.com")

    def test_resolution_allows_public_address(self) -> None:
        with patch(
            "scanner.baseline.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
        ):
            baseline._assert_public_resolution("https://example.com")

    def test_cross_host_redirect_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            baseline._same_origin_redirect("https://example.com/a", "https://other.example/b")

    def test_https_downgrade_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            baseline._same_origin_redirect("https://example.com/a", "http://example.com/b")

    def test_header_analysis_reports_missing_headers(self) -> None:
        headers = baseline.requests.structures.CaseInsensitiveDict({"Server": "example"})
        missing, cookie_warnings, server_present = baseline.analyze_headers("https://example.com", 200, headers)
        self.assertIn("Content-Security-Policy", missing)
        self.assertIn("Strict-Transport-Security", missing)
        self.assertEqual(cookie_warnings, ())
        self.assertTrue(server_present)

    def test_scan_reads_headers_without_body_processing(self) -> None:
        response = Mock()
        response.is_redirect = False
        response.is_permanent_redirect = False
        response.status_code = 200
        response.headers = baseline.requests.structures.CaseInsensitiveDict(
            {
                "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "geolocation=()",
                "Strict-Transport-Security": "max-age=31536000",
            }
        )
        session = Mock()
        session.get.return_value = response

        with patch(
            "scanner.baseline.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
        ):
            result = baseline.scan("https://example.com", session=session)

        self.assertEqual(result.status_code, 200)
        _, kwargs = session.get.call_args
        self.assertTrue(kwargs["stream"])
        self.assertFalse(kwargs["allow_redirects"])
        response.close.assert_called_once()

    def test_retired_active_probes_are_fail_closed(self) -> None:
        for module in (sql_injection, xss, directory_traversal):
            self.assertTrue(module.scan("https://example.com").startswith("NOT_TESTED:"))


class FlaskTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app()
        self.app.testing = True
        self.client = self.app.test_client()

    def test_scan_requires_authorization_confirmation(self) -> None:
        response = self.client.post("/scan", data={"url": "https://example.com"})
        self.assertEqual(response.status_code, 400)

    def test_index_has_security_headers(self) -> None:
        response = self.client.get("/")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")


if __name__ == "__main__":
    unittest.main()
