#!/usr/bin/env python3

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scanner"))

import nemesiis_scan


class Response:
    def __init__(self, headers):
        self.headers = headers


class TestPassiveScanner(unittest.TestCase):
    def test_runtime_header_only_establishes_exposure(self):
        assessment, detail = nemesiis_scan.assess_aspnet_version("4.0.30319")
        self.assertEqual(assessment, "framework_exposed")
        self.assertIn("patch status unknown", detail)

    def test_iis_header_only_establishes_iis_exposure(self):
        version, detail = nemesiis_scan.assess_iis_version("Microsoft-IIS/10.0")
        self.assertEqual(version, "10.0")
        self.assertIn("patch status unknown", detail)

    @patch("nemesiis_scan.urllib.request.urlopen")
    def test_wsus_tls_port_uses_https(self, urlopen):
        urlopen.return_value = Response({"Server": "Microsoft-IIS/10.0"})
        result = nemesiis_scan.probe_host("wsus.example.test", 8531)
        self.assertEqual(result["url"], "https://wsus.example.test:8531")
        self.assertEqual(result["assessment"], "iis_exposed")

    def test_unknown_runtime_is_not_classified_as_vulnerable(self):
        assessment, _ = nemesiis_scan.assess_aspnet_version("6.0.0")
        self.assertEqual(assessment, "unknown")


if __name__ == "__main__":
    unittest.main()
