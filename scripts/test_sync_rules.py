#!/usr/bin/env python3
import unittest

from sync_rules import extract_rules, safe_path


class RuleSafetyTests(unittest.TestCase):
    def test_allowed_roots(self):
        for path in ("Documents/AdCache", "Library/Caches/SplashAd", "Library/Application Support/AdCache", "Library/DownloadCenter/Ads", "tmp/ads"):
            self.assertTrue(safe_path(path))

    def test_rejects_escape_and_sensitive_paths(self):
        for path in ("/var/mobile", "Documents/../Library", "Library/Caches/WebKit", "Documents/Downloads", "Library/Caches/database"):
            self.assertFalse(safe_path(path))

    def test_known_literal_tables_are_extractable(self):
        source = '''
        static let appSpecificAdPaths: [String: [(relPath: String, zh: String, en: String)]] = [
            "com.example.app": [("Library/Caches/SplashAd", "开屏", "Splash")]
        ]
        // Critical guard:
        static let exactAdSDKMap: [String: (zh: String, en: String)] = [
            "splashad": ("开屏", "Splash")
        ]
        // Curated lowercased single splash/ad config filenames
        static let exactAdConfigFiles: [String: (zh: String, en: String)] = [
            "splash_ad.json": ("配置", "Config")
        ]
        ]
        '''
        result = extract_rules(source)
        self.assertEqual(3, len(result))
        self.assertEqual({"appRelativePath", "sdkFolderName", "configFileName"}, {item["kind"] for item in result})


if __name__ == "__main__":
    unittest.main()
