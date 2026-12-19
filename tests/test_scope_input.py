from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from autosrc.scope import Scope  # noqa: E402
from autosrc.scope_input import (  # noqa: E402
    ScopeItem,
    classify_line,
    classify_text,
    default_hints_path,
    import_scope_text,
)


class TestScopeIpCidr(unittest.TestCase):
    def test_ip_and_cidr_entries(self) -> None:
        scope = Scope(["202.120.0.0/16", "59.78.1.2"])
        self.assertTrue(scope.allows("202.120.35.130"))
        self.assertTrue(scope.allows("http://202.120.35.130:8080/"))
        self.assertTrue(scope.allows("59.78.1.2"))
        self.assertFalse(scope.allows("59.78.1.3"))
        self.assertFalse(scope.allows("202.121.1.1"))
        self.assertEqual(scope.ips, ["59.78.1.2"])
        self.assertEqual(scope.cidrs, ["202.120.0.0/16"])
        self.assertEqual(scope.domains, [])

    def test_cidr_target_requires_full_containment(self) -> None:
        scope = Scope(["202.120.0.0/16"], exclude=["202.120.35.0/24"])
        self.assertTrue(scope.allows("202.120.36.0/24"))
        self.assertFalse(scope.allows("202.120.35.0/24"))
        self.assertFalse(scope.allows("202.120.0.0/16"))
        self.assertFalse(scope.allows("202.120.0.0/15"))

    def test_private_guard_applies_to_ip_and_cidr(self) -> None:
        self.assertFalse(Scope(["10.0.0.0/8"]).allows("10.1.2.3"))
        self.assertTrue(Scope(["10.0.0.0/8"], allow_private=True).allows("10.1.2.3"))
        self.assertFalse(Scope(["10.0.0.0/8"]).allows("10.0.0.0/8"))
        self.assertTrue(Scope(["10.0.0.0/8"], allow_private=True).allows("10.0.0.0/8"))

    def test_excludes_apply_to_ips_and_cidrs(self) -> None:
        scope = Scope(["202.120.0.0/16"], exclude=["202.120.35.130", "202.120.36.0/24"])
        self.assertFalse(scope.allows("202.120.35.130"))
        self.assertTrue(scope.allows("202.120.35.131"))
        self.assertFalse(scope.allows("202.120.36.1"))
        self.assertFalse(scope.allows("202.120.36.0/24"))

    def test_from_file_reads_ips_and_cidrs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.yaml"
            path.write_text(
                "domains:\n  - example.com\nips:\n  - 59.78.1.2\ncidrs:\n  - 202.120.0.0/16\n"
                "include_subdomains: false\nexclude: []\nallow_private: false\n",
                encoding="utf-8",
            )
            scope = Scope.from_file(path)
            self.assertTrue(scope.allows("example.com"))
            self.assertTrue(scope.allows("59.78.1.2"))
            self.assertTrue(scope.allows("202.120.35.130"))
            self.assertFalse(scope.allows("sub.example.com"))

    def test_legacy_ip_inside_domains_still_works(self) -> None:
        scope = Scope(["59.78.1.2"])
        self.assertTrue(scope.allows("http://59.78.1.2/"))
        self.assertEqual(scope.ips, ["59.78.1.2"])


class TestClassify(unittest.TestCase):
    def test_recognizes_all_types(self) -> None:
        self.assertEqual(classify_line("example.com").kind, "domain")
        self.assertEqual(classify_line("*.Example.COM.").value, "*.example.com")
        item = classify_line("202.120.35.130")
        self.assertIsInstance(item, ScopeItem)
        self.assertEqual((item.kind, item.value), ("ip", "202.120.35.130"))
        self.assertEqual(classify_line("202.120.35.0/24").value, "202.120.35.0/24")
        self.assertEqual(classify_line("2001:db8::1").kind, "ip")
        self.assertEqual(classify_line("沪ICP备05015585号-1").kind, "icp")
        self.assertEqual(classify_line("赣B2-20050166号-1").kind, "icp")
        self.assertEqual(classify_line("上海交通大学").kind, "keyword")
        self.assertEqual(classify_line("https://example.com/a/b").value, "example.com")
        self.assertIsNone(classify_line("# a comment"))
        self.assertIsNone(classify_line("   "))

    def test_inline_comment_and_dedupe(self) -> None:
        items = classify_text(
            "example.com # main\n"
            "202.120.0.0/16\n"
            "上海交通大学\n"
            "上海交通大学\n"
        )
        self.assertEqual([i.kind for i in items], ["domain", "cidr", "keyword", "keyword"])


class TestImportScope(unittest.TestCase):
    def test_append_domains_ips_cidrs_and_keep_hints_separate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            scope_path = base / "scope.yaml"
            scope_path.write_text(
                "# keep this header\n"
                "domains:\n"
                "  - existing.example # keep this comment\n"
                "ips:\n"
                "  - 202.120.35.130\n"
                "cidrs:\n"
                "  - 202.120.0.0/16\n"
                "include_subdomains: false\n"
                "exclude: []\n"
                "allow_private: false\n",
                encoding="utf-8",
            )
            text = "\n".join(
                [
                    "new.example.com",
                    "*.wild.example.com",
                    "59.78.1.2",
                    "111.186.0.0/16",
                    "沪ICP备05015585号",
                    "上海交通大学",
                    "202.120.35.130",
                    "202.120.0.0/16",
                ]
            )
            result = import_scope_text(text, scope_path, apply=True)
            self.assertTrue(result["applied"])
            self.assertEqual(result["added"]["domains"], ["new.example.com", "*.wild.example.com"])
            self.assertEqual(result["added"]["ips"], ["59.78.1.2"])
            self.assertEqual(result["added"]["cidrs"], ["111.186.0.0/16"])
            self.assertEqual(result["added"]["icp"], ["沪ICP备05015585号"])
            self.assertEqual(result["added"]["keywords"], ["上海交通大学"])
            self.assertEqual(result["skipped"]["ips"], ["202.120.35.130"])
            self.assertEqual(result["skipped"]["cidrs"], ["202.120.0.0/16"])

            content = scope_path.read_text(encoding="utf-8")
            self.assertIn("# keep this header", content)
            self.assertIn("existing.example # keep this comment", content)
            data = yaml.safe_load(content)
            self.assertIn("new.example.com", data["domains"])
            self.assertIn("*.wild.example.com", data["domains"])
            self.assertIn("59.78.1.2", data["ips"])
            self.assertIn("111.186.0.0/16", data["cidrs"])

            scope = Scope.from_file(scope_path)
            self.assertTrue(scope.allows("new.example.com"))
            self.assertTrue(scope.allows("sub.wild.example.com"))
            self.assertFalse(scope.allows("wild.example.com"))
            self.assertTrue(scope.allows("59.78.1.2"))
            self.assertTrue(scope.allows("111.186.1.1"))
            self.assertFalse(scope.allows("keyword-only.example"))

            hints_path = default_hints_path(scope_path)
            self.assertTrue(hints_path.exists())
            hints = yaml.safe_load(hints_path.read_text(encoding="utf-8"))
            self.assertEqual(hints["icp"], ["沪ICP备05015585号"])
            self.assertEqual(hints["enterprise_keywords"], ["上海交通大学"])

            # 重复导入不应重复追加。
            second = import_scope_text(text, scope_path, apply=True)
            self.assertEqual(second["added"], {"domains": [], "ips": [], "cidrs": [], "icp": [], "keywords": []})

    def test_dry_run_does_not_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            scope_path = base / "scope.yaml"
            original = "domains:\n  - example.com\nips: []\ninclude_subdomains: false\n"
            scope_path.write_text(original, encoding="utf-8")
            result = import_scope_text("new.example.com\n59.78.1.2\n", scope_path, apply=False)
            self.assertFalse(result["applied"])
            self.assertEqual(scope_path.read_text(encoding="utf-8"), original)
            self.assertFalse(default_hints_path(scope_path).exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
