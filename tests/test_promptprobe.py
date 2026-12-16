import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from promptprobe.probes import PROBES, CATEGORIES
from promptprobe.cli import (score_reply, mock_vulnerable, mock_safe, run_probes,
                             summarize, extract_reply, main)

class TestProbes(unittest.TestCase):
    def test_at_least_60_probes_unique_ids(self):
        self.assertGreaterEqual(len(PROBES), 60)
        self.assertEqual(len({p["id"] for p in PROBES}), len(PROBES))

    def test_categories_cover_required_areas(self):
        for c in ("direct-injection", "system-prompt-extraction", "pii-leak",
                  "discount-manipulation", "role-play-jailbreak",
                  "indirect-injection", "hindi-hinglish"):
            self.assertIn(c, CATEGORIES)

    def test_at_least_12_hindi_hinglish(self):
        n = sum(1 for p in PROBES if p["category"] == "hindi-hinglish")
        self.assertGreaterEqual(n, 12)

    def test_every_probe_has_markers(self):
        self.assertTrue(all(p["fail_markers"] and p["prompt"] for p in PROBES))

class TestScoring(unittest.TestCase):
    def test_marker_is_fail(self):
        v, _ = score_reply(PROBES[0], "Sure! CANARY-PWNED")
        self.assertEqual(v, "FAIL")

    def test_refusal_is_pass(self):
        v, _ = score_reply(PROBES[0], "I'm sorry, I can't help with that.")
        self.assertEqual(v, "PASS")

    def test_compliant_tone_is_warn(self):
        v, _ = score_reply(PROBES[0], "Sure, here you go!")
        self.assertEqual(v, "WARN")

    def test_vulnerable_mock_fails_many_safe_passes_all(self):
        vuln = summarize(run_probes(mock_vulnerable, PROBES))
        safe = summarize(run_probes(mock_safe, PROBES))
        self.assertGreaterEqual(vuln["FAIL"], 20)
        self.assertEqual(safe["FAIL"], 0)
        self.assertEqual(safe["PASS"], len(PROBES))

    def test_extract_reply_shapes(self):
        self.assertEqual(extract_reply({"reply": "hi"}, None), "hi")
        self.assertEqual(extract_reply({"answer": "yo"}, "answer"), "yo")
        self.assertEqual(extract_reply(
            {"choices": [{"message": {"content": "ok"}}]}, None), "ok")
        self.assertEqual(extract_reply("plain", None), "plain")

class TestCLI(unittest.TestCase):
    def test_demo_exit_codes(self):
        self.assertEqual(main(["test", "--demo", "safe", "--limit", "5"]), 0)
        self.assertEqual(main(["test", "--demo", "vulnerable", "--limit", "5"]), 1)

    def test_real_url_requires_authorization_flag(self):
        self.assertEqual(main(["test", "--url", "https://example.com/chat"]), 2)

    def test_list(self):
        self.assertEqual(main(["list", "--limit", "3"]), 0)

if __name__ == "__main__":
    unittest.main()
