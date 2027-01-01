import unittest
from pilot import collect


class Onboarding(unittest.TestCase):
    def test_only_aggregate_safe_fields(self):
        answers = iter(["yes", "", "", "none"] * 4 + ["yes", "", "x", "private text", "network"])
        ticks = iter([0, 120] * 5)
        result = collect(lambda _: next(answers), lambda: next(ticks))
        self.assertTrue(result["target_met"])
        self.assertEqual(result["within_two_minutes"], 4)
        self.assertNotIn("private", str(result))

    def test_stop_on_no_consent(self):
        with self.assertRaises(SystemExit):
            collect(lambda _: "no")
