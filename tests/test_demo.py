import unittest

from ciphersentinel.demo import run_demo
from ciphersentinel.detectors import RateDetector, ReadWriteSequenceDetector


class DemoTests(unittest.TestCase):
    def test_slow_workload_alerts_before_all_six_files(self):
        result = run_demo("slow", ReadWriteSequenceDetector())
        self.assertIsNotNone(result.alert)
        self.assertEqual(result.files_damaged_before_alert, 3)
        self.assertEqual(result.total_damaged_files, 6)

    def test_benign_backup_does_not_alert(self):
        result = run_demo("benign", ReadWriteSequenceDetector())
        self.assertIsNone(result.alert)
        self.assertEqual(result.files_damaged_before_alert, 0)

    def test_slow_workload_evades_rate_baseline(self):
        result = run_demo("slow", RateDetector())
        self.assertIsNone(result.alert)
        self.assertEqual(result.files_damaged_before_alert, 6)


if __name__ == "__main__":
    unittest.main()
