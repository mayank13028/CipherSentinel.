import unittest

from ciphersentinel.benchmark import TraceRecord, run_benchmark
from ciphersentinel.detectors import CanaryDetector, RateDetector, ReadWriteSequenceDetector
from ciphersentinel.events import FileEvent, Operation


class BenchmarkTests(unittest.TestCase):
    def record(self, time_ms, operation, path, damaged=False):
        return TraceRecord(FileEvent(time_ms, 42, operation, path), damaged)

    def test_rate_detects_fast_writes_and_counts_triggering_file(self):
        records = [self.record(i * 100, Operation.WRITE, f"file{i}", True) for i in range(6)]
        result = run_benchmark(records, RateDetector(writes=5, window_ms=1000))
        self.assertEqual(result.alert.time_ms, 400)
        self.assertEqual(result.files_damaged_before_alert, 5)
        self.assertEqual(result.total_damaged_files, 6)

    def test_slow_sequence_beats_rate(self):
        records = []
        for i in range(3):
            records.extend([
                self.record(i * 2000, Operation.READ, f"file{i}"),
                self.record(i * 2000 + 100, Operation.WRITE, f"file{i}", True),
            ])
        self.assertIsNone(run_benchmark(records, RateDetector()).alert)
        self.assertEqual(
            run_benchmark(records, ReadWriteSequenceDetector()).files_damaged_before_alert,
            3,
        )

    def test_canary_does_not_alert_on_read(self):
        detector = CanaryDetector({"decoy.txt"})
        self.assertIsNone(detector.observe(FileEvent(0, 42, Operation.READ, "decoy.txt")))
        self.assertIsNotNone(detector.observe(FileEvent(1, 42, Operation.WRITE, "DECOY.TXT")))

    def test_benign_read_only_trace_has_no_alert(self):
        records = [self.record(i * 10, Operation.READ, f"file{i}") for i in range(100)]
        for detector in (RateDetector(), CanaryDetector({"decoy"}), ReadWriteSequenceDetector()):
            self.assertIsNone(run_benchmark(records, detector).alert)

    def test_sequence_baseline_can_false_alarm_on_benign_bulk_edits(self):
        records = []
        for i in range(3):
            records.extend([
                self.record(i * 1000, Operation.READ, f"photo{i}.jpg"),
                self.record(i * 1000 + 100, Operation.WRITE, f"photo{i}.jpg"),
            ])
        result = run_benchmark(records, ReadWriteSequenceDetector())
        self.assertIsNotNone(result.alert)
        self.assertEqual(result.files_damaged_before_alert, 0)


if __name__ == "__main__":
    unittest.main()

