import io
import unittest

from ciphersentinel.detectors import RateDetector, ReadWriteSequenceDetector
from ciphersentinel.stream import detect_stream, parse_stream


class StreamTests(unittest.TestCase):
    def test_parses_and_detects_live_jsonl(self):
        lines = []
        for index in range(3):
            for operation in ("read", "write"):
                lines.append(
                    f'{{"time_ms":{index * 2000},"process_id":88,'
                    f'"operation":"{operation}","path":"file{index}"}}\n'
                )
        alerts = list(detect_stream(parse_stream(io.StringIO("".join(lines))), ReadWriteSequenceDetector()))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].process_id, 88)

    def test_rejects_bad_event_with_line_number(self):
        with self.assertRaisesRegex(ValueError, "line 2"):
            list(parse_stream(["\n", '{"time_ms":0}\n']))

    def test_ignores_unknown_process(self):
        lines = [
            f'{{"time_ms":{index},"process_id":0,"operation":"write","path":"f{index}"}}\n'
            for index in range(6)
        ]
        self.assertEqual(list(detect_stream(parse_stream(lines), RateDetector())), [])
