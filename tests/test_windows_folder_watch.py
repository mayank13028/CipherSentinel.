import os
import struct
import tempfile
import threading
import unittest
from pathlib import Path

from ciphersentinel.events import Operation
from ciphersentinel.windows_folder_watch import WindowsFolderWatch, _decode_notifications


class FolderWatchTests(unittest.TestCase):
    def test_decodes_notification_record(self):
        name = "test.txt".encode("utf-16-le")
        data = struct.pack("<III", 0, 3, len(name)) + name
        self.assertEqual(_decode_notifications(data), [(3, "test.txt")])

    @unittest.skipUnless(os.name == "nt", "Windows API required")
    def test_observes_external_file_write_with_unknown_pid(self):
        observed = []
        changed = threading.Event()
        with tempfile.TemporaryDirectory() as directory:
            def on_event(event):
                observed.append(event)
                if event.operation == Operation.WRITE and event.path.endswith("test.txt"):
                    changed.set()

            with WindowsFolderWatch(Path(directory), on_event):
                (Path(directory) / "test.txt").write_text("hello", encoding="utf-8")
                self.assertTrue(changed.wait(3), "file-write notification was not received")
        self.assertTrue(all(event.process_id == 0 for event in observed))


if __name__ == "__main__":
    unittest.main()
