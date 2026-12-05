import sys
from xml.etree import ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
paths = {}  # FileObject -> filename

with open(sys.argv[1], encoding="utf-8-sig") as trace:
    for line in trace:
        event = ET.fromstring(line)
        event_id = int(event.findtext("e:System/e:EventID", namespaces=NS))
        pid = int(event.find("e:System/e:Execution", NS).attrib["ProcessID"])
        data = {
            item.attrib["Name"]: item.text
            for item in event.findall("e:EventData/e:Data", NS)
        }

        if event_id == 12:
            if data.get("FileObject") and data.get("FileName"):
                paths[data["FileObject"]] = data["FileName"]

        elif event_id == 14:
            paths.pop(data.get("FileObject"), None)

        elif event_id == 16:
            path = paths.get(data.get("FileObject"))
            if path and path.lower().endswith(r"\etw-test\sample2.txt"):
                print(pid, path, data.get("IOSize"))                      