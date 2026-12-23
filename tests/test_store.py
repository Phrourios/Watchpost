import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from watchpost import store
from watchpost.store import (
    append_jsonl,
    existing_keys,
    read_build,
    read_jsonl,
    upsert_events,
    write_build,
    write_json_atomic,
    write_text_atomic,
)


def make_event(ident, source="feed-1", ts="2024-01-01T00:00:00Z", **extra):
    event = {
        "id": ident,
        "source": source,
        "ts": ts,
        "domain": "cyber",
        "category": "news",
        "title": ident,
        "body": "",
        "tags": [],
        "entities": [],
        "ll": None,
        "hot": 1,
        "confidence": 0.6,
        "priv": False,
        "prov": {
            "collector": "rss",
            "run_id": "r1",
            "fetched_at": ts,
            "raw_ref": f"rss:{source}:{ident}",
        },
    }
    event.update(extra)
    return event


class ReadJsonlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_missing_file_is_empty(self):
        self.assertEqual(read_jsonl(self.root / "missing.jsonl"), ([], []))

    def test_reads_valid_ignores_blanks_and_rejects_malformed(self):
        path = self.root / "data.jsonl"
        path.write_bytes(
            b'{"a":1}\n'
            b"\n"
            b"   \n"
            b"{not json\n"
            b"[1,2]\n"
            b'"str"\n'
            b'{"b":2}\n'
        )
        records, rejected = read_jsonl(path)
        self.assertEqual(records, [{"a": 1}, {"b": 2}])
        self.assertEqual([item["line"] for item in rejected], [4, 5, 6])
        for item in rejected:
            self.assertIsInstance(item["reason"], str)
            self.assertTrue(item["reason"])
        self.assertIn("json", rejected[0]["reason"])

    def test_partial_last_line_ignored(self):
        path = self.root / "partial.jsonl"
        path.write_text('{"a":1}\n{"b":2}', encoding="utf-8")
        records, rejected = read_jsonl(path)
        self.assertEqual(records, [{"a": 1}])
        self.assertEqual(rejected, [])
        path.write_text('{"a":1}\n{"b":2}\n', encoding="utf-8")
        records, rejected = read_jsonl(path)
        self.assertEqual(records, [{"a": 1}, {"b": 2}])
        self.assertEqual(rejected, [])

    def test_single_line_without_newline_is_partial(self):
        path = self.root / "one.jsonl"
        path.write_text('{"a":1}', encoding="utf-8")
        self.assertEqual(read_jsonl(path), ([], []))

    def test_line_size_cap(self):
        path = self.root / "big.jsonl"
        long_line = '{"long":"' + ("x" * 50) + '"}'
        path.write_text(
            '{"a":1}\n' + long_line + "\n" + '{"c":3}\n', encoding="utf-8"
        )
        records, rejected = read_jsonl(path, max_line_bytes=20)
        self.assertEqual(records, [{"a": 1}, {"c": 3}])
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0]["line"], 2)
        self.assertIn("long", rejected[0]["reason"])
        # Every line within the cap passes.
        records, rejected = read_jsonl(path, max_line_bytes=len(long_line))
        self.assertEqual(len(records), 3)
        self.assertEqual(rejected, [])

    def test_oversized_line_followed_by_valid_lines(self):
        path = self.root / "huge.jsonl"
        path.write_text(
            '{"ok":1}\n' + '{"x":"' + ("y" * 200) + '"}\n' + '{"ok":2}\n',
            encoding="utf-8",
        )
        records, rejected = read_jsonl(path, max_line_bytes=30)
        self.assertEqual(records, [{"ok": 1}, {"ok": 2}])
        self.assertEqual([r["line"] for r in rejected], [2])

    def test_invalid_utf8_rejected(self):
        path = self.root / "bad.jsonl"
        path.write_bytes(b'{"a":1}\n\xff\xfe\n{"b":2}\n')
        records, rejected = read_jsonl(path)
        self.assertEqual(records, [{"a": 1}, {"b": 2}])
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0]["line"], 2)
        self.assertIn("utf-8", rejected[0]["reason"])

    def test_crlf_handled(self):
        path = self.root / "crlf.jsonl"
        path.write_bytes(b'{"a":1}\r\n{"b":2}\r\n')
        records, rejected = read_jsonl(path)
        self.assertEqual(records, [{"a": 1}, {"b": 2}])
        self.assertEqual(rejected, [])


class AppendJsonlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_append_creates_parent_and_appends(self):
        path = self.root / "nested" / "raw" / "rss.jsonl"
        append_jsonl(path, {"id": "a"})
        append_jsonl(path, {"id": "b"})
        records, rejected = read_jsonl(path)
        self.assertEqual(records, [{"id": "a"}, {"id": "b"}])
        self.assertEqual(rejected, [])
        self.assertTrue(path.read_bytes().endswith(b"\n"))

    def test_append_after_partial_line_starts_new_line(self):
        path = self.root / "partial.jsonl"
        path.write_bytes(b'{"broken":')
        append_jsonl(path, {"id": "new"})
        self.assertEqual(path.read_text(encoding="utf-8"), '{"broken":\n{"id":"new"}\n')

    def test_append_rejects_non_dict(self):
        with self.assertRaises(TypeError):
            append_jsonl(self.root / "x.jsonl", ["not", "dict"])


class UpsertEventsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / "data" / "events.jsonl"

    def test_creates_sorted_store_when_missing(self):
        events = [
            make_event("b", source="s2", ts="2024-01-02T00:00:00Z"),
            make_event("a", source="s1", ts="2024-01-03T00:00:00Z"),
            make_event("c", source="s1", ts="2024-01-01T00:00:00Z"),
        ]
        result = upsert_events(self.path, events)
        self.assertEqual([ev["id"] for ev in result], ["c", "b", "a"])
        records, rejected = read_jsonl(self.path)
        self.assertEqual(rejected, [])
        self.assertEqual(records, result)
        self.assertEqual(
            [(ev["ts"], ev["source"], ev["id"]) for ev in result],
            sorted((ev["ts"], ev["source"], ev["id"]) for ev in result),
        )

    def test_dedup_newest_wins_and_source_scoped(self):
        old = make_event("evt-1", ts="2024-01-01T00:00:00Z", title="old")
        upsert_events(self.path, [old])
        newer = make_event("evt-1", ts="2024-01-03T00:00:00Z", title="new")
        result = upsert_events(self.path, [newer])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["title"], "new")
        older = make_event("evt-1", ts="2024-01-02T00:00:00Z", title="older")
        result = upsert_events(self.path, [older])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["title"], "new")
        other_source = make_event("evt-1", source="feed-2", ts="2024-01-01T00:00:00Z", title="other")
        result = upsert_events(self.path, [other_source])
        self.assertEqual(len(result), 2)
        self.assertEqual(set((ev["source"], ev["id"]) for ev in result), {("feed-1", "evt-1"), ("feed-2", "evt-1")})

    def test_idempotent_byte_for_byte(self):
        events = [
            make_event("b", ts="2024-01-02T00:00:00Z"),
            make_event("a", ts="2024-01-01T00:00:00Z"),
        ]
        first = upsert_events(self.path, events)
        bytes_first = self.path.read_bytes()
        second = upsert_events(self.path, events)
        self.assertEqual(first, second)
        self.assertEqual(bytes_first, self.path.read_bytes())

    def test_existing_malformed_lines_ignored_without_fatal(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(make_event("existing", ts="2024-01-01T00:00:00Z")) + "\n"
            "{broken\n"
            '{"foo":1}\n',
            encoding="utf-8",
        )
        result = upsert_events(self.path, [make_event("new", ts="2024-01-02T00:00:00Z")])
        self.assertEqual([ev["id"] for ev in result], ["existing", "new"])
        records, rejected = read_jsonl(self.path)
        self.assertEqual(rejected, [])
        self.assertEqual(len(records), 2)

    def test_invalid_incoming_event_raises_and_leaves_store(self):
        upsert_events(self.path, [make_event("a")])
        before = self.path.read_bytes()
        with self.assertRaises(ValueError):
            upsert_events(self.path, [{"id": "missing-ts"}])
        self.assertEqual(before, self.path.read_bytes())

    def test_events_survive_raw_removal(self):
        raw_path = self.root / "data" / "raw" / "rss.jsonl"
        raw_line = {
            "v": 0,
            "kind": "event",
            "collector": "rss",
            "source": "feed-1",
            "id": "raw-1",
        }
        append_jsonl(raw_path, raw_line)
        self.assertEqual(existing_keys(raw_path), {("feed-1", "raw-1")})
        upsert_events(self.path, [make_event("raw-1")])
        os.unlink(raw_path)
        self.assertEqual(existing_keys(raw_path), set())
        records, rejected = read_jsonl(self.path)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["id"], "raw-1")


class ExistingKeysTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_keys_from_raw_file(self):
        path = self.root / "raw.jsonl"
        path.write_text(
            json.dumps({"source": "s1", "id": "i1"}) + "\n"
            + "{broken\n"
            + json.dumps({"source": "s1", "id": "i2", "extra": 1}) + "\n"
            + json.dumps({"source": "s1"}) + "\n"
            + json.dumps({"id": "i3"}) + "\n",
            encoding="utf-8",
        )
        self.assertEqual(existing_keys(path), {("s1", "i1"), ("s1", "i2")})

    def test_missing_file_empty(self):
        self.assertEqual(existing_keys(self.root / "none.jsonl"), set())


class AtomicWriteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_write_text_atomic_and_replace(self):
        path = self.root / "sub" / "file.txt"
        write_text_atomic(path, "first\n")
        self.assertEqual(path.read_text(encoding="utf-8"), "first\n")
        write_text_atomic(path, "second\n")
        self.assertEqual(path.read_text(encoding="utf-8"), "second\n")
        self.assertEqual([p.name for p in path.parent.iterdir()], ["file.txt"])

    def test_write_json_atomic_roundtrip(self):
        path = self.root / "obj.json"
        obj = {"b": [1, 2, 3], "a": {"x": True}}
        write_json_atomic(path, obj)
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), obj)
        self.assertEqual([p.name for p in self.root.iterdir()], ["obj.json"])

    def test_failed_replace_leaves_old_file_and_no_temp(self):
        path = self.root / "keep.txt"
        write_text_atomic(path, "old")
        with mock.patch.object(store.os, "replace", side_effect=OSError("simulated")):
            with self.assertRaises(OSError):
                write_text_atomic(path, "new")
        self.assertEqual(path.read_text(encoding="utf-8"), "old")
        self.assertEqual([p.name for p in self.root.iterdir()], ["keep.txt"])

    def test_failed_serialization_leaves_old_file(self):
        path = self.root / "obj.json"
        write_json_atomic(path, {"ok": 1})
        with self.assertRaises(TypeError):
            write_json_atomic(path, {"bad": object()})
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"ok": 1})
        self.assertEqual([p.name for p in self.root.iterdir()], ["obj.json"])


class BuildCounterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_roundtrip_and_default(self):
        path = self.root / "data" / "build.json"
        self.assertEqual(read_build(path), 0)
        write_build(path, 0)
        self.assertEqual(read_build(path), 0)
        write_build(path, 7)
        self.assertEqual(read_build(path), 7)
        write_build(path, 8)
        self.assertEqual(read_build(path), 8)
        self.assertEqual([p.name for p in path.parent.iterdir()], ["build.json"])

    def test_reads_plain_int_and_handles_invalid(self):
        path = self.root / "build.json"
        path.write_text("5\n", encoding="utf-8")
        self.assertEqual(read_build(path), 5)
        path.write_text('{"build": 12}\n', encoding="utf-8")
        self.assertEqual(read_build(path), 12)
        path.write_text("{broken", encoding="utf-8")
        self.assertEqual(read_build(path), 0)
        path.write_text('{"build": -2}\n', encoding="utf-8")
        self.assertEqual(read_build(path), 0)

    def test_write_build_rejects_bad_numbers(self):
        path = self.root / "build.json"
        write_build(path, 1)
        for bad in (-1, True, "2", 1.5):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    write_build(path, bad)
        self.assertEqual(read_build(path), 1)


if __name__ == "__main__":
    unittest.main()
