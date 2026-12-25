"""The local store's atomic write: one temporary file per write, never shared, never left behind."""
import json
import os
import stat
import tempfile
import time
import unittest
from unittest import mock

from smarthq.connector import store as st
from smarthq.connector.store import Store


class WriteTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "smarthq.json")

    def leftovers(self):
        return sorted(n for n in os.listdir(self.dir) if n != "smarthq.json")

    def test_two_writers_interleaved_both_land(self):
        # Writer A is between its fsync and its rename when writer B does a whole commit. With one fixed
        # temporary name, B renamed A's file away and A's rename failed (FileNotFoundError).
        a, b = Store(self.path), Store(self.path)
        real_fsync, fired = os.fsync, []

        def fsync(fd):
            real_fsync(fd)
            if not fired:
                fired.append(1)
                b.commit(lambda d: d.__setitem__("who", "b"))
        with mock.patch.object(st.os, "fsync", fsync):
            a.commit(lambda d: d.__setitem__("who", "a"))
        self.assertEqual(fired, [1])
        with open(self.path) as f:
            self.assertEqual(json.load(f)["who"], "a", "the last rename wins, whole")
        self.assertEqual(self.leftovers(), [])

    def test_mode_is_0600(self):
        Store(self.path).commit()
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_a_failed_write_leaves_the_old_document_and_no_temporary_file(self):
        s = Store(self.path)
        s.commit(lambda d: d.__setitem__("v", 1))
        with mock.patch.object(st.os, "replace", side_effect=OSError("disk full")), \
                self.assertRaises(OSError):
            s.commit(lambda d: d.__setitem__("v", 2))
        self.assertEqual(s.data["v"], 1, "memory is not ahead of disk")
        self.assertEqual(Store(self.path).data["v"], 1)
        self.assertEqual(self.leftovers(), [])

    def test_crash_leftovers_are_swept_at_start(self):
        Store(self.path).commit()
        legacy = os.path.join(self.dir, "smarthq.json.tmp")
        old = os.path.join(self.dir, ".smarthq.json.abc.tmp")
        fresh = os.path.join(self.dir, ".smarthq.json.def.tmp")    # maybe another writer's, mid-write
        other = os.path.join(self.dir, "other.tmp")
        for p in (legacy, old, fresh, other):
            open(p, "w").close()
        past = time.time() - st.STALE_TMP_S - 5
        os.utime(old, (past, past))
        Store(self.path)
        self.assertEqual(self.leftovers(), [".smarthq.json.def.tmp", "other.tmp"])


if __name__ == "__main__":
    unittest.main()
