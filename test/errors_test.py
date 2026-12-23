"""Tests of clients/sphere_errors.py (standard library only; run by test/errors.test.js and by hand:
python test/errors_test.py). With SPHERE_TEST_DATABASE_URL and psycopg installed it also writes to that database."""
import json
import os
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "clients"))
sys.dont_write_bytecode = True
import sphere_errors as se  # noqa: E402

VECTORS = json.load(open(os.path.join(HERE, "..", "clients", "errors-vectors.json"), encoding="utf-8"))


def failing(text="boom"):
    try:
        raise ValueError(text)
    except ValueError as e:
        return e


def other(text="boom"):
    try:
        raise ValueError(text)
    except ValueError as e:
        return e


def until(check, seconds=5):
    end = time.time() + seconds
    while time.time() < end:
        if check():
            return True
        time.sleep(0.01)
    return False


class Base(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.saved = se.FIRST_WAIT, se.RETRY_WAIT
        se.FIRST_WAIT = se.RETRY_WAIT = 0.01

    def tearDown(self):
        se.FIRST_WAIT, se.RETRY_WAIT = self.saved

    def make(self, run="ok", **kw):
        def ok(sql, params):
            self.calls.append((sql, params))
        return se.Errors("app", ok if run == "ok" else run, root=HERE, **kw)

    def rows(self):
        return [r for sql, p in self.calls if "insert into" in sql for r in json.loads(p[0])]


class Scrubbing(Base):
    def test_vectors(self):
        for text, want in VECTORS["scrub"]:
            self.assertEqual(se.scrub(text), want, text)
        for method, path, want in VECTORS["route"]:
            self.assertEqual(se.route_of(method, path), want)
        for text, want in VECTORS["trace"]:
            self.assertEqual(se.trace_of(text), want)

    def test_long_and_odd_input_is_quick(self):
        start = time.time()
        for text in ("'" * 100000, "a=" * 50000, "(" * 100000, "\\" * 100000, "1a" * 50000, ":" * 100000, None, 5):
            self.assertLessEqual(len(se.scrub(text)), 200)
        self.assertLess(time.time() - start, 1)

    def test_nothing_private_in_a_row(self):
        e = self.make()
        e.report(failing("user 'Jane' at jane@example.test from 192.0.2.7 token=abc"), "GET", "/x?q=jane")
        text = json.dumps(list(e.waiting.values()))
        for private in ("Jane", "jane", "192.0", "abc", HERE.replace("\\", "/"), "\\\\"):
            self.assertNotIn(private, text)

    def test_messages_off(self):
        e = self.make(messages=False)
        e.report(failing("Smith was not found"))
        self.assertEqual([r["message"] for r in e.waiting.values()], [""])


class Grouping(Base):
    def test_same_problem_is_one_row(self):
        e = self.make()
        e.report(failing("one"))
        e.report(failing("two"))
        e.report(other())
        self.assertEqual(sorted(r["count"] for r in e.waiting.values()), [1, 2])

    def test_line_numbers_do_not_matter(self):
        e = self.make()
        for pad in ("", "\n\n\n"):
            space = {}
            exec(compile(pad + "def f():\n    raise KeyError('x')", os.path.join(HERE, "made.py"), "exec"), space)
            try:
                space["f"]()
            except KeyError as x:
                x.__traceback__ = x.__traceback__.tb_next
                e.report(x)
        self.assertEqual(len(e.waiting), 1)


class Harmless(Base):
    def test_report_does_not_wait_for_a_slow_database(self):
        gate = threading.Event()
        e = self.make(lambda sql, p: gate.wait(5))
        e.report(failing())
        until(lambda: not e.waiting)
        start = time.time()
        for _ in range(20):
            e.report(failing())
        self.assertLess(time.time() - start, 0.5)
        gate.set()

    def test_bounded(self):
        e = self.make(lambda sql, p: 1 / 0, clock=lambda: 0)
        e._wake = lambda: None
        for i in range(200):
            e.window = (0, 0)
            e._add({**e._row(failing(), "", "", None), "fingerprint": str(i)})
        self.assertEqual(len(e.waiting), se.MAX_WAITING)
        self.assertEqual(e.dropped, 200 - se.MAX_WAITING)

    def test_rate_limited(self):
        e = self.make(clock=lambda: 1000)
        e._wake = lambda: None
        for _ in range(500):
            e.report(failing())
        self.assertEqual([r["count"] for r in e.waiting.values()], [se.MAX_PER_MINUTE])
        self.assertEqual(e.dropped, 500 - se.MAX_PER_MINUTE)

    def test_silent_while_the_database_is_down_then_written_once(self):
        down = [True]

        def run(sql, params):
            if down[0]:
                raise OSError("no database")
            self.calls.append((sql, params))
        e = self.make(run)
        shown = []
        saved, sys.stderr = sys.stderr, type("S", (), {"write": lambda s, t: shown.append(t), "flush": lambda s: None})()
        try:
            e.report(failing())
            self.assertTrue(until(lambda: e.failing))
            e.report(failing())
            down[0] = False
            self.assertTrue(until(lambda: e.written))
        finally:
            sys.stderr = saved
        self.assertEqual(sum(r["count"] for r in self.rows()), 2)
        self.assertEqual(shown, [])

    def test_its_own_failure_is_not_reported(self):
        def run(sql, params):
            try:
                raise RuntimeError("inside")
            except RuntimeError as x:
                e.report(x)
                raise
        e = self.make(run)
        e.report(failing())
        self.assertTrue(until(lambda: e.failing))
        time.sleep(0.1)
        self.assertEqual({r["kind"] for r in e.waiting.values()} | {"ValueError"}, {"ValueError"})

    def test_an_error_that_cannot_be_printed(self):
        class Bad(Exception):
            def __str__(self):
                raise RuntimeError("no")
        e = self.make()
        e.report(Bad())
        e.report(None)
        self.assertIn("Bad", [r["kind"] for r in e.waiting.values()])

    def test_no_database_configured(self):
        e = self.make(None).start()
        e.report(failing())
        self.assertEqual((e.waiting, e.thread), ({}, None))


class Crashes(Base):
    def test_a_thread_that_dies_is_recorded_and_the_old_hook_runs(self):
        seen, saved = [], (threading.excepthook, sys.excepthook)
        threading.excepthook = lambda a: seen.append(a.exc_type)
        try:
            e = self.make().install()
            e._wake = lambda: None
            t = threading.Thread(target=lambda: 1 / 0)
            t.start()
            t.join()
        finally:
            threading.excepthook, sys.excepthook = saved
        self.assertEqual(seen, [ZeroDivisionError])
        self.assertEqual([r["kind"] for r in e.waiting.values()], ["ZeroDivisionError"])

    def test_spool_survives_a_crash(self):
        spool = os.path.join(tempfile.mkdtemp(), "errors.spool")
        a = self.make(spool=spool)
        a._wake = lambda: None
        a.report(failing())
        a.write_spool()
        b = self.make(spool=spool).start()
        self.assertTrue(until(lambda: b.written))
        self.assertEqual([r["kind"] for r in self.rows()], ["ValueError"])
        self.assertFalse(os.path.exists(spool))

    def test_a_broken_spool_is_dropped(self):
        spool = os.path.join(tempfile.mkdtemp(), "errors.spool")
        with open(spool, "w") as f:
            f.write("{nope")
        self.make(spool=spool).start()
        self.assertFalse(os.path.exists(spool))


@unittest.skipUnless(os.environ.get("SPHERE_TEST_DATABASE_URL"), "no throwaway database")
class Database(Base):
    def test_table_upsert_reopen_and_prune(self):
        import psycopg
        url = os.environ["SPHERE_TEST_DATABASE_URL"]

        def run(sql, params):
            with psycopg.connect(url) as c:
                c.execute(sql, params or None)
        def one(sql):
            with psycopg.connect(url) as c:
                return c.execute(sql).fetchone()
        run("drop table if exists sphere_errors", ())
        now = [time.time()]
        e = self.make(run, build="abcdef0123456789", clock=lambda: now[0])
        e._wake = lambda: None
        for _ in range(3):
            e.report(failing(), "GET", "/a/:id", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        self.assertTrue(e.flush())
        self.assertEqual(one("select app, kind, message, route, count, first_build, trace_id, resolved_ms, reopens from sphere_errors"),
                         ("app", "ValueError", "boom", "GET /a/:id", 3, "abcdef012345", "4bf92f3577b34da6a3ce929d0e0e4736", None, 0))
        run("update sphere_errors set resolved_ms = %s", (int(now[0] * 1000) + 1,))
        now[0] += 60
        e.report(failing())
        self.assertTrue(e.flush())
        self.assertEqual(one("select count, resolved_ms, reopens, reopened_ms = last_seen_ms, trace_id is not null from sphere_errors"),
                         (4, None, 1, True, True))
        now[0] += 91 * 86400
        self.assertTrue(e.flush())
        self.assertEqual(one("select count(*) from sphere_errors"), (0,))


if __name__ == "__main__":
    unittest.main()
