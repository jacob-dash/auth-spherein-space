// Runs only with SPHERE_TEST_PG_URL naming a throwaway database (it creates tables there).
use crate::sphere_gamedb as g;
use crate::sphere_pg::{p, Pg};
use std::time::Duration;

fn url() -> Option<String> {
    std::env::var("SPHERE_TEST_PG_URL").ok().filter(|s| !s.is_empty())
}

fn wait_up(pg: &Pg) {
    for _ in 0..200 {
        if pg.is_up() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("database not up: {:?}", pg.last_error());
}

#[test]
fn stats_and_feed_round_trip_with_import() {
    let Some(url) = url() else { return };
    let pg = Pg::open_url("test", &url, g::MIGRATIONS, true).unwrap();
    wait_up(&pg);
    // clean slate for repeat runs
    for t in ["stats_players", "stats_names", "stats_messages", "feed_events", "legacy_imports"] {
        pg.query_blocking(format!("DELETE FROM {t}"), vec![], Duration::from_secs(5)).unwrap();
    }
    // An old stats file and feed file, imported once.
    let dir = std::env::temp_dir().join(format!("sphere-pg-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let stats = dir.join("nova-stats.sqlite");
    let c = rusqlite::Connection::open(&stats).unwrap();
    c.execute_batch(
        "CREATE TABLE players(server TEXT, uuid TEXT, name TEXT, first_seen INTEGER, last_seen INTEGER, join_count INTEGER, leave_count INTEGER,
           chat_count INTEGER, death_count INTEGER, kill_count INTEGER, player_kill_count INTEGER, playtime_seconds INTEGER, PRIMARY KEY(server, uuid));
         CREATE TABLE names(server TEXT, uuid TEXT, name TEXT, first_seen INTEGER, last_seen INTEGER);
         CREATE TABLE messages(id INTEGER PRIMARY KEY, server TEXT, uuid TEXT, text TEXT, at INTEGER);
         INSERT INTO players VALUES('s:1', 'u1', 'Alex', 100, 200, 2, 1, 3, 0, 0, 0, 500);
         INSERT INTO names VALUES('s:1', 'u1', 'OldAlex', 100, 150), ('s:1', 'u1', 'Alex', 150, 200);
         INSERT INTO messages(server, uuid, text, at) VALUES('s:1', 'u1', 'i am wise', 180);",
    )
    .unwrap();
    drop(c);
    let feed = dir.join("feed.sqlite");
    let c = rusqlite::Connection::open(&feed).unwrap();
    c.execute_batch(
        "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, server TEXT NOT NULL DEFAULT '', instance_id TEXT NOT NULL DEFAULT '',
           instance TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL, sender TEXT, player TEXT, uuid TEXT, msg TEXT);
         INSERT INTO events (id, ts, server, kind, player, uuid) VALUES (41, 1000, 's', 'join', 'Alex', 'u1');",
    )
    .unwrap();
    drop(c);

    // Written before the import: held until release().
    pg.group(g::seen("i1", "s:1", "u1", "Alex", 300, true));
    pg.exec("INSERT INTO feed_events (ts, kind, msg) VALUES ($1, 'chat', $2)", vec![p(2000i64), p("after".to_string())]);
    assert_eq!(g::import_stats_sqlite(&pg, &stats, "i1").unwrap(), Some((true, 4)));
    assert_eq!(g::import_feed_sqlite(&pg, &feed).unwrap().map(|x| x.0), Some(true));
    assert!(dir.join("nova-stats.before-postgres.sqlite").exists() && !stats.exists());
    pg.release();
    assert!(pg.flush_blocking(Duration::from_secs(10)));

    let r = g::find(&pg, "i1", "s:1", "oldalex", Duration::from_secs(5)).unwrap().unwrap();
    assert_eq!((r.name.as_str(), r.joins, r.leaves, r.playtime, r.first_seen, r.last_seen), ("Alex", 3, 1, 500, 100, 300));
    assert!(g::find(&pg, "i2", "s:1", "alex", Duration::from_secs(5)).unwrap().is_none(), "per instance");
    pg.group(vec![g::bump("i1", "s:1", "u1", g::Counter::Death, 1, Some(400)), g::playtime("i1", "s:1", "u1", 60, 400, true)]);
    pg.group(g::message("i1", "s:1", "u1", "second", 400, Some(1)));
    assert!(pg.flush_blocking(Duration::from_secs(10)));
    let r = g::find(&pg, "i1", "s:1", "ALEX", Duration::from_secs(5)).unwrap().unwrap();
    assert_eq!((r.deaths, r.leaves, r.playtime, r.last_seen), (1, 2, 560, 400));
    assert_eq!(g::random_line(&pg, "i1", "s:1", "u1", Duration::from_secs(5)).unwrap().as_deref(), Some("second"));
    assert_eq!(g::latest_server(&pg, "i1", Duration::from_secs(5)).unwrap().as_deref(), Some("s:1"));
    // feed: legacy id kept, the later write comes after it
    let ids: Vec<(i64, String)> = pg
        .query_blocking("SELECT id, kind FROM feed_events ORDER BY id", vec![], Duration::from_secs(5))
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    assert_eq!(ids[0], (41, "join".to_string()));
    assert!(ids[1].0 > 41 && ids[1].1 == "chat");
    // a second import of the same source is a no-op
    let c = rusqlite::Connection::open(&stats).unwrap();
    c.execute_batch("CREATE TABLE players(server TEXT, uuid TEXT, name TEXT, first_seen INTEGER, last_seen INTEGER, join_count INTEGER, leave_count INTEGER,
           chat_count INTEGER, death_count INTEGER, kill_count INTEGER, player_kill_count INTEGER, playtime_seconds INTEGER);
         CREATE TABLE names(server TEXT, uuid TEXT, name TEXT, first_seen INTEGER, last_seen INTEGER);
         CREATE TABLE messages(id INTEGER PRIMARY KEY, server TEXT, uuid TEXT, text TEXT, at INTEGER);").unwrap();
    drop(c);
    assert_eq!(g::import_stats_sqlite(&pg, &stats, "i1").unwrap().map(|x| x.0), Some(false));
    // a bad statement is dropped without holding back the next
    pg.exec("INSERT INTO no_such_table VALUES (1)", vec![]);
    pg.exec("INSERT INTO feed_events (ts, kind) VALUES (3000, 'ok')", vec![]);
    assert!(pg.flush_blocking(Duration::from_secs(10)));
    let n: i64 = pg.query_blocking("SELECT count(*) FROM feed_events WHERE kind = 'ok'", vec![], Duration::from_secs(5)).unwrap()[0].get(0);
    assert_eq!(n, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

fn count(pg: &Pg, sql: &str) -> i64 {
    pg.query_blocking(sql.to_string(), vec![], Duration::from_secs(5)).unwrap()[0].get(0)
}

/// A statement that fails with `state` the first `times` runs (a sequence is not rolled back),
/// then inserts `v` into `table`.
fn flaky(table: &str, state: &str, times: i64, v: i64) -> crate::sphere_pg::Op {
    crate::sphere_pg::Op::new(
        format!(
            "DO $$ BEGIN IF nextval('{table}_fails') <= {times} THEN RAISE EXCEPTION 'flaky' USING ERRCODE = '{state}'; END IF;
             INSERT INTO {table} VALUES ({v}); END $$"
        ),
        vec![],
    )
}

fn setup(pg: &Pg, table: &str) {
    for sql in [
        format!("DROP TABLE IF EXISTS {table}"),
        format!("CREATE TABLE {table} (v bigint PRIMARY KEY)"),
        format!("DROP SEQUENCE IF EXISTS {table}_fails"),
        format!("CREATE SEQUENCE {table}_fails"),
    ] {
        pg.query_blocking(sql, vec![], Duration::from_secs(5)).unwrap();
    }
}

#[test]
fn transient_errors_are_retried_not_dropped() {
    let Some(url) = url() else { return };
    let pg = Pg::open_url("t-transient", &url, &[], false).unwrap();
    wait_up(&pg);
    setup(&pg, "t_transient");
    // serialization failure, deadlock, admin shutdown, too many connections, read-only standby:
    // each one passes on the next try, and the write must land then.
    for (i, state) in ["40001", "40P01", "57P01", "53300", "25006", "08006"].iter().enumerate() {
        pg.query_blocking("ALTER SEQUENCE t_transient_fails RESTART", vec![], Duration::from_secs(5)).unwrap();
        pg.group(vec![flaky("t_transient", state, 1, i as i64)]);
        assert!(pg.flush_blocking(Duration::from_secs(20)), "{state}: still waiting");
        assert_eq!(count(&pg, &format!("SELECT count(*) FROM t_transient WHERE v = {i}")), 1, "{state}: written once");
    }
    // A refused write (duplicate key) is taken off; the one after it still lands.
    pg.exec("INSERT INTO t_transient VALUES (0)", vec![]);
    pg.exec("INSERT INTO t_transient VALUES (100)", vec![]);
    assert!(pg.flush_blocking(Duration::from_secs(10)));
    assert_eq!(count(&pg, "SELECT count(*) FROM t_transient"), 7);
    assert_eq!(pg.rejected(), 1);
}

#[test]
fn a_lost_commit_answer_does_not_count_twice() {
    let Some(url) = url() else { return };
    let pg = Pg::open_url("t-lost", &url, g::MIGRATIONS, false).unwrap();
    wait_up(&pg);
    pg.query_blocking("DELETE FROM stats_players WHERE instance = 'lost'", vec![], Duration::from_secs(5)).unwrap();
    pg.group(g::seen("lost", "s", "u", "Kim", 1, true));
    assert!(pg.flush_blocking(Duration::from_secs(10)));
    // The kill is committed, but the client hears "connection lost" and sends it again.
    *crate::sphere_pg::LOSE_COMMIT_ANSWERS.lock().unwrap() = Some(("t-lost", 1));
    pg.group(vec![g::bump("lost", "s", "u", g::Counter::Kill, 1, Some(2))]);
    assert!(pg.flush_blocking(Duration::from_secs(20)));
    let r = g::find(&pg, "lost", "s", "kim", Duration::from_secs(5)).unwrap().unwrap();
    assert_eq!(r.kills, 1, "one kill, counted once");
    assert_eq!(r.joins, 1);
}

#[test]
fn the_spool_is_written_after_a_restart_and_only_once() {
    let Some(url) = url() else { return };
    let dir = std::env::temp_dir().join(format!("sphere-pg-spool-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let setup_pg = Pg::open_url("t-spool-setup", &url, &[], false).unwrap();
    wait_up(&setup_pg);
    setup(&setup_pg, "t_spool");
    setup(&setup_pg, "t_spool_bad");
    setup_pg.exec("CREATE TABLE IF NOT EXISTS t_spool_sum (k text PRIMARY KEY, n bigint NOT NULL)", vec![]);
    setup_pg.exec("DELETE FROM t_spool_sum", vec![]);
    assert!(setup_pg.flush_blocking(Duration::from_secs(10)));

    // Run 1: the database is away (nothing on port 1); the writes go to the spool, then the
    // process is "killed" (nothing flushed).
    let first = dir.join("first.jsonl");
    let down = Pg::open_with("t-spool", "postgresql://u:p@127.0.0.1:1/db?sslmode=disable", &[], false, Some(first.clone())).unwrap();
    for i in 0..5i64 {
        down.exec("INSERT INTO t_spool VALUES ($1)", vec![p(i)]);
        down.exec(
            "INSERT INTO t_spool_sum VALUES ('k', 1) ON CONFLICT (k) DO UPDATE SET n = t_spool_sum.n + 1",
            vec![],
        );
    }
    down.exec("INSERT INTO t_spool_bad VALUES ($1)", vec![p("not a number")]); // wrong type: rejected
    down.exec("INSERT INTO t_spool VALUES (99)", vec![]);
    assert_eq!(down.pending(), 12);
    // (On Windows the dead process's file is still open here, in this test's one process: the
    // next start is given a copy, as it would get the file itself once the process is gone.)
    let second = dir.join("second.jsonl");
    std::fs::write(&second, std::fs::read(&first).unwrap()).unwrap();
    let keep = std::fs::read(&second).unwrap();

    // Run 2: the database is back. Everything spooled lands, in order, and the file empties.
    let up = Pg::open_with("t-spool", &url, &[], false, Some(second.clone())).unwrap();
    assert_eq!(up.pending(), 12, "left from before");
    assert!(up.flush_blocking(Duration::from_secs(20)));
    assert_eq!(count(&up, "SELECT count(*) FROM t_spool"), 6);
    assert_eq!(count(&up, "SELECT n FROM t_spool_sum WHERE k = 'k'"), 5);
    assert_eq!(up.rejected(), 1);
    assert_eq!(std::fs::metadata(&second).unwrap().len(), 0, "spool emptied");
    let rejected = std::fs::read_to_string(dir.join("second.rejected.jsonl")).unwrap();
    assert!(rejected.contains("t_spool_bad") && rejected.contains("not a number"), "{rejected}");

    // Run 3: killed after writing but before the file was emptied: the same lines again.
    let third = dir.join("third.jsonl");
    std::fs::write(&third, &keep).unwrap();
    let again = Pg::open_with("t-spool", &url, &[], false, Some(third.clone())).unwrap();
    assert!(again.flush_blocking(Duration::from_secs(20)));
    assert_eq!(count(&again, "SELECT n FROM t_spool_sum WHERE k = 'k'"), 5, "not added twice");

    // New writes go through the file too while the database is up.
    again.exec("INSERT INTO t_spool VALUES (7)", vec![]);
    assert!(again.flush_blocking(Duration::from_secs(10)));
    assert_eq!(count(&again, "SELECT count(*) FROM t_spool"), 7);
    assert_eq!(std::fs::metadata(&third).unwrap().len(), 0);
    drop(down);
}

/// Review 09: the app roles have statement_timeout 15 s. A migration that takes longer must still run (it would
/// otherwise be cancelled on every retry and the app never come up), and the pooled connection must get the
/// role's value back afterwards. 200 ms on the connection stands in for the role's setting.
#[test]
fn a_migration_longer_than_the_statement_timeout_still_runs() {
    let Some(url) = url() else { return };
    let sep = if url.contains('?') { '&' } else { '?' };
    let short = format!("{url}{sep}options=-c%20statement_timeout%3D200");
    let name: &'static str = Box::leak(format!("r09-slow-{}-{}", std::process::id(), std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()).into_boxed_str());
    let migrations = [crate::sphere_pg::Migration { name, sql: "SELECT pg_sleep(0.6)" }];
    let pg = Pg::open_url("test-slow", &short, &migrations, false).unwrap();
    wait_up(&pg);
    // Every pooled connection (the pool holds at most 3) has the 200 ms back.
    for _ in 0..3 {
        let v: String = pg.query_blocking("SHOW statement_timeout".to_string(), vec![], Duration::from_secs(5)).unwrap()[0].get(0);
        assert_eq!(v, "200ms");
    }
    pg.query_blocking("DELETE FROM schema_migrations WHERE name = $1".to_string(), vec![p(name.to_string())], Duration::from_secs(5)).unwrap();
}
