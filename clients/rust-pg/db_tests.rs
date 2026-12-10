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
