// Dry run of the one-shot imports on copies of real files:
//   cargo run --example import -- <url> stats <file> <instance> | feed <file>
use sphere_pg_client::{sphere_gamedb as g, sphere_pg::Pg};
use std::time::Duration;
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let pg = Pg::open_url("dry", &a[0], g::MIGRATIONS, true).unwrap();
    for _ in 0..100 { if pg.is_up() { break } std::thread::sleep(Duration::from_millis(100)); }
    let t = std::time::Instant::now();
    let r = match a[1].as_str() {
        "stats" => g::import_stats_sqlite(&pg, std::path::Path::new(&a[2]), &a[3]),
        _ => g::import_feed_sqlite(&pg, std::path::Path::new(&a[2])),
    };
    println!("{:?} in {:?}", r, t.elapsed());
}
