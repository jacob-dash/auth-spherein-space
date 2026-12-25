// Test harness only: cargo test --manifest-path clients/rust/Cargo.toml runs the canonical files' tests.
#[path = "sphere_auth.rs"]
pub mod sphere_auth;
#[path = "sphere_kit.rs"]
pub mod sphere_kit;
#[path = "sphere_errors.rs"]
pub mod sphere_errors;
// Supervising bots (the noo panel and Orbi). sphere_history.rs needs sphere_pg.rs: clients/rust-pg.
#[path = "sphere_proc.rs"]
pub mod sphere_proc;
#[path = "sphere_supervisor.rs"]
pub mod sphere_supervisor;
#[path = "sphere_fleet.rs"]
pub mod sphere_fleet;

// sphere_build.rs is include!d by apps' build.rs files, so it is tested the same way.
#[cfg(test)]
#[allow(dead_code)]
mod sphere_build {
    include!("sphere_build.rs");

    #[test]
    fn utc_by_hand() {
        assert_eq!(sphere_build_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(sphere_build_utc(951_868_799), "2000-02-29T23:59:59Z");
        assert_eq!(sphere_build_utc(1_797_080_645), "2026-12-12T13:04:05Z");
    }

    #[test]
    fn json_from_this_repo() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let (git_dir, _) = sphere_build_git_dirs(dir).expect("clients/rust sits in a git repo");
        assert!(git_dir.join("HEAD").is_file());
        let json = sphere_build_json(dir).expect("git answers");
        let v = crate::sphere_kit::parse_build(&json, "compiled").unwrap();
        assert_eq!(v["commit"].as_str().unwrap().len(), 40);
        assert!(v["dirty"].is_boolean());
        assert!(v["built_at"].as_str().unwrap().ends_with('Z'));
        let none = std::env::temp_dir().join("sphere-build-none");
        std::fs::create_dir_all(&none).unwrap();
        assert!(sphere_build_json(&none).is_none(), "no repo, no JSON");
    }
}
