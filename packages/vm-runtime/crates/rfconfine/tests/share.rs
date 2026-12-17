//! Shares under `/share/NAME` (spec D31, VM-AG-5, VM-AG-6, SEC-8, SEC-13):
//! one virtiofsd serves `/share`, each share its own bind mount. Runs
//! rfconfine for real, as tests/confine.rs does.
mod common;
use common::*;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

const EPERM: &str = "errno 1";
const ENOENT: &str = "errno 2";
const EXDEV: &str = "errno 18";
const EROFS: &str = "errno 30";

/// A test folder with `ws` (rw), `ro` (ro) and `cache` (rw) share folders,
/// each holding a file `f`.
fn shares(name: &str) -> (PathBuf, Vec<String>) {
    let d = tmp(name);
    for n in ["ws", "ro", "cache"] {
        std::fs::create_dir(d.join(n)).unwrap();
        std::fs::write(d.join(n).join("f"), n).unwrap();
    }
    let args = vec![
        "--share-rw".into(),
        "ws".into(),
        s(&d.join("ws")),
        "--share-ro".into(),
        "ro".into(),
        s(&d.join("ro")),
        "--share-rw".into(),
        "cache".into(),
        s(&d.join("cache")),
    ];
    (d, args)
}

fn probe_in(share_args: &[String], probe_args: &[&str]) -> String {
    let a: Vec<&str> = share_args.iter().map(String::as_str).collect();
    let o = run_probe(&a, probe_args);
    assert_eq!(o.status.code(), Some(0), "stdout={} stderr={}", stdout(&o), stderr(&o));
    stdout(&o).trim().to_string()
}

fn untouched(d: &Path) {
    for n in ["ws", "ro", "cache"] {
        let mut names: Vec<_> = std::fs::read_dir(d.join(n)).unwrap().map(|e| e.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, ["f"], "{n}");
        assert_eq!(std::fs::read_to_string(d.join(n).join("f")).unwrap(), n);
    }
}

#[test]
fn bad_duplicate_or_long_share_names_are_refused_before_any_side_effect() {
    let d = tmp("bad-names");
    let marker = d.join("marker");
    let long = "a".repeat(33);
    for (name, needle) in [
        ("..", "share name must match"),
        ("a/b", "share name must match"),
        ("Ws", "share name must match"),
        ("", "share name must match"),
        (long.as_str(), "share name must match"),
    ] {
        let o = Command::new(bin())
            .args([
                "run",
                &me(),
                "--ro",
                &s(&probe_dir()),
                "--rw",
                &s(&d),
                "--share-rw",
                name,
                &s(&probe_dir()),
                "--",
            ])
            .arg(probe())
            .args(["write", &s(&marker)])
            .output()
            .unwrap();
        assert_refused(&o, needle);
    }
    std::fs::create_dir(d.join("a")).unwrap();
    std::fs::create_dir(d.join("b")).unwrap();
    let o = Command::new(bin())
        .args([
            "run",
            &me(),
            "--ro",
            &s(&probe_dir()),
            "--share-rw",
            "x",
            &s(&d.join("a")),
            "--share-rw",
            "x",
            &s(&d.join("b")),
            "--",
        ])
        .arg(probe())
        .args(["write", &s(&d.join("a/marker"))])
        .output()
        .unwrap();
    assert_refused(&o, "duplicate share name");
    assert!(!marker.exists() && !d.join("a/marker").exists());
}

#[test]
fn a_share_swapped_to_a_symlink_after_the_host_checked_it_is_refused() {
    let d = tmp("share-swap");
    let checked = d.join("ws");
    let elsewhere = d.join("elsewhere");
    std::fs::create_dir(&checked).unwrap();
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("secret"), "s").unwrap();
    assert!(std::fs::symlink_metadata(&checked).unwrap().is_dir());
    std::fs::remove_dir(&checked).unwrap();
    symlink(&elsewhere, &checked).unwrap();
    let o = run_probe(&["--share-ro", "ws", &s(&checked)], &["read", "/share/ws/secret"]);
    assert_refused(&o, "no symbolic links");
}

#[test]
fn a_share_reached_through_a_link_in_a_parent_component_is_refused() {
    // `<d>/up` is a link to a folder holding the real share; the share path's
    // last name is a plain folder, so only a whole-path check sees the link
    // (openat2 RESOLVE_NO_SYMLINKS, root.rs).
    let d = tmp("share-parent-link");
    let real = d.join("real");
    std::fs::create_dir_all(real.join("ws")).unwrap();
    std::fs::write(real.join("ws").join("secret"), "s").unwrap();
    symlink(&real, d.join("up")).unwrap();
    let through = d.join("up").join("ws");
    assert!(std::fs::symlink_metadata(&through).unwrap().is_dir());
    let o = run_probe(&["--share-ro", "ws", &s(&through)], &["read", "/share/ws/secret"]);
    assert_refused(&o, "no symbolic links");
    // The same folder by its real path is served.
    let o = run_probe(&["--share-ro", "ws", &s(&real.join("ws"))], &["read", "/share/ws/secret"]);
    assert_eq!(o.status.code(), Some(0), "stdout={} stderr={}", stdout(&o), stderr(&o));
    assert_eq!(stdout(&o).trim(), "read=ok s");
}

#[test]
fn a_share_of_a_regular_file_is_refused() {
    let d = tmp("share-file");
    std::fs::write(d.join("gitconfig"), "").unwrap();
    let o = run_probe(&["--share-ro", "gitconfig", &s(&d.join("gitconfig"))], &["env"]);
    assert_refused(&o, "share gitconfig");
}

#[test]
fn share_root_holds_exactly_the_named_shares_and_nothing_else_is_visible() {
    let (d, a) = shares("share-list");
    assert_eq!(probe_in(&a, &["ls", "/share"]), "ls=cache,ro,ws");
    assert_eq!(probe_in(&a, &["read", "/share/ro/f"]), "read=ok ro");
    // The share folders are not visible at their host paths, nor their parent.
    assert_eq!(probe_in(&a, &["read", &s(&d.join("ws/f"))]), format!("read={ENOENT}"));
    assert_eq!(probe_in(&a, &["ls", &s(&d)]), format!("ls={ENOENT}"));
    // `..` of a share is `/share`, never the host parent.
    assert_eq!(probe_in(&a, &["ls", "/share/ws/.."]), "ls=cache,ro,ws");
    // `/share` itself is read-only: no new entries next to the shares.
    assert!(probe_in(&a, &["write", "/share/new"]).starts_with("write=errno"));
    untouched(&d);
}

#[test]
fn a_read_write_share_is_writable_and_shared_with_the_host() {
    let (d, a) = shares("share-rw");
    assert_eq!(probe_in(&a, &["write", "/share/ws/out"]), "write=ok");
    assert_eq!(std::fs::read_to_string(d.join("ws/out")).unwrap(), "probe");
}

#[test]
fn a_read_only_share_stays_read_only_after_remount_attempts() {
    let (d, a) = shares("share-ro");
    // EROFS: the bind itself is read-only (Landlock alone would give EACCES).
    assert_eq!(probe_in(&a, &["write", "/share/ro/f"]), format!("write={EROFS}"));
    assert_eq!(probe_in(&a, &["write", "/share/ro/new"]), format!("write={EROFS}"));
    // SEC-8: `mount -o remount,rw` and mount_setattr clearing RDONLY both fail,
    // and the helper holds no capability that could do it once seccomp is gone.
    assert_eq!(probe_in(&a, &["remount", "/share/ro"]), format!("remount={EPERM}"));
    assert_eq!(probe_in(&a, &["setattr", "/share/ro"]), format!("setattr={EPERM}"));
    assert_eq!(probe_in(&a, &["caps"]), "capeff=0000000000000000");
    assert_eq!(probe_in(&a, &["write", "/share/ro/f"]), format!("write={EROFS}"));
    untouched(&d);
}

#[test]
fn renames_and_links_across_shares_fail_with_exdev() {
    let (d, a) = shares("share-exdev");
    for (from, to) in [
        ("/share/ro/f", "/share/ws/moved"),
        ("/share/ws/f", "/share/cache/moved"),
        ("/share/cache/f", "/share/ws/moved"),
    ] {
        assert_eq!(probe_in(&a, &["rename", from, to]), format!("rename={EXDEV}"), "{from} -> {to}");
        assert_eq!(probe_in(&a, &["link", from, to]), format!("link={EXDEV}"), "{from} -> {to}");
    }
    // Out of a share into the share root, too.
    assert_eq!(probe_in(&a, &["rename", "/share/ws/f", "/share/f"]), format!("rename={EXDEV}"));
    // Within one rw share a rename works.
    assert_eq!(probe_in(&a, &["rename", "/share/ws/f", "/share/ws/g"]), "rename=ok");
    std::fs::rename(d.join("ws/g"), d.join("ws/f")).unwrap();
    untouched(&d);
}

// ------------------------------------------------------------ --inner-id

/// This test process's real uid and gid (the host user rfconfine maps).
fn host_ids() -> (u32, u32) {
    unsafe { (libc::getuid(), libc::getgid()) }
}

#[test]
fn inner_id_bad_or_repeated_is_refused_and_the_command_never_runs() {
    let d = tmp("inner-id-bad");
    let marker = d.join("marker");
    for (v, needle) in [
        (vec!["--inner-id", "1000"], "--inner-id"),
        (vec!["--inner-id", "a:b"], "--inner-id"),
        (vec!["--inner-id", "1000:1000:1"], "--inner-id"),
        (vec!["--inner-id", ":1000"], "--inner-id"),
        (vec!["--inner-id", "0:0"], "--inner-id"),
        (vec!["--inner-id", "1000:1000", "--inner-id", "1000:1000"], "duplicate --inner-id"),
    ] {
        let mut listed: Vec<String> = v.iter().map(|x| x.to_string()).collect();
        listed.extend(["--rw".to_string(), s(&d)]);
        let a: Vec<&str> = listed.iter().map(String::as_str).collect();
        let o = run_probe(&a, &["write", &s(&marker)]);
        assert_refused(&o, needle);
        assert!(!marker.exists(), "{v:?}: the command ran");
    }
}

/// Inner ids that differ from the host's, so a test fails if rfconfine ignored the flag
/// (`1000:1000` on a host user 1000:1000 writes the same map as no flag).
fn inner_ids() -> (u32, u32) {
    let (uid, gid) = host_ids();
    (if uid == 4242 { 4243 } else { 4242 }, if gid == 4242 { 4243 } else { 4242 })
}

fn inner_arg() -> String {
    let (iu, ig) = inner_ids();
    format!("{iu}:{ig}")
}

fn words(o: &std::process::Output) -> String {
    stdout(o).split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn inner_id_maps_the_host_user_to_that_id_inside() {
    let (uid, gid) = host_ids();
    let (iu, ig) = inner_ids();
    let flag = inner_arg();
    let with = ["--inner-id", flag.as_str()];
    let o = run_probe(&with, &["read", "/proc/self/uid_map"]);
    assert_eq!(words(&o), format!("read=ok {iu} {uid} 1"), "{}", stderr(&o));
    assert_eq!(
        words(&run_probe(&with, &["read", "/proc/self/gid_map"])),
        format!("read=ok {ig} {gid} 1")
    );
    // The default map is a different one.
    assert_ne!(
        words(&run_probe(&[], &["read", "/proc/self/uid_map"])),
        format!("read=ok {iu} {uid} 1")
    );
    assert_ne!(
        words(&run_probe(&[], &["read", "/proc/self/gid_map"])),
        format!("read=ok {ig} {gid} 1")
    );
    assert_eq!(stdout(&run_probe(&with, &["ids"])).trim(), format!("ids={iu}:{ig}"));
    // No capability survives exec with the inner id either.
    assert_eq!(stdout(&run_probe(&with, &["caps"])).trim(), "capeff=0000000000000000");
}

/// What virtiofsd does before a create as the guest caller (setresgid, then
/// setresuid, to the caller's ids): it works for the inner id only when the
/// flag maps it, and fails with EINVAL without it, on any host.
#[test]
fn inner_id_lets_the_helper_take_that_id_as_virtiofsd_does_on_create() {
    let (iu, ig) = inner_ids();
    let flag = inner_arg();
    let (u, g) = (iu.to_string(), ig.to_string());
    assert_eq!(
        stdout(&run_probe(&["--inner-id", flag.as_str()], &["setres", &u, &g])).trim(),
        "setres=ok"
    );
    assert_eq!(stdout(&run_probe(&[], &["setres", &u, &g])).trim(), format!("setres={EINVAL}"));
    // An id other than the inner one stays unmapped with the flag.
    assert_eq!(
        stdout(&run_probe(&["--inner-id", flag.as_str()], &["setres", "1001", "1001"])).trim(),
        format!("setres={EINVAL}")
    );
}

#[test]
fn without_inner_id_the_map_is_the_host_user_itself() {
    let (uid, gid) = host_ids();
    assert_eq!(
        words(&run_probe(&[], &["read", "/proc/self/uid_map"])),
        format!("read=ok {uid} {uid} 1")
    );
    assert_eq!(
        words(&run_probe(&[], &["read", "/proc/self/gid_map"])),
        format!("read=ok {gid} {gid} 1")
    );
    assert_eq!(stdout(&run_probe(&[], &["ids"])).trim(), format!("ids={uid}:{gid}"));
}

#[test]
fn inner_id_files_made_in_a_share_belong_to_the_host_user_and_cannot_be_given_away() {
    use std::os::unix::fs::MetadataExt;
    let (uid, gid) = host_ids();
    let (iu, ig) = inner_ids();
    let (d, mut a) = shares("inner-id-owner");
    a.extend(["--inner-id".to_string(), inner_arg()]);
    assert_eq!(probe_in(&a, &["write", "/share/ws/new"]), "write=ok");
    let m = std::fs::metadata(d.join("ws/new")).unwrap();
    assert_eq!((m.uid(), m.gid()), (uid, gid));
    // Inside, a host-user file shows as the inner id.
    assert_eq!(probe_in(&a, &["stat", "/share/ws/f"]), format!("stat={iu}:{ig}"));
    for (u, g) in [("0", "0"), ("1001", "1001")] {
        assert_eq!(
            probe_in(&a, &["chown", "/share/ws/new", u, g]),
            format!("chown={EINVAL}"),
            "chown {u}:{g}"
        );
    }
    let m = std::fs::metadata(d.join("ws/new")).unwrap();
    assert_eq!((m.uid(), m.gid()), (uid, gid));
}

/// chown to an id with no mapping in the namespace: the kernel cannot map it.
const EINVAL: &str = "errno 22";

#[test]
fn a_read_only_share_refuses_a_create_with_and_without_inner_id() {
    let (d, a) = shares("inner-id-ro");
    assert_eq!(probe_in(&a, &["write", "/share/ro/new"]), format!("write={EROFS}"));
    let mut b = a.clone();
    b.extend(["--inner-id".to_string(), "1000:1000".to_string()]);
    assert_eq!(probe_in(&b, &["write", "/share/ro/new"]), format!("write={EROFS}"));
    untouched(&d);
}
