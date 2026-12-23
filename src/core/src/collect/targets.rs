//! What each group collects, resolved against a source. Missing files are simply absent (a Windows 10 machine
//! without Firefox has no Firefox history); a folder that exists but cannot be listed is reported as `Unlisted`,
//! so the reports say which files were not collected and why.
//!
//! | group | volume paths |
//! | --- | --- |
//! | hives | `Windows/System32/config/{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}` + `.LOG1`/`.LOG2`; per user `NTUSER.DAT` and `AppData/Local/Microsoft/Windows/UsrClass.dat` + their `.LOG1`/`.LOG2` |
//! | evtx | `Windows/System32/winevt/Logs/*.evtx` |
//! | prefetch | `Windows/Prefetch/*.pf` |
//! | browsers | per user: Edge and Chrome `User Data/<profile>/History` (+`-journal`, `-wal`); Firefox `Profiles/<profile>/places.sqlite` (+`-wal`, `-journal`) |
//! | tasks | every file under `Windows/System32/Tasks` |

use super::{Group, Resolved, Source, Target};
use std::io;

/// Profile folders that are links to other folders, not user profiles.
const NOT_PROFILES: &[&str] = &["All Users", "Default User"];
const SYSTEM_HIVES: &[&str] = &["SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT"];
const MAX_DEPTH: usize = 16;

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{}/{}", dir, name)
    }
}

struct Walker<'a> {
    src: &'a dyn Source,
    out: Vec<Resolved>,
}

impl Walker<'_> {
    /// Lists `dir`; `None` when it does not exist, records `Unlisted` when it exists but cannot be read.
    fn list(&mut self, group: Group, dir: &str) -> Option<Vec<super::DirEntry>> {
        match self.src.list(dir) {
            Ok(v) => Some(v),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                self.out.push(Resolved::Unlisted {
                    group,
                    path: dir.to_string(),
                    error: e.kind(),
                    message: e.to_string(),
                    raw_os_error: e.raw_os_error(),
                });
                None
            }
        }
    }

    /// The child of `dir` named `name` (case-insensitive), as stored.
    fn child(&mut self, group: Group, dir: &str, name: &str, want_dir: bool) -> Option<String> {
        let entries = self.list(group, dir)?;
        let same_name = |e: &&super::DirEntry| e.name.eq_ignore_ascii_case(name);
        if let Some(e) = entries
            .iter()
            .filter(same_name)
            .find(|e| e.is_dir == want_dir)
        {
            return Some(join(dir, &e.name));
        }
        if want_dir && let Some(e) = entries.iter().find(same_name) {
            self.link(group, join(dir, &e.name), e);
        }
        None
    }

    fn link(&mut self, group: Group, path: String, entry: &super::DirEntry) {
        if entry.is_link {
            self.out.push(Resolved::Unlisted {
                group,
                path,
                error: io::ErrorKind::InvalidInput,
                message: super::source::LINK_MESSAGE.into(),
                raw_os_error: None,
            });
        }
    }

    /// Follows `a/b/c` case-insensitively from the root (every part a folder).
    fn folder(&mut self, group: Group, path: &str) -> Option<String> {
        let mut cur = String::new();
        for part in path.split('/') {
            cur = self.child(group, &cur, part, true)?;
        }
        Some(cur)
    }

    fn file(&mut self, group: Group, path: String) {
        self.out.push(Resolved::File(Target { group, path }));
    }

    /// Files in `dir` whose name ends with `suffix` (case-insensitive); `""` = every file.
    fn files_with(&mut self, group: Group, dir: &str, suffix: &str) {
        let Some(entries) = self.list(group, dir) else {
            return;
        };
        for e in entries {
            if !e.is_dir && e.name.to_ascii_lowercase().ends_with(suffix) {
                self.file(group, join(dir, &e.name));
            }
        }
    }

    /// `base` and its `.LOG1` / `.LOG2` transaction logs, when present in `dir`.
    fn with_logs(&mut self, group: Group, dir: &str, entries: &[super::DirEntry], base: &str) {
        for want in [
            base.to_string(),
            format!("{}.LOG1", base),
            format!("{}.LOG2", base),
        ] {
            if let Some(e) = entries
                .iter()
                .find(|e| !e.is_dir && e.name.eq_ignore_ascii_case(&want))
            {
                self.file(group, join(dir, &e.name));
            }
        }
    }

    /// SQLite database `name` and its `-journal` / `-wal` siblings.
    fn sqlite(&mut self, group: Group, dir: &str, entries: &[super::DirEntry], name: &str) {
        for want in [
            name.to_string(),
            format!("{}-journal", name),
            format!("{}-wal", name),
        ] {
            if let Some(e) = entries
                .iter()
                .find(|e| !e.is_dir && e.name.eq_ignore_ascii_case(&want))
            {
                self.file(group, join(dir, &e.name));
            }
        }
    }

    fn tree(&mut self, group: Group, dir: &str, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        let Some(entries) = self.list(group, dir) else {
            return;
        };
        for e in entries {
            let p = join(dir, &e.name);
            if e.is_link {
                self.link(group, p, &e);
            } else if e.is_dir {
                self.tree(group, &p, depth + 1);
            } else {
                self.file(group, p);
            }
        }
    }

    fn profiles(&mut self, group: Group, users: &[String]) -> Vec<String> {
        let Some(users_dir) = self.folder(group, "Users") else {
            return vec![];
        };
        let Some(entries) = self.list(group, &users_dir) else {
            return vec![];
        };
        let mut found = vec![];
        for e in entries
            .into_iter()
            .filter(|e| !NOT_PROFILES.iter().any(|n| n.eq_ignore_ascii_case(&e.name)))
            .filter(|e| users.is_empty() || users.iter().any(|u| u.eq_ignore_ascii_case(&e.name)))
        {
            let p = join(&users_dir, &e.name);
            if e.is_dir {
                found.push(p);
            } else {
                self.link(group, p, &e);
            }
        }
        found
    }

    fn hives(&mut self, users: &[String]) {
        let g = Group::Hives;
        if let Some(cfg) = self.folder(g, "Windows/System32/config")
            && let Some(entries) = self.list(g, &cfg)
        {
            for h in SYSTEM_HIVES {
                self.with_logs(g, &cfg, &entries, h);
            }
        }
        for p in self.profiles(g, users) {
            if let Some(entries) = self.list(g, &p) {
                self.with_logs(g, &p, &entries, "NTUSER.DAT");
            }
            let mut d = p.clone();
            let mut ok = true;
            for part in ["AppData", "Local", "Microsoft", "Windows"] {
                match self.child(g, &d, part, true) {
                    Some(x) => d = x,
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && let Some(entries) = self.list(g, &d) {
                self.with_logs(g, &d, &entries, "UsrClass.dat");
            }
        }
    }

    fn browsers(&mut self, users: &[String]) {
        let g = Group::Browsers;
        for p in self.profiles(g, users) {
            for chromium in [
                ["AppData", "Local", "Microsoft", "Edge", "User Data"],
                ["AppData", "Local", "Google", "Chrome", "User Data"],
            ] {
                if let Some(ud) = self.walk(g, &p, &chromium)
                    && let Some(profiles) = self.list(g, &ud)
                {
                    for prof in profiles {
                        let d = join(&ud, &prof.name);
                        if !prof.is_dir {
                            self.link(g, d, &prof);
                            continue;
                        }
                        if let Some(entries) = self.list(g, &d) {
                            self.sqlite(g, &d, &entries, "History");
                        }
                    }
                }
            }
            if let Some(fx) = self.walk(
                g,
                &p,
                &["AppData", "Roaming", "Mozilla", "Firefox", "Profiles"],
            ) && let Some(profiles) = self.list(g, &fx)
            {
                for prof in profiles {
                    let d = join(&fx, &prof.name);
                    if !prof.is_dir {
                        self.link(g, d, &prof);
                        continue;
                    }
                    if let Some(entries) = self.list(g, &d) {
                        self.sqlite(g, &d, &entries, "places.sqlite");
                    }
                }
            }
        }
    }

    fn walk(&mut self, group: Group, from: &str, parts: &[&str]) -> Option<String> {
        let mut d = from.to_string();
        for part in parts {
            d = self.child(group, &d, part, true)?;
        }
        Some(d)
    }
}

/// Every file to collect for `groups` (volatile is not a file group and is ignored here), sorted by group and
/// then by path (case-insensitive), so two runs over the same volume list targets in the same order.
pub fn resolve(src: &dyn Source, groups: &[Group], users: &[String]) -> Vec<Resolved> {
    let mut w = Walker { src, out: vec![] };
    for g in groups {
        match g {
            Group::Volatile => {}
            Group::Hives => w.hives(users),
            Group::Evtx => {
                if let Some(d) = w.folder(*g, "Windows/System32/winevt/Logs") {
                    w.files_with(*g, &d, ".evtx");
                }
            }
            Group::Prefetch => {
                if let Some(d) = w.folder(*g, "Windows/Prefetch") {
                    w.files_with(*g, &d, ".pf");
                }
            }
            Group::Browsers => w.browsers(users),
            Group::Tasks => {
                if let Some(d) = w.folder(*g, "Windows/System32/Tasks") {
                    w.tree(*g, &d, 0);
                }
            }
        }
    }
    dedup(&mut w.out);
    w.out
}

/// Sorts the list and removes repeated entries. A folder or link that is not collected never replaces a file
/// whose name differs only in case (a case-sensitive source can hold both).
fn dedup(out: &mut Vec<Resolved>) {
    let key = |r: &Resolved| match r {
        Resolved::File(t) => (t.group, t.path.to_lowercase(), false),
        Resolved::Unlisted { group, path, .. } => (*group, path.to_lowercase(), true),
    };
    out.sort_by_key(key);
    out.dedup_by(|a, b| key(a) == key(b));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::source::DirectorySource;

    fn touch(root: &std::path::Path, rel: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"x").unwrap();
    }

    #[test]
    fn a_link_never_replaces_a_file_whose_name_differs_in_case() {
        let file = Resolved::File(Target {
            group: Group::Tasks,
            path: "Windows/System32/Tasks/Backup".into(),
        });
        let link = Resolved::Unlisted {
            group: Group::Tasks,
            path: "Windows/System32/Tasks/backup".into(),
            error: io::ErrorKind::InvalidInput,
            message: crate::collect::source::LINK_MESSAGE.into(),
            raw_os_error: None,
        };
        for mut out in [
            vec![file.clone(), link.clone(), file.clone()],
            vec![link.clone(), file.clone(), link.clone()],
        ] {
            dedup(&mut out);
            assert_eq!(out, [file.clone(), link.clone()]);
        }
    }

    #[test]
    fn profile_and_task_links_are_reported_without_traversal() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        touch(outside.path(), "History");
        touch(outside.path(), "places.sqlite");
        let tasks = "Windows/System32/Tasks";
        let dirs = [
            "Users/ana/AppData/Local/Google/Chrome/User Data",
            "Users/ana/AppData/Roaming/Mozilla/Firefox/Profiles",
            tasks,
        ];
        for dir in dirs {
            touch(d.path(), &join(dir, "ordinary"));
            super::super::source::test_link(&d.path().join(dir).join("linked"), outside.path());
        }
        let src = DirectorySource::open(d.path()).unwrap();
        let all = resolve(&src, &[Group::Browsers, Group::Tasks], &[]);
        assert_eq!(all.len(), 4, "{all:?}");
        for dir in dirs {
            assert!(all.iter().any(|r| matches!(r, Resolved::Unlisted {path,message,..}
                if path == &join(dir,"linked") && message == "symbolic link or junction, not followed")));
        }
        assert!(
            all.iter()
                .any(|r| matches!(r, Resolved::File(t) if t.path == join(tasks,"ordinary")))
        );
    }

    #[test]
    fn vanished_file_is_not_a_link() {
        let d = tempfile::tempdir().unwrap();
        touch(d.path(), "gone");
        let src = DirectorySource::open(d.path()).unwrap();
        let entry = src.list("").unwrap().pop().unwrap();
        std::fs::remove_file(d.path().join("gone")).unwrap();
        assert!(!entry.is_link && src.stat("gone").is_err());
        let mut walker = Walker {
            src: &src,
            out: vec![],
        };
        walker.link(Group::Browsers, entry.name.clone(), &entry);
        assert!(walker.out.is_empty());
    }

    #[test]
    fn links_in_place_of_targets_are_reported_not_hidden() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        touch(outside.path(), "A.pf");
        touch(outside.path(), "NTUSER.DAT");
        touch(d.path(), "Windows/System32/winevt/Logs/System.evtx");
        touch(d.path(), "Users/ana/NTUSER.DAT");
        touch(d.path(), "Users/desktop.ini");
        for rel in [
            "Windows/Prefetch",
            "Windows/System32/winevt/Logs/Security.evtx",
            "Users/ben",
            "Users/All Users",
            "Unrelated",
        ] {
            let link = d.path().join(rel);
            super::super::source::test_link(&link, outside.path());
        }
        let s = DirectorySource::open(d.path()).unwrap();
        let all = resolve(&s, &[Group::Hives, Group::Evtx, Group::Prefetch], &[]);
        let unlisted: Vec<&str> = all
            .iter()
            .filter_map(|r| match r {
                Resolved::Unlisted { path, .. } => Some(path.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(unlisted, ["Users/ben", "Windows/Prefetch"]);
        let files: Vec<&str> = all
            .iter()
            .filter_map(|r| match r {
                Resolved::File(t) => Some(t.path.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            files,
            [
                "Windows/System32/winevt/Logs/Security.evtx",
                "Windows/System32/winevt/Logs/System.evtx",
                "Users/ana/NTUSER.DAT"
            ]
        );
        // The linked event log is a target, and the copy step refuses it with this reason.
        let e = s.stat(files[0]).unwrap_err();
        assert_eq!(e.to_string(), "symbolic link or junction, not followed");
    }

    #[test]
    fn resolves_every_group_case_insensitively() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        for f in [
            "Windows/System32/config/SYSTEM",
            "Windows/System32/config/SYSTEM.LOG1",
            "Windows/System32/config/SAM",
            "Windows/System32/config/notahive",
            "Windows/System32/winevt/Logs/Security.evtx",
            "Windows/System32/winevt/Logs/readme.txt",
            "Windows/prefetch/CMD.EXE-0BD30981.pf",
            "Windows/System32/Tasks/Microsoft/Windows/Defrag/ScheduledDefrag",
            "Windows/System32/Tasks/Updater",
            "Users/ana/NTUSER.DAT",
            "Users/ana/ntuser.dat.LOG1",
            "Users/ana/AppData/Local/Microsoft/Windows/UsrClass.dat",
            "Users/ana/AppData/Local/Microsoft/Edge/User Data/Default/History",
            "Users/ana/AppData/Local/Microsoft/Edge/User Data/Default/History-journal",
            "Users/ana/AppData/Local/Google/Chrome/User Data/Profile 1/History",
            "Users/ana/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/places.sqlite-wal",
            "Users/ana/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/places.sqlite",
            "Users/ben/NTUSER.DAT",
        ] {
            touch(r, f);
        }
        let s = DirectorySource::open(r).unwrap();
        let all = resolve(&s, &Group::ALL, &[]);
        let files: Vec<(Group, String)> = all
            .iter()
            .filter_map(|x| match x {
                Resolved::File(t) => Some((t.group, t.path.clone())),
                _ => None,
            })
            .collect();
        let has = |g, p: &str| files.iter().any(|(gg, pp)| *gg == g && pp == p);
        assert!(has(Group::Hives, "Windows/System32/config/SYSTEM.LOG1"));
        assert!(has(Group::Hives, "Users/ana/ntuser.dat.LOG1"));
        assert!(has(Group::Hives, "Users/ben/NTUSER.DAT"));
        assert!(has(
            Group::Hives,
            "Users/ana/AppData/Local/Microsoft/Windows/UsrClass.dat"
        ));
        assert!(!files.iter().any(|(_, p)| p.ends_with("notahive")));
        assert!(has(
            Group::Evtx,
            "Windows/System32/winevt/Logs/Security.evtx"
        ));
        assert!(!files.iter().any(|(_, p)| p.ends_with("readme.txt")));
        assert!(has(Group::Prefetch, "Windows/prefetch/CMD.EXE-0BD30981.pf"));
        assert!(has(
            Group::Tasks,
            "Windows/System32/Tasks/Microsoft/Windows/Defrag/ScheduledDefrag"
        ));
        assert!(has(
            Group::Browsers,
            "Users/ana/AppData/Local/Microsoft/Edge/User Data/Default/History-journal"
        ));
        assert!(has(
            Group::Browsers,
            "Users/ana/AppData/Local/Google/Chrome/User Data/Profile 1/History"
        ));
        assert!(has(
            Group::Browsers,
            "Users/ana/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/places.sqlite-wal"
        ));
        assert_eq!(files.len(), 16);
        // --users filter
        let ben = resolve(&s, &[Group::Hives], &["BEN".into()]);
        assert_eq!(
            ben.iter()
                .filter(|x| matches!(x, Resolved::File(t) if t.path.starts_with("Users/")))
                .count(),
            1
        );
        // deterministic
        assert_eq!(all, resolve(&s, &Group::ALL, &[]));
    }
}
