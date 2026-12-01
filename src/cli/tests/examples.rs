//! The worked examples in each command's `--help` (EXAMPLES:) really work: they run, in a temporary folder,
//! against a copy of the repository's sample source (examples/sample/source, a synthetic folder laid out like a
//! Windows volume). The sample paths of the examples (D:\mounted-c, E:\triage, E:\CASE-014, the example run id,
//! ...) are mapped to that folder. Every subcommand that `docs-cli` documents, plus `docs-cli` itself, is run; the
//! exceptions are explicit: the subcommands in PARSE_ONLY, the single examples in NEEDS and every `collect` example
//! without --source (it would collect this machine) are only parsed (by the unit test of src/main.rs, which also
//! fails when a hidden subcommand is added that this list does not see).

use assert_cmd::Command;
use rv_triage_core::{CASE_ROLE, CaseRole, RunConfig, run};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

const TOOL: &str = "rv-triage";
/// Subcommands whose examples are not run here, with the reason. They are parsed by the unit test in src/main.rs.
const PARSE_ONLY: &[(&str, &str)] = &[("timestamp", "needs an RFC 3161 TSA on the network")];
/// Single examples that are not run, by an option they carry, with the reason (parsed by the unit test).
const NEEDS: &[(&str, &str)] = &[(
    "--sign-cert",
    "needs the examiner's .p12 certificate and its password",
)];
/// The run id the examples use; replaced by a real run id of the same folder.
const EXAMPLE_RUN: &str = "20261019T101500Z-a1b2c3";
/// `collect` exits 3 when a high-severity finding is raised.
const EXIT_FINDINGS: i32 = 3;
/// The subcommand whose examples without --source are not run, with the reason.
const LIVE_ONLY: (&str, &str) = (
    "collect",
    "collects the live machine this test runs on (administrator rights, real data)",
);

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn bin(cwd: &Path) -> Command {
    let mut c = Command::cargo_bin(TOOL).unwrap();
    c.current_dir(cwd)
        .env("RV_NO_TIMESTAMP", "1") // offline: the examples must not depend on a TSA
        .env("RV_NO_UPDATE_CHECK", "1"); // update-check answers "turned off" (exit 0) without the network
    c
}

fn help(sub: &str) -> String {
    let mut args: Vec<&str> = sub.split(' ').collect();
    args.push("--help");
    let out = Command::cargo_bin(TOOL)
        .unwrap()
        .args(args)
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap()
}

/// Command lines under EXAMPLES: (same rule as the unit test in src/main.rs).
fn examples(help: &str) -> Vec<String> {
    let Some(section) = help.split("EXAMPLES:\n").nth(1) else {
        return vec![];
    };
    // Commands are indented by 4. clap wraps a long one onto further lines with the same indent: those lines
    // continue the command.
    let prefix = format!("{} ", TOOL);
    let mut out: Vec<String> = vec![];
    let mut in_command = false;
    for l in section
        .lines()
        .take_while(|l| l.is_empty() || l.starts_with(' '))
    {
        let t = l.trim();
        if t.starts_with(&prefix) {
            out.push(t.to_string());
            in_command = true;
        } else if in_command && l.starts_with("    ") && !t.is_empty() {
            if let Some(last) = out.last_mut() {
                last.push(' ');
                last.push_str(t);
            }
        } else {
            in_command = false;
        }
    }
    out
}

fn split_args(line: &str) -> Vec<String> {
    let (mut args, mut cur, mut quoted, mut any) = (vec![], String::new(), false, false);
    for c in line.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    args.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        args.push(cur);
    }
    if let Some(i) = args.iter().position(|a| a == ">") {
        args.truncate(i);
    }
    args
}

/// Copies a folder with its subfolders (the sample exports keep their media in subfolders).
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to.join(e.file_name()));
        } else {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

/// The first run folder name under `dir` (a logs/ or runs/<tool>/ folder).
fn a_run(dir: &Path) -> String {
    let mut runs: Vec<String> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {}", dir.display(), e))
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    runs.sort();
    runs.into_iter()
        .next()
        .unwrap_or_else(|| panic!("no run in {}", dir.display()))
}

/// Maps the sample paths of an example argument to the temporary folder.
fn localize(arg: &str, t: &Path) -> String {
    let unix = arg.replace('\\', "/");
    if let Some(rest) = unix.strip_prefix("D:/mounted-c") {
        return format!("{}{}", t.join("D-mounted-c").display(), rest);
    }
    if let Some(rest) = unix.strip_prefix("E:/triage") {
        let rest = if rest.contains(EXAMPLE_RUN) {
            rest.replace(EXAMPLE_RUN, &a_run(&t.join("E-triage/logs")))
        } else {
            rest.to_string()
        };
        return format!("{}{}", t.join("E-triage").display(), rest);
    }
    if let Some(rest) = unix.strip_prefix("E:/CASE-014") {
        return format!("{}{}", t.join("CASE-014").display(), rest);
    }
    if unix == "digicert-tsa-roots.pem" {
        // Any CA certificate will do: the offline runs have no timestamp token to chain to it.
        return repo()
            .join("packaging/signing/rakvor-code-signing-root.cer")
            .display()
            .to_string();
    }
    arg.to_string()
}

#[test]
fn help_examples_run_against_the_sample_source() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    copy_dir(
        &repo().join("examples/sample/source"),
        &t.join("D-mounted-c"),
    );
    if CASE_ROLE != CaseRole::Intake {
        // The verify-case examples need a case folder: register the sample in it through the core with the intake
        // role (what rv-hashinv does with a package in the lab).
        let cfg = RunConfig {
            inputs: vec![t.join("D-mounted-c")],
            recursive: true,
            actor: "seed".into(),
            case_id: Some("CASE-014".into()),
            jurisdiction: "fr".into(),
            case_dir: Some(t.join("CASE-014")),
            case_role: CaseRole::Intake,
            ..Default::default()
        };
        run(&cfg, &mut |_| {}, &AtomicBool::new(false)).unwrap();
    }

    // Every documented subcommand (docs-cli lists them; analyze comes first, so its runs exist before the verify
    // examples), then docs-cli itself (hidden from the list, its example only prints).
    let (top, nested) = (format!("## {} ", TOOL), format!("### {} ", TOOL));
    let docs = bin(t).arg("docs-cli").output().unwrap();
    let mut order: Vec<String> = String::from_utf8_lossy(&docs.stdout)
        .lines()
        .filter_map(|l| {
            l.strip_prefix(&top)
                .or_else(|| l.strip_prefix(&nested))
                .map(str::to_string)
        })
        .collect();
    assert_eq!(
        order.first().map(String::as_str),
        Some("collect"),
        "{:?}",
        order
    );
    order.push("docs-cli".into());
    let mut ran = 0;
    for sub in &order {
        if PARSE_ONLY.iter().any(|(p, _)| p == sub) {
            continue;
        }
        let words: Vec<&str> = sub.split(' ').collect();
        let lines = examples(&help(sub));
        assert!(!lines.is_empty(), "`{} {}` has no EXAMPLES", TOOL, sub);
        for line in lines {
            let args = split_args(&line);
            if args.get(1..=words.len()).is_none_or(|w| *w != words[..]) {
                // collect's help also shows how to verify (and rv-hashinv); those run with their own help.
                continue;
            }
            if NEEDS.iter().any(|(o, _)| args.iter().any(|a| a == o)) {
                continue;
            }
            if sub == LIVE_ONLY.0 && !args.iter().any(|a| a == "-s" || a == "--source") {
                continue;
            }
            let local: Vec<String> = args[1..].iter().map(|a| localize(a, t)).collect();
            let out = bin(t).args(&local).output().unwrap();
            let ok = match out.status.code() {
                Some(0) => true,
                Some(EXIT_FINDINGS) => sub == "collect",
                _ => false,
            };
            assert!(
                ok,
                "example `{}` (run as {:?}) failed with {:?}:\n{}{}",
                line,
                local,
                out.status.code(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            ran += 1;
        }
    }
    assert!(ran >= 12, "{} examples ran", ran);
    // The folder examples wrote their package where they said.
    assert!(t.join("E-triage/logs").is_dir() && t.join("E-triage/reports").is_dir());
    // Every timestamp example names a log folder the examples above created (it is only parsed: no TSA).
    for line in examples(&help("timestamp")) {
        let args = split_args(&line);
        assert!(
            t.join(localize(&args[2], t)).join("audit.jsonl").is_file(),
            "{}",
            line
        );
    }
}
