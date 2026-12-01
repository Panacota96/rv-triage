# Quick guide

RV Triage runs from a USB stick on a live Windows 10/11 machine and collects, into one package: volatile data first
(processes, network connections, logon sessions, services), then registry hives, event logs, prefetch, browser
history and scheduled tasks. Each file is read once and hashed while it is copied, the packaged copy is read back and
compared, and every step goes to a hash-chained audit log. The same collection runs on a volume image or a folder
laid out like a volume (rehearsals, lab). Its findings are **signals, not verdicts**: they say how each copy was made
(raw NTFS read, file API, not collected and why), never what a file means or that it is complete. No RAM image is
taken. In the lab the package is registered with RV HashInv. This page covers the five common tasks. The full guide
is [usage.md](usage.md), and every option is in [usage-cli.md](usage-cli.md).

```mermaid
flowchart LR
    M[("Live machine<br/>administrator")] --> L["1 · collect --out E:\triage"]
    I[("Image or folder")] --> S["2 · collect --source"]
    L --> P[("E:\triage<br/>logs + reports + package")]
    S --> P
    P --> VL["3 · verify-log"]
    P --> H["4 · rv-hashinv scan + verify-case"]
    P -. "offline collection" .-> TS["5 · timestamp"]
    TS --> VL
```

## Two ways to use it

| Mode | Program | When to use it |
| --- | --- | --- |
| Desktop app (GUI) | `rv-triage-gui.exe` (from the USB stick) | The collection screen: choose the source, the groups and the output folder on the stick, press **Start collection**. |
| Command line (CLI) | `rv-triage.exe` | An administrator terminal on the machine, scripts, and the verification commands (`verify-log`, `verify-case`, `timestamp`). |

Both use the same engine. With the same source and settings they write the same package and the same findings; only
the `ui_*` entries and the frontend name in the audit log differ.

## Desktop app: what each button does

Nothing is written until you press **Start collection**. Each change you make before that is kept in memory, then
written to the run's audit log as a `ui_*` entry when the run starts.

| Button or box | What it does | What it writes |
| --- | --- | --- |
| **Restart as administrator** (amber banner) | Opens the Windows administrator prompt, then this window closes; settings chosen here are not carried over. | `ui_restart_as_admin_clicked` (or `ui_restart_as_admin_failed`); the new window records `ui_restarted_as_admin` |
| **Live system**, **Volume image file…**, **Folder…** (section *1. Source*) | The source: the running machine (default), a raw NTFS volume image, or a folder laid out like a volume. **Choose…** picks the image or folder; dropping one on the window does the same. | `ui_source_changed` |
| Group tick boxes (section *2. What to collect*): **Volatile data**, **Event logs**, **Registry hives**, **Prefetch**, **Browser history**, **Scheduled tasks** | All ticked by default; volatile data only from the live system. The **Users** field limits the profiles (empty = every user). | `ui_groups_changed`, `ui_users_changed` |
| Hash algorithm tick boxes (section *3. Hash algorithms (choose 1 or 2)*) | One or two of md5, sha1, sha256, sha512, sha3-256, blake3 (default sha256). | `ui_hash_selection_changed` |
| **Browse…** next to **Output folder** (section *4. Package and reports*) | The folder on the USB stick or examiner drive that receives the package. Required. | `ui_output_folder_changed` |
| **Allow writing on the system volume** | Only when no other drive exists: the package may then be written on the collected machine's own disk, with the high finding `OUTPUT_ON_SYSTEM_VOLUME`. | `ui_allow_system_volume_changed` |
| **Report language**, **Examiner**, **Case ID** | English, Español, Français or all three; the examiner's name (default: the Windows user); an optional case id. | `ui_language_changed`, `ui_examiner_changed`, `ui_case_id_changed` |
| **Custody form** (section *5. Trust*) | Colombia or France (plus English). | `ui_jurisdiction_changed` |
| **Trusted timestamp** (tick box and address) | On by default. Asks the RFC 3161 authority at that address to timestamp the audit log. | `ui_timestamp_changed` |
| **Browse…** next to **Signing certificate (.p12/.pfx)** | Chooses your certificate. Every PDF is then signed with it. Type the **Certificate password** in the field below it. The password is kept in memory only and is never logged. | `ui_signing_certificate_changed` (the path only) |
| **Start collection** | Starts the run with the settings shown (disabled until an output folder, a source path when needed and one group are set). | `ui_start_clicked`, then the whole run (see [Where the outputs go](#where-the-outputs-go)) |
| **Cancel** | Finishes the current file, then writes the partial package and reports. | `run_cancelled` |
| **Open package folder**, **Open statistics report**, **Open log folder** | Open the results of the finished run. | Nothing |
| **Not collected only** | Shows only the files that could not be collected in the results list. | `ui_result_filter_changed` (in the next run) |

The **Interface language** selector (top right) is recorded as `ui_interface_language_changed`. RV Hub passes
`--case-dir` to every tool; RV Triage ignores it (`ui_launch_argument_ignored`): a collection writes a package, not
a case folder.

## Task 1: Collect from the live machine

1. On your workstation first: `rv-triage self-test` must print `PASS` for every algorithm (exit code 0), and the
   SHA-256 of both executables on the stick goes into your notes. Capture RAM first with a dedicated tool if it
   matters.
2. On the machine, note the time, open **PowerShell as administrator** (Start → `powershell` → *Run as
   administrator*), and run the tool from the stick, writing to the stick:

   ```powershell
   E:\rv-triage\rv-triage.exe collect --out E:\triage --case CASE-2026-014 --actor "Ana Ruiz"
   ```

3. Read the summary. It has the same lines as in Task 2; its `source:` line says `live (elevated: raw NTFS read)` or
   `live (not elevated: locked files and other profiles not collected)`. Write the run id and the `audit head` in your
   notes. To limit the collection, use `--groups` (`volatile, evtx, hives, prefetch, browsers, tasks` or `all`) and
   `--users`; `--allow-same-volume` only when no other drive exists.

**What it writes:** only under `--out` on the stick: `logs\<RUN-ID>\` (audit log, `hashes.csv`, `environment.json`)
and `reports\<RUN-ID>\` (the `package\` folder with `artifacts\`, `volatile\`, `manifest.csv` and `manifest.json`, the
statistics report, and per file a technical review, a summary and a custody form). The source is never opened for
writing; Windows itself records that the program ran and that a USB device was attached
([theory.md A5](theory.md#a5-the-tools-own-traces)).

**How to read the result:** exit code 0 means no high-severity finding; files Windows refused are listed as not
collected with the reason (`NOT_COLLECTED_NO_ADMIN`, `NOT_COLLECTED_LOCKED`), and the run goes on. Exit code 3 means a
high finding: `PARTIAL_READ`, `COPY_REREAD_MISMATCH` or `OUTPUT_ON_SYSTEM_VOLUME`. Exit code 1 means that `--out`
is on the system volume (refused without `--allow-same-volume`), not writable, or the source cannot be read. Exit
code 2 means a usage error (`--out` missing, unknown group or algorithm). [usage.md](usage.md#4-interpreting-each-finding)
says what each finding shows and does not show.

Collect options:

| Option | What it sets |
| --- | --- |
| `--out` (`-o`) | Folder on the USB or network drive. Required; refused on the system volume of the collected machine. |
| `--source` (`-s`) | `live` (default), a volume image (`.dd`, `.img`, `.raw`, MBR disk image) or a folder (Task 2). |
| `--groups` (`-g`) | `volatile, evtx, hives, prefetch, browsers, tasks` or `all` (default). |
| `--users` (`-u`) | Only these profile folders under `Users\`. |
| `--allow-same-volume` | Accept the system volume as output (high finding). |
| `--hash` (`-H`) | One or two of md5, sha1, sha256, sha512, sha3-256, blake3 (default sha256). |
| `--lang` (`-l`) | Report language(s): en, es, fr (comma-separated) or all. |
| `--actor` (`-a`) | Examiner name in the audit log and the reports. |
| `--case` (`-c`) | Case id printed in the reports. |
| `--progress` (`-p`) | bar, jsonl (one JSON event per line) or none. |
| `--jurisdiction` (`-j`) | Custody form: co (Colombia) or fr (France). |
| `--tsa-url` | RFC 3161 authority (default `http://timestamp.digicert.com`). |
| `--no-timestamp` | No network request (the machine must stay offline); stamp the log later (Task 5). |
| `--sign-cert` | Your `.p12`/`.pfx` certificate: every PDF is signed with it. |
| `--sign-pass-env` | The environment variable that holds its password (default `RV_SIGN_PASSWORD`). |

## Task 2: Collect from an image or a folder (rehearsal, lab)

1. Give the image or folder as `--source`; no administrator rights are needed and no volatile data exists
   (`NOT_AVAILABLE_FROM_SOURCE`).
2. Collect, for example from a copy of the sample source (`examples\sample\source`, a synthetic folder laid out like a
   Windows volume) in `source`:

   ```powershell
   rv-triage collect --source source --out triage --hash sha256,md5 --lang es --case CASE-2026-014 --actor "Ana Ruiz" --no-timestamp
   ```

3. Read the summary:

   ```text
   DONE  run 20261201T165636Z-004b7a
     source: directory
     collected: 23  not collected: 1  bytes: 10790  errors: 0  elapsed: 0.6 s
     findings: high 0, medium 0, low 0, info 24
     timestamp: off
     package: triage\reports\20261201T165636Z-004b7a\package
     report: triage\reports\20261201T165636Z-004b7a\statistics.es.html
     logs:   triage\logs\20261201T165636Z-004b7a
     audit head: 4bed38df5daf2b0cbb6e73df5b93106ae910c4c4558c06d6ff00ded7496d0b41
     next: in the lab, register the package with rv-hashinv: rv-hashinv scan -i "triage\reports\20261201T165636Z-004b7a\package" -r --case-dir <CASE>
   ```

4. A narrower collection from the same source, one user, French custody form:
   `rv-triage collect -s source -o triage --groups evtx,hives --users ana.ruiz --jurisdiction fr --no-timestamp`
   prints `collected: 12  not collected: 0` and `info 12`.

**What it writes:** as in Task 1, under `--out`.

**How to read the result:** on the sample, 22 artifact files are collected through the file API (`COLLECTED_API`)
plus `volatile/system.json` (`CAPTURED_SNAPSHOT`), and the volatile data is not collected (`NOT_AVAILABLE_FROM_SOURCE`):
`not collected: 1`. `bytes` differs between machines because `volatile/system.json` describes the host and the time.
The package digests equal `examples\sample\expected_hashes.csv`.

## Task 3: Verify a collection's audit log

1. Point `verify-log` at the run's log folder (or at the `audit.jsonl` in it); keep `logs\` and `reports\` side by
   side, since it re-hashes the package:

   ```powershell
   rv-triage verify-log triage\logs\20261201T165636Z-004b7a
   ```

2. Read the output (the run of Task 2):

   ```text
   OK  152 entries, chain intact: triage\logs\20261201T165636Z-004b7a\audit.jsonl
       truncation not detectable without a timestamp or case record
       outputs: 294 verified of 294 recorded (md5, sha256)
   ```

3. If the run has a timestamp, add `--tsa-ca <TSA roots.pem>` to also check the TSA certificate chain against the
   TSA's own root certificates.

**What it writes:** nothing. It only reads.

**How to read the result:** `OK` (exit code 0) means that no entry was edited, deleted or re-ordered, that each
timestamp token matches, and that every packaged file, both manifests, every report, `hashes.csv` and
`environment.json` still have the digests the log recorded. Without a timestamp, the end of the log cannot be proven
complete: compare its last entry with the audit head in your notes, or stamp it (Task 5). `BROKEN` (exit code 3)
lists one problem per line. Exit code 1 means that the log or the `--tsa-ca` file cannot be read. Revocation of the
TSA certificate is never checked.

## Task 4: Hand the package over and verify the case

1. In the lab, register the package with rv-hashinv (the intake tool), which gives each file an evidence id:

   ```powershell
   rv-hashinv scan -i triage\reports\20261201T165636Z-004b7a\package -r --case-dir case --case CASE-2026-014
   ```

2. Verify the case folder with `verify-case`; `--rehash` reads every registered item again:

   ```powershell
   rv-triage verify-case case --rehash
   ```

3. Read the output (rv-hashinv 0.3.1 registered the 25 files of the package):

   ```text
   OK  case CASE-2026-014: 4 case-log entries, 25 registered items, 1 runs verified: case
       outputs: 280 verified of 280 recorded by the runs' audit logs
       re-hashed 25 of 25 registered items: 25 match the registry
   ```

**What it writes:** rv-hashinv writes the case folder; `verify-case` writes nothing.

**How to read the result:** `OK` (exit code 0) means that the case log, the registry, every run's audit log and every
recorded output are intact, and that every reachable item still matches the registry. Keep the collection's `logs\`
and `reports\` folders with the case file: they record how the package was made. `BROKEN` (exit code 3) lists each
failed check; exit code 1 means that the folder is not a case folder (no `case.json`).

## Task 5: Add the timestamp after offline work

1. When the machine must stay offline, collect with `--no-timestamp` (or `RV_NO_TIMESTAMP=1`). Without it, an
   offline run still completes and its summary shows `timestamp: pending`.
2. Back in the lab, timestamp the run's log folder:

   ```powershell
   rv-triage timestamp triage\logs\20261201T165637Z-363cd9
   ```

3. Read the result: `OK  timestamp 2026-12-01T16:56:58Z by http://timestamp.digicert.com covers entry #84`. Use
   `--tsa-url` to choose another authority, and `--actor` to name the examiner in the new audit entry.
4. Run Task 3 on the same folder. It now shows the timestamp line and `TSA signature valid`:

   ```text
   OK  85 entries, chain intact: triage\logs\20261201T165637Z-363cd9\audit.jsonl
       timestamp 2026-12-01T16:56:58Z by http://timestamp.digicert.com covers entry #84: TSA signature valid (signer: CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1,O=DigiCert\, Inc.,C=US); chain not checked (pass --tsa-ca <CA bundle> to validate it)
       truncation: entries up to #84 are anchored by the RFC 3161 timestamp (timestamp-00084.json); 1 entry after it (timestamp_obtained) cannot be proven complete
       outputs: 151 verified of 152 recorded (sha256), 1 skipped
       not re-hashed: logs/timestamp-00084.tsr (RFC 3161 token: checked by the timestamp verification)
   ```

**What it writes:** `timestamp-<SEQ>.tsr` (the RFC 3161 token) and `timestamp-<SEQ>.json` in the log folder, and
the `timestamp_obtained` entry in `audit.jsonl`.

**How to read the result:** exit code 0 means that the timestamp was obtained and logged. Exit code 1 means that the
authority could not be reached; nothing changed, so try again later. Exit code 3 means that the log is missing or
broken; no timestamp is added to a broken log. A timestamp obtained in the lab proves that the log existed then, not
at collection time: say so in the report. It is eIDAS-qualified only if the TSA address is that of a qualified trust
service provider (QTSP) on an EU trusted list; the default address (DigiCert) is not one (to be verified with counsel
for each filing).

## Other commands

| Command | What it does |
| --- | --- |
| `rv-triage self-test` | Checks every hash algorithm against published test values. |
| `rv-triage update-check` | Tells you whether a newer release is published. It only notifies: nothing is downloaded. `RV_NO_UPDATE_CHECK=1` turns it off. |
| `rv-triage describe --json` | Prints the tool's description for RV Hub. It reads and writes nothing. |

## Exit codes

| Code | Meaning | Returned by |
| --- | --- | --- |
| 0 | `collect`: no high-severity finding (files not collected are low or medium findings); verification commands: everything checked is intact. | every command |
| 1 | Runtime error: `--source` not found or not readable, output not writable, output on the system volume without `--allow-same-volume`, signing certificate unreadable or wrong password, TSA unreachable (`timestamp` only; `collect` shows `timestamp: pending` and goes on), not a case folder (`verify-case`), a failed self-test, or an update check that could not be made. | `collect`, `verify-log`, `verify-case`, `timestamp`, `self-test`, `update-check` |
| 2 | Usage error: `--out` missing, unknown option or group, more than two algorithms, unsupported language. | every command (unknown option); `collect` |
| 3 | `collect`: at least one high-severity finding (`PARTIAL_READ`, `COPY_REREAD_MISMATCH`, `OUTPUT_ON_SYSTEM_VOLUME`); a broken log, a failed case check, or (for `update-check`) a newer release. | `collect`, `verify-log`, `verify-case`, `timestamp`, `update-check` |
| 130 | Cancelled with Ctrl+C: the partial package, the reports and the cancellation are in the audit log. | `collect` |

## Where the outputs go

```mermaid
flowchart TB
    OUT["--out E:\triage (USB or network drive)"] --> L["logs/RUN-ID/<br/>audit.jsonl · audit.log · hashes.csv<br/>environment.json · timestamp-SEQ.tsr/.json"]
    OUT --> R["reports/RUN-ID/<br/>statistics.json/.LANG.html/.LANG.pdf"]
    R --> P["package/<br/>artifacts · volatile · manifest.csv/.json"]
    R --> I["items/NNNNN-name/<br/>technical · summary · custody"]
    P -. "in the lab" .-> H["rv-hashinv scan --case-dir CASE"]
```

Every output goes under `--out` (required, no default): `logs\<RUN-ID>\` and `reports\<RUN-ID>\`. Copy the whole
output folder to the lab; `verify-log` needs `logs\` and `reports\` side by side.
