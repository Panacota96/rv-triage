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
| **Trusted timestamp**: **Request it (sends only a hash to the server below)** (tick box) and **TSA address** | On by default. Asks the RFC 3161 authority at that address to timestamp the audit log. | `ui_timestamp_changed` |
| **Browse…** next to **Signing certificate (.p12/.pfx)** | Chooses your certificate. Every PDF is then signed with it. Type the **Certificate password** in the field below it. The password is kept in memory only and is never logged. | `ui_signing_certificate_changed` (the path only) |
| **Start collection** | Starts the run with the settings shown (disabled until an output folder, a source path when needed and one group are set). | `ui_start_clicked`, then the whole run (see [Where the outputs go](#where-the-outputs-go)) |
| **Cancel** | Finishes the current file, then writes the partial package and reports. | `run_cancelled` |
| **Open package folder**, **Open statistics report**, **Open log folder** | Open the results of the finished run. | Nothing |
| **Not collected only** | Shows only the files that could not be collected in the results list. | `ui_result_filter_changed` (in the next run) |

The **Interface language** selector (top right) is recorded as `ui_interface_language_changed`. RV Hub passes
`--case-dir` to every tool; RV Triage ignores it (`ui_launch_argument_ignored`): a collection writes a package, not
a case folder.

## In-app help

**How to use** (top right) opens the help of the collection screen: its purpose, the steps, every field and button
(required or optional, default, what to enter, when it is refused) and what the run writes. Hover over a field or
button for its description. Select **Close** or press Escape to return to the form. Select **Open the guide** to open
the installed quick guide. Opening and closing the help and opening the guide are written to the next run's audit log
(`ui_help_opened`, `ui_help_closed`, `ui_help_guide_opened`).

<!-- help:begin (generated from i18n help data: do not edit by hand) -->

### RV Triage

Collects, into one package, volatile data (live system only), registry hives, event logs, prefetch, browser history and scheduled tasks from the live Windows system, a volume image or a folder laid out like a volume. Each file is hashed while it is copied, the packaged copy is read back and compared, and every step goes to a hash-chained audit log. Nothing is written until Start collection.

1. To collect from this machine, check the banner first: if Restart as administrator is offered, restart as administrator, otherwise system hives, event logs and other users' files are listed as not collected.
2. Choose the source: Live system, Volume image file or Folder. For an image or a folder, give its path with the picker, by typing it or by dropping it on the window.
3. Tick the groups to collect, limit the user profiles in Users if needed, and select one or two hash algorithms.
4. Set the output folder on a USB stick or an examiner drive, then the report language, examiner and case ID. Choose the custody form and the timestamp; to sign the PDFs, give a certificate and its password.
5. Click Start collection and follow the step and the results table. Cancel stops the run and writes a partial package. When it ends, open the package, the statistics report or the log folder, and register the package with rv-hashinv in the lab.

| Field (as shown) | What it means | Required? | What to enter | Invalid when |
| --- | --- | --- | --- | --- |
| **Interface language** | Changes the language of the window and of this help. The reports keep their own Report language. | Optional (default: English) | Choose English, Español or Français. | - |
| **Restart as administrator** | Shown when the app does not run as administrator. Opens the Windows administrator prompt, then this window closes; settings chosen here are not carried over. Without administrator rights, system hives, event logs and other users' files are listed as not collected. | Button | Click, then accept the Windows prompt. Disabled while a collection runs. | - |
| **Live system** | Reads the running Windows system from its system volume. With administrator rights, collection attempts direct NTFS access and can fall back to the file API for the whole volume or individual files. Without administrator rights, it uses the file API. Check each file's method in manifest.json. Volatile data exists only for this source. | Optional (default: Selected) | Select it to collect from this machine. Write the output to another drive, not to the system volume. | - |
| **Volume image file…** | Reads an NTFS volume image, or a disk image with an MBR partition table (its first NTFS partition). GPT disk images are refused: extract the NTFS partition first. The image is opened read-only. | Optional (default: Not selected) | Select it; on Windows the file picker opens (.dd, .img, .raw, .001, .bin or any file). You can also type the path or drop the file on the window. | - |
| **Folder…** | Reads a folder laid out like a Windows volume (Windows, Users) through the normal file API, for rehearsals and lab copies. | Optional (default: Not selected) | Select it; on Windows the folder picker opens. You can also type the path or drop the folder on the window. | - |
| **path of the image file or folder** | The image file or folder to read. Shown only for Volume image file and Folder. | Required | Type or paste the path; it is applied when the field loses focus. Quotes around it are removed. | Empty: Start collection stays disabled. When Start collection is clicked, a path that is not an existing file (image) or folder is refused (Image file not found, Folder not found). An image that is not a readable NTFS volume stops the run with an error. |
| **Choose…** | Opens the Windows picker for the image file or the folder of the selected source. | Button | On Windows, choose the file or folder. Shown only for Volume image file and Folder. | - |
| **2. What to collect** | The groups of artifacts to collect. Every group is ticked at the start. | Required | Keep at least one group ticked. Volatile data counts only for the live system. | With no group ticked, or only Volatile data for an image or a folder, Start collection stays disabled. |
| **Volatile data** | Connections, processes, logon sessions and services of the running system, captured first and written as volatile/connections.json, processes.json, sessions.json and services.json. | Optional (default: Ticked) | Tick or clear. Disabled for an image or a folder: volatile data exists only on the live system. | - |
| **Event logs** | Event logs: every .evtx file in Windows/System32/winevt/Logs. | Optional (default: Ticked) | Tick or clear. | - |
| **Registry hives** | Registry hives: SYSTEM, SOFTWARE, SAM, SECURITY and DEFAULT with their .LOG1 and .LOG2 files, and for each user NTUSER.DAT and UsrClass.dat with their logs. | Optional (default: Ticked) | Tick or clear. | - |
| **Prefetch** | Prefetch files: every .pf file in Windows/Prefetch. | Optional (default: Ticked) | Tick or clear. | - |
| **Browser history** | Browser history for each user: Edge and Chrome History (with its -journal and -wal files) and Firefox places.sqlite (with its -wal and -journal files). | Optional (default: Ticked) | Tick or clear. | - |
| **Scheduled tasks** | Scheduled tasks: every file under Windows/System32/Tasks. | Optional (default: Ticked) | Tick or clear. | - |
| **Users** | Limits the files of each user (user hives and browser history) to these profile folders under Users. System files are collected whatever this field says. | Optional (default: Empty (every profile)) | Profile folder names separated by commas, for example ana.ruiz, admin. Case is ignored only for ASCII letters (A-Z). Match accented letters exactly, including case. Blanks and repeated names are dropped. Applied when the field loses focus. | - |
| **3. Hash algorithms (choose 1 or 2)** | The hash algorithms computed for every packaged file while it is copied, and again when the package is re-read and compared. | Required | Select one or two. sha256 is selected at the start. | The last ticked box cannot be cleared. With two ticked, the other boxes are disabled. |
| **md5** | Computes md5 for every packaged file, while it is copied and again when the package is re-read. | Optional (default: Unticked) | Tick or clear within the limit of one or two algorithms. | - |
| **sha1** | Computes sha1 for every packaged file, while it is copied and again when the package is re-read. | Optional (default: Unticked) | Tick or clear within the limit of one or two algorithms. | - |
| **sha256** | Computes sha256 for every packaged file, while it is copied and again when the package is re-read. | Optional (default: Ticked) | Tick or clear within the limit of one or two algorithms. | - |
| **sha512** | Computes sha512 for every packaged file, while it is copied and again when the package is re-read. | Optional (default: Unticked) | Tick or clear within the limit of one or two algorithms. | - |
| **sha3-256** | Computes sha3-256 for every packaged file, while it is copied and again when the package is re-read. | Optional (default: Unticked) | Tick or clear within the limit of one or two algorithms. | - |
| **blake3** | Computes blake3 for every packaged file, while it is copied and again when the package is re-read. | Optional (default: Unticked) | Tick or clear within the limit of one or two algorithms. | - |
| **Output folder** | The folder that receives the run: logs/&lt;RUN-ID&gt;/ and reports/&lt;RUN-ID&gt;/ with the package. Use a USB stick or an examiner drive. | Required | Type the path (applied when the field loses focus) or use Browse on Windows. There is no default. | Empty: Start collection stays disabled. For the live system, a folder on the system volume makes the run fail unless Allow writing on the system volume is ticked. A folder inside the source folder is refused before anything is written. A folder that cannot be created or written makes the run fail. |
| **Browse…** | Opens the Windows folder picker for the output folder. | Button | On Windows, choose a folder. | - |
| **Allow writing on the system volume** | Lets a live collection write on the system volume of the machine being collected. Writing there can overwrite deleted data and alters the volume; the run records the high finding OUTPUT_ON_SYSTEM_VOLUME. | Optional (default: Unticked) | Tick only when no other drive is available. It changes nothing for an image or a folder. | - |
| **Report language** | The language of the statistics report and of the technical review and summary of each packaged file. The custody forms follow Custody form. | Optional (default: The interface language) | Choose English, Español, Français or All three (EN + ES + FR). | - |
| **Examiner** | The examiner's name in the audit log and the reports. | Optional (default: Operating-system user name) | Type a name. Left empty, the operating-system user name is used. | - |
| **Case ID** | An optional case reference, recorded in the audit log and printed in the reports. | Optional (default: Empty) | Type a reference, for example CASE-2026-014. Spaces around it are removed. | - |
| **Custody form** | The custody form written for each packaged file: Colombia gives a Spanish and an English form, France a French and an English form. | Optional (default: Colombia (Fiscalía)) | Choose Colombia (Fiscalía) or France (scellé). | - |
| **Trusted timestamp** | Asks an RFC 3161 timestamping authority to timestamp the head of the audit log, after the reports of each file and before the statistics report. This makes a network request from the machine being collected; only a hash is sent. | Optional (default: Ticked) | Tick to request it. Clear it when the machine must stay offline; the log can be stamped later with rv-triage timestamp. To skip the update check too, set RV_NO_UPDATE_CHECK=1 before starting the app. | - |
| **TSA address** | The address of the timestamping authority. A failed request leaves the timestamp pending, adds a warning, and the collection goes on. | Optional (default: http://timestamp.digicert.com) | Type an http:// or https:// address; editable while Trusted timestamp is ticked. While Trusted timestamp is ticked, an empty address keeps Start collection disabled; another scheme leaves the timestamp pending. | - |
| **Signing certificate (.p12/.pfx)** | Your PKCS#12 certificate (.p12 or .pfx): every PDF report is then signed with it. The file must contain an RSA private key. | Optional (default: Empty (PDFs not signed)) | Type the path or use Browse on Windows. | When Start collection is clicked, a path that is not a file is refused. A file that cannot be opened with the password makes the run fail. |
| **Browse…** | Opens the Windows file picker for the signing certificate. | Button | On Windows, choose a .p12 or .pfx file. | - |
| **Certificate password** | The password of the signing certificate. It is kept in memory only and never logged. | Optional (default: Empty) | Type the password if the certificate has one. | - |
| **Start collection** | Starts the collection with the settings shown; they are locked while it runs. The settings changes made so far are written to the run's audit log first. | Button | Click once an output folder, a source path (image or folder) and one group are set, with a TSA address while Trusted timestamp is ticked. The image or folder and the certificate are checked when you click. | - |
| **Cancel** | Cancelling during copying discards any interrupted copy and re-reads the files already packaged. Cancelling during re-reading can interrupt the current file and leave the remaining files unchecked. Both cancellations are logged and partial reports are written. Cancel has no effect during reporting or timestamping. | Button | Click while the collection runs. | - |
| **Open package folder** | Opens the package folder of the finished run. | Button | Click when a finished or cancelled run shows its results. | - |
| **Open statistics report** | Opens the HTML statistics report in the report language (English when all three are chosen). | Button | Click when a finished or cancelled run shows its results. | - |
| **Open log folder** | Opens the log folder of the run (audit log, hashes.csv, environment.json). | Button | Click when a finished or cancelled run shows its results. | - |
| **Warnings** | Lists the errors reported during the run, and a timestamp request that failed. | Optional (default: Expanded) | Click the heading to collapse or expand the list when warnings are present. | - |
| **Not collected only** | Shows only the files that could not be collected in the results table. The filter changes the view only. | Optional (default: Unticked) | Tick or clear. | - |

What it writes and shows:

- &lt;OUT&gt;/logs/&lt;RUN-ID&gt;/ holds audit.jsonl, audit.log, hashes.csv and environment.json, and timestamp-&lt;SEQ&gt;.tsr and timestamp-&lt;SEQ&gt;.json when the timestamp is obtained.
- &lt;OUT&gt;/reports/&lt;RUN-ID&gt;/package/ holds the copied files under artifacts/&lt;group&gt;/ with their path on the volume, volatile/system.json (collection host, source and options), the volatile snapshots for the live system, and manifest.csv (one row per packaged file) and manifest.json (packaged and not collected entries).
- &lt;OUT&gt;/reports/&lt;RUN-ID&gt;/ also holds statistics.json, statistics.&lt;LANG&gt;.html and statistics.&lt;LANG&gt;.pdf, and for each packaged file an items/&lt;NNNNN&gt;-&lt;NAME&gt;/ folder with technical.json, summary.json and custody.json and their .&lt;LANG&gt;.html and .&lt;LANG&gt;.pdf versions. Custody forms use the languages of the custody form.
- The window shows the step, the progress, the elapsed time, the collected and not collected counts, the errors, the findings by severity (high / medium / low / info), the results table (group, source path, status, finding) and the warnings. Settings changes and help actions are written to the next run's audit log as ui_\* entries.

The app opens the source only for reading and writes its outputs only under the output folder. Windows itself still records that the program ran and that a drive was attached. Findings are signals about how each copy was made, not conclusions about the system. When audit verification succeeds, it found no edited, deleted or reordered entry. Detecting truncation or a full rewrite requires an outside anchor.
<!-- help:end -->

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
| `--out` (`-o`) | Folder on the USB or network drive. Required; refused on the system volume of the collected machine, and inside the source folder. |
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
       final case-log entry: #4 9f2c…
       note: a case whose logs were all rewritten, or cut at the end with their run folders, cannot be told from an original: compare the final hash with a copy kept elsewhere
   ```

**What it writes:** rv-hashinv writes the case folder; `verify-case` writes nothing.

**How to read the result:** `OK` (exit code 0) means that the case log, the registry, every run's audit log and every
recorded output are intact, and that every reachable item still matches the registry. Keep the collection's `logs\`
and `reports\` folders with the case file: they record how the package was made. A run folder that the case log does not announce, or a finished run whose end
is missing there, is a problem too. Items registered on a network path are named, not opened, unless you add
`--allow-network-paths`: whoever made the case wrote that path. Add
`--tsa-ca <CA bundle>` to check who issued the timestamps too; without it, that is a warning. `BROKEN` (exit code 3) lists each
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
       truncation not excluded: the timestamp's authority was not checked against a trusted list (use --tsa-ca)
       outputs: 151 verified of 152 recorded (sha256), 1 skipped
       not re-hashed: logs/timestamp-00084.tsr (RFC 3161 token: checked by the timestamp verification)
   ```

**What it writes:** `timestamp-<SEQ>.tsr` (the RFC 3161 token) and `timestamp-<SEQ>.json` in the log folder, and
the `timestamp_obtained` entry in `audit.jsonl`.

**How to read the result:** exit code 0 means that the timestamp was obtained and logged. Exit code 1 means that the
authority could not be reached; nothing changed, so try again later. Exit code 3 means that the log is missing or
broken; no timestamp is added to a log whose chain is broken. A timestamp obtained in the lab proves that the log existed then, not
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
