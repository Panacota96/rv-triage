> La version de référence est la version anglaise ([README.md](README.md)) ; cette traduction la suit.

<p align="center"><img src="assets/brand/rv-mark.png" width="96" alt="Logo RV de Rakvor"></p>

# RV Triage

[English](README.md) · [Español](README.es.md) · **Français**

<!-- forge:description -->
**Triage Windows en direct.** Se lance depuis une clé USB et collecte les données volatiles, les journaux d'événements, les ruches du registre, le prefetch, l'historique des navigateurs et les tâches planifiées dans un paquet haché et journalisé que RV HashInv enregistre ensuite.
<!-- /forge:description -->

[![CI](https://github.com/Panacota96/rv-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/Panacota96/rv-triage/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-6B00FF)
![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6)

![L'écran de collecte après une répétition sur un dossier source](docs/images/gui-main.png)

```mermaid
flowchart LR
    P["Preflight<br/>elevation · output volume · host facts"] --> V["Volatile first<br/>connections · processes · sessions · services"]
    V --> T["Targets per group<br/>hives · evtx · prefetch · browsers · tasks"]
    T --> C["Copy each file<br/>stat → read + hash once → stat"]
    C --> M[["package/<br/>artifacts · volatile · manifest"]]
    M --> R["Re-read every packaged file<br/>compare digests"]
    R --> O[["Reports + custody forms<br/>EN · ES · FR"]]
    O --> H["Lab: rv-hashinv<br/>registers the package"]
    C -.-> L[("Audit log<br/>hash-chained + RFC 3161")]
    R -.-> L
```

## Sommaire

- [Ce que vous obtenez](#ce-que-vous-obtenez)
- [Installer](#installer)
- [Démarrage rapide](#démarrage-rapide)
- [Sorties](#sorties)
- [Documentation](#documentation)
- [Organisation du projet](#organisation-du-projet)
- [Contribuer, sécurité, licence](#contribuer-sécurité-licence)
- [Licence](#licence)

## Ce que vous obtenez

| | |
| --- | --- |
| **Deux façons de l'utiliser** | `rv-triage collect` (ligne de commande) et `rv-triage-gui` (écran de collecte Windows 10/11). Même moteur, même paquet. |
| **Ordre de volatilité** | Les données volatiles sont capturées d'abord (connexions réseau, processus avec le SHA-256 de leur exécutable, sessions, services), puis les fichiers. |
| **Groupes d'artefacts** | `volatile`, `hives` (ruches système et `NTUSER.DAT` / `UsrClass.dat`, chacune avec son `.LOG1`/`.LOG2`), `evtx`, `prefetch`, `browsers` (Edge, Chrome, Firefox avec `-wal` / `-journal`), `tasks`. Choix avec `--groups`, profils limités avec `--users`. |
| **Fichiers verrouillés** | En administrateur : les fichiers sont lus sur le volume NTFS brut (`\\.\C:`, lecture seule), donc les ruches et journaux d'événements verrouillés sont collectés. Sans élévation : l'API de fichiers normale ; chaque fichier illisible est listé avec la raison. |
| **Une lecture, puis une relecture** | Chaque fichier est haché (1 ou 2 parmi md5, sha1, sha256, sha512, sha3-256, blake3) pendant sa copie, ses métadonnées sont relevées avant et après, et la copie empaquetée est relue et comparée. |
| **Sources** | `live` (par défaut), une image de volume NTFS brute (`.dd`, `.img`, `.raw`, ou une image disque MBR), ou un dossier organisé comme la racine d'un volume Windows (répétition, image montée). |
| **Protège la machine** | `--out` est obligatoire et refusé sur le volume système de la machine collectée sauf avec `--allow-same-volume` (alors un constat de gravité haute). Rien n'est jamais ouvert en écriture sur la source. |
| **Auditable** | Chaque étape va dans `logs/<RUN-ID>/audit.jsonl`, chaque entrée chaînée à la précédente, avec un horodatage RFC 3161 en ligne. `verify-log` contrôle la chaîne **et recalcule l'empreinte de chaque fichier empaqueté**. |
| **Rapports** | Rapport statistique par exécution ; pour chaque fichier empaqueté (et chaque fichier non collecté) une revue technique, un résumé pour le client et un formulaire de chaîne de garde (Colombie ou France, plus anglais), en HTML, PDF et JSON, en anglais, espagnol ou français. |
| **Remise** | Le dossier du paquet est enregistré au laboratoire par **rv-hashinv** (dossier d'affaire, identifiants de scellés). RV Triage ne prend aucun dossier d'affaire dans cette version ([docs/case-folder.md](docs/case-folder.md)). |

## Installer

**Windows 10/11** : téléchargez depuis la page [Releases](https://github.com/Panacota96/rv-triage/releases) et utilisez
le **zip portable** sur la clé USB (rien n'est installé sur la machine collectée) :

- `rv-triage-<version>-windows-x64.zip` : portable, avec `rv-triage.exe`, `rv-triage-gui.exe`, la documentation et l'exemple.
- `rv-triage-<version>-windows-x64-setup.exe` : programme d'installation par utilisateur, pour le poste de l'expert (répétitions, vérification).

Contrôlez le téléchargement avant usage et préparez la clé comme décrit dans
[docs/installation.fr.md](docs/installation.fr.md).

**Depuis les sources** (tout OS pour la compilation et les tests, Rust 1.88+ ; la collecte en direct nécessite
Windows) :

```bash
cargo build --release --locked -p rv-triage-cli -p rv-triage-gui
# binaries: target/release/rv-triage and target/release/rv-triage-gui
```

## Démarrage rapide

```powershell
# On the examiner's workstation first: the hash implementations against published test vectors
rv-triage self-test

# Rehearsal on the synthetic sample (a folder laid out like C:\): no admin rights needed
rv-triage collect --source examples\sample\source --out $env:TEMP\rv-rehearsal --no-timestamp

# On the machine: open an ADMINISTRATOR terminal, run from the USB stick E:, write to the USB stick
E:\rv-triage\rv-triage.exe collect --out E:\triage --case CASE-2026-014 --actor "Ana Ruiz"

# Only event logs and hives of one user, SHA-256 + MD5, Spanish reports
E:\rv-triage\rv-triage.exe collect -o E:\triage --groups evtx,hives --users ana.ruiz --hash sha256,md5 --lang es

# Afterwards (any machine): the audit chain, its timestamp and every packaged file
rv-triage verify-log E:\triage\logs\<RUN-ID>

# In the lab: register the package in the case folder with rv-hashinv
rv-hashinv scan -i E:\triage\reports\<RUN-ID>\package -r --case-dir F:\CASE-014
```

Les cinq tâches courantes, pas à pas, et chaque bouton de l'application de bureau :
[docs/quick-guide.fr.md](docs/quick-guide.fr.md). La commande affiche un résumé qui se termine par la ligne de
commande `rv-hashinv` pour ce paquet. Chaque option, exemple et code de sortie : [docs/usage-cli.md](docs/usage-cli.md)
(généré depuis `--help`, en anglais). L'application de bureau : [docs/usage-gui.fr.md](docs/usage-gui.fr.md). Une
source prête à l'emploi : [examples/](examples/README.md).

## Sorties

```mermaid
flowchart TB
    OUT["&lt;OUT&gt;/ (USB or network drive)"] --> LOGS["logs/&lt;RUN-ID&gt;/"]
    OUT --> REP["reports/&lt;RUN-ID&gt;/"]
    LOGS --> L1["audit.jsonl · audit.log"]
    LOGS --> L2["hashes.csv · environment.json<br/>timestamp-N.tsr / .json"]
    REP --> PK["package/"]
    PK --> A["artifacts/&lt;group&gt;/&lt;path on the volume&gt;"]
    PK --> VO["volatile/system.json<br/>connections · processes · sessions · services .json"]
    PK --> MF["manifest.csv · manifest.json"]
    REP --> ST["statistics.json / .LANG.html / .LANG.pdf"]
    REP --> IT["items/NNNNN-name/<br/>technical · summary · custody"]
```

| Chemin | Contenu |
| --- | --- |
| `package/artifacts/<group>/<volume path>` | Chaque fichier copié à son chemin sur le volume, par ex. `artifacts/hives/Windows/System32/config/SAM` |
| `package/volatile/system.json` | Machine collectée (nom, version de l'OS, démarrage, fuseau horaire, horloge, compte, élévation), description de la source, options. Toujours écrit. |
| `package/volatile/{connections,processes,sessions,services}.json` | Listes volatiles (source en direct avec le groupe `volatile`) |
| `package/manifest.csv` | `package_path,group,source,method,bytes,<algo1>[,<algo2>],truncated_at,findings` |
| `package/manifest.json` | `rakvor.triage-manifest/1` : la même chose plus les métadonnées avant/après, et chaque cible **non** collectée avec sa raison |
| `logs/<RUN-ID>/hashes.csv` | Registre des empreintes des fichiers empaquetés, issu de la relecture |

| Code de sortie | Signification |
| :-: | --- |
| 0 | Terminé, aucun constat de gravité haute (les fichiers non collectés sont des constats bas ou moyens) |
| 1 | Erreur d'exécution : source introuvable ou illisible, sortie impossible à écrire, sortie sur le volume système sans `--allow-same-volume` |
| 2 | Erreur d'utilisation : `--out` manquant, groupe inconnu, plus de deux algorithmes d'empreinte, langue inconnue |
| 3 | Terminé avec un constat haut (`PARTIAL_READ`, `COPY_REREAD_MISMATCH`, `OUTPUT_ON_SYSTEM_VOLUME`) ; pour `verify-log` / `verify-case` : un problème trouvé |
| 130 | Annulé avec Ctrl+C (paquet et rapports partiels écrits, annulation journalisée) |

## Documentation

| Page | Pour |
| --- | --- |
| [docs/quick-guide.fr.md](docs/quick-guide.fr.md) | Les cinq tâches courantes (collecte en direct, source image ou dossier, verify-log, remise et verify-case, timestamp), chaque contrôle de la GUI, codes de sortie |
| [docs/usage.fr.md](docs/usage.fr.md) | Déroulé complet : préparer la clé, collecter, lire chaque sortie, vérifier, remettre le paquet à rv-hashinv, dépannage |
| [docs/installation.fr.md](docs/installation.fr.md) | Vérifier une version, préparer le support amovible, élévation, SmartScreen et contrôle des signatures, compiler depuis les sources |
| [docs/theory.md](docs/theory.md) | Pourquoi chaque étape fonctionne : langage simple (ordre de volatilité, lectures brutes, relectures, les traces de l'outil lui-même) et les détails NTFS pour les experts (en anglais) |
| [docs/admissibility.md](docs/admissibility.md) | Projet pour l'avocat : exigences de Colombie, France/UE, ISO/IEC, RFC 3227 et États-Unis/Royaume-Uni rapportées à l'outil, lacunes, liste de contrôle (en anglais) |
| [docs/usage-cli.md](docs/usage-cli.md) | Chaque commande et option (généré depuis `--help`, en anglais) |
| [docs/usage-gui.fr.md](docs/usage-gui.fr.md) | L'écran de collecte |
| [docs/architecture.md](docs/architecture.md) | Modules, déroulé d'une exécution, sources, états, annulation (en anglais) |
| [docs/forensic-audit.md](docs/forensic-audit.md) | Piste d'audit, chaque action enregistrée, manipulation des scellés, correspondance ISO/IEC 27037 (en anglais) |
| [docs/reports.md](docs/reports.md) | Types de rapports, le catalogue des constats, limites, schémas (en anglais) |
| [docs/contracts.md](docs/contracts.md) | Les formats communs à tous les outils Rakvor : qui écrit chaque fichier, qui le lit et les règles pour les deux (en anglais) |
| [docs/case-folder.md](docs/case-folder.md) | Du paquet au dossier d'affaire : vérifier le paquet, l'enregistrer avec rv-hashinv (en anglais) |
| [docs/development.md](docs/development.md) | Compiler, tester, jeux de test, régénérer l'exemple, CI/CD et publier (en anglais) |
| [docs/release-process.md](docs/release-process.md) | Paquets Windows, signature du code et versions GitHub, pas à pas (en anglais) |
| [docs/adr/](docs/adr/0001-language.md) | Décisions d'architecture (pourquoi Rust) |

Le README, le guide rapide, le guide d'utilisation, le guide de l'application de bureau et le guide d'installation
existent aussi en espagnol (`.es.md`) et en français (`.fr.md`) ; les pages en anglais font référence.

## Organisation du projet

```text
rv-triage/
├── src/
│   ├── core/      engine library (never prints)
│   │   └── src/collect/   sources (live, image, folder), raw NTFS reader, targets, copy, volatile, phase
│   ├── cli/       rv-triage command line (clap)
│   └── gui/       rv-triage-gui collection screen (egui); state.rs holds all testable rules
├── templates/     HTML report templates + CSS (Jinja2/minijinja compatible)
├── i18n/          report and UI wording: en.json, es.json, fr.json
├── schemas/       JSON Schemas of the report kinds and describe --json
├── docs/          documentation (Mermaid diagrams render on GitHub)
├── scripts/       docs checks (translations keep the shape of the English pages)
├── tests/         cross-language checks (Python verifier of the audit chain and outputs)
├── examples/      synthetic Windows-like source + run scripts + expected hashes and findings
├── packaging/     Windows installer (Inno Setup), code-signing root
└── .github/       CI and release workflows
```

## Contribuer, sécurité, licence

- Comment contribuer : [CONTRIBUTING.md](CONTRIBUTING.md) · Modifications : [CHANGELOG.md](CHANGELOG.md)
- Signaler une vulnérabilité en privé : [SECURITY.md](SECURITY.md)
- Licence : voir [Licence](#licence). Mentions des tiers : [NOTICE](NOTICE).

## Licence

Code source disponible, usage non commercial : [PolyForm Noncommercial 1.0.0](LICENSE). Toute personne peut
utiliser, étudier, modifier et partager RV Triage à des fins non commerciales. La mention est obligatoire dans tout
usage : « RV Triage by Rakvor », en conservant la ligne `Required Notice:` de [LICENSE](LICENSE). L'usage commercial
(le vendre, des services payants, l'usage dans le travail rémunéré d'une entreprise à but lucratif) nécessite une
licence écrite de Rakvor : voir [COMMERCIAL.md](COMMERCIAL.md). Rakvor conserve tous les droits commerciaux en tant
que titulaire du droit d'auteur. Les textes de licence de Rakvor ([COMMERCIAL.md](COMMERCIAL.md), [NOTICE](NOTICE),
cette section) sont des projets, à faire vérifier par un avocat (*to be verified* ; Colombie, France), et ne
constituent pas un avis juridique. Les composants tiers conservent leurs propres licences : [NOTICE](NOTICE).
