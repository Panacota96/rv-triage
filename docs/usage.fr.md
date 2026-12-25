> La version de référence est la version anglaise ([usage.md](usage.md)) ; cette traduction la suit.

# Guide d'utilisation : d'une machine en fonctionnement à un paquet enregistré

Cette page parcourt une collecte de bout en bout : préparer la clé USB, collecter sur la machine, lire chaque sortie,
vérifier le paquet et le remettre à rv-hashinv au laboratoire. Les cinq tâches courantes en bref, chaque bouton et les
codes de sortie : [quick-guide.fr.md](quick-guide.fr.md). Chaque option est dans [usage-cli.md](usage-cli.md) (généré
depuis `--help`) ; l'application de bureau est dans [usage-gui.fr.md](usage-gui.fr.md).

```mermaid
sequenceDiagram
    autonumber
    actor X as Examiner
    participant U as USB stick (E:)
    participant M as Live machine
    participant L as Lab workstation
    X->>U: verified rv-triage release + empty output folder
    X->>M: note the time, open an administrator terminal
    M->>U: rv-triage collect --out E:\triage (volatile, then files)
    M-->>X: summary: collected / not collected / findings / audit head
    X->>U: seal the stick, fill the custody form
    X->>L: copy the whole E:\triage folder (logs + reports)
    L->>L: rv-triage verify-log (chain + every packaged file)
    L->>L: rv-hashinv scan -i …\package -r --case-dir CASE
```

## 1. Avant de partir

| Contrôle | Pourquoi |
| --- | --- |
| La version sur la clé a été vérifiée (`SHA256SUMS`, provenance, signature) et `self-test` a réussi sur votre poste ([installation.fr.md](installation.fr.md)) | Vous pouvez dire quelle version a tourné |
| Une répétition sur la source d'exemple a donné le résultat attendu ([examples](../examples/README.md)) | Même outil, réponse connue |
| La clé a la place pour le paquet : journaux d'événements et ruches font souvent des centaines de Mo, plus environ 11 fichiers de rapport par élément pour une langue (19 avec `--lang all`) | Un lecteur plein donne `NOT_COLLECTED_ERROR` |
| Vous savez si la machine peut accéder au réseau | Le seul trafic est la demande d'horodatage ; utilisez `--no-timestamp` si elle doit rester hors ligne |
| Vous pouvez obtenir les droits d'administrateur sur la machine | Sans eux, les ruches système, les journaux d'événements et les fichiers des autres utilisateurs ne sont pas collectés |
| La mémoire compte ? Capturez la RAM avec un outil dédié **d'abord** | RV Triage ne fait pas d'image de la RAM (`NO_MEMORY_IMAGE`) |

## 2. Collecter

### 2.1 Ligne de commande (recommandé)

Insérez la clé, notez l'heure de votre montre et celle de l'horloge de la machine, ouvrez **l'invite de commandes ou
PowerShell en administrateur** (Démarrer → tapez `powershell` → *Exécuter en tant qu'administrateur*), puis lancez
l'outil **depuis la clé** :

```powershell
E:\rv-triage\rv-triage.exe collect --out E:\triage --case CASE-2026-014 --actor "Ana Ruiz"
```

| Option | Usage |
| --- | --- |
| `--out DIR` (obligatoire) | Dossier sur le lecteur USB ou réseau. Sur le volume système il est refusé (sortie 1) sauf avec `--allow-same-volume`, qui ajoute le constat haut `OUTPUT_ON_SYSTEM_VOLUME` |
| `--groups LIST` | `volatile, evtx, hives, prefetch, browsers, tasks` ou `all` (par défaut) |
| `--users NAMES` | Seulement ces dossiers de profil sous `Users\` (ruches par utilisateur et historique des navigateurs) |
| `--hash ALGOS` | Un ou deux parmi md5, sha1, sha256 (par défaut), sha512, sha3-256, blake3 ; gardez `sha256` parmi eux |
| `--lang`, `--jurisdiction`, `--case`, `--actor` | Langue(s) des rapports, formulaire de chaîne de garde (co/fr), référence de l'affaire, nom de l'expert |
| `--no-timestamp`, `--tsa-url` | Aucune requête réseau / une autre TSA |
| `--sign-cert`, `--sign-pass-env` | Signer chaque PDF avec le certificat de l'expert |
| `--progress bar|jsonl|none` | Affichage de la progression ; `jsonl` affiche un événement JSON par ligne sur stdout |

Ce que vous voyez pendant l'exécution (mode barre de progression, stderr ; noms de fichiers et décomptes donnés à titre
d'illustration) :

```text
phase: preflight
phase: volatile (4 steps)
phase: copy (412 files)
warning: [evtx] C:\Windows\System32\winevt\Logs\Security.evtx: CHANGED_DURING_COPY
not collected: [hives] C:\Users\ben\NTUSER.DAT (NOT_COLLECTED_LOCKED)
phase: verify (420 packaged files re-read, reports)
```

Seules les lignes que l'expert doit remarquer sont affichées : un fichier non collecté, ou un constat au-dessus de
*info*.

Le résumé final (stdout), ici pour la source d'exemple de [examples/](../examples/README.md) :

```text
DONE  run 20261115T161524Z-d85cae
  source: directory
  collected: 23  not collected: 1  bytes: 10745  errors: 0  elapsed: 0.5 s
  findings: high 0, medium 0, low 0, info 24
  timestamp: off
  package: …\reports\20261115T161524Z-d85cae\package
  report: …\reports\20261115T161524Z-d85cae\statistics.en.html
  logs:   …\logs\20261115T161524Z-d85cae
  audit head: 7b8ae28e5a0bc4ec1e32fc49a0562781f30f42abf5e324751948f2fe29e6d973
  next: in the lab, register the package with rv-hashinv: rv-hashinv scan -i "…\package" -r --case-dir <CASE>
```

Sur une machine en fonctionnement, la ligne `source:` indique `live (elevated: raw NTFS read)` ou `live (not elevated:
locked files and other profiles not collected)`. **Notez l'identifiant de l'exécution et l'audit head** ; c'est sur
cette tête qu'un `verify-log` ultérieur doit se terminer.

### 2.2 Application de bureau

Lancez `rv-triage-gui.exe` depuis la clé. Si le bandeau indique *Pas de droits d'administrateur*, cliquez sur
**Relancer en administrateur** (les réglages ne sont pas repris). Choisissez la source (système en direct par défaut),
les groupes, le dossier de sortie sur la clé, puis **Lancer la collecte**. Détails et actions de la GUI auditées :
[usage-gui.fr.md](usage-gui.fr.md).

### 2.3 Répétition et usage au laboratoire : source image ou dossier

`--source` accepte aussi une image de volume NTFS brute (`.dd`, `.img`, `.raw` ; une image disque MBR fonctionne, GPT
non dans cette version) ou un dossier organisé comme la racine d'un volume (par exemple une image montée). Aucun droit
d'administrateur n'est nécessaire et il n'y a pas de données volatiles (`NOT_AVAILABLE_FROM_SOURCE`) :

```powershell
rv-triage collect --source D:\images\laptop-c.dd --out E:\triage --groups evtx,hives
rv-triage collect --source examples\sample\source --out $env:TEMP\rv-rehearsal --no-timestamp
```

## 3. Lire les sorties

```mermaid
flowchart TB
    OUT["E:\triage"] --> LOGS["logs\RUN-ID<br/>audit.jsonl · audit.log · hashes.csv<br/>environment.json · timestamp-N.*"]
    OUT --> REP["reports\RUN-ID"]
    REP --> PK["package\<br/>the evidence for the lab"]
    REP --> ST["statistics.*"]
    REP --> IT["items\NNNNN-name\<br/>technical · summary · custody"]
    PK --> V["volatile\system.json<br/>connections · processes · sessions · services"]
    PK --> A["artifacts\GROUP\path on the volume"]
    PK --> MF["manifest.csv · manifest.json"]
```

| Sortie | À lire pour |
| --- | --- |
| `statistics.<LANG>.html` | Totaux, constats par gravité et par code, l'audit head et l'horodatage. Commencez ici. |
| `package\manifest.csv` | Une ligne par fichier empaqueté : sa provenance, `raw`/`api`/`snapshot`, octets, empreintes, codes de constat |
| `package\manifest.json` | La même chose avec les métadonnées avant/après, plus **chaque fichier non collecté et pourquoi** |
| `package\volatile\system.json` | Nom de la machine, version de l'OS, démarrage, fuseau horaire, horloge locale et UTC, compte, élévation, source, options |
| `package\volatile\processes.json` | pid, ppid, nom, chemin de l'exécutable, ligne de commande, démarrage, utilisateur, SHA-256 de l'exécutable, `note` quand un champ a été refusé |
| `package\volatile\connections.json` | protocole, adresse et port local/distant, état TCP, pid propriétaire |
| `package\volatile\sessions.json`, `services.json` | sessions (état, utilisateur, station, client, heure d'ouverture) ; services (état, type de démarrage, chemin du binaire, compte, pid) |
| `items\NNNNN-…\technical.<LANG>.html` | Par fichier : empreintes de la relecture, constats avec ce qu'ils ne prouvent pas, plage des entrées d'audit |
| `items\NNNNN-…\summary.<LANG>.html`, `custody.*` | Résumé en langage simple ; formulaire de chaîne de garde à imprimer et signer |
| `logs\RUN-ID\hashes.csv` | Registre des empreintes des fichiers empaquetés (relecture) |

Listes complètes des champs : [reports.md](reports.md).

## 4. Interpréter chaque constat

| Constat | Contrôle suivant | Ne pas conclure |
| --- | --- | --- |
| `COLLECTED_RAW` / `COLLECTED_API` | Aucun : comment la copie a été faite | Que le fichier soit complet ou inaltéré avant la collecte |
| `NOT_COLLECTED_NO_ADMIN` | Relancer en administrateur si le fichier compte | Que le fichier manque ou soit caché |
| `NOT_COLLECTED_LOCKED` | Collecter depuis une image du disque | Que quelqu'un ait protégé le fichier exprès |
| `NOT_COLLECTED_ERROR` | Lire l'erreur : données compressées/chiffrées sur une image, un lecteur de sortie plein, un disque endommagé | Une manipulation |
| `CHANGED_DURING_COPY` | Attendu pour les journaux actifs et l'historique des navigateurs ; comparer `before`/`after` dans `manifest.json` | Une manipulation |
| `PARTIAL_READ` (high) | Vérifier `truncated_at` et l'erreur ; recollecter, ou faire une image du disque | Que le reste du fichier ait été supprimé |
| `COPY_REREAD_MISMATCH` (high) | Soupçonner le lecteur de sortie ; recollecter vers un autre lecteur | Quel côté est faux |
| `VOLATILE_PARTIAL` | Attendu pour les processus protégés ; lire la raison | Que des entrées aient été cachées exprès |
| `OUTPUT_ON_SYSTEM_VOLUME` (high) | Noter pourquoi aucun autre lecteur n'était disponible | Que des éléments de preuve aient été écrasés |
| `NOT_AVAILABLE_FROM_SOURCE` | Aucun (source image ou dossier) | Quoi que ce soit sur le système d'origine |

Les traces de l'outil lui-même sur la machine (prefetch de `rv-triage.exe`, Amcache, entrées de périphériques USB,
événements de connexion) sont attendues : [theory.md A5](theory.md#a5-the-tools-own-traces).

## 5. Vérifier et remettre

Copiez **tout le dossier de sortie** (`logs\` et `reports\` côte à côte) au laboratoire ; `verify-log` a besoin des
deux pour recalculer l'empreinte du paquet.

```powershell
rv-triage verify-log F:\incoming\triage\logs\20261115T161524Z-d85cae
# OK  152 entries, chain intact: …\audit.jsonl
#     truncation not detectable without a timestamp or case record
#     outputs: 294 verified of 294 recorded (md5, sha256)
python tests\verify_chain.py F:\incoming\triage\logs\20261115T161524Z-d85cae   # independent check
```

`outputs:` couvre chaque fichier empaqueté, les deux manifestes, chaque rapport, `hashes.csv` et `environment.json`.
Un fichier modifié, retiré ou remplacé depuis la collecte rend l'exécution `BROKEN` (sortie 3) et est nommé. La ligne
`truncation:` dit ce qui garantit la longueur du journal : avec un horodatage et `--tsa-ca <fichier de CA>`, les
entrées jusqu'à celle qui est horodatée ; sans ce fichier, `truncation not excluded`, car n'importe qui peut produire un
horodatage ; sans horodatage, rien (horodatez-le maintenant avec `rv-triage timestamp <log folder>` et gardez l'audit head de
vos notes).

Enregistrez ensuite le paquet dans le dossier de l'affaire avec **rv-hashinv** (l'outil d'enregistrement), qui donne à
chaque fichier un identifiant de scellé :

```powershell
rv-hashinv scan -i F:\incoming\triage\reports\20261115T161524Z-d85cae\package -r --case-dir F:\CASE-014 --case CASE-014
```

Gardez les dossiers `logs\` et `reports\` de la collecte avec le dossier : ils enregistrent comment le paquet a été
fait. Plus : [case-folder.md](case-folder.md).

## 6. Horodatages

En ligne, chaque exécution demande à la TSA (`http://timestamp.digicert.com` par défaut) de signer l'audit head ; le
résumé indique `timestamp: ok <genTime>`. Hors ligne il indique `pending` et l'exécution se termine quand même. Plus
tard, depuis n'importe quelle machine connectée :

```powershell
rv-triage timestamp F:\incoming\triage\logs\20261115T161524Z-d85cae
rv-triage verify-log F:\incoming\triage\logs\20261115T161524Z-d85cae --tsa-ca digicert-tsa-roots.pem
```

Un horodatage obtenu au laboratoire prouve que le journal existait alors, pas au moment de la collecte : dites-le dans
le rapport.

## 7. Démarrer depuis RV Hub : `--case-dir` et `describe --json`

RV Hub (le lanceur Rakvor) liste les outils installés et les ouvre sur un dossier d'affaire. Pour RV Triage :

- **`rv-triage-gui.exe --case-dir <CASE>`** : une collecte écrit un paquet, pas dans un dossier d'affaire, donc
  l'argument est **ignoré** ; la fenêtre le dit et le journal d'audit de l'exécution enregistre
  `ui_launch_argument_ignored` (« --case-dir … ignored: a collection writes a package; register it with rv-hashinv »).
  Un dossier ou une image passé en argument (ou déposé sur l'icône) devient la source ; un second est ignoré de la
  même façon.
- **`rv-triage describe --json`** affiche un objet JSON (clés triées, schéma
  [`schemas/describe.schema.json`](../schemas/describe.schema.json), `rakvor.describe/1`) ; masqué dans `--help` mais
  listé dans [usage-cli.md](usage-cli.md). Il ne lit ni n'écrit rien.

| Champ | Valeur |
| --- | --- |
| `role` | `collection` : lit un système en direct, une image ou un dossier ; son paquet est enregistré ensuite avec rv-hashinv |
| `main_verb` | `collect` |
| `accepts` | `extensions` et `signatures` vides : aucun fichier de scellé n'est une entrée |
| `case_formats`, `log_formats` | `rakvor.case/1` ; `rakvor.audit/1` |
| `cli_exe`, `gui_exe` | `rv-triage.exe`, `rv-triage-gui.exe` |
| `exit_codes` | 0, 1, 2, 3, 130 (section 8) |

## 8. Dépannage

### Codes de sortie

| Code | Signification | Que faire |
| :-: | --- | --- |
| 0 | Terminé, aucun constat haut | Regardez quand même la liste des non collectés |
| 1 | `--source` introuvable ou illisible, sortie impossible à écrire, sortie sur le volume système, mot de passe du certificat faux | Lisez la ligne `error:` ; le journal d'audit (s'il a été créé) se termine par `run_failed` |
| 2 | Utilisation : `--out` manquant, groupe ou algorithme inconnu, trois algorithmes, langue inconnue | Corrigez la commande |
| 3 | Terminé avec `PARTIAL_READ`, `COPY_REREAD_MISMATCH`, `OUTPUT_ON_SYSTEM_VOLUME` ou `UNREADABLE` ; `verify-log` : un problème | Lisez les constats / les lignes `BROKEN` |
| 130 | Ctrl+C | Paquet partiel ; les manifestes listent ce qui a été copié |

### Messages

| Message | Cause et correction |
| --- | --- |
| `the output folder … is on the system volume …` | `--out` pointe vers le propre disque de la machine. Utilisez la clé ; `--allow-same-volume` seulement quand rien d'autre n'est possible |
| `--out is required` | Il n'y a volontairement aucun dossier de sortie par défaut |
| `--source X: no such file or folder` | Faute de frappe dans le chemin de l'image ou du dossier (contrôlé avant toute écriture) |
| `GPT disk images are not supported in v0.1` | Extrayez d'abord la partition NTFS dans une image de volume |
| Beaucoup de `NOT_COLLECTED_NO_ADMIN` | Le terminal n'était pas élevé : relancez en administrateur |
| `NOT_COLLECTED_ERROR … NTFS-compressed (LZNT1) data (raw NTFS read not supported)` | Source image ou dossier seulement ; en direct avec élévation, l'API de fichiers est utilisée pour ce fichier |
| `live collection needs Windows` | `--source live` sous Linux/macOS : utilisez une source image ou dossier |
| `timestamp pending` | Pas de réseau ; lancez `rv-triage timestamp` plus tard |
