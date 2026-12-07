> La version de référence est la version anglaise ([quick-guide.md](quick-guide.md)) ; cette traduction la suit.

# Guide rapide

RV Triage se lance depuis une clé USB sur une machine Windows 10/11 en fonctionnement et collecte, dans un seul
paquet : d'abord les données volatiles (processus, connexions réseau, sessions, services), puis les ruches du
registre, les journaux d'événements, le prefetch, l'historique des navigateurs et les tâches planifiées. Chaque
fichier est lu une fois et haché pendant sa copie, la copie empaquetée est relue et comparée, et chaque étape va dans
un journal d'audit chaîné par empreinte. La même collecte fonctionne sur une image de volume ou un dossier organisé
comme un volume (répétitions, laboratoire). Ses constats sont des **signaux, pas des verdicts** : ils disent comment
chaque copie a été faite (lecture NTFS brute, API de fichiers, non collecté et pourquoi), jamais ce que signifie un
fichier ni qu'il est complet. Aucune image de la RAM n'est prise. Au laboratoire, le paquet est enregistré avec
RV HashInv. Cette page couvre les cinq tâches courantes. Le guide complet est [usage.fr.md](usage.fr.md), et chaque
option est dans [usage-cli.md](usage-cli.md).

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

## Deux façons de l'utiliser

| Mode | Programme | Quand l'utiliser |
| --- | --- | --- |
| Application de bureau (GUI) | `rv-triage-gui.exe` (depuis la clé USB) | L'écran de collecte : choisissez la source, les groupes et le dossier de sortie sur la clé, puis appuyez sur **Lancer la collecte**. |
| Ligne de commande (CLI) | `rv-triage.exe` | Un terminal administrateur sur la machine, des scripts, et les commandes de vérification (`verify-log`, `verify-case`, `timestamp`). |

Les deux utilisent le même moteur. Avec la même source et les mêmes réglages, ils écrivent le même paquet et les mêmes
constats ; seuls les entrées `ui_*` et le nom de l'interface dans le journal d'audit diffèrent.

## Application de bureau : ce que fait chaque bouton

Rien n'est écrit avant que vous appuyiez sur **Lancer la collecte**. Chaque modification faite avant est gardée en
mémoire, puis écrite dans le journal d'audit de l'exécution sous forme d'entrée `ui_*` au démarrage.

| Bouton ou case | Ce qu'il fait | Ce qu'il écrit |
| --- | --- | --- |
| **Relancer en administrateur** (bandeau orange) | Ouvre l'invite d'administrateur de Windows, puis cette fenêtre se ferme ; les réglages choisis ici ne sont pas repris. | `ui_restart_as_admin_clicked` (ou `ui_restart_as_admin_failed`) ; la nouvelle fenêtre enregistre `ui_restarted_as_admin` |
| **Système en direct**, **Fichier image de volume…**, **Dossier…** (section *1. Source*) | La source : la machine en fonctionnement (par défaut), une image de volume NTFS brute, ou un dossier organisé comme un volume. **Choisir…** sélectionne l'image ou le dossier ; en déposer un sur la fenêtre fait de même. | `ui_source_changed` |
| Cases des groupes (section *2. Éléments à collecter*) : **Données volatiles**, **Journaux d'événements**, **Ruches du registre**, **Prefetch**, **Historique des navigateurs**, **Tâches planifiées** | Toutes cochées par défaut ; les données volatiles seulement depuis le système en direct. Le champ **Utilisateurs** limite les profils (vide = tous les utilisateurs). | `ui_groups_changed`, `ui_users_changed` |
| Cases des algorithmes (section *3. Algorithmes d'empreinte (1 ou 2)*) | Un ou deux parmi md5, sha1, sha256, sha512, sha3-256, blake3 (sha256 par défaut). | `ui_hash_selection_changed` |
| **Parcourir…** à côté de **Dossier de sortie** (section *4. Paquet et rapports*) | Le dossier de la clé USB ou du lecteur de l'expert qui reçoit le paquet. Obligatoire. | `ui_output_folder_changed` |
| **Autoriser l'écriture sur le volume système** | Seulement quand aucun autre lecteur n'existe : le paquet peut alors être écrit sur le propre disque de la machine collectée, avec le constat haut `OUTPUT_ON_SYSTEM_VOLUME`. | `ui_allow_system_volume_changed` |
| **Langue des rapports**, **Expert**, **Référence du dossier** | English, Español, Français ou les trois ; le nom de l'expert (par défaut : l'utilisateur Windows) ; une référence facultative. | `ui_language_changed`, `ui_examiner_changed`, `ui_case_id_changed` |
| **Fiche de possession** (section *5. Confiance*) | Colombie ou France (plus anglais). | `ui_jurisdiction_changed` |
| **Horodatage qualifié** (case et adresse) | Activé par défaut. Demande à l'autorité RFC 3161 de cette adresse d'horodater le journal d'audit. Malgré son libellé, ce jeton n'est qualifié eIDAS qu'avec un prestataire qualifié (voir la tâche 5). | `ui_timestamp_changed` |
| **Parcourir…** à côté de **Certificat de signature (.p12/.pfx)** | Choisit votre certificat. Chaque PDF est alors signé avec lui. Saisissez le **Mot de passe du certificat** dans le champ en dessous. Le mot de passe reste en mémoire seulement et n'est jamais journalisé. | `ui_signing_certificate_changed` (le chemin seulement) |
| **Lancer la collecte** | Lance l'exécution avec les réglages affichés (désactivé tant qu'il manque un dossier de sortie, un chemin de source quand il le faut ou un groupe). | `ui_start_clicked`, puis toute l'exécution (voir [Où vont les sorties](#où-vont-les-sorties)) |
| **Annuler** | Termine le fichier en cours, puis écrit le paquet et les rapports partiels. | `run_cancelled` |
| **Ouvrir le dossier du paquet**, **Ouvrir le rapport de statistiques**, **Ouvrir le dossier des journaux** | Ouvrent les résultats de l'exécution terminée. | Rien |
| **Non collectés uniquement** | N'affiche dans la liste des résultats que les fichiers qui n'ont pas pu être collectés. | `ui_result_filter_changed` (dans l'exécution suivante) |

Le sélecteur **Langue de l'interface** (en haut à droite) est enregistré comme `ui_interface_language_changed`. RV Hub
passe `--case-dir` à chaque outil ; RV Triage l'ignore (`ui_launch_argument_ignored`) : une collecte écrit un paquet,
pas un dossier d'affaire.

## Tâche 1 : Collecter sur la machine en fonctionnement

1. D'abord sur votre poste : `rv-triage self-test` doit afficher `PASS` pour chaque algorithme (code de sortie 0), et
   le SHA-256 des deux exécutables de la clé va dans vos notes. Si la RAM compte, capturez-la avant avec un outil
   dédié.
2. Sur la machine, notez l'heure, ouvrez **PowerShell en administrateur** (Démarrer → `powershell` → *Exécuter en
   tant qu'administrateur*) et lancez l'outil depuis la clé, en écrivant sur la clé :

   ```powershell
   E:\rv-triage\rv-triage.exe collect --out E:\triage --case CASE-2026-014 --actor "Ana Ruiz"
   ```

3. Lisez le résumé. Il a les mêmes lignes que dans la tâche 2 ; sa ligne `source:` indique
   `live (elevated: raw NTFS read)` ou `live (not elevated: locked files and other profiles not collected)`. Notez
   l'identifiant de l'exécution et l'`audit head`. Pour limiter la collecte, utilisez `--groups`
   (`volatile, evtx, hives, prefetch, browsers, tasks` ou `all`) et `--users` ; `--allow-same-volume` seulement quand
   aucun autre lecteur n'existe.

**Ce qu'elle écrit :** seulement sous `--out` sur la clé : `logs\<RUN-ID>\` (journal d'audit, `hashes.csv`,
`environment.json`) et `reports\<RUN-ID>\` (le dossier `package\` avec `artifacts\`, `volatile\`, `manifest.csv` et
`manifest.json`, le rapport statistique et, par fichier, une revue technique, un résumé et un formulaire de chaîne de
garde). La source n'est jamais ouverte en écriture ; Windows lui-même enregistre que le programme a été lancé et
qu'un périphérique USB a été branché ([theory.md A5](theory.md#a5-the-tools-own-traces)).

**Comment lire le résultat :** le code de sortie 0 signifie aucun constat de gravité haute ; les fichiers refusés par
Windows sont listés comme non collectés avec la raison (`NOT_COLLECTED_NO_ADMIN`, `NOT_COLLECTED_LOCKED`), et
l'exécution continue. Le code de sortie 3 signifie un constat haut : `PARTIAL_READ`, `COPY_REREAD_MISMATCH` ou
`OUTPUT_ON_SYSTEM_VOLUME`. Le code de sortie 1 signifie que `--out` est sur le volume système (refusé sans
`--allow-same-volume`), qu'il est impossible à écrire, ou que la source ne peut pas être lue. Le code de sortie 2
signifie une erreur d'utilisation (`--out` manquant, groupe ou algorithme inconnu).
[usage.fr.md](usage.fr.md#4-interpréter-chaque-constat) dit ce que chaque constat montre et ne montre pas.

Options de collect :

| Option | Ce qu'elle règle |
| --- | --- |
| `--out` (`-o`) | Dossier sur le lecteur USB ou réseau. Obligatoire ; refusé sur le volume système de la machine collectée. |
| `--source` (`-s`) | `live` (par défaut), une image de volume (`.dd`, `.img`, `.raw`, image disque MBR) ou un dossier (tâche 2). |
| `--groups` (`-g`) | `volatile, evtx, hives, prefetch, browsers, tasks` ou `all` (par défaut). |
| `--users` (`-u`) | Seulement ces dossiers de profil sous `Users\`. |
| `--allow-same-volume` | Accepter le volume système comme sortie (constat haut). |
| `--hash` (`-H`) | Un ou deux parmi md5, sha1, sha256, sha512, sha3-256, blake3 (sha256 par défaut). |
| `--lang` (`-l`) | Langue(s) des rapports : en, es, fr (séparées par des virgules) ou all. |
| `--actor` (`-a`) | Nom de l'expert dans le journal d'audit et les rapports. |
| `--case` (`-c`) | Référence de l'affaire imprimée dans les rapports. |
| `--progress` (`-p`) | bar, jsonl (un événement JSON par ligne) ou none. |
| `--jurisdiction` (`-j`) | Formulaire de chaîne de garde : co (Colombie) ou fr (France). |
| `--tsa-url` | Autorité RFC 3161 (par défaut `http://timestamp.digicert.com`). |
| `--no-timestamp` | Aucune requête réseau (la machine doit rester hors ligne) ; horodatez le journal plus tard (tâche 5). |
| `--sign-cert` | Votre certificat `.p12`/`.pfx` : chaque PDF est signé avec lui. |
| `--sign-pass-env` | La variable d'environnement qui contient son mot de passe (par défaut `RV_SIGN_PASSWORD`). |

## Tâche 2 : Collecter depuis une image ou un dossier (répétition, laboratoire)

1. Donnez l'image ou le dossier comme `--source` ; aucun droit d'administrateur n'est nécessaire et il n'y a pas de
   données volatiles (`NOT_AVAILABLE_FROM_SOURCE`).
2. Collectez, par exemple depuis une copie de la source d'exemple (`examples\sample\source`, un dossier synthétique
   organisé comme un volume Windows) dans `source` :

   ```powershell
   rv-triage collect --source source --out triage --hash sha256,md5 --lang es --case CASE-2026-014 --actor "Ana Ruiz" --no-timestamp
   ```

3. Lisez le résumé :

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

4. Une collecte plus étroite depuis la même source, un utilisateur, formulaire français :
   `rv-triage collect -s source -o triage --groups evtx,hives --users ana.ruiz --jurisdiction fr --no-timestamp`
   affiche `collected: 12  not collected: 0` et `info 12`.

**Ce qu'elle écrit :** comme dans la tâche 1, sous `--out`.

**Comment lire le résultat :** sur l'exemple, 22 fichiers d'artefacts sont collectés par l'API de fichiers
(`COLLECTED_API`) plus `volatile/system.json` (`CAPTURED_SNAPSHOT`), et les données volatiles ne sont pas collectées
(`NOT_AVAILABLE_FROM_SOURCE`) : `not collected: 1`. `bytes` diffère d'une machine à l'autre car `volatile/system.json`
décrit le poste et l'heure. Les empreintes du paquet sont égales à `examples\sample\expected_hashes.csv`.

## Tâche 3 : Vérifier le journal d'audit d'une collecte

1. Indiquez à `verify-log` le dossier des journaux de l'exécution (ou le `audit.jsonl` qu'il contient) ; gardez
   `logs\` et `reports\` côte à côte, car il recalcule l'empreinte du paquet :

   ```powershell
   rv-triage verify-log triage\logs\20261201T165636Z-004b7a
   ```

2. Lisez la sortie (l'exécution de la tâche 2) :

   ```text
   OK  152 entries, chain intact: triage\logs\20261201T165636Z-004b7a\audit.jsonl
       truncation not detectable without a timestamp or case record
       outputs: 294 verified of 294 recorded (md5, sha256)
   ```

3. Si l'exécution a un horodatage, ajoutez `--tsa-ca <TSA roots.pem>` pour contrôler aussi la chaîne de certificats de
   la TSA par rapport aux certificats racine de la TSA elle-même.

**Ce qu'elle écrit :** rien. Elle lit seulement.

**Comment lire le résultat :** `OK` (code de sortie 0) signifie qu'aucune entrée n'a été modifiée, supprimée ou
réordonnée, que chaque jeton d'horodatage correspond, et que chaque fichier empaqueté, les deux manifestes, chaque
rapport, `hashes.csv` et `environment.json` ont toujours les empreintes notées dans le journal. Sans horodatage, la fin
du journal ne peut pas être prouvée complète : comparez sa dernière entrée avec l'`audit head` de vos notes, ou
horodatez-le (tâche 5). `BROKEN` (code de sortie 3) liste un problème par ligne. Le code de sortie 1 signifie que le
journal ou le fichier `--tsa-ca` ne peut pas être lu. La révocation du certificat de la TSA n'est jamais contrôlée.

## Tâche 4 : Remettre le paquet et vérifier l'affaire

1. Au laboratoire, enregistrez le paquet avec rv-hashinv (l'outil d'enregistrement), qui donne à chaque fichier un
   identifiant de scellé :

   ```powershell
   rv-hashinv scan -i triage\reports\20261201T165636Z-004b7a\package -r --case-dir case --case CASE-2026-014
   ```

2. Vérifiez le dossier de l'affaire avec `verify-case` ; `--rehash` relit chaque élément enregistré :

   ```powershell
   rv-triage verify-case case --rehash
   ```

3. Lisez la sortie (rv-hashinv 0.3.1 a enregistré les 25 fichiers du paquet) :

   ```text
   OK  case CASE-2026-014: 4 case-log entries, 25 registered items, 1 runs verified: case
       outputs: 280 verified of 280 recorded by the runs' audit logs
       re-hashed 25 of 25 registered items: 25 match the registry
   ```

**Ce qu'elle écrit :** rv-hashinv écrit le dossier de l'affaire ; `verify-case` n'écrit rien.

**Comment lire le résultat :** `OK` (code de sortie 0) signifie que le journal de l'affaire, le registre, le journal
d'audit de chaque exécution et chaque sortie enregistrée sont intacts, et que chaque élément accessible correspond
toujours au registre. Gardez les dossiers `logs\` et `reports\` de la collecte avec le dossier : ils enregistrent
comment le paquet a été fait. `BROKEN` (code de sortie 3) liste chaque contrôle échoué ; le code de sortie 1 signifie
que le dossier n'est pas un dossier d'affaire (pas de `case.json`).

## Tâche 5 : Ajouter l'horodatage après un travail hors ligne

1. Quand la machine doit rester hors ligne, collectez avec `--no-timestamp` (ou `RV_NO_TIMESTAMP=1`). Sans cette
   option, une exécution hors ligne se termine quand même et son résumé affiche `timestamp: pending`.
2. De retour au laboratoire, horodatez le dossier des journaux de l'exécution :

   ```powershell
   rv-triage timestamp triage\logs\20261201T165637Z-363cd9
   ```

3. Lisez le résultat : `OK  timestamp 2026-12-01T16:56:58Z by http://timestamp.digicert.com covers entry #84`.
   Utilisez `--tsa-url` pour choisir une autre autorité, et `--actor` pour nommer l'expert dans la nouvelle entrée
   d'audit.
4. Lancez la tâche 3 sur le même dossier. Elle affiche maintenant la ligne d'horodatage et `TSA signature valid` :

   ```text
   OK  85 entries, chain intact: triage\logs\20261201T165637Z-363cd9\audit.jsonl
       timestamp 2026-12-01T16:56:58Z by http://timestamp.digicert.com covers entry #84: TSA signature valid (signer: CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1,O=DigiCert\, Inc.,C=US); chain not checked (pass --tsa-ca <CA bundle> to validate it)
       truncation: entries up to #84 are anchored by the RFC 3161 timestamp (timestamp-00084.json); 1 entry after it (timestamp_obtained) cannot be proven complete
       outputs: 151 verified of 152 recorded (sha256), 1 skipped
       not re-hashed: logs/timestamp-00084.tsr (RFC 3161 token: checked by the timestamp verification)
   ```

**Ce qu'elle écrit :** `timestamp-<SEQ>.tsr` (le jeton RFC 3161) et `timestamp-<SEQ>.json` dans le dossier des
journaux, et l'entrée `timestamp_obtained` dans `audit.jsonl`.

**Comment lire le résultat :** le code de sortie 0 signifie que l'horodatage a été obtenu et journalisé. Le code de
sortie 1 signifie que l'autorité n'a pas pu être jointe ; rien n'a changé, réessayez plus tard. Le code de sortie 3
signifie que le journal manque ou est cassé ; aucun horodatage n'est ajouté à un journal cassé. Un horodatage obtenu
au laboratoire prouve que le journal existait alors, pas au moment de la collecte : dites-le dans le rapport. Il n'est
qualifié au sens d'eIDAS que si l'adresse de la TSA est celle d'un prestataire de services de confiance qualifié
(QTSP) inscrit sur une liste de confiance de l'UE ; l'adresse par défaut (DigiCert) n'en est pas un
(*to be verified* : à vérifier avec un avocat pour chaque dépôt).

## Autres commandes

| Commande | Ce qu'elle fait |
| --- | --- |
| `rv-triage self-test` | Contrôle chaque algorithme d'empreinte avec des valeurs de test publiées. |
| `rv-triage update-check` | Vous dit si une version plus récente est publiée. Elle prévient seulement : rien n'est téléchargé. `RV_NO_UPDATE_CHECK=1` la désactive. |
| `rv-triage describe --json` | Affiche la description de l'outil pour RV Hub. Elle ne lit ni n'écrit rien. |

## Codes de sortie

| Code | Signification | Renvoyé par |
| --- | --- | --- |
| 0 | `collect` : aucun constat de gravité haute (les fichiers non collectés sont des constats bas ou moyens) ; commandes de vérification : tout ce qui est contrôlé est intact. | toutes les commandes |
| 1 | Erreur d'exécution : `--source` introuvable ou illisible, sortie impossible à écrire, sortie sur le volume système sans `--allow-same-volume`, certificat de signature illisible ou mot de passe faux, TSA injoignable (`timestamp` seulement ; `collect` affiche `timestamp: pending` et continue), pas un dossier d'affaire (`verify-case`), un autotest échoué, ou une vérification de version impossible. | `collect`, `verify-log`, `verify-case`, `timestamp`, `self-test`, `update-check` |
| 2 | Erreur d'utilisation : `--out` manquant, option ou groupe inconnu, plus de deux algorithmes, langue non prise en charge. | toutes les commandes (option inconnue) ; `collect` |
| 3 | `collect` : au moins un constat de gravité haute (`PARTIAL_READ`, `COPY_REREAD_MISMATCH`, `OUTPUT_ON_SYSTEM_VOLUME`) ; un journal cassé, un contrôle d'affaire échoué, ou (pour `update-check`) une version plus récente. | `collect`, `verify-log`, `verify-case`, `timestamp`, `update-check` |
| 130 | Annulé avec Ctrl+C : le paquet partiel, les rapports et l'annulation sont dans le journal d'audit. | `collect` |

## Où vont les sorties

```mermaid
flowchart TB
    OUT["--out E:\triage (USB or network drive)"] --> L["logs/RUN-ID/<br/>audit.jsonl · audit.log · hashes.csv<br/>environment.json · timestamp-SEQ.tsr/.json"]
    OUT --> R["reports/RUN-ID/<br/>statistics.json/.LANG.html/.LANG.pdf"]
    R --> P["package/<br/>artifacts · volatile · manifest.csv/.json"]
    R --> I["items/NNNNN-name/<br/>technical · summary · custody"]
    P -. "in the lab" .-> H["rv-hashinv scan --case-dir CASE"]
```

Toutes les sorties vont sous `--out` (obligatoire, sans valeur par défaut) : `logs\<RUN-ID>\` et `reports\<RUN-ID>\`.
Copiez tout le dossier de sortie au laboratoire ; `verify-log` a besoin de `logs\` et `reports\` côte à côte.
