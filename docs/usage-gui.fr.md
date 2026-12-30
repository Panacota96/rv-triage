> La version de référence est la version anglaise ([usage-gui.md](usage-gui.md)) ; cette traduction la suit.

# Utiliser l'application de bureau (Windows 10/11)

`rv-triage-gui.exe` est l'écran de collecte : le même moteur que `rv-triage collect`, le même paquet, les mêmes
journaux et rapports. Lancez-le depuis la clé USB, à côté de `rv-triage.exe`. Ce que fait chaque contrôle et ce qu'il
écrit, tâche par tâche : [quick-guide.fr.md](quick-guide.fr.md).

![L'écran de collecte après une répétition sur un dossier source](images/gui-main.png)

*La capture est produite sans écran par `cargo run -p rv-triage-gui --example triage_screenshot -- docs/images/gui-main.png` :
un dossier source synthétique (`alex.demo`, `sam.demo` sont des profils inventés), sans élévation, SHA-256 + BLAKE3 ; un
journal d'événements est resté ouvert sans partage pendant l'exécution, d'où la ligne `NOT_COLLECTED_LOCKED`.*

## Comment utiliser l'aide de l'application

Sélectionnez **Mode d'emploi** à droite de la barre supérieure. Le panneau présente le but, les étapes, les champs, les
boutons et les chemins de sortie de l'écran de collecte. Les champs obligatoires portent un ` *`. Survolez un champ ou
un bouton pour voir à quoi il sert. Sélectionnez **Fermer** ou appuyez sur Échap pour revenir au formulaire.

**Ouvrir le guide** ouvre le [guide rapide](quick-guide.fr.md) installé dans la langue de l'interface si le fichier est
présent. L'ouverture de l'aide, l'ouverture du guide et la fermeture de l'aide sont mises en attente pour le journal
d'audit de l'exécution suivante (`ui_help_opened`, `ui_help_guide_opened`, `ui_help_closed`).

```mermaid
flowchart LR
    B["Mode d'emploi (barre supérieure)"] --> P["Aide de l'écran de collecte"]
    P --> S["But et étapes"]
    P --> F["Champs et boutons"]
    P --> O["Paquet, journaux et rapports"]
    P --> G["Ouvrir le guide"]
    D["Données d'aide traduites"] --> P
    D --> Q["Tableau des champs du guide rapide"]
    D --> T["Infobulles et marques des champs obligatoires"]
```

Pendant une exécution, la fenêtre ignore les fichiers et dossiers déposés et affiche un avis. Si le traitement s'arrête de façon inattendue, l'application marque l'exécution comme échouée. Son dossier est incomplet.

## Déroulement

```mermaid
flowchart TB
    S["Start rv-triage-gui.exe<br/>from the USB stick"] --> E{"Banner: administrator?"}
    E -->|no| R["Restart as administrator<br/>(UAC prompt, new window)"]
    R --> E
    E -->|yes, or rehearsal| A["1. Source<br/>live · volume image · folder"]
    A --> B["2. What to collect<br/>groups, users"]
    B --> C["3. Hash algorithms<br/>1 or 2"]
    C --> D["4. Package and reports<br/>output folder on the stick, language, examiner, case ID"]
    D --> T["5. Trust<br/>custody form, timestamp, signing certificate"]
    T --> G["Start collection"]
    G --> P["Steps: checking the system →<br/>volatile → copying → re-reading"]
    P --> O["Done: open package / statistics report / log folder<br/>next step: rv-hashinv"]
```

## La fenêtre

| Zone | Ce qu'elle fait |
| --- | --- |
| En-tête | Langue de l'interface (English, Español, Français ; modifiable à tout moment), version, la mention que chaque action est auditée |
| Bandeau d'élévation | Vert *Administrateur : les fichiers verrouillés sont lus directement sur le volume NTFS*, ou orange *Pas de droits d'administrateur : les ruches système, les journaux d'événements et les fichiers des autres utilisateurs seront listés comme non collectés* avec **Relancer en administrateur** (les réglages choisis dans cette fenêtre ne sont pas repris) |
| 1. Source | **Système en direct** (par défaut), **Fichier image de volume…** ou **Dossier…** avec un champ de chemin et *Choisir…* ; un dossier ou une image déposé sur la fenêtre devient la source |
| 2. Éléments à collecter | Données volatiles, journaux d'événements, ruches du registre, prefetch, historique des navigateurs, tâches planifiées (tous cochés par défaut). Les données volatiles sont grisées pour une image ou un dossier. **Utilisateurs** : noms de dossiers de profil, séparés par des virgules (vide = tous les utilisateurs) |
| 3. Algorithmes d'empreinte | Cochez 1 ou 2 (sha256 par défaut) ; un troisième est refusé avec une info-bulle |
| 4. Paquet et rapports | **Dossier de sortie** (obligatoire ; « un lecteur amovible ou de l'expert »), **Autoriser l'écriture sur le volume système** (avec l'avertissement orange), langue des rapports (ou les trois), expert (par défaut : utilisateur du système), référence du dossier |
| 5. Confiance | Fiche de possession (Colombie / France), horodatage activé ou non et URL de la TSA, certificat de signature (`.p12`/`.pfx`) et son mot de passe |
| Lancer la collecte / Annuler | Lancer est désactivé tant qu'aucun dossier de sortie n'est réglé, qu'aucun chemin d'image ou de dossier n'est donné pour ces sources et qu'aucun groupe n'est choisi ; la raison est affichée. Annuler pendant la copie supprime la copie incomplète et les fichiers déjà inclus dans le paquet sont relus. Annuler pendant la relecture l'interrompt. Fermer la fenêtre pendant une exécution l'annule aussi. La fenêtre reste ouverte jusqu'à ce que le paquet partiel, les rapports et le journal d'audit soient complets (une demande d'horodatage en cours peut prendre jusqu'à 15 secondes, et un fichier sur un stockage qui ne répond pas, davantage). Si l'exécution elle-même échoue, l'erreur s'affiche et il faut refermer la fenêtre. |
| Progression | Fichiers traités / total pendant la copie, puis octets pendant la relecture ; temps écoulé et estimation ; l'étape en cours |
| Panneau final | Décomptes (collectés, non collectés, fichiers, erreurs, constats high/medium/low/info), **Ouvrir le dossier du paquet**, **Ouvrir le rapport de statistiques**, **Ouvrir le dossier des journaux**, et l'indication d'enregistrer le paquet avec rv-hashinv |
| Résultats | Une ligne par artefact : groupe, chemin source, état (Collecté / Non collecté), le constat le plus grave avec son titre ; filtre **Non collectés uniquement**. « Les constats sont des signaux sur la façon dont chaque copie a été faite, pas des conclusions sur le système. » |

## Ce que la GUI enregistre

Chaque réglage modifié avant une exécution est gardé avec son heure (`at_utc`) et écrit au début du journal d'audit de
cette exécution, avant `environment_recorded` ; puis `ui_start_clicked` enregistre la configuration complète. Code :
[src/gui/src/state.rs](../src/gui/src/state.rs).

| Action | Détails |
| --- | --- |
| `ui_source_changed` | `kind` (live, image, folder), `path` |
| `ui_groups_changed`, `ui_users_changed` | les groupes ; la liste des utilisateurs |
| `ui_hash_selection_changed` | les algorithmes |
| `ui_output_folder_changed`, `ui_allow_system_volume_changed` | le chemin ; `allowed` |
| `ui_language_changed`, `ui_interface_language_changed` | langue des rapports ; langue de l'interface |
| `ui_examiner_changed`, `ui_case_id_changed` | les nouvelles valeurs |
| `ui_jurisdiction_changed`, `ui_timestamp_changed`, `ui_signing_certificate_changed` | les réglages de confiance (jamais le mot de passe) |
| `ui_result_filter_changed` | le filtre *Non collectés uniquement* (enregistré dans l'exécution suivante) |
| `ui_restart_as_admin_clicked`, `ui_restart_as_admin_failed` | demande d'élévation ; l'erreur quand l'invite UAC a été refusée (la fenêtre reste ouverte) |
| `ui_restarted_as_admin` | dans la nouvelle fenêtre élevée : `requested_at_utc` (passé comme `--elevation-requested-at`), `elevated` |
| `ui_launch_argument_ignored` | un argument de lancement non utilisé : `--case-dir` (une collecte écrit un paquet), une seconde source, `--case-dir` sans dossier |
| `ui_start_clicked` | algorithmes, langue, type et chemin de la source, groupes, utilisateurs, allow_same_volume, élévation, out_dir, juridiction, horodatage, signature des PDF |
| `run_cancelled`, `run_finished` | La fermeture de la fenêtre pendant une exécution inscrit `run_cancelled` si la copie ou la relecture a été interrompue, puis `run_finished` |

Les actions `ui_*` enregistrées appartiennent à la prochaine exécution lancée ; elles sont effacées à son démarrage.

## Arguments de lancement

| Argument | Effet |
| --- | --- |
| un chemin de dossier ou d'image (ou un dépôt sur l'icône du `.exe`) | devient la source (dossier → *Dossier*, fichier → *Fichier image de volume*) ; seul le premier est utilisé |
| `--case-dir <CASE>` | ignoré et enregistré (RV Hub le passe à chaque outil ; enregistrez le paquet avec rv-hashinv) |
| `--elevation-requested-at=<UTC>` | réglé par *Relancer en administrateur* pour la nouvelle fenêtre |

## Mêmes résultats que la ligne de commande

La GUI construit le même `RunConfig` que `rv-triage collect` (`frontend: gui` dans `run_started`), lance le moteur dans
un fil de travail et affiche ses événements. Le paquet, les empreintes, les constats et les rapports sont les mêmes ;
seuls les entrées `ui_*` et le nom de l'interface diffèrent.
