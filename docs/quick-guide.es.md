> La versión de referencia es la inglesa ([quick-guide.md](quick-guide.md)); esta traducción la sigue.

# Guía rápida

RV Triage se ejecuta desde una memoria USB en una máquina Windows 10/11 en vivo y recolecta, en un único paquete:
primero los datos volátiles (procesos, conexiones de red, sesiones de inicio, servicios) y luego las colmenas del
registro, los registros de eventos, el prefetch, el historial de navegadores y las tareas programadas. Cada archivo
se lee una vez y recibe su hash mientras se copia, la copia empaquetada se vuelve a leer y se compara, y cada paso va
a un log de auditoría encadenado por hash. La misma recolección funciona sobre una imagen de volumen o una carpeta
organizada como un volumen (ensayos, laboratorio). Sus hallazgos son **señales, no veredictos**: dicen cómo se hizo
cada copia (lectura NTFS en bruto, API de archivos, no recolectado y por qué), nunca qué significa un archivo ni que
esté completo. No se toma ninguna imagen de la RAM. En el laboratorio, el paquete se registra con RV HashInv. Esta
página cubre las cinco tareas habituales. La guía completa es [usage.es.md](usage.es.md), y cada opción está en
[usage-cli.md](usage-cli.md).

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

## Dos formas de usarlo

| Modo | Programa | Cuándo usarlo |
| --- | --- | --- |
| Aplicación de escritorio (GUI) | `rv-triage-gui.exe` (desde la memoria USB) | La pantalla de recolección: elija el origen, los grupos y la carpeta de salida en la memoria, y pulse **Iniciar recolección**. |
| Línea de comandos (CLI) | `rv-triage.exe` | Un terminal de administrador en la máquina, scripts y los comandos de verificación (`verify-log`, `verify-case`, `timestamp`). |

Ambos usan el mismo motor. Con el mismo origen y los mismos ajustes escriben el mismo paquete y los mismos hallazgos;
solo difieren las entradas `ui_*` y el nombre de la interfaz en el log de auditoría.

## Aplicación de escritorio: qué hace cada botón

No se escribe nada hasta que pulsa **Iniciar recolección**. Cada cambio que hace antes se guarda en memoria y se
escribe en el log de auditoría de la ejecución como una entrada `ui_*` cuando la ejecución empieza.

| Botón o casilla | Qué hace | Qué escribe |
| --- | --- | --- |
| **Reiniciar como administrador** (banda ámbar) | Abre la solicitud de administrador de Windows y luego esta ventana se cierra; los ajustes elegidos aquí no se conservan. | `ui_restart_as_admin_clicked` (o `ui_restart_as_admin_failed`); la nueva ventana registra `ui_restarted_as_admin` |
| **Sistema en vivo**, **Archivo de imagen de volumen…**, **Carpeta…** (sección *1. Origen*) | El origen: la máquina en funcionamiento (por defecto), una imagen de volumen NTFS en bruto o una carpeta organizada como un volumen. **Elegir…** selecciona la imagen o la carpeta; soltar una sobre la ventana hace lo mismo. | `ui_source_changed` |
| Casillas de grupos (sección *2. Qué recolectar*): **Datos volátiles**, **Registros de eventos**, **Colmenas del registro**, **Prefetch**, **Historial de navegadores**, **Tareas programadas** | Todas marcadas por defecto; los datos volátiles solo desde el sistema en vivo. El campo **Usuarios** limita los perfiles (vacío = todos los usuarios). | `ui_groups_changed`, `ui_users_changed` |
| Casillas de algoritmos de hash (sección *3. Algoritmos de hash (elija 1 o 2)*) | Uno o dos de md5, sha1, sha256, sha512, sha3-256, blake3 (por defecto sha256). | `ui_hash_selection_changed` |
| **Examinar…** junto a **Carpeta de salida** (sección *4. Paquete e informes*) | La carpeta de la memoria USB o de la unidad del perito que recibe el paquete. Obligatoria. | `ui_output_folder_changed` |
| **Permitir escribir en el volumen del sistema** | Solo cuando no hay otra unidad: el paquete puede escribirse entonces en el propio disco de la máquina recolectada, con el hallazgo alto `OUTPUT_ON_SYSTEM_VOLUME`. | `ui_allow_system_volume_changed` |
| **Idioma de los informes**, **Perito**, **ID del caso** | English, Español, Français o los tres; el nombre del perito (por defecto: el usuario de Windows); un id de caso opcional. | `ui_language_changed`, `ui_examiner_changed`, `ui_case_id_changed` |
| **Formato de custodia** (sección *5. Confianza*) | Colombia o Francia (más inglés). | `ui_jurisdiction_changed` |
| **Sello de tiempo confiable** (casilla y dirección) | Activado por defecto. Pide a la autoridad RFC 3161 de esa dirección que selle el log de auditoría. | `ui_timestamp_changed` |
| **Examinar…** junto a **Certificado de firma (.p12/.pfx)** | Elige su certificado. Cada PDF se firma con él. Escriba la **Contraseña del certificado** en el campo de abajo. La contraseña solo se guarda en memoria y nunca se registra. | `ui_signing_certificate_changed` (solo la ruta) |
| **Iniciar recolección** | Inicia la ejecución con los ajustes mostrados (desactivado hasta que hay una carpeta de salida, una ruta de origen cuando hace falta y un grupo). | `ui_start_clicked`, y luego toda la ejecución (vea [Dónde van las salidas](#dónde-van-las-salidas)) |
| **Cancelar** | Termina el archivo en curso y luego escribe el paquete y los informes parciales. | `run_cancelled` |
| **Abrir carpeta del paquete**, **Abrir informe de estadísticas**, **Abrir carpeta de logs** | Abren los resultados de la ejecución terminada. | Nada |
| **Solo no recolectados** | Muestra en la lista de resultados solo los archivos que no se pudieron recolectar. | `ui_result_filter_changed` (en la siguiente ejecución) |

El selector **Idioma de la interfaz** (arriba a la derecha) se registra como `ui_interface_language_changed`. RV Hub
pasa `--case-dir` a todas las herramientas; RV Triage lo ignora (`ui_launch_argument_ignored`): una recolección
escribe un paquete, no una carpeta de caso.

## Tarea 1: Recolectar en la máquina en vivo

1. Primero en su equipo: `rv-triage self-test` debe imprimir `PASS` para cada algoritmo (código de salida 0), y el
   SHA-256 de ambos ejecutables de la memoria va a sus notas. Si la memoria RAM importa, captúrela antes con una
   herramienta dedicada.
2. En la máquina, anote la hora, abra **PowerShell como administrador** (Inicio → `powershell` → *Ejecutar como
   administrador*) y ejecute la herramienta desde la memoria, escribiendo en la memoria:

   ```powershell
   E:\rv-triage\rv-triage.exe collect --out E:\triage --case CASE-2026-014 --actor "Ana Ruiz"
   ```

3. Lea el resumen. Tiene las mismas líneas que en la Tarea 2; su línea `source:` dice
   `live (elevated: raw NTFS read)` o `live (not elevated: locked files and other profiles not collected)`. Anote en
   sus notas el id de la ejecución y la `audit head`. Para limitar la recolección, use `--groups`
   (`volatile, evtx, hives, prefetch, browsers, tasks` o `all`) y `--users`; `--allow-same-volume` solo cuando no hay
   otra unidad.

**Qué escribe:** solo en `--out` en la memoria: `logs\<RUN-ID>\` (log de auditoría, `hashes.csv`, `environment.json`)
y `reports\<RUN-ID>\` (la carpeta `package\` con `artifacts\`, `volatile\`, `manifest.csv` y `manifest.json`, el
informe estadístico y, por archivo, una revisión técnica, un resumen y un formulario de custodia). El origen nunca se
abre en escritura; el propio Windows registra que el programa se ejecutó y que se conectó un dispositivo USB
([theory.md A5](theory.md#a5-the-tools-own-traces)).

**Cómo leer el resultado:** el código de salida 0 significa ningún hallazgo de severidad alta; los archivos que
Windows rechazó se listan como no recolectados con el motivo (`NOT_COLLECTED_NO_ADMIN`, `NOT_COLLECTED_LOCKED`), y la
ejecución continúa. El código de salida 3 significa un hallazgo alto: `PARTIAL_READ`, `COPY_REREAD_MISMATCH` u
`OUTPUT_ON_SYSTEM_VOLUME`. El código de salida 1 significa que `--out` está en el volumen del sistema (rechazado sin
`--allow-same-volume`), no es escribible, o que el origen no se puede leer. El código de salida 2 significa un error de
uso (falta `--out`, grupo o algoritmo desconocido). [usage.es.md](usage.es.md#4-interpretar-cada-hallazgo) dice qué
muestra y qué no muestra cada hallazgo.

Opciones de collect:

| Opción | Qué fija |
| --- | --- |
| `--out` (`-o`) | Carpeta en la unidad USB o de red. Obligatoria; se rechaza en el volumen del sistema de la máquina recolectada. |
| `--source` (`-s`) | `live` (por defecto), una imagen de volumen (`.dd`, `.img`, `.raw`, imagen de disco MBR) o una carpeta (Tarea 2). |
| `--groups` (`-g`) | `volatile, evtx, hives, prefetch, browsers, tasks` o `all` (por defecto). |
| `--users` (`-u`) | Solo estas carpetas de perfil bajo `Users\`. |
| `--allow-same-volume` | Aceptar el volumen del sistema como salida (hallazgo alto). |
| `--hash` (`-H`) | Uno o dos de md5, sha1, sha256, sha512, sha3-256, blake3 (por defecto sha256). |
| `--lang` (`-l`) | Idioma(s) de los informes: en, es, fr (separados por comas) o all. |
| `--actor` (`-a`) | Nombre del perito en el log de auditoría y en los informes. |
| `--case` (`-c`) | Id del caso impreso en los informes. |
| `--progress` (`-p`) | bar, jsonl (un evento JSON por línea) o none. |
| `--jurisdiction` (`-j`) | Formato de custodia: co (Colombia) o fr (Francia). |
| `--tsa-url` | Autoridad RFC 3161 (por defecto `http://timestamp.digicert.com`). |
| `--no-timestamp` | Ninguna solicitud de red (la máquina debe quedarse sin conexión); selle el log después (Tarea 5). |
| `--sign-cert` | Su certificado `.p12`/`.pfx`: cada PDF se firma con él. |
| `--sign-pass-env` | La variable de entorno que contiene su contraseña (por defecto `RV_SIGN_PASSWORD`). |

## Tarea 2: Recolectar desde una imagen o una carpeta (ensayo, laboratorio)

1. Dé la imagen o la carpeta como `--source`; no hacen falta permisos de administrador y no hay datos volátiles
   (`NOT_AVAILABLE_FROM_SOURCE`).
2. Recolecte, por ejemplo desde una copia del origen de muestra (`examples\sample\source`, una carpeta sintética
   organizada como un volumen Windows) en `source`:

   ```powershell
   rv-triage collect --source source --out triage --hash sha256,md5 --lang es --case CASE-2026-014 --actor "Ana Ruiz" --no-timestamp
   ```

3. Lea el resumen:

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

4. Una recolección más acotada desde el mismo origen, un usuario, formato de custodia francés:
   `rv-triage collect -s source -o triage --groups evtx,hives --users ana.ruiz --jurisdiction fr --no-timestamp`
   imprime `collected: 12  not collected: 0` e `info 12`.

**Qué escribe:** como en la Tarea 1, en `--out`.

**Cómo leer el resultado:** en la muestra, 22 archivos de artefactos se recolectan mediante la API de archivos
(`COLLECTED_API`) más `volatile/system.json` (`CAPTURED_SNAPSHOT`), y los datos volátiles no se recolectan
(`NOT_AVAILABLE_FROM_SOURCE`): `not collected: 1`. `bytes` difiere entre máquinas porque `volatile/system.json`
describe el equipo y la hora. Los hashes del paquete son iguales a `examples\sample\expected_hashes.csv`.

## Tarea 3: Verificar el log de auditoría de una recolección

1. Indique a `verify-log` la carpeta de logs de la ejecución (o el `audit.jsonl` que contiene); mantenga `logs\` y
   `reports\` uno junto al otro, porque vuelve a calcular el hash del paquete:

   ```powershell
   rv-triage verify-log triage\logs\20261201T165636Z-004b7a
   ```

2. Lea la salida (la ejecución de la Tarea 2):

   ```text
   OK  152 entries, chain intact: triage\logs\20261201T165636Z-004b7a\audit.jsonl
       truncation not detectable without a timestamp or case record
       outputs: 294 verified of 294 recorded (md5, sha256)
   ```

3. Si la ejecución tiene sello de tiempo, añada `--tsa-ca <TSA roots.pem>` para comprobar también la cadena de
   certificados de la TSA contra los certificados raíz de la propia TSA.

**Qué escribe:** nada. Solo lee.

**Cómo leer el resultado:** `OK` (código de salida 0) significa que ninguna entrada fue editada, borrada o
reordenada, que cada sello de tiempo coincide, y que cada archivo empaquetado, ambos manifiestos, cada informe,
`hashes.csv` y `environment.json` conservan los hashes que registró el log. Sin sello de tiempo no se puede probar que
el final del log esté completo: compare su última entrada con la `audit head` de sus notas, o séllelo (Tarea 5).
`BROKEN` (código de salida 3) lista un problema por línea. El código de salida 1 significa que el log o el archivo
`--tsa-ca` no se puede leer. La revocación del certificado de la TSA nunca se comprueba.

## Tarea 4: Entregar el paquete y verificar el caso

1. En el laboratorio, registre el paquete con rv-hashinv (la herramienta de ingreso), que da a cada archivo un id de
   evidencia:

   ```powershell
   rv-hashinv scan -i triage\reports\20261201T165636Z-004b7a\package -r --case-dir case --case CASE-2026-014
   ```

2. Verifique la carpeta del caso con `verify-case`; `--rehash` vuelve a leer cada elemento registrado:

   ```powershell
   rv-triage verify-case case --rehash
   ```

3. Lea la salida (rv-hashinv 0.3.1 registró los 25 archivos del paquete):

   ```text
   OK  case CASE-2026-014: 4 case-log entries, 25 registered items, 1 runs verified: case
       outputs: 280 verified of 280 recorded by the runs' audit logs
       re-hashed 25 of 25 registered items: 25 match the registry
   ```

**Qué escribe:** rv-hashinv escribe la carpeta del caso; `verify-case` no escribe nada.

**Cómo leer el resultado:** `OK` (código de salida 0) significa que el registro del caso, el registro de evidencia, el
log de auditoría de cada ejecución y cada salida registrada están íntegros, y que cada elemento accesible sigue
coincidiendo con el registro. Conserve las carpetas `logs\` y `reports\` de la recolección con el expediente: registran
cómo se hizo el paquete. `BROKEN` (código de salida 3) lista cada comprobación fallida; el código de salida 1 significa
que la carpeta no es una carpeta de caso (no hay `case.json`).

## Tarea 5: Añadir el sello de tiempo tras trabajar sin conexión

1. Cuando la máquina debe quedarse sin conexión, recolecte con `--no-timestamp` (o `RV_NO_TIMESTAMP=1`). Sin esa
   opción, una ejecución sin conexión termina igualmente y su resumen muestra `timestamp: pending`.
2. De vuelta en el laboratorio, selle la carpeta de logs de la ejecución:

   ```powershell
   rv-triage timestamp triage\logs\20261201T165637Z-363cd9
   ```

3. Lea el resultado: `OK  timestamp 2026-12-01T16:56:58Z by http://timestamp.digicert.com covers entry #84`. Use
   `--tsa-url` para elegir otra autoridad, y `--actor` para nombrar al perito en la nueva entrada de auditoría.
4. Ejecute la Tarea 3 sobre la misma carpeta. Ahora muestra la línea del sello de tiempo y `TSA signature valid`:

   ```text
   OK  85 entries, chain intact: triage\logs\20261201T165637Z-363cd9\audit.jsonl
       timestamp 2026-12-01T16:56:58Z by http://timestamp.digicert.com covers entry #84: TSA signature valid (signer: CN=DigiCert SHA256 RSA4096 Timestamp Responder 2026 1,O=DigiCert\, Inc.,C=US); chain not checked (pass --tsa-ca <CA bundle> to validate it)
       truncation: entries up to #84 are anchored by the RFC 3161 timestamp (timestamp-00084.json); 1 entry after it (timestamp_obtained) cannot be proven complete
       outputs: 151 verified of 152 recorded (sha256), 1 skipped
       not re-hashed: logs/timestamp-00084.tsr (RFC 3161 token: checked by the timestamp verification)
   ```

**Qué escribe:** `timestamp-<SEQ>.tsr` (el token RFC 3161) y `timestamp-<SEQ>.json` en la carpeta de logs, y la entrada
`timestamp_obtained` en `audit.jsonl`.

**Cómo leer el resultado:** el código de salida 0 significa que el sello de tiempo se obtuvo y se registró. El código
de salida 1 significa que no se pudo alcanzar la autoridad; no cambió nada, así que inténtelo más tarde. El código de
salida 3 significa que el log falta o está roto; no se añade ningún sello de tiempo a un log roto. Un sello de tiempo
obtenido en el laboratorio prueba que el log existía entonces, no en el momento de la recolección: dígalo en el
informe. Solo es cualificado según eIDAS si la dirección de la TSA es la de un prestador cualificado de servicios de
confianza (QTSP) incluido en una lista de confianza de la UE; la dirección por defecto (DigiCert) no lo es
(*to be verified*: por verificar con un abogado para cada presentación).

## Otros comandos

| Comando | Qué hace |
| --- | --- |
| `rv-triage self-test` | Comprueba cada algoritmo de hash contra valores de prueba publicados. |
| `rv-triage update-check` | Le dice si hay una versión más reciente publicada. Solo avisa: no se descarga nada. `RV_NO_UPDATE_CHECK=1` lo desactiva. |
| `rv-triage describe --json` | Imprime la descripción de la herramienta para RV Hub. No lee ni escribe nada. |

## Códigos de salida

| Código | Significado | Lo devuelve |
| --- | --- | --- |
| 0 | `collect`: ningún hallazgo de severidad alta (los archivos no recolectados son hallazgos bajos o medios); comandos de verificación: todo lo comprobado está íntegro. | todos los comandos |
| 1 | Error de ejecución: `--source` no encontrado o ilegible, salida no escribible, salida en el volumen del sistema sin `--allow-same-volume`, certificado de firma ilegible o contraseña incorrecta, TSA inalcanzable (solo `timestamp`; `collect` muestra `timestamp: pending` y continúa), no es una carpeta de caso (`verify-case`), un autotest fallido, o una comprobación de versión que no se pudo hacer. | `collect`, `verify-log`, `verify-case`, `timestamp`, `self-test`, `update-check` |
| 2 | Error de uso: falta `--out`, opción o grupo desconocido, más de dos algoritmos, idioma no admitido. | todos los comandos (opción desconocida); `collect` |
| 3 | `collect`: al menos un hallazgo de severidad alta (`PARTIAL_READ`, `COPY_REREAD_MISMATCH`, `OUTPUT_ON_SYSTEM_VOLUME`); un log roto, una comprobación del caso fallida, o (para `update-check`) una versión más reciente. | `collect`, `verify-log`, `verify-case`, `timestamp`, `update-check` |
| 130 | Cancelado con Ctrl+C: el paquete parcial, los informes y la cancelación están en el log de auditoría. | `collect` |

## Dónde van las salidas

```mermaid
flowchart TB
    OUT["--out E:\triage (USB or network drive)"] --> L["logs/RUN-ID/<br/>audit.jsonl · audit.log · hashes.csv<br/>environment.json · timestamp-SEQ.tsr/.json"]
    OUT --> R["reports/RUN-ID/<br/>statistics.json/.LANG.html/.LANG.pdf"]
    R --> P["package/<br/>artifacts · volatile · manifest.csv/.json"]
    R --> I["items/NNNNN-name/<br/>technical · summary · custody"]
    P -. "in the lab" .-> H["rv-hashinv scan --case-dir CASE"]
```

Todas las salidas van en `--out` (obligatoria, sin valor por defecto): `logs\<RUN-ID>\` y `reports\<RUN-ID>\`. Copie
toda la carpeta de salida al laboratorio; `verify-log` necesita `logs\` y `reports\` uno junto al otro.
