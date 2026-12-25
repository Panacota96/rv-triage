> La versión de referencia es la inglesa ([usage.md](usage.md)); esta traducción la sigue.

# Guía de uso: de una máquina en vivo a un paquete registrado

Esta página recorre una recolección de principio a fin: preparar la memoria USB, recolectar en la máquina, leer cada
salida, verificar el paquete y entregarlo a rv-hashinv en el laboratorio. Las cinco tareas habituales en resumen,
cada botón y los códigos de salida: [quick-guide.es.md](quick-guide.es.md). Cada opción está en
[usage-cli.md](usage-cli.md) (generado desde `--help`); la aplicación de escritorio está en
[usage-gui.es.md](usage-gui.es.md).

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

## 1. Antes de salir

| Comprobación | Por qué |
| --- | --- |
| La versión de la memoria fue verificada (`SHA256SUMS`, procedencia, firma) y `self-test` pasó en su equipo ([installation.es.md](installation.es.md)) | Puede decir qué compilación se ejecutó |
| Un ensayo sobre el origen de muestra dio el resultado esperado ([examples](../examples/README.md)) | Misma herramienta, respuesta conocida |
| La memoria tiene espacio para el paquete: los registros de eventos y las colmenas suelen ocupar cientos de MB, más unos 11 archivos de informe por elemento para un idioma (19 con `--lang all`) | Una unidad llena da `NOT_COLLECTED_ERROR` |
| Sabe si la máquina puede acceder a la red | El único tráfico es la solicitud de sello de tiempo; use `--no-timestamp` si debe quedarse sin conexión |
| Puede obtener permisos de administrador en la máquina | Sin ellos, no se recolectan las colmenas del sistema, los registros de eventos ni los archivos de otros usuarios |
| ¿Importa la memoria? Capture la RAM con una herramienta dedicada **primero** | RV Triage no hace imagen de la RAM (`NO_MEMORY_IMAGE`) |

## 2. Recolectar

### 2.1 Línea de comandos (recomendado)

Inserte la memoria, anote la hora de su reloj y la del reloj de la máquina, abra **el Símbolo del sistema o PowerShell
como administrador** (Inicio → escriba `powershell` → *Ejecutar como administrador*) y ejecute la herramienta **desde la
memoria**:

```powershell
E:\rv-triage\rv-triage.exe collect --out E:\triage --case CASE-2026-014 --actor "Ana Ruiz"
```

| Opción | Uso |
| --- | --- |
| `--out DIR` (obligatoria) | Carpeta en la unidad USB o de red. En el volumen del sistema se rechaza (salida 1) salvo con `--allow-same-volume`, que añade el hallazgo alto `OUTPUT_ON_SYSTEM_VOLUME` |
| `--groups LIST` | `volatile, evtx, hives, prefetch, browsers, tasks` o `all` (por defecto) |
| `--users NAMES` | Solo estas carpetas de perfil bajo `Users\` (colmenas por usuario e historial de navegadores) |
| `--hash ALGOS` | Uno o dos de md5, sha1, sha256 (por defecto), sha512, sha3-256, blake3; mantenga `sha256` como uno de ellos |
| `--lang`, `--jurisdiction`, `--case`, `--actor` | Idioma(s) de los informes, formato de custodia (co/fr), id del caso, nombre del perito |
| `--no-timestamp`, `--tsa-url` | Ninguna solicitud de red / otra TSA |
| `--sign-cert`, `--sign-pass-env` | Firmar cada PDF con el certificado del perito |
| `--progress bar|jsonl|none` | Visualización del progreso; `jsonl` imprime un evento JSON por línea en stdout |

Lo que ve mientras se ejecuta (modo barra de progreso, stderr; los nombres de archivo y los conteos son ilustrativos):

```text
phase: preflight
phase: volatile (4 steps)
phase: copy (412 files)
warning: [evtx] C:\Windows\System32\winevt\Logs\Security.evtx: CHANGED_DURING_COPY
not collected: [hives] C:\Users\ben\NTUSER.DAT (NOT_COLLECTED_LOCKED)
phase: verify (420 packaged files re-read, reports)
```

Solo se imprimen las líneas que el perito debe ver: un archivo no recolectado, o un hallazgo por encima de *info*.

El resumen final (stdout), aquí para el origen de muestra de [examples/](../examples/README.md):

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

En una máquina en vivo la línea `source:` dice `live (elevated: raw NTFS read)` o `live (not elevated: locked files
and other profiles not collected)`. **Anote en sus notas el id de la ejecución y la audit head**; la cabeza es aquella
en la que debe terminar un `verify-log` posterior.

### 2.2 Aplicación de escritorio

Inicie `rv-triage-gui.exe` desde la memoria. Si la banda dice *Sin permisos de administrador*, pulse
**Reiniciar como administrador** (los ajustes no se conservan). Elija el origen (sistema en vivo por defecto), los
grupos, la carpeta de salida en la memoria y luego **Iniciar recolección**. Detalles y las acciones de la GUI
auditadas: [usage-gui.es.md](usage-gui.es.md).

### 2.3 Ensayo y uso en laboratorio: origen imagen o carpeta

`--source` también acepta una imagen de volumen NTFS en bruto (`.dd`, `.img`, `.raw`; una imagen de disco MBR
funciona, GPT no en esta versión) o una carpeta organizada como la raíz de un volumen (por ejemplo una imagen montada).
No hacen falta permisos de administrador y no hay datos volátiles (`NOT_AVAILABLE_FROM_SOURCE`):

```powershell
rv-triage collect --source D:\images\laptop-c.dd --out E:\triage --groups evtx,hives
rv-triage collect --source examples\sample\source --out $env:TEMP\rv-rehearsal --no-timestamp
```

## 3. Leer las salidas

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

| Salida | Léala para |
| --- | --- |
| `statistics.<LANG>.html` | Totales, hallazgos por severidad y código, la audit head y el sello de tiempo. Empiece aquí. |
| `package\manifest.csv` | Una línea por archivo empaquetado: de dónde vino, `raw`/`api`/`snapshot`, bytes, hashes, códigos de hallazgo |
| `package\manifest.json` | Lo mismo con los metadatos antes/después, más **cada archivo no recolectado y por qué** |
| `package\volatile\system.json` | Nombre del equipo, compilación del SO, arranque, zona horaria, reloj local y UTC, cuenta, elevación, origen, opciones |
| `package\volatile\processes.json` | pid, ppid, nombre, ruta del ejecutable, línea de comandos, inicio, usuario, SHA-256 del ejecutable, `note` cuando se negó un campo |
| `package\volatile\connections.json` | protocolo, dirección y puerto local/remoto, estado TCP, pid propietario |
| `package\volatile\sessions.json`, `services.json` | sesiones de inicio (estado, usuario, estación, cliente, hora de inicio); servicios (estado, tipo de inicio, ruta del binario, cuenta, pid) |
| `items\NNNNN-…\technical.<LANG>.html` | Por archivo: hashes de la relectura, hallazgos con lo que no prueban, rango de entradas de auditoría |
| `items\NNNNN-…\summary.<LANG>.html`, `custody.*` | Resumen en lenguaje sencillo; formulario de custodia para imprimir y firmar |
| `logs\RUN-ID\hashes.csv` | Registro de hashes de los archivos empaquetados (relectura) |

Listas completas de campos: [reports.md](reports.md).

## 4. Interpretar cada hallazgo

| Hallazgo | Siguiente comprobación | No concluir |
| --- | --- | --- |
| `COLLECTED_RAW` / `COLLECTED_API` | Ninguna: cómo se hizo la copia | Que el archivo esté completo o inalterado antes de la recolección |
| `NOT_COLLECTED_NO_ADMIN` | Volver a ejecutar como administrador si el archivo importa | Que el archivo falte o esté oculto |
| `NOT_COLLECTED_LOCKED` | Recolectar desde una imagen del disco | Que alguien protegiera el archivo a propósito |
| `NOT_COLLECTED_ERROR` | Leer el error: datos comprimidos/cifrados en una imagen, una unidad de salida llena, un disco dañado | Manipulación |
| `CHANGED_DURING_COPY` | Esperado en logs activos y en el historial de navegadores; comparar `before`/`after` en `manifest.json` | Manipulación |
| `PARTIAL_READ` (high) | Comprobar `truncated_at` y el error; volver a recolectar, o hacer imagen del disco | Que el resto del archivo se borrara |
| `COPY_REREAD_MISMATCH` (high) | Sospechar de la unidad de salida; recolectar de nuevo en otra unidad | Qué lado está mal |
| `VOLATILE_PARTIAL` | Esperado en procesos protegidos; leer el motivo | Que se ocultaran entradas a propósito |
| `OUTPUT_ON_SYSTEM_VOLUME` (high) | Dejar constancia de por qué no había otra unidad | Que se sobrescribiera evidencia |
| `NOT_AVAILABLE_FROM_SOURCE` | Ninguna (origen imagen o carpeta) | Nada sobre el sistema original |

Las huellas propias de la herramienta en la máquina (prefetch de `rv-triage.exe`, Amcache, entradas de dispositivos
USB, eventos de inicio de sesión) son esperables: [theory.md A5](theory.md#a5-the-tools-own-traces).

## 5. Verificar y entregar

Copie **toda la carpeta de salida** (`logs\` y `reports\` uno junto al otro) al laboratorio; `verify-log` necesita
ambos para volver a calcular el hash del paquete.

```powershell
rv-triage verify-log F:\incoming\triage\logs\20261115T161524Z-d85cae
# OK  152 entries, chain intact: …\audit.jsonl
#     truncation not detectable without a timestamp or case record
#     outputs: 294 verified of 294 recorded (md5, sha256)
python tests\verify_chain.py F:\incoming\triage\logs\20261115T161524Z-d85cae   # independent check
```

`outputs:` cubre cada archivo empaquetado, ambos manifiestos, cada informe, `hashes.csv` y `environment.json`. Un
archivo cambiado, quitado o reemplazado desde la recolección deja la ejecución `BROKEN` (salida 3) y se nombra. La
línea `truncation:` dice qué garantiza la longitud del log: con sello de tiempo y `--tsa-ca <archivo de CA>`, las entradas
hasta la sellada; sin ese archivo, `truncation not excluded`, porque cualquiera puede hacer un sello; sin sello,
nada (séllelo ahora con `rv-triage timestamp <log folder>` y conserve la audit head de sus notas).

Luego registre el paquete en la carpeta del caso con **rv-hashinv** (la herramienta de ingreso), que da a cada archivo
un id de evidencia:

```powershell
rv-hashinv scan -i F:\incoming\triage\reports\20261115T161524Z-d85cae\package -r --case-dir F:\CASE-014 --case CASE-014
```

Conserve las carpetas `logs\` y `reports\` de la recolección con el expediente: son el registro de cómo se hizo el
paquete. Más: [case-folder.md](case-folder.md).

## 6. Sellos de tiempo

Con conexión, cada ejecución pide a la TSA (`http://timestamp.digicert.com` por defecto) que firme la audit head; el
resumen dice `timestamp: ok <genTime>`. Sin conexión dice `pending` y la ejecución termina igualmente. Más tarde, desde
cualquier máquina conectada:

```powershell
rv-triage timestamp F:\incoming\triage\logs\20261115T161524Z-d85cae
rv-triage verify-log F:\incoming\triage\logs\20261115T161524Z-d85cae --tsa-ca digicert-tsa-roots.pem
```

Un sello de tiempo obtenido en el laboratorio prueba que el log existía entonces, no en el momento de la recolección:
dígalo en el informe.

## 7. Inicio desde RV Hub: `--case-dir` y `describe --json`

RV Hub (el lanzador de Rakvor) lista las herramientas instaladas y las abre sobre una carpeta de caso. Para RV Triage:

- **`rv-triage-gui.exe --case-dir <CASE>`**: una recolección escribe un paquete, no dentro de una carpeta de caso, así
  que el argumento **se ignora**; la ventana lo dice y el log de auditoría de la ejecución registra
  `ui_launch_argument_ignored` ("--case-dir … ignored: a collection writes a package; register it with rv-hashinv").
  Una carpeta o imagen pasada como argumento (o soltada sobre el icono) pasa a ser el origen; una segunda se ignora de
  la misma forma.
- **`rv-triage describe --json`** imprime un objeto JSON (claves ordenadas, esquema
  [`schemas/describe.schema.json`](../schemas/describe.schema.json), `rakvor.describe/1`); oculto en `--help` pero
  listado en [usage-cli.md](usage-cli.md). No lee ni escribe nada.

| Campo | Valor |
| --- | --- |
| `role` | `collection`: lee un sistema en vivo, una imagen o una carpeta; su paquete se registra después con rv-hashinv |
| `main_verb` | `collect` |
| `accepts` | `extensions` y `signatures` vacías: ningún archivo de evidencia es una entrada |
| `case_formats`, `log_formats` | `rakvor.case/1`; `rakvor.audit/1` |
| `cli_exe`, `gui_exe` | `rv-triage.exe`, `rv-triage-gui.exe` |
| `exit_codes` | 0, 1, 2, 3, 130 (sección 8) |

## 8. Solución de problemas

### Códigos de salida

| Código | Significado | Qué hacer |
| :-: | --- | --- |
| 0 | Terminado, ningún hallazgo alto | Revise de todos modos la lista de no recolectados |
| 1 | `--source` no encontrado o ilegible, salida no escribible, salida en el volumen del sistema, contraseña del certificado incorrecta | Lea la línea `error:`; el log de auditoría (si se creó) termina con `run_failed` |
| 2 | Uso: falta `--out`, grupo o algoritmo desconocido, tres algoritmos, idioma desconocido | Corrija el comando |
| 3 | Terminado con `PARTIAL_READ`, `COPY_REREAD_MISMATCH`, `OUTPUT_ON_SYSTEM_VOLUME` o `UNREADABLE`; `verify-log`: un problema | Lea los hallazgos / las líneas `BROKEN` |
| 130 | Ctrl+C | Paquete parcial; los manifiestos listan lo que se copió |

### Mensajes

| Mensaje | Causa y solución |
| --- | --- |
| `the output folder … is on the system volume …` | `--out` apunta al propio disco de la máquina. Use la memoria; `--allow-same-volume` solo cuando no haya otra posibilidad |
| `--out is required` | Deliberadamente no hay carpeta de salida por defecto |
| `--source X: no such file or folder` | Error en la ruta de la imagen o de la carpeta (se comprueba antes de escribir nada) |
| `GPT disk images are not supported in v0.1` | Extraiga primero la partición NTFS en una imagen de volumen |
| Muchos `NOT_COLLECTED_NO_ADMIN` | El terminal no tenía elevación: vuelva a ejecutar como administrador |
| `NOT_COLLECTED_ERROR … NTFS-compressed (LZNT1) data (raw NTFS read not supported)` | Solo con origen imagen o carpeta; en una ejecución en vivo con elevación se usa la API de archivos para ese archivo |
| `live collection needs Windows` | `--source live` en Linux/macOS: use un origen imagen o carpeta |
| `timestamp pending` | Sin red; ejecute `rv-triage timestamp` más tarde |
