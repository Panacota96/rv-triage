> La versión de referencia es la inglesa ([README.md](README.md)); esta traducción la sigue.

<p align="center"><img src="assets/brand/rv-mark.png" width="96" alt="Logo RV de Rakvor"></p>

# RV Triage

[English](README.md) · **Español** · [Français](README.fr.md)

<!-- forge:description -->
**Triaje en vivo de Windows.** Se ejecuta desde una memoria USB y recolecta datos volátiles, registros de eventos, colmenas del registro, prefetch, historial de navegadores y tareas programadas en un paquete con hashes y log que luego registra RV HashInv.
<!-- /forge:description -->

[![CI](https://github.com/Panacota96/rv-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/Panacota96/rv-triage/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-6B00FF)
![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6)

![La pantalla de recolección tras un ensayo sobre una carpeta de origen](docs/images/gui-main.png)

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

## Contenido

- [Qué obtiene](#qué-obtiene)
- [Instalar](#instalar)
- [Inicio rápido](#inicio-rápido)
- [Salidas](#salidas)
- [Documentación](#documentación)
- [Estructura del proyecto](#estructura-del-proyecto)
- [Contribuir, seguridad, licencia](#contribuir-seguridad-licencia)
- [Licencia](#licencia)

## Qué obtiene

| | |
| --- | --- |
| **Dos formas de usarlo** | `rv-triage collect` (línea de comandos) y `rv-triage-gui` (pantalla de recolección para Windows 10/11). Mismo motor, mismo paquete. |
| **Orden de volatilidad** | Primero se capturan los datos volátiles (conexiones de red, procesos con el SHA-256 de su ejecutable, sesiones de inicio, servicios) y luego los archivos. |
| **Grupos de artefactos** | `volatile`, `hives` (colmenas del sistema y `NTUSER.DAT` / `UsrClass.dat`, cada una con su `.LOG1`/`.LOG2`), `evtx`, `prefetch`, `browsers` (Edge, Chrome, Firefox con `-wal` / `-journal`), `tasks`. Se eligen con `--groups`; `--users` limita los perfiles. |
| **Archivos bloqueados** | Como administrador: los archivos se leen del volumen NTFS en bruto (`\\.\C:`, solo lectura), así que se recolectan las colmenas y los registros de eventos bloqueados. Sin elevación: la API normal de archivos; cada archivo que no se pudo leer se lista con el motivo. |
| **Una lectura y luego una relectura** | Cada archivo recibe su hash (1 o 2 de md5, sha1, sha256, sha512, sha3-256, blake3) mientras se copia, se consultan sus metadatos antes y después, y la copia empaquetada se vuelve a leer y se compara. |
| **Orígenes** | `live` (por defecto), una imagen de volumen NTFS en bruto (`.dd`, `.img`, `.raw`, o una imagen de disco MBR), o una carpeta organizada como la raíz de un volumen Windows (ensayo, imagen montada). |
| **Protege la máquina** | `--out` es obligatorio y se rechaza en el volumen del sistema de la máquina recolectada salvo con `--allow-same-volume` (entonces, un hallazgo alto). Nunca se abre nada en escritura en el origen. |
| **Auditable** | Cada paso va a `logs/<RUN-ID>/audit.jsonl`, cada entrada encadenada a la anterior, con un sello de tiempo RFC 3161 cuando hay conexión. `verify-log` comprueba la cadena **y vuelve a calcular el hash de cada archivo empaquetado**. |
| **Informes** | Informe estadístico por ejecución; para cada archivo empaquetado (y cada archivo no recolectado) una revisión técnica, un resumen para el cliente y un formulario de cadena de custodia (Colombia o Francia, más inglés), en HTML, PDF y JSON, en inglés, español o francés. |
| **Entrega** | **rv-hashinv** registra la carpeta del paquete en el laboratorio (carpeta de caso, ids de evidencia). RV Triage no toma ninguna carpeta de caso en esta versión ([docs/case-folder.md](docs/case-folder.md)). |

## Instalar

**Windows 10/11**: descárguelo de la página [Releases](https://github.com/Panacota96/rv-triage/releases) y use el
**zip portable** en la memoria USB (no se instala nada en la máquina recolectada):

- `rv-triage-<version>-windows-x64.zip`: portable, con `rv-triage.exe`, `rv-triage-gui.exe`, documentación y muestra.
- `rv-triage-<version>-windows-x64-setup.exe`: instalador por usuario, para el propio equipo del perito (ensayos, verificación).

Compruebe la descarga antes de usarla y prepare la memoria como se describe en
[docs/installation.es.md](docs/installation.es.md).

**Desde el código fuente** (cualquier SO para la compilación y las pruebas, Rust 1.88+; la recolección en vivo
necesita Windows):

```bash
cargo build --release --locked -p rv-triage-cli -p rv-triage-gui
# binaries: target/release/rv-triage and target/release/rv-triage-gui
```

## Inicio rápido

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

Las cinco tareas habituales, paso a paso, y cada botón de la aplicación de escritorio:
[docs/quick-guide.es.md](docs/quick-guide.es.md). El comando imprime un resumen que termina con la línea de comandos
de `rv-hashinv` para este paquete. Cada opción, ejemplo y código de salida: [docs/usage-cli.md](docs/usage-cli.md)
(generado desde `--help`, en inglés). La aplicación de escritorio: [docs/usage-gui.es.md](docs/usage-gui.es.md). Un
origen listo para usar: [examples/](examples/README.md).

## Salidas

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

| Ruta | Contenido |
| --- | --- |
| `package/artifacts/<group>/<volume path>` | Cada archivo copiado en su ruta del volumen, p. ej. `artifacts/hives/Windows/System32/config/SAM` |
| `package/volatile/system.json` | Equipo recolectado (nombre, compilación del SO, arranque, zona horaria, reloj, cuenta, elevación), descripción del origen, opciones. Se escribe siempre. |
| `package/volatile/{connections,processes,sessions,services}.json` | Listas volátiles (origen en vivo con el grupo `volatile`) |
| `package/manifest.csv` | `package_path,group,source,method,bytes,<algo1>[,<algo2>],truncated_at,findings` |
| `package/manifest.json` | `rakvor.triage-manifest/1`: lo mismo más los metadatos antes/después, y cada objetivo **no** recolectado con su motivo |
| `logs/<RUN-ID>/hashes.csv` | Registro de hashes de los archivos empaquetados, desde la relectura |

| Código de salida | Significado |
| :-: | --- |
| 0 | Terminado, ningún hallazgo de severidad alta (los archivos no recolectados son hallazgos bajos o medios) |
| 1 | Error de ejecución: origen no encontrado o ilegible, salida no escribible, salida en el volumen del sistema sin `--allow-same-volume` |
| 2 | Error de uso: falta `--out`, grupo desconocido, más de dos algoritmos de hash, idioma desconocido |
| 3 | Terminado con un hallazgo alto (`PARTIAL_READ`, `COPY_REREAD_MISMATCH`, `OUTPUT_ON_SYSTEM_VOLUME`); para `verify-log` / `verify-case`: se encontró un problema |
| 130 | Cancelado con Ctrl+C (se escriben el paquete y los informes parciales, la cancelación queda registrada) |

## Documentación

| Página | Para |
| --- | --- |
| [docs/quick-guide.es.md](docs/quick-guide.es.md) | Las cinco tareas habituales (recolección en vivo, origen imagen o carpeta, verify-log, entrega y verify-case, timestamp), cada control de la GUI, códigos de salida |
| [docs/usage.es.md](docs/usage.es.md) | Recorrido completo: preparar la memoria, recolectar, leer cada salida, verificar, entregar el paquete a rv-hashinv, solución de problemas |
| [docs/installation.es.md](docs/installation.es.md) | Verificar una versión, preparar el soporte extraíble, elevación, SmartScreen y comprobación de firmas, compilar desde el código fuente |
| [docs/theory.md](docs/theory.md) | Por qué funciona cada paso: lenguaje sencillo (orden de volatilidad, lecturas en bruto, relecturas, las huellas de la propia herramienta) y los detalles NTFS para expertos (en inglés) |
| [docs/admissibility.md](docs/admissibility.md) | Borrador para el abogado: requisitos de Colombia, Francia/UE, ISO/IEC, RFC 3227 y EE. UU./Reino Unido frente a la herramienta, brechas, lista de control (en inglés) |
| [docs/usage-cli.md](docs/usage-cli.md) | Cada comando y opción (generado desde `--help`, en inglés) |
| [docs/usage-gui.es.md](docs/usage-gui.es.md) | La pantalla de recolección |
| [docs/architecture.md](docs/architecture.md) | Módulos, secuencia de una ejecución, orígenes, estados, cancelación (en inglés) |
| [docs/forensic-audit.md](docs/forensic-audit.md) | Rastro de auditoría, cada acción registrada, manejo de la evidencia, correspondencia con ISO/IEC 27037 (en inglés) |
| [docs/reports.md](docs/reports.md) | Tipos de informe, el catálogo de hallazgos, limitaciones, esquemas (en inglés) |
| [docs/contracts.md](docs/contracts.md) | Los formatos que comparten todas las herramientas Rakvor: quién escribe cada archivo, quién lo lee y las reglas para ambos (en inglés) |
| [docs/case-folder.md](docs/case-folder.md) | Del paquete a la carpeta del caso: verificar el paquete, registrarlo con rv-hashinv (en inglés) |
| [docs/development.md](docs/development.md) | Compilar, probar, datos de prueba, regenerar la muestra, CI/CD y publicar (en inglés) |
| [docs/release-process.md](docs/release-process.md) | Paquetes de Windows, firma de código y versiones de GitHub, paso a paso (en inglés) |
| [docs/adr/](docs/adr/0001-language.md) | Decisiones de arquitectura (por qué Rust) |

El README, la guía rápida, la guía de uso, la guía de la aplicación de escritorio y la guía de instalación existen
también en español (`.es.md`) y en francés (`.fr.md`); las páginas en inglés son la referencia.

## Estructura del proyecto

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

## Contribuir, seguridad, licencia

- Cómo contribuir: [CONTRIBUTING.md](CONTRIBUTING.md) · Cambios: [CHANGELOG.md](CHANGELOG.md)
- Reportar una vulnerabilidad de forma privada: [SECURITY.md](SECURITY.md)
- Licencia: ver [Licencia](#licencia). Avisos de terceros: [NOTICE](NOTICE).

## Licencia

Código disponible, uso no comercial: [PolyForm Noncommercial 1.0.0](LICENSE). Cualquiera puede usar, estudiar,
modificar y compartir RV Triage con fines no comerciales. Se exige el crédito en todo uso: "RV Triage by Rakvor", y
conservar la línea `Required Notice:` de [LICENSE](LICENSE). El uso comercial (venderla, servicios pagos, uso en el
trabajo remunerado de una empresa con fines de lucro) requiere una licencia escrita de Rakvor: ver
[COMMERCIAL.md](COMMERCIAL.md). Rakvor conserva todos los derechos comerciales como titular de los derechos de autor.
Los textos de licencia de Rakvor ([COMMERCIAL.md](COMMERCIAL.md), [NOTICE](NOTICE), esta sección) son borradores,
pendientes de verificación por un abogado (*to be verified*; Colombia, Francia), y no constituyen asesoría legal. Los
componentes de terceros conservan sus propias licencias: [NOTICE](NOTICE).
