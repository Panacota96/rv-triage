> La versión de referencia es la inglesa ([installation.md](installation.md)); esta traducción la sigue.

# Instalación y verificación (Windows 10/11)

RV Triage tiene dos lugares de uso: el **equipo del perito** (verificación, ensayos, `verify-log` en el laboratorio) y
la **máquina recolectada**, donde se ejecuta desde una memoria USB y no instala nada. No necesita entorno de ejecución
(runtime de C estático) ni red, salvo para el sello de tiempo RFC 3161 opcional y la verificación opcional de
versiones. En la máquina debe ejecutarse **como administrador** (lecturas NTFS en bruto de archivos bloqueados). Esta
página cubre: obtener una versión, **probar que es la compilación auténtica**, preparar la memoria USB, la elevación,
SmartScreen y la comprobación de firmas en una máquina que usted no controla, el self-test de la primera ejecución, el
uso sin red, la compilación desde el código fuente para auditores, dónde quedan los archivos y la desinstalación.

Por qué importa la verificación: un tribunal puede preguntar cómo sabe usted que el programa que ejecutó es aquel cuyo
código fuente revisó un experto. Los pasos 2–4 y 6 dan esa respuesta; conserve su salida en el expediente del caso
([admissibility.md](admissibility.md#examiner-checklist-before-filing-a-report), paso 3, en inglés).

```mermaid
flowchart TB
    A["1 · Descargar los archivos de la versión<br/>zip o setup.exe + SHA256SUMS"] --> B["2 · SHA-256 de cada archivo<br/>= SHA256SUMS?"]
    B -->|no| X["Deténgase: no lo use<br/>vuelva a descargar, informe"]
    B -->|sí| C["3 · Procedencia<br/>gh attestation verify"]
    C -->|falla| X
    C -->|ok| D["4 · Authenticode<br/>(cuando la versión está firmada)"]
    D --> E{"5 · Instalar"}
    E -->|USB stick| F["Desbloquear + extraer el zip<br/>en la memoria"]
    E -->|equipo del perito| G["setup.exe por usuario<br/>sin administrador"]
    F --> H["6 · self-test + ejecución de muestra<br/>resumen esperado, verify-log"]
    G --> H
    H -->|ok| J["Listo para los casos<br/>conserve las salidas"]
    H -->|difiere| X
```

## Requisitos

| Elemento | Requisito |
| --- | --- |
| Sistema operativo | Windows 10 u 11, x64 (`MinVersion=10.0`, `ArchitecturesAllowed=x64compatible` en el instalador). Linux/macOS: compilar desde el código fuente. |
| Derechos | Equipo del perito: usuario estándar (el instalador es por usuario, `PrivilegesRequired=lowest`). Máquina recolectada: **administrador** para una recolección completa (lectura en bruto de `\\.\C:`); sin ello la ejecución continúa con la API de archivos y lista lo que no pudo leer. Los orígenes imagen y carpeta no necesitan derechos. |
| Soporte extraíble | Una memoria o unidad USB formateada en NTFS o exFAT (FAT32 rechaza archivos de más de 4 GiB) con espacio para el paquete: normalmente de unos cientos de MB a unos GB, más unos 11 archivos de informe por elemento para un idioma (19 con `--lang all`). |
| Memoria | Los archivos se leen por bloques de 1 MiB: el uso de memoria no crece con el tamaño de los archivos. |
| Gráficos | Ninguno: la GUI también funciona en máquinas virtuales sin controlador de GPU (renderizado por software). |
| Red | Ninguna, salvo la solicitud opcional de sello de tiempo (ver el [paso 7](#7-uso-sin-red-y-en-equipos-aislados)) y la verificación opcional de versiones (fila siguiente). |
| Verificación de versiones | Opcional, solo aviso: la aplicación de escritorio al arrancar y `rv-triage update-check` leen la página pública de la última versión en github.com ([Verificación de versiones](#verificación-de-versiones)); `RV_NO_UPDATE_CHECK=1` la desactiva. |
| Recolección en vivo | Solo Windows. En Linux/macOS la CLI se compila y recolecta desde imágenes y carpetas. |

## 1. Descarga

Archivos de la versión en la página GitHub Releases del repositorio (`Panacota96/rv-triage`):

| Archivo | Qué es |
| --- | --- |
| `rv-triage-X.Y.Z-windows-x64.zip` | Portable: `rv-triage.exe`, `rv-triage-gui.exe`, README, LICENSE, COMMERCIAL.md, NOTICE, CHANGELOG, `docs/`, `examples/` |
| `rv-triage-X.Y.Z-windows-x64-setup.exe` | Instalador Inno Setup, por usuario |
| `SHA256SUMS` | SHA-256 del zip, del instalador y del SBOM (formato `sha256sum`: `<hash>  ./<archivo>`) |
| `sbom.cdx.json` | Lista de materiales de software CycloneDX (cada dependencia Rust y su versión) |

Póngalos en una carpeta, p. ej. `C:\Rakvor\downloads\rv-triage-0.1.0\`.

## 2. Verificar la descarga

```powershell
cd C:\Rakvor\downloads\rv-triage-0.1.0
Get-Content .\SHA256SUMS | ForEach-Object {
    $hash, $name = $_ -split '\s+', 2
    $name = $name.TrimStart('*').Replace('./', '')
    if (Test-Path $name) {
        $actual = (Get-FileHash -Algorithm SHA256 $name).Hash.ToLower()
        if ($actual -eq $hash) { "OK    $name" } else { "FAIL  $name  (got $actual)" }
    } else { "skip  $name (not downloaded)" }
}
```

```bash
sha256sum -c --ignore-missing SHA256SUMS      # Linux, o Git Bash en Windows
```

Cada archivo descargado debe imprimir `OK`. `SHA256SUMS` lo produce el mismo flujo de trabajo y no está atestado él
mismo: el paso 3 es la verificación más fuerte.

## 3. Verificar la procedencia de la compilación

Cada zip e instalador lleva una atestación de procedencia de compilación de GitHub (`actions/attest-build-provenance`):
una declaración firmada de que ese archivo exacto lo compiló el flujo de publicación del repositorio a partir de un
commit dado. En un equipo con acceso a internet y la CLI de GitHub:

```powershell
gh attestation verify .\rv-triage-0.1.0-windows-x64.zip --repo Panacota96/rv-triage
gh attestation verify .\rv-triage-0.1.0-windows-x64-setup.exe --repo Panacota96/rv-triage
```

La salida nombra el flujo de trabajo (`.github/workflows/release.yml`) y el commit de origen; anote ambos. Para un
laboratorio aislado, verifique en un equipo conectado y lleve los archivos verificados en un soporte protegido contra
escritura (la CLI de GitHub también puede descargar el paquete de atestación y la raíz de confianza para
verificaciones sin red; ver `gh attestation verify --help`). `SHA256SUMS` y el SBOM no están atestados.

## 4. Verificar la firma Authenticode (versiones firmadas)

El flujo de publicación firma `rv-triage.exe`, `rv-triage-gui.exe` y el instalador **solo cuando hay un
certificado de firma de código configurado** para el repositorio. Las versiones se firman con el certificado de firma
de código **interno** de Rakvor ("Rakvor Code Signing (internal)", emitido por "Rakvor Internal Code Signing Root
CA"). No es un certificado público: Windows solo confía en él en los equipos donde está instalada la raíz de Rakvor
(los portátiles de Rakvor, ya que la herramienta se usa localmente y no se distribuye). Auditores y clientes
verifican las versiones con los pasos 2–3 y pueden inspeccionar la firma con la huella de la raíz que figura abajo.

Instale la raíz una vez por equipo Rakvor (PowerShell como el usuario que ejecuta la herramienta; el archivo es
`packaging/signing/rakvor-code-signing-root.cer` en el repositorio):

```powershell
# Compruebe primero la huella; debe ser exactamente:
#   SHA-256 DC9BA1A2FCD4F0633C5214B7CCEB25BED8F3F7D9EBAF111590250CBCAA83DF60
(New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 .\rakvor-code-signing-root.cer).GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)
Import-Certificate -FilePath .\rakvor-code-signing-root.cer -CertStoreLocation Cert:\CurrentUser\Root
```

Windows muestra un cuadro de confirmación para la nueva raíz; acéptelo solo si la huella coincidió. Sin la raíz,
`Get-AuthenticodeSignature` informa `UnknownError` (cadena hacia una raíz no confiable) y SmartScreen puede advertir
igualmente en la primera ejecución. Verifique:

```powershell
Get-AuthenticodeSignature .\rv-triage-0.1.0-windows-x64-setup.exe |
    Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate
# después de extraer el zip:
Get-AuthenticodeSignature .\rv-triage.exe, .\rv-triage-gui.exe | Format-Table Status, Path
```

| Estado | Significado |
| --- | --- |
| `Valid` | Firmado e intacto; el firmante debe ser "Rakvor Code Signing (internal)" |
| `UnknownError` | Firmado, pero la raíz de Rakvor no está instalada en este equipo (instálela como arriba) |
| `NotSigned` | La versión se compiló sin certificado de firma: apóyese en los pasos 2–3; Windows SmartScreen advertirá |
| `HashMismatch` / otro | Deténgase: el archivo fue alterado después de firmarse |

Con el Windows SDK, `signtool verify /pa /v rv-triage.exe` da la cadena completa.

## 5. Instalar

### 5a. Zip portable

```powershell
# solo después de los pasos 2–4
Unblock-File .\rv-triage-0.1.0-windows-x64.zip
Expand-Archive .\rv-triage-0.1.0-windows-x64.zip -DestinationPath C:\Rakvor\tools\rv-triage-0.1.0
cd C:\Rakvor\tools\rv-triage-0.1.0
.\rv-triage.exe --version
```

Conserve una carpeta por versión para poder volver a ejecutar un caso pasado con la versión exacta registrada en su
`environment.json`. Opcional, solo para la sesión actual: `$env:Path += ";C:\Rakvor\tools\rv-triage-0.1.0"`.

### 5b. Instalador (por usuario, sin administrador)

Haga doble clic en `rv-triage-X.Y.Z-windows-x64-setup.exe` (asistente en inglés, español o francés). Instala en
`%LOCALAPPDATA%\Programs\Rakvor\RV Triage\`, crea un grupo *Rakvor* en el menú Inicio (aplicación + documentación) y
ofrece dos tareas: **Add the rv-triage command to PATH** (PATH del usuario, marcada en la primera instalación) y un
icono en el escritorio. Abra luego una terminal **nueva** para que el PATH se aplique.

Sin intervención:

```powershell
.\rv-triage-0.1.0-windows-x64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /TASKS="addtopath"
```

El instalador es para el equipo del perito; **no lo ejecute en una máquina que se va a recolectar**. Copia los
ejecutables, README, LICENSE, COMMERCIAL.md, NOTICE, CHANGELOG, `docs\` y el origen de muestra
(`examples\sample\source\`); los scripts de la muestra y los hashes y hallazgos esperados están en el zip y en el
árbol de código.

### 5d. Preparar la memoria USB

```powershell
# on the workstation, after steps 2-4: the verified zip, unblocked BEFORE extraction
Unblock-File .\rv-triage-0.1.0-windows-x64.zip
Expand-Archive .\rv-triage-0.1.0-windows-x64.zip -DestinationPath E:\rv-triage
Get-FileHash -Algorithm SHA256 E:\rv-triage\rv-triage.exe, E:\rv-triage\rv-triage-gui.exe   # note both in the case notes
E:\rv-triage\rv-triage.exe self-test
New-Item -ItemType Directory E:\triage | Out-Null                                              # the output folder
```

| Práctica | Por qué |
| --- | --- |
| Una memoria por recolección, borrada o nueva, etiquetada | el paquete es evidencia; nada de material de otro caso |
| Los ejecutables en su propia carpeta (`E:\rv-triage`), el paquete en otra (`E:\triage`) | `verify-log` y rv-hashinv toman solo la carpeta de salida |
| Anotar el SHA-256 de ambos ejecutables antes de salir | prueba qué compilación se ejecutó, con independencia de la máquina |
| Una segunda unidad de salida o un recurso de red para máquinas grandes | `--out` puede ser cualquier carpeta que no esté en el volumen del sistema |

### 5e. Elevación en la máquina

Abra el terminal **como administrador**: *Inicio → escriba `powershell` → Ejecutar como administrador*, acepte la
solicitud UAC y luego ejecute `E:\rv-triage\rv-triage.exe collect --out E:\triage …`. En la GUI, la banda muestra el
estado y **Reiniciar como administrador** vuelve a abrir la ventana a través de UAC (en la nueva ventana se registra
`ui_restarted_as_admin`). La línea de resumen `source: live (elevated: raw NTFS read)` lo confirma. Si no hay ninguna
cuenta de administrador disponible, recolecte igualmente: cada archivo que Windows rechaza se lista
(`NOT_COLLECTED_NO_ADMIN`); anote por qué.

### 5f. SmartScreen y la firma en una máquina que usted no controla

La máquina recolectada no tiene la raíz de firma de código de Rakvor (paso 4), así que allí `Get-AuthenticodeSignature`
informa `UnknownError` incluso para una compilación firmada, y SmartScreen puede mostrar *Windows protegió su PC*
cuando los archivos llevan la marca de archivo descargado. No instale la raíz de Rakvor en la máquina de un cliente
(eso cambia su configuración). En su lugar: desbloquee el zip en su equipo **antes** de extraerlo a la memoria (5d),
para que no se copie ninguna marca de la web; en la máquina, compare el SHA-256 de los ejecutables con sus notas
(`Get-FileHash E:\rv-triage\rv-triage.exe`); si SmartScreen sigue preguntando, use *Más información → Ejecutar de todas
formas* solo después de esa comprobación. Anote lo que hizo.

<!-- forge:domain -->

### 5c. Bibliotecas nativas

Ninguna. RV Triage son dos ejecutables autónomos: el hash, el generador de PDF, el cliente RFC 3161 y el firmante CMS
están compilados dentro (crates Rust puras, listadas en el SBOM), y el runtime de C se enlaza estáticamente
(`.cargo/config.toml`). No hay ninguna DLL que verificar ni que mantener junto a los ejecutables.
<!-- /forge:domain -->

## 6. Self-test de la primera ejecución y muestra

```powershell
rv-triage --version
rv-triage self-test
```

`self-test` imprime `PASS` para md5, sha1, sha256, sha512, sha3-256 y blake3 (respuestas conocidas para `"abc"`),
código de salida 0. Solo prueba las implementaciones de hash. Luego recolecte desde el origen de muestra sintético (una
carpeta organizada como un volumen Windows, uno o dos archivos de relleno por grupo), que ejercita la resolución de
objetivos, la copia, la relectura, los informes y la cadena de auditoría:

```powershell
# portable zip (script included): self-test, sample collection, verify-log, manifest.csv vs expected_hashes.csv
.\examples\sample\run.ps1 -Bin .\rv-triage.exe

# by hand, into a temporary folder
$out = Join-Path $env:TEMP "rv-triage-check"
.\rv-triage.exe collect --source .\examples\sample\source --hash sha256,md5 --out $out --progress none --no-timestamp
$LASTEXITCODE                                  # 0
.\rv-triage.exe verify-log (Get-ChildItem "$out\logs" | Select-Object -Last 1).FullName   # OK … outputs: N verified of N
```

<!-- forge:domain -->
Resumen esperado: **collected 23, not collected 1, errors 0, findings high 0, medium 0, low 0, info 24**, código de
salida 0: 22 archivos de artefactos (`COLLECTED_API`) más `volatile/system.json` (`CAPTURED_SNAPSHOT`); los datos
volátiles no están disponibles desde una carpeta (`NOT_AVAILABLE_FROM_SOURCE`). Las rutas del paquete, los tamaños, el
SHA-256 y el MD5 de `reports\<RUN-ID>\package\manifest.csv` deben ser iguales a `examples\sample\expected_hashes.csv`
(calculado de forma independiente con `hashlib` de Python por `make_expected.py`); los códigos de hallazgo están en
`expected_findings.json`. Por ejemplo:

| Ruta del paquete | Tamaño | SHA-256 |
| --- | --: | --- |
| `artifacts/browsers/Users/ana.ruiz/AppData/Local/Microsoft/Edge/User Data/Default/History` | 512 | `e0c97343a1137660b92d46e9b4fb77240f05350f575d145f9c9408d06523aae3` |

`run.ps1` / `run.sh` hacen la comparación ellos mismos, imprimen
`manifest.csv matches expected_hashes.csv (22 files: size, SHA-256, MD5)` y salen con 3 ante cualquier diferencia.
`volatile/system.json` difiere en cada ejecución (describe el equipo y la hora), así que no está en la lista esperada.
<!-- /forge:domain -->

Conserve la salida de la consola y la carpeta de la ejecución como registro de esta verificación.

## 7. Uso sin red y en equipos aislados

Además de la verificación opcional de versiones ([Verificación de versiones](#verificación-de-versiones)), el **único**
acceso a la red en el código es la solicitud de sello de tiempo RFC 3161 (un HTTP POST de un hash de 32 bytes a la
TSA, [src/core/src/trust.rs](../src/core/src/trust.rs)). No hay telemetría ni verificación de licencia.

| Para desactivar el sello de tiempo | Cómo |
| --- | --- |
| Una ejecución de la CLI | `--no-timestamp` |
| Todas las ejecuciones de la CLI en este equipo / sesión | `$env:RV_NO_TIMESTAMP = "1"` (o defínala como variable de entorno del usuario) |
| GUI | desmarque **5. Confianza → Sello de tiempo confiable** antes de **Iniciar recolección** |

Una ejecución sin red con el sello de tiempo activado termina igualmente: registra `timestamp_pending` y el informe de
estadísticas muestra un aviso. Más tarde, en una máquina que llegue a la TSA, ejecute `rv-triage timestamp <carpeta
de logs>` (vuelve a verificar la cadena y luego agrega `timestamp_obtained`). Para usar una TSA interna o cualificada,
pase `--tsa-url` (vea
[admissibility.md](admissibility.md#53-eidas--regulation-eu-9102014-as-amended-by-eu-20241183), en
inglés). El sello de tiempo solo es cualificado en el sentido de eIDAS si la dirección de la TSA es la de un prestador
cualificado de servicios de confianza (QTSP) inscrito en una lista de confianza de la UE; la dirección por defecto
(DigiCert) no lo es (*to be verified*: por verificar con un abogado). El sistema operativo no impone la restricción de
red. En una máquina recolectada no añada reglas de firewall (eso la modifica): use `--no-timestamp` cuando no deba
comunicarse con la red, y selle el log más tarde desde el laboratorio.

## 8. Compilar desde el código fuente para auditores

### Cadena de herramientas

| Elemento | Versión |
| --- | --- |
| Rust | Fijada por [rust-toolchain.toml](../rust-toolchain.toml): **1.97.0** con rustfmt y clippy; `rustup` la instala y la selecciona automáticamente dentro del árbol de fuentes. `Cargo.toml` declara `rust-version = "1.88"` (edición 2024) como mínimo. Para coincidir exactamente con una versión publicada, use el compilador registrado en el `environment.json` de esa versión → `tool.rustc` (p. ej. `rustc 1.97.0 (2d8144b78 2026-07-07)`). |
| Enlazador de Windows | Visual Studio 2022 Build Tools, carga de trabajo *Desktop development with C++* (MSVC + Windows SDK); destino `x86_64-pc-windows-msvc`. El CRT estático se define en `.cargo/config.toml`. |
| Linux | No hacen falta paquetes del sistema para compilar la CLI. |
| Opcional | Python 3.12 con `blake3 jsonschema pyhanko` para los verificadores independientes y las pruebas de confianza (`RV_TEST_PYTHON=python`). |

### Compilación

```powershell
git clone https://github.com/Panacota96/rv-triage.git
cd rv-triage
git checkout v0.1.0                       # la etiqueta de la versión bajo revisión
rustc --version                           # debe imprimir la 1.97.0 fijada
cargo build --release --locked -p rv-triage-cli -p rv-triage-gui
.\target\release\rv-triage.exe self-test
.\examples\sample\run.ps1 -Bin .\target\release\rv-triage.exe
cargo test --workspace --locked            # pruebas unitarias + de integración (las pruebas de confianza se omiten sin pyhanko)
```

```bash
# Linux
cargo build --release --locked -p rv-triage-cli
target/release/rv-triage self-test && examples/sample/run.sh target/release/rv-triage
python3 tests/verify_chain.py examples/sample/out/logs/$(ls examples/sample/out/logs | tail -n 1)
```

`--locked` se niega a compilar si `Cargo.lock` tuviera que cambiar, así que el conjunto de dependencias es igual al
listado en `environment.json` → `dependencies` y en `sbom.cdx.json`. La versión del producto viene de `version.txt`;
las versiones de las crates en `Cargo.toml` no cambian, así que una versión nunca modifica el archivo de bloqueo.

### Reproducir los hashes de una versión

Sea preciso sobre lo que puede y no puede coincidir bit a bit en esta versión (brecha G22):

| Artefacto | ¿Idéntico bit a bit a la versión publicada? | Cómo verificarlo |
| --- | --- | --- |
| Archivos de `docs/`, `examples/` | Sí (desde git; finales de línea LF salvo `*.ps1`, `*.iss`) | `git ls-files` + `Get-FileHash` frente al zip extraído |
| `rv-triage.exe`, `rv-triage-gui.exe` | **No garantizado**: las rutas no se reasignan y la cabecera PE lleva datos del momento del enlace. El compilador es el fijado en `rust-toolchain.toml` (ambos flujos ejecutan `rustup toolchain install`, que lee ese archivo; confírmelo con `environment.json` → `tool.rustc` de una ejecución de la versión) | La atestación de procedencia (paso 3) vincula el binario publicado al flujo de trabajo y al commit; luego compare el comportamiento (abajo) |
| zip, instalador | No (marcas de tiempo del archivo comprimido) | Atestación (paso 3) |

**Equivalencia funcional**: ejecute la muestra con el binario publicado y con su compilación, y compare los hashes y
los hallazgos de cada elemento (el elemento de `volatile/system.json` difiere: registra el equipo y la hora):

```bash
python - "<release-out>/reports/<RUN-ID>" "<your-out>/reports/<RUN-ID>" <<'EOF'
import glob, json, sys
def load(run):
    out = {}
    for p in sorted(glob.glob(f"{run}/items/*/technical.json")):
        t = json.load(open(p, encoding="utf-8"))
        out[t["item"]["file_name"]] = (t["hashes"], t["item"]["detected_type"],
                                       [(f["code"], f["severity"], f["params"]) for f in t["findings"]])
    return out
a, b = load(sys.argv[1]), load(sys.argv[2])
print("identical findings and digests" if a == b else "DIFFERENT: " + ", ".join(k for k in a if a.get(k) != b.get(k)))
EOF
```

## 9. Dónde quedan las cosas

| Qué | Ubicación |
| --- | --- |
| Programa (instalador) | `%LOCALAPPDATA%\Programs\Rakvor\RV Triage\` (`rv-triage.exe`, `rv-triage-gui.exe`, `docs\`, `examples\sample\source\`, `unins000.exe`) |
| Programa (portable / USB) | la carpeta que extrajo, p. ej. `E:\rv-triage` |
| Entrada del PATH (tarea del instalador) | variable de entorno del usuario `Path` (`HKCU\Environment`) |
| Salidas de las ejecuciones | `--out` (**obligatoria**, sin valor por defecto, rechazada en el volumen del sistema de la máquina recolectada): `logs\<RUN-ID>\`, `reports\<RUN-ID>\` (con `package\`). La GUI usa su campo *Carpeta de salida* |
| En la máquina recolectada | la herramienta no escribe nada fuera de `--out`; el propio Windows registra la ejecución del programa y el dispositivo USB ([theory.md A5](theory.md#a5-the-tools-own-traces)) |
| Ajustes de la GUI | no se guardan: cada inicio usa los valores por defecto; cada cambio hecho antes de una ejecución se registra en el log de auditoría de esa ejecución (`ui_*`) |
| Certificado de firma | donde usted lo guarde; solo se registran su ruta, su sujeto y su huella SHA-256, nunca la contraseña |
| Datos locales, cachés, archivos temporales | ninguno |

## 10. Desinstalar

- **Instalador:** *Configuración → Aplicaciones → Aplicaciones instaladas → RV Triage → Desinstalar*, o ejecute
  `"%LOCALAPPDATA%\Programs\Rakvor\RV Triage\unins000.exe"`. Quita los archivos instalados y los accesos directos.
  **La entrada del PATH del usuario no se quita** en esta versión; quítela con:

  ```powershell
  $dir = "$env:LOCALAPPDATA\Programs\Rakvor\RV Triage"
  $p = [Environment]::GetEnvironmentVariable("Path", "User").Split(";") | Where-Object { $_ -and $_ -ne $dir }
  [Environment]::SetEnvironmentVariable("Path", ($p -join ";"), "User")
  ```

- **Portable:** borre la carpeta.
- **Se conservan a propósito** (en ambos casos): las salidas de las ejecuciones y las carpetas de caso (material del
  caso). Conserve el zip de la versión y `SHA256SUMS` de cada versión usada en un caso, para poder volver a ejecutarlo.

## 11. Problemas de instalación

| Síntoma | Causa y solución |
| --- | --- |
| SmartScreen "Windows protegió su PC" (editor desconocido) | SmartScreen juzga un archivo por la **reputación** de un certificado de confianza pública; la raíz interna de Rakvor no lo es, así que la advertencia aparece incluso cuando la firma es `Valid` (y siempre cuando es `NotSigned`). Solo después de pasar los pasos 2–4: *Más información → Ejecutar de todas formas*, o quite antes la marca de archivo descargado con `Unblock-File .\<archivo>` (hágalo sobre el zip **antes** de extraerlo). Solo desaparece del todo con un certificado público (ver `docs/release-process.md` §5). |
| `rv-triage` no se reconoce | No se eligió la tarea del PATH, o la terminal se abrió antes de instalar: abra una terminal nueva o use la ruta completa. |
| `self-test` imprime `FAIL` | No use esta compilación para evidencia; vuelva a descargar y repita los pasos 2–4. |
| El resumen de la muestra difiere del paso 6 | Versión equivocada o archivos de la muestra modificados; compare `environment.json` con las notas de la versión y los hashes del paquete con `expected_hashes.csv`. |
| En la máquina: `source: live (not elevated …)` | El terminal no se inició como administrador (5e). |
| `the output folder … is on the system volume` | `--out` apunta al propio disco de la máquina; use la memoria (5d). |
| Ventana de la GUI en blanco o muy lenta en una máquina virtual | Sin controlador de GPU se usa el renderizado por software; asigne más CPU a la máquina virtual. |
| La compilación desde el código fuente descarga otro compilador | Es lo esperado: rustup instala la 1.97.0 fijada en `rust-toolchain.toml`. Sin red, instálela antes (`rustup toolchain install 1.97.0 --profile minimal`). |

## Verificación de versiones

¿Hay una versión más reciente publicada? La herramienta puede decírselo; nunca se actualiza sola.

| | |
| --- | --- |
| Cuándo | La aplicación de escritorio verifica una vez al arrancar, en segundo plano (solo aparece un aviso con la página de la versión cuando hay una más reciente). La CLI solo verifica con `rv-triage update-check` (`--json` para scripts; salida 0 = última, 3 = versión más reciente, 1 = no se pudo verificar). Ningún otro comando contacta la red para esto. RV Hub verifica cada herramienta que lista. |
| Qué se envía | Un HTTPS GET de `https://github.com/Panacota96/rv-triage/releases/latest` (se lee la redirección, no se sigue) con `User-Agent: rv-triage/<version>` y ninguna otra cabecera, cookie ni parámetro: nada sobre el caso, la evidencia, el perito ni el equipo. |
| Qué hace | Nombra la versión más reciente y su página. Nunca descarga ni instala nada: descargue la versión y verifíquela (`SHA256SUMS`, cadena Authenticode hasta la raíz de Rakvor) como en [Verificar la descarga](#2-verificar-la-descarga) antes de usarla. |
| Auditoría | La verificación no forma parte de una ejecución y no se escribe en ningún log de auditoría; una verificación fallida o lenta (sin red, límite de 5 s) nunca bloquea la herramienta. |
| Desactivarla | `RV_NO_UPDATE_CHECK=1` (cualquier valor salvo vacío o `0`), o el archivo `update-check-off` en `%APPDATA%\Rakvor` (lo escribe el ajuste de RV Hub): desactivada para toda herramienta Rakvor en este equipo. |
| Código | [src/core/src/update.rs](../src/core/src/update.rs) (compartido, idéntico byte a byte, en toda herramienta Rakvor) |
