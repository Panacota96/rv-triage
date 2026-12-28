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
| **Sello de tiempo confiable**: **Solicitarlo (envía solo un hash al servidor de abajo)** (casilla) y **Dirección de la TSA** | Activado por defecto. Pide a la autoridad RFC 3161 de esa dirección que selle el log de auditoría. | `ui_timestamp_changed` |
| **Examinar…** junto a **Certificado de firma (.p12/.pfx)** | Elige su certificado. Cada PDF se firma con él. Escriba la **Contraseña del certificado** en el campo de abajo. La contraseña solo se guarda en memoria y nunca se registra. | `ui_signing_certificate_changed` (solo la ruta) |
| **Iniciar recolección** | Inicia la ejecución con los ajustes mostrados (desactivado hasta que hay una carpeta de salida, una ruta de origen cuando hace falta y un grupo). | `ui_start_clicked`, y luego toda la ejecución (vea [Dónde van las salidas](#dónde-van-las-salidas)) |
| **Cancelar** | Termina el archivo en curso y luego escribe el paquete y los informes parciales. | `run_cancelled` |
| **Abrir carpeta del paquete**, **Abrir informe de estadísticas**, **Abrir carpeta de logs** | Abren los resultados de la ejecución terminada. | Nada |
| **Solo no recolectados** | Muestra en la lista de resultados solo los archivos que no se pudieron recolectar. | `ui_result_filter_changed` (en la siguiente ejecución) |

El selector **Idioma de la interfaz** (arriba a la derecha) se registra como `ui_interface_language_changed`. RV Hub
pasa `--case-dir` a todas las herramientas; RV Triage lo ignora (`ui_launch_argument_ignored`): una recolección
escribe un paquete, no una carpeta de caso.

## Ayuda en la aplicación

**Cómo usar** (arriba a la derecha) abre la ayuda de la pantalla de recolección: su finalidad, los pasos, cada campo y
botón (obligatorio u opcional, valor por defecto, qué escribir, cuándo se rechaza) y lo que escribe la ejecución. Pase
el puntero sobre un campo o botón para ver su descripción. Seleccione **Cerrar** o pulse Escape para volver al
formulario. Seleccione **Abrir la guía** para abrir la guía rápida instalada. Abrir y cerrar la ayuda y abrir la guía
se escriben en el log de auditoría de la siguiente ejecución (`ui_help_opened`, `ui_help_closed`,
`ui_help_guide_opened`).

<!-- help:begin (generated from i18n help data: do not edit by hand) -->

### RV Triage

Recolecta en un solo paquete datos volátiles (solo del sistema en vivo), colmenas del registro, registros de eventos, prefetch, historial de navegadores y tareas programadas del sistema Windows en vivo, de una imagen de volumen o de una carpeta organizada como un volumen. Cada archivo se calcula mientras se copia, la copia del paquete se relee y se compara, y cada paso va a un log de auditoría encadenado por hash. No se escribe nada hasta Iniciar recolección.

1. Para recolectar de este equipo, mire primero el aviso: si se ofrece Reiniciar como administrador, reinicie como administrador; si no, las colmenas del sistema, los registros de eventos y los archivos de otros usuarios aparecen como no recolectados.
2. Elija el origen: Sistema en vivo, Archivo de imagen de volumen o Carpeta. Para una imagen o una carpeta, indique su ruta con el selector, escribiéndola o soltándola sobre la ventana.
3. Marque los grupos que se van a recolectar, limite los perfiles en Usuarios si hace falta y seleccione uno o dos algoritmos de hash.
4. Indique la carpeta de salida en una memoria USB o un disco del perito, y luego el idioma de los informes, el perito y el ID del caso. Elija el formato de custodia y el sello de tiempo; para firmar los PDF, indique un certificado y su contraseña.
5. Haga clic en Iniciar recolección y siga el paso y la tabla de resultados. Cancelar detiene la ejecución y escribe un paquete parcial. Al terminar, abra el paquete, el informe de estadísticas o la carpeta de logs, y registre el paquete con rv-hashinv en el laboratorio.

| Campo (como se ve) | Qué significa | ¿Obligatorio? | Qué escribir | No es válido si |
| --- | --- | --- | --- | --- |
| **Idioma de la interfaz** | Cambia el idioma de la ventana y de esta ayuda. Los informes conservan su propio Idioma de los informes. | Opcional (por defecto: English) | Elija English, Español o Français. | - |
| **Reiniciar como administrador** | Aparece cuando la aplicación no se ejecuta como administrador. Abre la solicitud de administrador de Windows y luego esta ventana se cierra; los ajustes elegidos aquí no se conservan. Sin derechos de administrador, las colmenas del sistema, los registros de eventos y los archivos de otros usuarios aparecen como no recolectados. | Botón | Haga clic y acepte la solicitud de Windows. Desactivado mientras se ejecuta una recolección. | - |
| **Sistema en vivo** | Lee el sistema Windows en ejecución desde su volumen del sistema. Con permisos de administrador, la recolección intenta acceder directamente a NTFS y puede recurrir a la API de archivos para todo el volumen o para archivos individuales. Sin esos permisos, usa la API de archivos. Consulte el campo method de cada archivo en manifest.json. Los datos volátiles solo existen con este origen. | Opcional (por defecto: Seleccionado) | Selecciónelo para recolectar de este equipo. Escriba la salida en otra unidad, no en el volumen del sistema. | - |
| **Archivo de imagen de volumen…** | Lee una imagen de volumen NTFS, o una imagen de disco con tabla de particiones MBR (su primera partición NTFS). Las imágenes de disco GPT se rechazan: extraiga antes la partición NTFS. La imagen se abre en solo lectura. | Opcional (por defecto: No seleccionado) | Selecciónelo; en Windows se abre el selector de archivos (.dd, .img, .raw, .001, .bin o cualquier archivo). También puede escribir la ruta o soltar el archivo sobre la ventana. | - |
| **Carpeta…** | Lee una carpeta organizada como un volumen de Windows (Windows, Users) mediante la API normal de archivos, para ensayos y copias de laboratorio. | Opcional (por defecto: No seleccionado) | Selecciónelo; en Windows se abre el selector de carpetas. También puede escribir la ruta o soltar la carpeta sobre la ventana. | - |
| **ruta del archivo de imagen o de la carpeta** | El archivo de imagen o la carpeta que se va a leer. Solo aparece con Archivo de imagen de volumen y Carpeta. | Obligatorio | Escriba o pegue la ruta; se aplica cuando el campo pierde el foco. Se quitan las comillas que la rodean. | Vacía: Iniciar recolección sigue desactivado. Al hacer clic en Iniciar recolección, se rechaza una ruta que no es un archivo (imagen) o una carpeta existente (No se encontró el archivo de imagen, No se encontró la carpeta). Una imagen que no es un volumen NTFS legible detiene la ejecución con un error. |
| **Elegir…** | Abre el selector de Windows para el archivo de imagen o la carpeta del origen elegido. | Botón | En Windows, elija el archivo o la carpeta. Solo aparece con Archivo de imagen de volumen y Carpeta. | - |
| **2. Qué recolectar** | Los grupos de artefactos que se van a recolectar. Al inicio todos los grupos están marcados. | Obligatorio | Deje al menos un grupo marcado. Datos volátiles solo cuenta para el sistema en vivo. | Sin ningún grupo marcado, o solo con Datos volátiles para una imagen o una carpeta, Iniciar recolección sigue desactivado. |
| **Datos volátiles** | Conexiones, procesos, sesiones de inicio y servicios del sistema en ejecución, capturados primero y escritos como volatile/connections.json, processes.json, sessions.json y services.json. | Opcional (por defecto: Marcada) | Marque o desmarque. Desactivado para una imagen o una carpeta: los datos volátiles solo existen en el sistema en vivo. | - |
| **Registros de eventos** | Registros de eventos: cada archivo .evtx de Windows/System32/winevt/Logs. | Opcional (por defecto: Marcada) | Marque o desmarque. | - |
| **Colmenas del registro** | Colmenas del registro: SYSTEM, SOFTWARE, SAM, SECURITY y DEFAULT con sus archivos .LOG1 y .LOG2, y para cada usuario NTUSER.DAT y UsrClass.dat con sus logs. | Opcional (por defecto: Marcada) | Marque o desmarque. | - |
| **Prefetch** | Archivos prefetch: cada archivo .pf de Windows/Prefetch. | Opcional (por defecto: Marcada) | Marque o desmarque. | - |
| **Historial de navegadores** | Historial de navegadores de cada usuario: History de Edge y Chrome (con sus archivos -journal y -wal) y places.sqlite de Firefox (con sus archivos -wal y -journal). | Opcional (por defecto: Marcada) | Marque o desmarque. | - |
| **Tareas programadas** | Tareas programadas: cada archivo bajo Windows/System32/Tasks. | Opcional (por defecto: Marcada) | Marque o desmarque. | - |
| **Usuarios** | Limita los archivos de cada usuario (colmenas de usuario e historial de navegadores) a estas carpetas de perfil bajo Users. Los archivos del sistema se recolectan diga lo que diga este campo. | Opcional (por defecto: Vacío (todos los perfiles)) | Nombres de carpetas de perfil separados por comas, por ejemplo ana.ruiz, admin. Solo se ignora la diferencia entre mayúsculas y minúsculas para las letras ASCII (A-Z). Escriba las letras acentuadas exactamente como aparecen, respetando las mayúsculas y minúsculas. Se quitan los vacíos y los nombres repetidos. Se aplica cuando el campo pierde el foco. | - |
| **3. Algoritmos de hash (elija 1 o 2)** | Los algoritmos de hash que se calculan para cada archivo del paquete durante la copia, y de nuevo al releer y comparar el paquete. | Obligatorio | Seleccione uno o dos. sha256 está seleccionado al inicio. | La última casilla marcada no se puede desmarcar. Con dos marcadas, las demás casillas se desactivan. |
| **md5** | Calcula md5 de cada archivo del paquete, durante la copia y de nuevo al releer el paquete. | Opcional (por defecto: Sin marcar) | Marque o desmarque dentro del límite de uno o dos algoritmos. | - |
| **sha1** | Calcula sha1 de cada archivo del paquete, durante la copia y de nuevo al releer el paquete. | Opcional (por defecto: Sin marcar) | Marque o desmarque dentro del límite de uno o dos algoritmos. | - |
| **sha256** | Calcula sha256 de cada archivo del paquete, durante la copia y de nuevo al releer el paquete. | Opcional (por defecto: Marcada) | Marque o desmarque dentro del límite de uno o dos algoritmos. | - |
| **sha512** | Calcula sha512 de cada archivo del paquete, durante la copia y de nuevo al releer el paquete. | Opcional (por defecto: Sin marcar) | Marque o desmarque dentro del límite de uno o dos algoritmos. | - |
| **sha3-256** | Calcula sha3-256 de cada archivo del paquete, durante la copia y de nuevo al releer el paquete. | Opcional (por defecto: Sin marcar) | Marque o desmarque dentro del límite de uno o dos algoritmos. | - |
| **blake3** | Calcula blake3 de cada archivo del paquete, durante la copia y de nuevo al releer el paquete. | Opcional (por defecto: Sin marcar) | Marque o desmarque dentro del límite de uno o dos algoritmos. | - |
| **Carpeta de salida** | La carpeta que recibe la ejecución: logs/&lt;RUN-ID&gt;/ y reports/&lt;RUN-ID&gt;/ con el paquete. Use una memoria USB o un disco del perito. | Obligatorio | Escriba la ruta (se aplica cuando el campo pierde el foco) o use Examinar en Windows. No hay valor por defecto. | Vacía: Iniciar recolección sigue desactivado. Con el sistema en vivo, una carpeta en el volumen del sistema hace fallar la ejecución salvo que Permitir escribir en el volumen del sistema esté marcado. Una carpeta dentro de la carpeta de origen se rechaza antes de escribir nada. Una carpeta que no se puede crear o escribir hace fallar la ejecución. |
| **Examinar…** | Abre el selector de carpetas de Windows para la carpeta de salida. | Botón | En Windows, elija una carpeta. | - |
| **Permitir escribir en el volumen del sistema** | Permite que una recolección en vivo escriba en el volumen del sistema del equipo que se recolecta. Escribir allí puede sobrescribir datos borrados y altera el volumen; la ejecución registra el hallazgo alto OUTPUT_ON_SYSTEM_VOLUME. | Opcional (por defecto: Sin marcar) | Márquelo solo si no hay otra unidad disponible. No cambia nada para una imagen o una carpeta. | - |
| **Idioma de los informes** | El idioma del informe de estadísticas y de la revisión técnica y el resumen de cada archivo del paquete. Los formatos de custodia siguen Formato de custodia. | Opcional (por defecto: El idioma de la interfaz) | Elija English, Español, Français o Los tres (EN + ES + FR). | - |
| **Perito** | El nombre del perito en el log de auditoría y en los informes. | Opcional (por defecto: Nombre de usuario del sistema operativo) | Escriba un nombre. Si se deja vacío, se usa el nombre de usuario del sistema operativo. | - |
| **ID del caso** | Una referencia de caso opcional, registrada en el log de auditoría e impresa en los informes. | Opcional (por defecto: Vacío) | Escriba una referencia, por ejemplo CASE-2026-014. Se quitan los espacios que la rodean. | - |
| **Formato de custodia** | El formato de custodia escrito para cada archivo del paquete: Colombia da un formato en español y otro en inglés, Francia uno en francés y otro en inglés. | Opcional (por defecto: Colombia (Fiscalía)) | Elija Colombia (Fiscalía) o Francia (scellé). | - |
| **Sello de tiempo confiable** | Pide a una autoridad de sellado de tiempo RFC 3161 que selle la cabeza del log de auditoría, después de los informes de cada archivo y antes del informe de estadísticas. Esto hace una petición de red desde el equipo que se recolecta; solo se envía un hash. | Opcional (por defecto: Marcada) | Márquelo para pedirlo. Desmárquelo si el equipo debe quedar sin conexión; el log se puede sellar después con rv-triage timestamp. Para evitar también la búsqueda de actualizaciones, defina RV_NO_UPDATE_CHECK=1 antes de iniciar la aplicación. | - |
| **Dirección de la TSA** | La dirección de la autoridad de sellado de tiempo. Una petición fallida deja el sello pendiente, añade una advertencia y la recolección continúa. | Opcional (por defecto: http://timestamp.digicert.com) | Escriba una dirección http:// o https://; se puede editar mientras Sello de tiempo confiable esté marcado. Mientras Sello de tiempo confiable esté marcado, una dirección vacía mantiene desactivado Iniciar recolección; otro esquema deja el sello pendiente. | - |
| **Certificado de firma (.p12/.pfx)** | Su certificado PKCS#12 (.p12 o .pfx): con él se firma cada informe PDF. El archivo debe contener una clave privada RSA. | Opcional (por defecto: Vacío (PDF sin firmar)) | Escriba la ruta o use Examinar en Windows. | Al hacer clic en Iniciar recolección, se rechaza una ruta que no es un archivo. Un archivo que no se puede abrir con la contraseña hace fallar la ejecución. |
| **Examinar…** | Abre el selector de archivos de Windows para el certificado de firma. | Botón | En Windows, elija un archivo .p12 o .pfx. | - |
| **Contraseña del certificado** | La contraseña del certificado de firma. Se guarda solo en memoria y nunca se registra. | Opcional (por defecto: Vacío) | Escriba la contraseña si el certificado tiene una. | - |
| **Iniciar recolección** | Inicia la recolección con los ajustes mostrados; quedan bloqueados mientras se ejecuta. Los cambios de ajustes hechos hasta ahora se escriben primero en el log de auditoría de la ejecución. | Botón | Haga clic cuando haya una carpeta de salida, una ruta de origen (imagen o carpeta) y un grupo, con una dirección de la TSA mientras Sello de tiempo confiable esté marcado. La imagen o la carpeta y el certificado se comprueban al hacer clic. | - |
| **Cancelar** | Si cancela durante la copia, se descarta la copia interrumpida y se releen los archivos ya incluidos en el paquete. Si cancela durante la relectura, puede interrumpirse la verificación del archivo actual y quedar sin verificar los restantes. En ambos casos se registra la cancelación y se generan informes parciales. Cancelar no tiene efecto durante la generación de informes ni el sellado de tiempo. | Botón | Haga clic mientras se ejecuta la recolección. | - |
| **Abrir carpeta del paquete** | Abre la carpeta del paquete de la ejecución terminada. | Botón | Haga clic cuando una ejecución terminada o cancelada muestre sus resultados. | - |
| **Abrir informe de estadísticas** | Abre el informe de estadísticas HTML en el idioma de los informes (en inglés cuando se eligen los tres). | Botón | Haga clic cuando una ejecución terminada o cancelada muestre sus resultados. | - |
| **Abrir carpeta de logs** | Abre la carpeta de logs de la ejecución (log de auditoría, hashes.csv, environment.json). | Botón | Haga clic cuando una ejecución terminada o cancelada muestre sus resultados. | - |
| **Advertencias** | Lista los errores informados durante la ejecución y una petición de sello de tiempo que falló. | Opcional (por defecto: Desplegada) | Haga clic en el encabezado para plegar o desplegar la lista cuando haya advertencias. | - |
| **Solo no recolectados** | Muestra en la tabla de resultados solo los archivos que no se pudieron recolectar. El filtro solo cambia la vista. | Opcional (por defecto: Sin marcar) | Marque o desmarque. | - |

Qué escribe y muestra:

- &lt;OUT&gt;/logs/&lt;RUN-ID&gt;/ contiene audit.jsonl, audit.log, hashes.csv y environment.json, y timestamp-&lt;SEQ&gt;.tsr y timestamp-&lt;SEQ&gt;.json cuando se obtiene el sello de tiempo.
- &lt;OUT&gt;/reports/&lt;RUN-ID&gt;/package/ contiene los archivos copiados bajo artifacts/&lt;group&gt;/ con su ruta en el volumen, volatile/system.json (equipo de recolección, origen y opciones), las capturas volátiles del sistema en vivo, y manifest.csv (una fila por archivo del paquete) y manifest.json (entradas incluidas y no recolectadas).
- &lt;OUT&gt;/reports/&lt;RUN-ID&gt;/ contiene además statistics.json, statistics.&lt;LANG&gt;.html y statistics.&lt;LANG&gt;.pdf, y para cada archivo del paquete una carpeta items/&lt;NNNNN&gt;-&lt;NAME&gt;/ con technical.json, summary.json y custody.json y sus versiones .&lt;LANG&gt;.html y .&lt;LANG&gt;.pdf. Los formatos de custodia usan los idiomas del formato de custodia.
- La ventana muestra el paso, el progreso, el tiempo transcurrido, los recuentos de recolectados y no recolectados, los errores, los hallazgos por gravedad (alto / medio / bajo / info), la tabla de resultados (grupo, ruta de origen, estado, hallazgo) y las advertencias. Los cambios de ajustes y las acciones de la ayuda se escriben en el log de auditoría de la siguiente ejecución como entradas ui_\*.

La aplicación abre el origen solo para lectura y escribe sus resultados solo dentro de la carpeta de salida. Windows sigue registrando por su cuenta que el programa se ejecutó y que se conectó una unidad. Los hallazgos son señales sobre cómo se hizo cada copia, no conclusiones sobre el sistema. Si la verificación de auditoría es correcta, no se detectaron entradas editadas, borradas ni reordenadas. Detectar un truncamiento o una reescritura completa requiere un anclaje externo.
<!-- help:end -->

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
| `--out` (`-o`) | Carpeta en la unidad USB o de red. Obligatoria; se rechaza en el volumen del sistema de la máquina recolectada y dentro de la carpeta de origen. |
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
       final case-log entry: #4 9f2c…
       note: a case whose logs were all rewritten, or cut at the end with their run folders, cannot be told from an original: compare the final hash with a copy kept elsewhere
   ```

**Qué escribe:** rv-hashinv escribe la carpeta del caso; `verify-case` no escribe nada.

**Cómo leer el resultado:** `OK` (código de salida 0) significa que el registro del caso, el registro de evidencia, el
log de auditoría de cada ejecución y cada salida registrada están íntegros, y que cada elemento accesible sigue
coincidiendo con el registro. Conserve las carpetas `logs\` y `reports\` de la recolección con el expediente: registran
cómo se hizo el paquete. También es un problema una carpeta de ejecución que el log del caso no anuncia, o una ejecución terminada
cuyo final falta allí. Los elementos registrados en una ruta de red se nombran, no se abren, salvo que añada
`--allow-network-paths`: esa ruta la escribió quien creó el caso. Añada
`--tsa-ca <archivo de CA>` para comprobar también quién emitió los sellos de tiempo; sin él, es una advertencia. `BROKEN` (código de salida 3) lista cada comprobación fallida; el código de salida 1 significa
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
       truncation not excluded: the timestamp's authority was not checked against a trusted list (use --tsa-ca)
       outputs: 151 verified of 152 recorded (sha256), 1 skipped
       not re-hashed: logs/timestamp-00084.tsr (RFC 3161 token: checked by the timestamp verification)
   ```

**Qué escribe:** `timestamp-<SEQ>.tsr` (el token RFC 3161) y `timestamp-<SEQ>.json` en la carpeta de logs, y la entrada
`timestamp_obtained` en `audit.jsonl`.

**Cómo leer el resultado:** el código de salida 0 significa que el sello de tiempo se obtuvo y se registró. El código
de salida 1 significa que no se pudo alcanzar la autoridad; no cambió nada, así que inténtelo más tarde. El código de
salida 3 significa que el log falta o está roto; no se añade ningún sello de tiempo a un log con la cadena rota. Un sello de tiempo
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
