> La versión de referencia es la inglesa ([usage-gui.md](usage-gui.md)); esta traducción la sigue.

# Usar la aplicación de escritorio (Windows 10/11)

`rv-triage-gui.exe` es la pantalla de recolección: el mismo motor que `rv-triage collect`, el mismo paquete, los mismos
logs e informes. Ejecútela desde la memoria USB, junto a `rv-triage.exe`. Qué hace cada control y qué escribe, tarea
por tarea: [quick-guide.es.md](quick-guide.es.md).

![La pantalla de recolección tras un ensayo sobre una carpeta de origen](images/gui-main.png)

*La captura se genera sin pantalla con `cargo run -p rv-triage-gui --example triage_screenshot -- docs/images/gui-main.png`:
una carpeta de origen sintética (`alex.demo`, `sam.demo` son perfiles inventados), sin elevación, SHA-256 + BLAKE3; un
registro de eventos se mantuvo abierto sin compartir durante la ejecución, de ahí la fila `NOT_COLLECTED_LOCKED`.*

## Cómo usar la ayuda de la aplicación

Seleccione **Cómo usar** a la derecha de la barra superior. El panel muestra la finalidad, los pasos, los campos, los
botones y las rutas de salida de la pantalla de recolección. Los campos obligatorios llevan un ` *`. Pase el puntero
sobre un campo o botón para ver para qué sirve. Seleccione **Cerrar** o pulse Escape para volver al formulario.

**Abrir la guía** abre la [guía rápida](quick-guide.es.md) instalada en el idioma de la interfaz si el archivo está
presente. Abrir la ayuda, abrir la guía y cerrar la ayuda quedan en espera para el log de auditoría de la siguiente
ejecución (`ui_help_opened`, `ui_help_guide_opened`, `ui_help_closed`).

```mermaid
flowchart LR
    B["Cómo usar (barra superior)"] --> P["Ayuda de la pantalla de recolección"]
    P --> S["Finalidad y pasos"]
    P --> F["Campos y botones"]
    P --> O["Paquete, logs e informes"]
    P --> G["Abrir la guía"]
    D["Datos de ayuda traducidos"] --> P
    D --> Q["Tabla de campos de la guía rápida"]
    D --> T["Descripciones emergentes y marcas de obligatorio"]
```

Durante una ejecución, la ventana ignora los archivos y carpetas que se suelten en ella y muestra un aviso. Si el proceso de trabajo se detiene de forma inesperada, la aplicación marca la ejecución como fallida. Su carpeta está incompleta.

## Flujo de trabajo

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

## La ventana

| Zona | Qué hace |
| --- | --- |
| Cabecera | Idioma de la interfaz (English, Español, Français; se puede cambiar en cualquier momento), versión, la nota de que cada acción se audita |
| Banda de elevación | Verde *Administrador: los archivos bloqueados se leen directamente del volumen NTFS*, o ámbar *Sin permisos de administrador: las colmenas del sistema, los registros de eventos y los archivos de otros usuarios figurarán como no recolectados* con **Reiniciar como administrador** (los ajustes elegidos en esta ventana no se conservan) |
| 1. Origen | **Sistema en vivo** (por defecto), **Archivo de imagen de volumen…** o **Carpeta…** con un campo de ruta y *Elegir…*; una carpeta o imagen soltada sobre la ventana pasa a ser el origen |
| 2. Qué recolectar | Datos volátiles, registros de eventos, colmenas del registro, prefetch, historial de navegadores, tareas programadas (todo marcado por defecto). Los datos volátiles aparecen en gris para una imagen o una carpeta. **Usuarios**: nombres de carpetas de perfil, separados por comas (vacío = todos los usuarios) |
| 3. Algoritmos de hash | Marque 1 o 2 (por defecto sha256); un tercero se rechaza con una ayuda emergente |
| 4. Paquete e informes | **Carpeta de salida** (obligatoria; "una unidad extraíble o del perito"), **Permitir escribir en el volumen del sistema** (con el aviso ámbar), idioma de los informes (o los tres), perito (por defecto: usuario del SO), id del caso |
| 5. Confianza | Formato de custodia (Colombia / Francia), sello de tiempo confiable activado o no y URL de la TSA, certificado de firma (`.p12`/`.pfx`) y su contraseña |
| Iniciar recolección / Cancelar | Iniciar está desactivado hasta que se fija una carpeta de salida, se da la ruta de la imagen o carpeta cuando se elige ese origen y se selecciona al menos un grupo; se muestra el motivo. Cancelar durante la copia elimina la copia incompleta y se vuelven a leer los archivos ya incluidos en el paquete. Cancelar durante la relectura la interrumpe. Cerrar la ventana durante una ejecución también la cancela. La ventana sigue abierta hasta completar el paquete parcial, los informes y el registro de auditoría (una solicitud de sello de tiempo pendiente puede tardar hasta 15 segundos, y un archivo en un almacenamiento que no responde, más). Si la propia ejecución falla, se muestra el error y hay que cerrar la ventana otra vez. |
| Progreso | Archivos hechos / total durante la copia, luego bytes durante la relectura; tiempo transcurrido y una estimación; el paso en curso |
| Panel final | Conteos (recolectados, no recolectados, archivos, errores, hallazgos high/medium/low/info), **Abrir carpeta del paquete**, **Abrir informe de estadísticas**, **Abrir carpeta de logs**, y la indicación de registrar el paquete con rv-hashinv |
| Resultados | Una fila por artefacto: grupo, ruta de origen, estado (Recolectado / No recolectado), el hallazgo más severo con su título; filtro **Solo no recolectados**. "Los hallazgos son señales sobre cómo se hizo cada copia, no conclusiones sobre el sistema." |

## Qué registra la GUI

Cada ajuste cambiado antes de una ejecución se guarda con su hora (`at_utc`) y se escribe al principio del log de
auditoría de esa ejecución, antes de `environment_recorded`; luego `ui_start_clicked` registra la configuración
completa. Código: [src/gui/src/state.rs](../src/gui/src/state.rs).

| Acción | Detalles |
| --- | --- |
| `ui_source_changed` | `kind` (live, image, folder), `path` |
| `ui_groups_changed`, `ui_users_changed` | los grupos; la lista de usuarios |
| `ui_hash_selection_changed` | los algoritmos |
| `ui_output_folder_changed`, `ui_allow_system_volume_changed` | la ruta; `allowed` |
| `ui_language_changed`, `ui_interface_language_changed` | idioma de los informes; idioma de la interfaz |
| `ui_examiner_changed`, `ui_case_id_changed` | los nuevos valores |
| `ui_jurisdiction_changed`, `ui_timestamp_changed`, `ui_signing_certificate_changed` | los ajustes de confianza (nunca la contraseña) |
| `ui_result_filter_changed` | el filtro *Solo no recolectados* (registrado en la siguiente ejecución) |
| `ui_restart_as_admin_clicked`, `ui_restart_as_admin_failed` | solicitud de elevación; el error cuando se rechazó la ventana UAC (la ventana sigue abierta) |
| `ui_restarted_as_admin` | en la nueva ventana elevada: `requested_at_utc` (pasado como `--elevation-requested-at`), `elevated` |
| `ui_launch_argument_ignored` | un argumento de inicio que no se usó: `--case-dir` (una recolección escribe un paquete), un segundo origen, `--case-dir` sin carpeta |
| `ui_start_clicked` | algoritmos, idioma, tipo y ruta del origen, grupos, usuarios, allow_same_volume, elevación, out_dir, jurisdicción, sello de tiempo, firma de PDF |
| `run_cancelled`, `run_finished` | Al cerrar la ventana durante una ejecución se registra `run_cancelled` si se interrumpió la copia o la relectura, y después `run_finished` |

Las acciones `ui_*` registradas pertenecen a la siguiente ejecución que empiece; se borran cuando empieza.

## Argumentos de inicio

| Argumento | Efecto |
| --- | --- |
| una ruta de carpeta o de imagen (o soltarla sobre el icono del `.exe`) | pasa a ser el origen (carpeta → *Carpeta*, archivo → *Archivo de imagen de volumen*); solo se usa la primera |
| `--case-dir <CASE>` | se ignora y se registra (RV Hub lo pasa a todas las herramientas; registre el paquete con rv-hashinv) |
| `--elevation-requested-at=<UTC>` | lo fija *Reiniciar como administrador* para la nueva ventana |

## Mismos resultados que la línea de comandos

La GUI construye el mismo `RunConfig` que `rv-triage collect` (`frontend: gui` en `run_started`), ejecuta el motor en un
hilo de trabajo y muestra sus eventos. El paquete, los hashes, los hallazgos y los informes son los mismos; solo
difieren las entradas `ui_*` y el nombre de la interfaz.
