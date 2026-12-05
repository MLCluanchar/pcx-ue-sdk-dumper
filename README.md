# PCX UE SDK Dumper

A read-only Unreal Engine reflection exporter for Perception PCX on Windows x64. Find a running process, follow the export as it runs, and inspect the generated type records and C++ header.

![The Timeline tab shows the Functions stage in progress alongside the process list](docs/pcx-dumper-workspace.png)

*The workspace previews below were rendered offline from recorded drawing commands using sample processes and export data.*

## The workspace

Press **Ctrl+K** to find a process by window title, executable name, or PID. The picker groups applications separately from background and Windows processes. Once you select a target, **Overview** shows the active export settings, **Timeline** shows progress and errors by stage, and **Files** lists the files produced by that run. Drag the title bar to move the workspace. At narrower widths, tabs let you switch between the process list and the inspector.

### From process search to export

| Find a process | Review the export profile |
| --- | --- |
| [![Keyboard search with matching processes and PIDs](docs/previews/search.png)](docs/previews/search.png) | [![Overview tab with a selected process, included record types, and output directory](docs/previews/profile.png)](docs/previews/profile.png) |

After a run, **Files** lists the generated artifacts alongside elapsed time, type count, and issue count.

![Completed sample export with the generated header, JSON records, and reports](docs/previews/files.png)

### Compact layout

At 320 × 280 pixels, the inspector shows one view at a time. These three states show an individual timeline stage, the output list, and the message shown when the selected process exits.

| Timeline | Files | Process unavailable |
| --- | --- | --- |
| ![Compact timeline with Objects selected](docs/previews/compact.png) | ![Compact output list with file formats](docs/previews/compactFiles.png) | ![Failed run with the process unavailable message](docs/previews/error.png) |

## How the export works

| Step | What the exporter reads | What it learns |
| --- | --- | --- |
| Enumerate objects | `scan_objects()` walks the global object array (`GObjects`) in chunks and checks each object's internal index against its slot. | Which entries represent classes, structures, functions, enums, and packages. |
| Resolve names | When it encounters an `FName`, the exporter looks up its index in the name pool (`GNames`) and caches the result. | The names of objects, types, and properties. |
| Describe fields | `export_struct()` records the parent type and follows the `ChildProperties` chain to read each property's metadata. | The declaring type, field name, property type, byte offset, element size, and array dimension. |

For example, the name pool can resolve the string `Health`. The declaring class's property record tells you where that field sits and how much space it occupies. If the field is a structure, its own type record describes its members. These records describe the layout shared by instances. A character's current health is an instance value.

The exporter writes newline-delimited JSON records and generates `SDK.hpp` for browsing the recovered declarations. Objects can change during the sequential scan. Container, function, and enum records can also be incomplete. Check `sdk-errors.json` and `sdk-generation-report.json` for issues from a particular run.

## Run an export

1. Copy `pcx-ue-sdk-dumper.em` and `fonts/` to the PCX scripts directory, such as `My Games`.
2. Load the script in the PCX IDE, select the process for your development build, and click **Start Dump**. Starting with v0.2.0, the dumper locates `GNames` and `GObjects` automatically before continuing with its existing validation.
3. Open **Files** or check the PCX log for the output directory. Exports go under `UE-SDK-Dumps/` by default.

If automatic lookup fails, the status message names the missing global. You can provide a known relative virtual address for either global in the optional `pcx-ue-sdk-dumper.cfg`. Leave `gnames_rva` or `gobjects_rva` at `0` to keep automatic lookup enabled for that entry. Compatibility depends on the name pool, object array, and field layouts in your engine build.

To display application icons, run `Refresh-PcxAppIcons.ps1` from the scripts directory, then click **Refresh**. Icons are cached locally. The bundled Nunito fonts include their [font license](fonts/nunito/LICENSE_FONT).

## Validation

Run `python validate_pcx_sdk_dumper.py` to check the script structure, read-only API constraints, expected output filenames, and configuration. The offline checks passed for the initial release. An end-to-end export in PCX is still pending for this version.
