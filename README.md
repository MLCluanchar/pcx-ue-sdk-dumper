# PCX UE SDK Dumper

A read-only Unreal Engine reflection exporter for Perception PCX on Windows x64. Find a running process, follow the export as it runs, and inspect the generated type records and C++ header.

![Timeline design concept for the plum-colored export workspace](docs/design/03-timeline.png)

*AI-generated design concept. The controls, timings, and counts illustrate the intended interface.*

## The workspace

Press **Ctrl+K** to find a process by window title, executable name, or PID. The picker groups applications separately from background and Windows processes. Once you select a target, **Overview** shows the active export settings, **Timeline** shows progress and errors by stage, and **Files** lists the files produced by that run. Drag the title bar to move the workspace. At narrower widths, tabs let you switch between the process list and the inspector.

![Offline preview of the implemented process picker and export timeline](docs/pcx-dumper-workspace.png)

*Implementation preview rendered offline with the workspace's drawing code and sample data.*

Design gallery · [Process search](docs/design/01-search.png) · [Export profile](docs/design/02-profile.png) · [Results](docs/design/04-results.png)

## How the export works

| Step | What the exporter reads | What it learns |
| --- | --- | --- |
| Enumerate objects | `scan_objects()` walks the global object array (`GObjects`) in chunks and checks each object's internal index against its slot. | Which entries represent classes, structures, functions, enums, and packages. |
| Resolve names | When it encounters an `FName`, the exporter looks up its index in the name pool (`GNames`) and caches the result. | The names of objects, types, and properties. |
| Describe fields | `export_struct()` records the parent type and follows the `ChildProperties` chain to read each property's metadata. | The declaring type, field name, property type, byte offset, element size, and array dimension. |

For example, the name pool can resolve the string `Health`. The declaring class's property record tells you where that field sits and how much space it occupies. If the field is a structure, its own type record describes its members. These records describe the layout shared by instances. A character's current health is an instance value.

The exporter writes newline-delimited JSON records and generates `SDK.hpp` for browsing the recovered declarations. Objects can change during the sequential scan. Container, function, and enum records can also be incomplete. Check `sdk-errors.json` and `sdk-generation-report.json` for issues from a particular run.

## Run an export

1. Copy `pcx-ue-sdk-dumper.em`, `pcx-ue-sdk-dumper.cfg`, and `fonts/` to the PCX scripts directory, such as `My Games`.
2. Set `gnames_rva` and `gobjects_rva` in the configuration file to the relative virtual addresses for your development build. Both default to zero. Compatibility also depends on the object array, name pool, and field layouts used by your engine build.
3. Load the script in the PCX IDE, select a process, and click **Start Dump**. Exports go under `UE-SDK-Dumps/` by default. The **Files** view and the PCX log show the directory for the current run.

To display application icons, run `Refresh-PcxAppIcons.ps1` from the scripts directory, then click **Refresh**. Icons are cached locally. The bundled Nunito fonts include their [font license](fonts/nunito/LICENSE_FONT).

## Validation

Run `python validate_pcx_sdk_dumper.py` to check the script structure, read-only API constraints, expected output filenames, and configuration. The offline checks passed for the initial release. An end-to-end export in PCX is still pending for this version.
