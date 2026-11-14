# IPC Inspector 0.0.12

Read-only LinSpectacles applet for Linux inter-process communication objects.

## 0.0.12

- Corrects Metadata Details rendering to use the Kernel Modules-authoritative `clear_info()` + `append_info()` cursor path so the host-applied Metadata Details font is respected.
- No metadata content, acquisition, filtering, layout, styling, Sources, Options, or export behaviour changes.

## 0.0.11

- Corrects `Search:`, `Reference:`, and `View:` to the authoritative Kernel Modules label weight: `font-weight: 600;`.
- Preserves the existing treatment of the other inventory-specific filter labels.
- No other UI or functional changes.

## 0.0.9

- `Search:`, `Reference:`, and `View:` labels use normal font weight.
- No other UI or functional changes.

## 0.0.8

- Matches the established Block Devices Metadata geometry when toggling orientation: vertical layout uses a top gap of `8` px and no left gap; horizontal layout uses the existing left gap of `8` px and no top gap.
- No splitter defaults, persistence keys, inventory behavior, or other UI/functionality changes.

## 0.0.7

- Applies the established Kernel Modules alternate-row stylesheet fix exactly: `alternate-background-color: #252526;`.
- No other UI or functional changes.

## 0.0.6

- Replaces the stale pre-LinSpectacles application icon with the official current LinSpectacles green-spectacles logo used by the current applet family.
- No functional or UI changes.

## 0.0.4

- Corrects the **Options → Sources** tab to the established LinSpectacles Sources presentation: metadata-font canvas, dark `#151719` background, `#333333` border, blue `#9cdcfe` section headings, and neutral source text.
- Removes the bespoke IPC-only HTML/path colouring and oversized Sources heading treatment.
- No IPC acquisition, inventory, filtering, export, dropdown, or contextual-action behaviour changes.

## 0.0.3

- Establishes the applet under the **LinSpectacles** identity.
- Applet ID: `linspectacles-ipc-inspector`.
- Extracted/source package folder: `linspectacles_ipc_inspector`.
- Repository: `https://github.com/linspectacles/ipc-inspector`.
- Technical organisation ID remains `linspectacles`.
- Replaces the former Inventory radio-button row with a top-level **View:** dropdown for Pipes, FIFOs, Unix Sockets, POSIX Queues, and SysV IPC.
- Context-only FIFO actions are hidden whenever they are not applicable rather than remaining visible in a disabled state.

## Inventories

- **Pipes** — active anonymous `pipe:[inode]` objects discoverable through accessible process file descriptors, with visible reader/writer/read-write references.
- **FIFOs** — active named FIFOs through process file descriptors, plus an explicit bounded **Scan Folder…** operation that can add dormant FIFO nodes from a selected directory. Folder scans never follow symlinks; recursive scans stay on the selected directory's starting device. **Active Only** clears the folder-scan scope.
- **Unix Sockets** — Unix-domain sockets visible in the current network namespace, with accessible process-FD correlation.
- **POSIX Queues** — POSIX message queues visible through the current `/dev/mqueue` view, with read-only queue attributes where permitted.
- **SysV IPC** — shared-memory segments, semaphore sets, and message queues visible through `/proc/sysvipc/*` in the current IPC namespace.

Each inventory has an independent completed snapshot and acquisition time. Inventories are acquired lazily; returning to a previously acquired inventory does not refresh it. **Shift+F5** or **Refresh** refreshes only the active inventory. If a FIFO folder scan has been explicitly selected during the current run, Refresh repeats that same bounded scan until **Active Only** is chosen. The folder-scan scope is not persisted across launches.

## Sources

- Pipes: `/proc/<pid>/fd/*`, `/proc/<pid>/fdinfo/<fd>`, `/proc/<pid>/comm`, `/proc/<pid>/status`
- FIFOs: the same procfs sources for active references, plus an explicitly selected filesystem directory for dormant FIFO discovery
- Unix sockets: `/proc/net/unix` plus `/proc/<pid>/fd/*` for visible process-reference correlation
- POSIX queues: `/dev/mqueue`, `mq_getattr()` through libc, and read-only mqueue pseudo-file notification metadata where available
- SysV IPC: `/proc/sysvipc/shm`, `/proc/sysvipc/sem`, `/proc/sysvipc/msg`
- Scope provenance only: `/proc/self/ns/ipc` and `/proc/self/ns/net`

IPC Inspector never enters another namespace and never inventories namespace identity or process namespace membership. Those remain the responsibility of Namespace Inspector.

No `lsof`, `ss`, `netstat`, `ipcs`, `ipcrm`, `nsenter`, `setns`, `unshare`, Docker/Podman, or subprocess inventory is used. The applet never creates, removes, connects to, sends to, receives from, resizes, or changes permissions on IPC objects. The FIFO folder scan is read-only, symlink-non-following, and cannot silently expand beyond its explicit selected root/device boundary.

## Shortcuts

- **F3** — show/hide Metadata Details
- **Ctrl+L** — toggle Horizontal/Vertical layout
- **Ctrl+/** — Options
- **Shift+F5** — refresh the active inventory

GNU GPLv3 or later.
