# IPC Inspector

**Expose. Explore. Explain.**

IPC Inspector is a read-only browser for several native Linux inter-process communication mechanisms: anonymous pipes, named FIFOs, Unix-domain sockets, POSIX message queues and System V IPC objects.

Current release: **0.0.15**

Repository: <https://github.com/linspectacles/ipc-inspector>

<p align="center">
  <a href="https://github.com/linspectacles/linspectacles/blob/main/screenshots/applets/ipc-inspector.png">
    <img
      src="https://raw.githubusercontent.com/linspectacles/linspectacles/main/screenshots/applets/ipc-inspector.png"
      alt="IPC Inspector screenshot"
      width="900"
    >
  </a>
</p>

## Overview

IPC Inspector brings several Linux IPC inventories into one specialist applet while preserving the fact that they are different kernel interfaces with different semantics.

IPC Inspector is inspired in part by **Microsoft Sysinternals PipeList** and the object-inspection spirit of **WinObj**. The LinSpectacles version follows Linux-native IPC mechanisms—pipes, FIFOs, Unix sockets, POSIX queues and System V IPC—rather than Windows object-manager semantics.

Each view has its own lazily acquired snapshot and acquisition time. Switching views does not silently refresh previously acquired data; Refresh updates only the active inventory.

## Highlights

- **Pipes** — anonymous `pipe:[inode]` objects discoverable through accessible process file descriptors.
- **FIFOs** — active named FIFOs plus an explicit bounded folder scan for dormant FIFO nodes.
- **Unix Sockets** — sockets visible in the current network namespace with accessible process-FD correlation.
- **POSIX Queues** — queues visible through the current `/dev/mqueue` view and read-only queue attributes where permitted.
- **SysV IPC** — shared memory, semaphore sets and message queues from `/proc/sysvipc/*`.
- Reader/writer/reference counts for accessible pipe/FIFO process references.
- FIFO folder scans never follow symlinks and recursive scans stay on the selected starting device.
- Current IPC/network namespace identity is reported as provenance only; the applet never enters another namespace.
- Independent per-view search, filters, sorting, columns and Metadata Details.
- No IPC object creation, connection, removal, permission change, send or receive operations.

## Data sources and acquisition

### Pipes and FIFOs

Active pipe/FIFO references are correlated through accessible `/proc/<pid>/fd/*` links and fdinfo. A user can additionally choose **Scan Folder…** in the FIFO view to discover FIFO filesystem nodes that are not currently open. **Active Only** removes that explicit folder-scan scope.

### Unix Sockets

The applet reads `/proc/net/unix` for sockets visible in the current network namespace and correlates socket inodes with process file descriptors that the current user can inspect.

### POSIX Queues

Queues are discovered through `/dev/mqueue`; `mq_getattr()` is used read-only where permitted, with pseudo-file notification metadata used where available.

### System V IPC

`/proc/sysvipc/shm`, `/proc/sysvipc/sem` and `/proc/sysvipc/msg` provide the visible System V objects in the current IPC namespace.

## Interface

A top-level View dropdown selects Pipes, FIFOs, Unix Sockets, POSIX Queues or SysV IPC. Context-only FIFO actions appear only when applicable. Options provides Appearance, Sources, Export and About, with standard Plain Text / CSV / JSON / Markdown export.

## Read-only and scope boundaries

IPC Inspector does not use `lsof`, `ss`, `netstat`, `ipcs`, `ipcrm`, `nsenter`, `setns`, `unshare`, Docker or Podman as inventory backends. It never creates, removes, connects to, sends to, receives from, resizes or changes permissions on IPC objects.

## Useful keyboard shortcuts

| Command | Shortcut |
| --- | --- |
| Show / hide Metadata Details | `F3` |
| Toggle Horizontal / Vertical details layout | `Ctrl+L` |
| Refresh active inventory / snapshot | `Shift+F5` |
| Options | `Ctrl+/` |

The in-application interface remains authoritative for context-specific actions that do not have a global shortcut.

## Running from source

The current source is directly runnable on Linux. Runtime requirements are deliberately kept separate from distribution packaging:

- Python 3.
- PyQt6 for the graphical interface.
- Linux with procfs; individual IPC views also depend on the corresponding kernel interface being mounted/exposed, such as `/dev/mqueue` for POSIX queues.

A local virtual environment is a straightforward way to run the applet without installing its Python GUI dependency into the system Python environment:

The standalone launcher imports the `linspectacles_ipc_inspector` package. If your extracted source folder has a different name (for example, `ipc-inspector-main` after downloading from GitHub), rename it to `linspectacles_ipc_inspector` first. Run the following commands from its parent directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install PyQt6
python3 linspectacles_ipc_inspector/standalone.py
```

If PyQt6 is already provided by the Python environment you intend to use, the virtual-environment step is optional.

The standalone launcher is the canonical direct source entrypoint in this source package.

## LinSpectacles Hub

This applet can run independently, but it can also be installed and used inside **[LinSpectacles Hub](https://github.com/linspectacles/linspectacles-hub)**.

LinSpectacles Hub is the optional workbench for the LinSpectacles applet family. It provides shared applet discovery, navigation and management while each inspector remains independently runnable.

To install a portable or user applet through the Hub, open **Configuration... → Applets** and add the applet ZIP. Once discovered, the applet can be enabled and opened from the Hub navigation.

System-installed applets are discovered by the Hub from its system applet store and remain managed by the system package manager.

## Source layout and LinSpectacles integration

The applet source is contained in:

```text
linspectacles_ipc_inspector/
├── __init__.py
├── applet.json
├── LICENSE
├── README.md
├── standalone.py
└── ipc_inspector/
    ├── __init__.py
    ├── _support.py
    ├── applet.py
    ├── icon.png
    ├── ipc_data.py
    └── README.md
```

`applet.json` provides the LinSpectacles applet identity and entrypoint metadata, while `create_applet()` in `applet.py` provides the host-loadable widget factory. `standalone.py` launches the same applet as an independent window.

## Configuration

UI preferences are stored through Qt `QSettings` under the `brunonlinespace` organisation and the applet’s application name. IPC Inspector saves the selected inventory, per-inventory column widths, visibility and sorting, splitter sizes for each layout, and Metadata Details visibility and layout.

The applet does not use configuration persistence as a path to modify the inspected Linux subsystem.

## Scope

IPC Inspector owns IPC-object inspection in the current namespaces. Namespace identity/membership belongs to Namespace Inspector, and packet/network traffic capture is outside scope.

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).

## Links

- LinSpectacles organisation: <https://github.com/linspectacles/>
- LinSpectacles Hub: <https://github.com/linspectacles/linspectacles-hub>
- LinSpectacles Fedora COPR: <https://copr.fedorainfracloud.org/coprs/brunonlinespace/linspectacles/>
- Repository: <https://github.com/linspectacles/ipc-inspector>
- Issues: <https://github.com/linspectacles/ipc-inspector/issues>

<p align="center">
  <a href="https://github.com/linspectacles/ipc-inspector">
    <img
      src="ipc_inspector/icon.png"
      alt="IPC Inspector"
      width="256"
    >
  </a>
</p>
