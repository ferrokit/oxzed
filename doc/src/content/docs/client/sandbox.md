---
title: The sandbox
description: Running and driving the official Linux client in an isolated container, cut off from the network.
---

The client is a **Linux x86-64** binary. It runs in a container, **cut off
from the network**: natively on an x86-64 Linux host, under emulation on an
Apple Silicon Mac. Nothing runs on the host.

The setup is fully scripted in the repository's `tools/` folder, for `podman`
or `docker`:

```sh
tools/sandbox-setup.sh
```

The script takes the client package from `sandbox/`, which is not versioned,
and the container's distribution follows it: Ubuntu 22.04 for the `.deb`,
Rocky Linux 9 for the `.rpm`. It creates the `zedrecon` container, installs
Qt, the graphical stack, accessibility and the client, then rebuilds the
container from its own snapshot with `--network none`, and prints a final
status.

Scripts then drive the client; `tools/README.md` describes them:

| script | role |
|---|---|
| `tools/zed-open.sh` | opens an archive in the client and prints its verdict: accepted silently, alteration warning, or refused |
| `tools/zed-create.sh` | creates an archive through the client's interface |
| `tools/zed-add.sh`, `zed-rm.sh`, `zed-extract.sh`, `zed-info.sh`, `zed-add-user.sh`, `zed-rm-user.sh`, `zed-passwd.sh` | do in the client what the oxzed command of the same name does: one script per command |
| `tools/zed-campaign.sh` | plays a set of cases that confront oxzed with the client, by calling these scripts |
| `tools/zed_drive.py` | reads and clicks the client's widgets, see [the driver](#the-driver) |

## The stack

| component | role |
|---|---|
| **Xvfb** | virtual X server |
| **openbox** | window manager |
| **xcompmgr** | compositor |
| **AT-SPI** | accessibility: reading widgets without rendering |
| **xdotool** | clicks and typing at coordinates |

Each component answers a specific failure, described below.

## Four silent traps

### Install the package, do not just extract it

Started from a tree extracted with `dpkg-deb -x`, the binary looks for its
resources by **absolute path** under `/usr/share/primx/`, does not find them,
and **exits with code 0**, with no message and no log. It looks like an ignored
argument. The package must really be installed.

### A real X server

`QT_QPA_PLATFORM=offscreen` is not enough. Without a display, Qt aborts on
signal 6. Xvfb is needed.

### A window manager and a compositor

Without a window manager, the `_NET_ACTIVE_WINDOW` property does not exist:
focus and clicks do not work. Without a compositor, translucent windows are
displayed black.

### Dialog boxes do not paint

Even with all of the above, **dialogs stay empty**: black without a compositor,
transparent with one, under emulation. Ruled out: missing window manager,
missing compositor, off-screen rendering, software OpenGL and Qt's SIMD code
paths. The likely cause is Qt widget rendering under qemu emulation; on a
native x86-64 host they paint normally.

:::tip[The solution: accessibility]
Started with `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`, the client exposes its widget
tree through **AT-SPI**. One can read the text of each label, the state of each
button, the content and position of each field, without depending on a single
pixel.
:::

The main window, on the other hand, paints correctly: screenshots for it,
AT-SPI for dialogs. Toolbar buttons are hand-drawn and missing from the
accessibility tree: for them, coordinates and `xdotool`.

Two habits of the 2026.3.6 interface matter when scripting it: the file list
loads **100 entries at a time**, so it must be scrolled to its end before
"select all" means all; and a change is only committed to the archive when
its **tab is closed**.

## The driver

`tools/zed_drive.py` wraps AT-SPI access:

| command | effect |
|---|---|
| `zed_drive.py dump` | tree of visible widgets |
| `zed_drive.py fields` | input fields, content and coordinates |
| `zed_drive.py click <role> <name>` | click by role and name |
| `zed_drive.py geom <role> [name]` | position of elements |

Password fields always report as empty: AT-SPI hides their content. This is not
a sign of a failed input.

## Confinement

The container has **no network**: no DNS resolution and no outgoing
connection. It is rebuilt with `--network none` rather than disconnected,
because a rootless podman container has no named network to leave and stayed
online. The client works perfectly this way; it opens and decrypts
archives offline.

## After a restart

Only a container's file system persists; its background processes die. Restart
the graphical stack:

```sh
podman start zedrecon && podman exec -d zedrecon /usr/local/bin/xstart
```

On macOS with podman, the virtual machine hosting the containers also stops
with the host: `podman machine start`.
