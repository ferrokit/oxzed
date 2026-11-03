# Analysis sandbox for the official ZED! client

The official client is a **Linux/amd64** binary: on Apple Silicon macOS it runs
under emulation, inside a container. None of this runs on the host, and the
container is **cut off from the network**.

## Prerequisites

The `.deb` package, not versioned, expected in `sandbox/`:

```
sandbox/ZEDFREE-2025.1.14.Ubuntu22.04.amd64.deb
```

A container engine. The scripts take `podman` or `docker`, preferring `docker`
when both are installed; `ENGINE=podman` forces the choice.

On macOS, containers need a virtual machine, to be restarted after every host
reboot:

```sh
podman machine start
```

On a Linux host, podman is native and there is no machine to start.

## Setting up the sandbox

```sh
tools/sandbox-setup.sh
```

The script creates the `zedrecon` container, installs Qt, the graphical stack,
accessibility and the client, then **removes the container from the network**.
It prints a final status (X, dbus, network).

After a container restart, only files persist: restart the graphical stack.

```sh
podman start zedrecon && podman exec -d zedrecon /usr/local/bin/xstart
```

## Starting the client

```sh
docker exec -d zedrecon bash -c 'export DISPLAY=:99 \
    QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 \
    DBUS_SESSION_BUS_ADDRESS=$(cat /tmp/dbus.addr); exec /usr/bin/zed_free'
```

## Opening an archive and reading the verdict

```sh
podman cp out.zed zedrecon:/work/oracle/out.zed
tools/zed-open.sh /work/oracle/out.zed 'password'
```

## Driving it

```sh
docker exec zedrecon bash -c 'export DISPLAY=:99 \
    DBUS_SESSION_BUS_ADDRESS=$(cat /tmp/dbus.addr); zed_drive.py dump'
```

| command | effect |
|---|---|
| `zed_drive.py dump` | widget tree: dialogs, labels, buttons |
| `zed_drive.py fields` | input fields, content and coordinates |
| `zed_drive.py click <role> <name>` | click by role and name |
| `zed_drive.py geom <role> [name]` | position of elements |

## The four pitfalls, and why the stack is what it is

Each one cost time; the setup solves them, but it is worth knowing they exist.

1. **Really install the package.** Started from a merely extracted tree
   (`dpkg-deb -x`), the binary looks for its resources by absolute path
   (`/usr/share/primx/...`), does not find them, and **silently exits with code
   0**: no message, no log. It looks like an ignored argument.

2. **A real X server is needed.** `QT_QPA_PLATFORM=offscreen` is not enough;
   with no display at all, Qt aborts on signal 6.

3. **A window manager and a compositor are needed.** Without openbox there is
   no `_NET_ACTIVE_WINDOW`: focus and clicks do not work. Without xcompmgr,
   translucent windows are black.

4. **Dialogs do not paint**, even so: black without a compositor, transparent
   with one. Ruled out: no WM, no compositor, `offscreen` versus a real X
   server, software OpenGL, and Qt's SIMD paths (`QT_NO_CPU_FEATURE`).
   Remaining likely cause: Qt widget rendering under qemu-user. **AT-SPI is
   what solves the problem**: it gives the content of dialogs without
   depending on a single pixel.

Corollary: screenshots for the main window, which paints fine; AT-SPI for
dialogs. Toolbar widgets are hand-drawn and not exposed: coordinates and
`xdotool` for those.

## On a Linux x86-64 host (secureblue and other Fedora Atomic images)

This is the interesting terrain: the client is a **Linux/amd64** binary, so on an
x86-64 host it runs **natively**.

**The emulation pitfalls disappear.** Pitfall 4 above, dialogs that do not
paint, was attributed to Qt widget rendering under `qemu-user`. Natively, the
screenshots should work, and AT-SPI stops being the only way in. Each oracle run
also stops costing a minute of emulation.

### Working from a distrobox

The base image is immutable and the Rust toolchain does not belong in an
rpm-ostree overlay for this, so the build lives in a distrobox:

```sh
distrobox create --name dev --image fedora:41
distrobox enter dev
sudo dnf install -y gcc                # the linker cargo needs
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
cargo test
```

distrobox shares `$HOME` at the same path inside and out, so the repository and
every path in it means the same thing on both sides. That matters below.

**The analysis container goes on the host's podman, not on a nested one.** From
inside the distrobox:

```sh
ENGINE="distrobox-host-exec podman" tools/sandbox-setup.sh
ENGINE="distrobox-host-exec podman" tools/zed-open.sh /work/oracle/out.zed 'pw'
```

The scripts detect that they are running inside a container (`/run/.containerenv`)
and reach for `distrobox-host-exec` on their own, so in practice `ENGINE` only
needs setting when the guess is wrong. They accept a **multi-word** engine for
exactly this reason.

:::caution[Do not turn `zedrecon` itself into a distrobox]
It is tempting: an Ubuntu distrobox would run the `.deb` natively with the
host's X server, and no inner Xvfb. But distrobox exists to *integrate*: it
shares `$HOME`, the network, and devices by design. The analysis sandbox wants
the opposite, and `sandbox-setup.sh` ends by **cutting the container off the
network** precisely so the client cannot reach anything. Keep the two apart:
distrobox to build, a plain confined podman container to run the client.
:::

**SELinux.** The scripts move files with `podman cp` rather than bind mounts, so
the usual relabelling trouble (`:z` / `:Z`) does not arise.

**One nesting caveat.** `podman cp` runs on the *host*, so the paths handed to it
are resolved there. Because distrobox shares `$HOME` at the same path, copying
out of the repository works unchanged; a file written anywhere else, `/tmp`
inside the box is not the host's `/tmp`, will not be found.

## What must not be versioned

Covered by `.gitignore`: all of `sandbox/` (`.deb` packages, local data),
`tests/fixtures/` (archives and plaintexts), `*.zed`, `*.pem`.

The proprietary binary must not be redistributed.
