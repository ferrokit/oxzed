# Analysis sandbox for the official ZED! client

The official client is a **Linux/amd64** binary: on Apple Silicon macOS it runs
under emulation, inside a container. None of this runs on the host, and the
container is **cut off from the network**.

## Prerequisites

The client package, not versioned, expected in `sandbox/`. Either flavour the
publisher distributes works, and the container's distribution follows it:

| package | container |
|---|---|
| `sandbox/ZEDFREE-<version>.Ubuntu22.04.amd64.deb` | `ubuntu:22.04`, installed with `dpkg` |
| `sandbox/ZEDFREE-<version>.RockyLinux9.amd64.rpm` | `rockylinux:9`, installed with `dnf` |

With several packages in `sandbox/`, name one: `PKG=<file> tools/sandbox-setup.sh`.
The script refuses to guess, because the client version is what every
observation is attached to. The format was first established on **2025.1.14**,
then on **2026.3.6**.

A container engine. The scripts take `podman` or `docker`, using `docker` only
when its daemon answers; `ENGINE=podman` forces the choice.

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
accessibility and the client, then **rebuilds the container from its own
snapshot with `--network none`**. Disconnecting it is not enough: a rootless
podman container has no named network to leave, and stayed online. It prints a
final status (X, dbus, network), and "network: cut" is the line to check.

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

The script starts the client on that archive, enters the password, waits for the
alteration warning and the catalog parsing that follows it, and prints the
verdict (accepted silently, alteration warning, or refused) with the dialogs
it based that on. Doing this by hand led twice to a wrong conclusion: the
password dialog alone says nothing, and the
script always goes all the way through.

## Creating an archive in the client

```sh
podman cp hello.txt zedrecon:/work/in/hello.txt
tools/zed-create.sh /work/out/ref.zed refuser 'password' /work/in/hello.txt
podman cp zedrecon:/work/out/ref.zed .
```

The client has no command line beyond `zed_free [container.zed | -create]`, so
the script drives its interface: the "Save As" dialog, the personal access key
wizard on a fresh sandbox (which sets the login for good) or the password
dialog afterwards, the "add files" toolbar button, then closing the tab, which
is when the client commits its hidden working copy to the archive. Written
against ZED! FREE 2026.3.6; `ADD_X`/`ADD_Y` move the toolbar click if another
version lays it out differently.

This is how the reference archives of `tests/client_2026.rs` were made, and
what showed that 2026.3.6 derives keys with PBKDF2.

## One script per command

Each command of oxzed has a script that does the same thing in the client,
on an archive that already exists. Going back and forth between the two tools
on one archive is the test that each reads what the other wrote.

| oxzed | in the client | what the script does |
|---|---|---|
| `create` | `zed-create.sh <archive> <login> <password> <file>...` | creates an archive, see above |
| `add` | `zed-add.sh <archive> <login> <password> [file]...` | adds files; without a file, only opens the archive and lists it |
| `rm` | `zed-rm.sh <archive> <login> <password> <name>...` | deletes files of the root |
| `extract` | `zed-extract.sh <archive> <login> <password> <directory>` | extracts everything into an empty directory of the container |
| `list` | `zed-info.sh <archive> <login> <password>` | prints the names listed and the "Properties" window |
| `add-user` | `zed-add-user.sh <archive> <login> <password> <new-login> <new-password>` | adds a password access |
| `rm-user` | `zed-rm-user.sh <archive> <login> <password> <login-to-remove>` | removes an access |
| `passwd` | `zed-passwd.sh <archive> <login> <password> <new-password>` | changes the password of `<login>` |

```sh
podman cp out.zed zedrecon:/work/out/out.zed
podman cp more.txt zedrecon:/work/in/more.txt
tools/zed-add.sh /work/out/out.zed alice 'password' /work/in/more.txt
tools/zed-extract.sh /work/out/out.zed alice 'password' /work/x
podman cp zedrecon:/work/out/out.zed .
```

Every path is a path inside the container. `<login>` is the access to open
the archive with: on an archive that has several, the client selects the
first by itself and answers "*This password is incorrect*" to the password of
another, so the scripts type the name into the dialog. `-` leaves the
client's selection alone.

A script stops with a non-zero status, and prints the client's message, when
the client refuses the archive, the user name, the password or the change.
It also stops when the client reports an alteration and asks whether to open
the archive all the same. With `ZED_ALTERED=open` the script answers "*Yes*"
and goes on: the archive opens read-only, and `zed-add.sh` then fails saying
that the "add files" button opens nothing. A change is committed when the tab
closes, which every script does last.

Two things the free edition does, which the scripts report as they are:

- it encrypts with 128 bits. It reads an AES-256 archive and adds files to
  it, but answers "*Feature not available in this limited edition*" when
  asked to change its accesses, as for an archive "*built from another ZED!
  edition*";
- its "Properties" window shows "*Not available*" on the "Created by" line of
  an archive that does not carry the field, which is what `oxzed create`
  writes by default.

`tools/zed-lib.sh` holds what these scripts share. The toolbar is hand-drawn
and its buttons are clicked by coordinates, as is "Delete" in the context
menu of a file; the file lists the variables that move them (`ADD_X`,
`EXTRACT_X`, `INFO_X`, `ACCESS_X`, `DELETE_DX` and their `_Y`).

## Playing a set of cases

```sh
cargo build --release
tools/zed-campaign.sh --list           # the cases
tools/zed-campaign.sh                  # all of them
tools/zed-campaign.sh oxzed-add altered
```

`zed-campaign.sh` plays cases that confront the two tools, by calling the
scripts above: each command of oxzed is followed by the client reading the
result, each action of the client by oxzed reading it, and what comes out of
an archive is compared, byte for byte, with what went in.

| cases | what they check |
|---|---|
| `oxzed-create`, `oxzed-create-aes256`, `oxzed-create-pbkdf2` | the client finds an archive of oxzed "checked and valid" and extracts its files |
| `oxzed-add`, `oxzed-rm` | the same after oxzed modified it |
| `oxzed-add-user`, `oxzed-passwd`, `oxzed-rm-user` | the client opens it with the access oxzed added or changed, and refuses the one it removed |
| `client-create` | oxzed reads an archive of the client without a warning |
| `client-add`, `client-rm` | oxzed reads an archive after the client modified it |
| `client-add-user`, `client-passwd`, `client-rm-user` | oxzed opens it with the access the client added or changed, and refuses the one it removed |
| `client-access-aes256` | the free edition refuses to change the accesses of an AES-256 archive, and still adds a file |
| `altered` | one bit of the last byte changed without a password: the client warns and, asked to open it all the same, opens it read-only and adds nothing; oxzed warns on `extract`, and `add`, `rm`, `add-user`, `passwd` and `rm-user` each refuse and leave the file as it was |
| `altered-seal-filler` | the same for one bit of the seal stream after its payload |
| `altered-no-seal-key` | the seal key taken out of `_ctlfile`: the client refuses the archive before it asks for a password; `extract` refuses it without `--allow-unsealed`, and no command modifies it |
| `altered-access-field` | the salt taken out of every access: the client refuses the archive the same way, and oxzed calls it damaged from `list` on |

The `altered*` cases change the archive with `research/tamper.rs`, an example
of the crate that needs no password:

```sh
cargo build --release --example tamper
target/release/examples/tamper out.zed byte -1        # one bit, from the end
target/release/examples/tamper out.zed seal-filler
target/release/examples/tamper out.zed seal-key
target/release/examples/tamper out.zed access-field
```
| `alternate` | one AES-256 archive that goes back and forth through every command |

It prints a line per action, `step` for one that prepares or changes an
archive and `ok` for a check, something read back and compared with what was
expected. The last line counts them apart, and the exit status is the number
of failures, a step that failed included. The
archives and one log per case stay in a directory of the host, named at the
start, and what the client saw stays in `/work/campaign/<run>` in the
container. `OXZED` names another binary than `target/release/oxzed`, and
`ZED_PASSWORD` the password of the sandbox's personal access key when it is
not the one of the examples.

A case costs between one and ten runs of the client, half a minute each.

## Mutating an archive

`research/tamper.rs` changes an archive the way someone who holds none of
its passwords can, as shown above. `research/reseal.rs` patches bytes of an
archive and recomputes the `_catalog` pair and the root digest, so that the
client's reaction is about the patched field and not about seals gone stale.

`zed_drive.py states` reports which widgets are still sensitive, of limited
use in practice, since the client's toolbar is hand-drawn and not exposed.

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

Covered by `.gitignore`: all of `sandbox/` (`.deb` and `.rpm` packages, local data),
`tests/fixtures/` (archives and plaintexts), `*.zed`, `*.pem`.

The proprietary binary must not be redistributed.
