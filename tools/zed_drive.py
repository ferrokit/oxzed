#!/usr/bin/env python3
"""Drives the official ZED! client through accessibility (AT-SPI).

The client is a Qt application whose **dialogs do not paint** under x86
emulation: black without a compositor, transparent with one. Screenshots are
therefore useless for them. AT-SPI sidesteps the problem entirely by giving
access to the widget tree (label text, buttons, input fields) without
depending on rendering.

Toolbar widgets, however, are hand-drawn and **not exposed**: for those,
coordinates and `xdotool` are needed. The main window paints correctly, so
screenshots for it, AT-SPI for dialogs.

Usage, inside the container:

    export DISPLAY=:99 DBUS_SESSION_BUS_ADDRESS=$(cat /tmp/dbus.addr)
    zed_drive.py dump                      # tree of visible widgets
    zed_drive.py fields                    # input fields + coordinates
    zed_drive.py click "push button" "OK"  # click by role and name
    zed_drive.py states                    # which widgets are still sensitive
    zed_drive.py geom "push button"        # position of named buttons
"""

import sys

import pyatspi


def app_root():
    """Accessible root of the ZED! client."""
    for app in pyatspi.Registry.getDesktop(0):
        name = (getattr(app, "name", "") or "").lower()
        if "zed" in name:
            return app
    return None


def visible(node):
    try:
        return node.getState().contains(pyatspi.STATE_SHOWING)
    except Exception:
        return False


def walk(node, depth=0):
    try:
        role = node.getRoleName()
        name = (node.name or "").strip()
    except Exception:
        return
    text = ""
    try:
        t = node.queryText()
        text = t.getText(0, t.characterCount)[:120].replace("\n", " ")
    except Exception:
        pass

    mark = "V" if visible(node) else "-"
    interesting = role in (
        "dialog", "push button", "text", "check box", "radio button",
        "frame", "label", "page tab", "table cell", "list item",
    )
    if name or text or interesting:
        extra = f" txt={text!r}" if text and text != name else ""
        print("  " * depth + f"{mark} [{role}] {name!r}{extra}")

    for i in range(node.childCount):
        try:
            walk(node.getChildAtIndex(i), depth + 1)
        except Exception:
            pass


def find(node, role=None, name=None, only_visible=True):
    found = []

    def rec(x):
        try:
            r = x.getRoleName()
            nm = (x.name or "").strip()
        except Exception:
            return
        if (not only_visible or visible(x)) \
                and (role is None or r == role) \
                and (name is None or name.lower() in nm.lower()):
            found.append(x)
        for i in range(x.childCount):
            try:
                rec(x.getChildAtIndex(i))
            except Exception:
                pass

    rec(node)
    return found


def editable_fields(node):
    """Visible input fields, with their content and position.

    Password fields return an empty string: AT-SPI masks them. This is
    normal, and not a sign that typing failed.
    """
    out = []

    def rec(x):
        try:
            st = x.getState()
            if st.contains(pyatspi.STATE_EDITABLE) and st.contains(pyatspi.STATE_SHOWING):
                e = x.queryComponent().getExtents(pyatspi.DESKTOP_COORDS)
                try:
                    t = x.queryText()
                    cur = t.getText(0, t.characterCount)
                except Exception:
                    cur = ""
                out.append((x.getRoleName(), x.name or "", cur, e))
        except Exception:
            pass
        for i in range(x.childCount):
            try:
                rec(x.getChildAtIndex(i))
            except Exception:
                pass

    rec(node)
    return out


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2

    root = app_root()
    if root is None:
        print("no accessible ZED! application, is the client running, "
              "and was it started with QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1?")
        return 1

    cmd = sys.argv[1]

    if cmd == "dump":
        walk(root)

    elif cmd == "fields":
        for role, name, cur, e in editable_fields(root):
            print(f"[{role}] name={name!r} cur={cur!r} "
                  f"x={e.x} y={e.y} w={e.width} h={e.height}")

    elif cmd == "geom":
        role = sys.argv[2]
        name = sys.argv[3] if len(sys.argv) > 3 else None
        for c in find(root, role, name):
            e = c.queryComponent().getExtents(pyatspi.DESKTOP_COORDS)
            print(f"{c.getRoleName()} {c.name!r} -> "
                  f"x={e.x} y={e.y} w={e.width} h={e.height}")

    elif cmd == "states":
        # Read-only mode shows up as widgets losing SENSITIVE: the alteration
        # warning is one signal, this is the one that says what it cost.
        def rec(node, depth=0):
            try:
                role = node.getRoleName()
                name = (node.name or "").strip()
                st = node.getState()
            except Exception:
                return
            if role in ("push button", "check box", "menu item", "page tab") and visible(node):
                flags = []
                for label, const in (
                    ("sensitive", pyatspi.STATE_SENSITIVE),
                    ("enabled", pyatspi.STATE_ENABLED),
                ):
                    if st.contains(const):
                        flags.append(label)
                print(f"[{role}] {name!r} {','.join(flags) or 'INSENSITIVE'}")
            for i in range(node.childCount):
                try:
                    rec(node.getChildAtIndex(i), depth + 1)
                except Exception:
                    pass

        rec(root)

    elif cmd == "click":
        role, name = sys.argv[2], sys.argv[3]
        cands = find(root, role, name)
        if not cands:
            print(f"not found: [{role}] {name!r}")
            return 1
        action = cands[0].queryAction()
        # Action names vary with the widget type.
        for i in range(action.nActions):
            if action.getName(i).lower() in ("click", "press", "activate", "toggle"):
                action.doAction(i)
                print(f"clicked {name!r} via {action.getName(i)}")
                return 0
        action.doAction(0)
        print(f"clicked {name!r} via {action.getName(0)}")

    else:
        print(f"unknown command: {cmd}")
        return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
