"""Bounded AT-SPI traversal in Locus' local desktop session."""
import hashlib
import json
import sys
import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi

Atspi.init()
Atspi.set_timeout(400, 800)
operation, target = sys.argv[1:]
nodes = []
visited = 0

WINDOWS = (Atspi.Role.FRAME, Atspi.Role.DIALOG, Atspi.Role.WINDOW)


def window_for(child):
    # AT-SPI frames are not focusable widgets. Require an unambiguous
    # process and title match, even on a display without a window manager.
    from Xlib import X, display
    d = display.Display()
    root = d.screen().root
    clients = root.get_full_property(d.intern_atom("_NET_CLIENT_LIST"), X.AnyPropertyType)
    windows = ([d.create_resource_object("window", int(i)) for i in clients.value]
               if clients else root.query_tree().children)
    candidates = []
    for win in windows[:512]:
        pid = win.get_full_property(d.intern_atom("_NET_WM_PID"), X.AnyPropertyType)
        if pid is None or int(pid.value[0]) != child.get_process_id():
            continue
        title = win.get_full_property(d.intern_atom("_NET_WM_NAME"), X.AnyPropertyType)
        name = title.value.decode("utf8") if title else win.get_wm_name()
        if name == child.get_name() and win.get_attributes().map_state == X.IsViewable:
            candidates.append(win)
    win, = candidates
    return d, win


def walk(parent, depth, parent_id):
    global visited
    if depth >= 12:
        return
    for n in range(min(parent.get_child_count(),256)):
        if visited >= 512:
            return
        visited += 1
        child = parent.get_child_at_index(n)
        if not child:
            continue
        role = child.get_role()
        if role == Atspi.Role.PASSWORD_TEXT:
            continue
        if operation=="windows" and depth>1:
            continue
        name = (child.get_name() or "")[:160]
        kind = child.get_role_name()
        fingerprint = [child.get_process_id(), child.path, kind, name, parent_id]
        uid = hashlib.sha256(json.dumps(fingerprint).encode()).hexdigest()[:32]
        if target and target == uid:
            if operation not in ("focus","activate"):
                raise RuntimeError("invalid operation")
            window = window_for(child) if operation == "focus" and role in WINDOWS else None
            print("ready", flush=True)
            if sys.stdin.readline() != "go\n":
                sys.exit(1)
            if window:
                from Xlib import X
                d, win = window
                win.configure(stack_mode=X.Above)
                win.set_input_focus(X.RevertToParent, X.CurrentTime)
                d.sync()
                sys.exit(0 if d.get_input_focus().focus == win else 1)
            ok = child.grab_focus() if operation=="focus" else child.get_n_actions()>0 and child.do_action(0)
            sys.exit(0 if ok else 1)
        if operation!="windows" or role in (Atspi.Role.FRAME, Atspi.Role.DIALOG, Atspi.Role.WINDOW):
            nodes.append([uid,parent_id,kind,name])
        walk(child,depth+1,uid)
walk(Atspi.get_desktop(0),0,"")
if target:
    sys.exit(1)
print(json.dumps(nodes))
