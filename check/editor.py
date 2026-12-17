"""A disposable editor with a launcher, never run on a user's display."""
import os, sys, gi
assert os.environ["PLEXUS_PRIVATE_SCREEN"] == "1"
gi.require_version("Gtk","3.0")
from gi.repository import Gtk, Gdk
from pathlib import Path
w=Gtk.Window(title="Locus test editor")
w.set_default_size(800,600)
w.move(0,0)
button=Gtk.Button(label="Open editor")
entry=Gtk.Entry()
entry.get_accessible().set_name("Document text")
entry.set_placeholder_text("Type here")
css=Gtk.CssProvider()
css.load_from_data(b"entry,button { font-size: 30px; }")
Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(),css,Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
def launch(*args):
    w.remove(button)
    w.add(entry)
    w.show_all()
    entry.grab_focus()
    w.present()
    print("opened",flush=True)
button.connect("clicked",launch)
entry.connect("activate",lambda e:print("activated",flush=True))
entry.connect("changed",lambda e:Path(sys.argv[1]).write_text(e.get_text()))
w.add(button)
w.show_all()
w.present()
print("ready",flush=True)
Gtk.main()
