"""Tkinter desktop dashboard for the AI Smart Campus Security System (v4 - pro edition)."""
import base64
import csv
import html
import io
import math
import os
import random
import time as _time
import tkinter as tk
import webbrowser
from collections import Counter, deque
from datetime import datetime, date, timedelta, time as dtime
from pathlib import Path
from tkinter import ttk, messagebox, filedialog

import cv2
from PIL import Image, ImageTk
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.figure import Figure
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

from classifier import EventClassifier
from database import Database
from detector import PersonDetector
from campus.dsa import AlertManager, LinkedList
from campus.graph import CampusGraph
from models import SEVERITY_NAMES
from rules import DEFAULT_RULES, Rule, RuleEngine, parse_time

try:                                   # Windows only; other systems fall back to bell()
    import winsound
except ImportError:
    winsound = None

DETECT_EVERY = 3          # run the AI model on every Nth frame
ALERT_COOLDOWN = 10       # seconds between repeated alerts for the same location
SECURITY_BASE = "Security Office"

# ---------------------------------------------------------------------------
# Themes   (fg/muted = text on bg, pfg/pmuted = text on panels/cards)
# ---------------------------------------------------------------------------
THEMES = {
    "Neon Night": dict(bg="#0f0a24", panel="#1b1340", fg="#f3eaff", muted="#a99bd1",
                       pfg="#f3eaff", pmuted="#a99bd1", accent="#d946ef", accent2="#22d3ee",
                       header="#07041a", edge="#3b2b73", high="#5a1a3a", med="#5a431c",
                       low="#134e3f", good="#34d399", warn="#fbbf24", bad="#fb4b6e",
                       onaccent="#ffffff"),
    "Emerald Ops": dict(bg="#07120e", panel="#0f241c", fg="#e6fff5", muted="#86b8a2",
                        pfg="#e6fff5", pmuted="#86b8a2", accent="#10b981", accent2="#a3e635",
                        header="#030a07", edge="#1f4637", high="#4d1d1d", med="#4a3a14",
                        low="#14452f", good="#34d399", warn="#fbbf24", bad="#f87171",
                        onaccent="#04130d"),
    "Arctic Light": dict(bg="#e8edf5", panel="#ffffff", fg="#1e293b", muted="#64748b",
                         pfg="#1e293b", pmuted="#64748b", accent="#4f46e5", accent2="#0ea5e9",
                         header="#1e1b4b", edge="#cbd5e1", high="#fde2e2", med="#fdecc8",
                         low="#d6f5e3", good="#16a34a", warn="#d97706", bad="#dc2626",
                         onaccent="#ffffff"),
    "Sunset Ember": dict(bg="#1a0f14", panel="#2b1820", fg="#fff1ec", muted="#d1a3a0",
                         pfg="#fff1ec", pmuted="#d1a3a0", accent="#f97316", accent2="#fbbf24",
                         header="#0d0609", edge="#55303a", high="#5c1f2a", med="#5c3a1a",
                         low="#20473a", good="#4ade80", warn="#fbbf24", bad="#fb7185",
                         onaccent="#1a0f14"),
    "Sky Blue": dict(bg="#2f7fd8", panel="#f4f8ff", fg="#ffffff", muted="#d5e6ff",
                     pfg="#14233b", pmuted="#5b6b82", accent="#1e40af", accent2="#f59e0b",
                     header="#0f2f63", edge="#a9c4e8", high="#f8c9c9", med="#fde6c4",
                     low="#cdeedb", good="#16a34a", warn="#d97706", bad="#dc2626",
                     onaccent="#ffffff"),
    "Midnight Blue": dict(bg="#081321", panel="#12243a", fg="#e8f3ff", muted="#91a9c4",
                          pfg="#e8f3ff", pmuted="#91a9c4", accent="#38bdf8", accent2="#818cf8",
                          header="#050d18", edge="#29445f", high="#512b3b", med="#51401f",
                          low="#174638", good="#34d399", warn="#fbbf24", bad="#fb7185",
                          onaccent="#061522"),
    "Graphite Orange": dict(bg="#17191d", panel="#24282e", fg="#f4f4f5", muted="#a1a1aa",
                             pfg="#f4f4f5", pmuted="#a1a1aa", accent="#f97316", accent2="#facc15",
                             header="#101215", edge="#41464f", high="#51252a", med="#51401f",
                             low="#1c4538", good="#4ade80", warn="#fbbf24", bad="#fb7185",
                             onaccent="#1b120b"),
    "Rose Quartz": dict(bg="#211820", panel="#342632", fg="#fff1f7", muted="#c5a7b8",
                        pfg="#fff1f7", pmuted="#c5a7b8", accent="#f472b6", accent2="#c4b5fd",
                        header="#160f16", edge="#60445a", high="#5a263c", med="#57401f",
                        low="#214638", good="#6ee7b7", warn="#fbbf24", bad="#fb7185",
                        onaccent="#240f1c"),
}
P = dict(THEMES["Neon Night"])        # live palette (mutated on theme switch)
SEV_COLORS = {"High": "#ef4444", "Medium": "#f59e0b", "Low": "#22c55e"}

# hover hints for buttons (first match on the button text wins)
TIPS = [("live simulation", "Generate random incidents automatically"),
        ("Import video", "Choose a CCTV video (mp4, avi, mov, mkv) to analyse"),
        ("Start", "Start AI monitoring of the selected source"),
        ("Pause", "Pause / resume the video  (Space)"),
        ("Resume", "Pause / resume the video  (Space)"),
        ("Stop", "Stop monitoring"),
        ("Snapshot", "Save the current frame as an image"),
        ("Record", "Record the annotated video to an MP4 file"),
        ("Simulate detection", "Fake a detection to test rules and alerts"),
        ("demo data", "Fill the database with realistic sample events"),
        ("Patrol", "Plan one route that visits every pending alert"),
        ("Mark ALL", "Mark every pending alert as reviewed"),
        ("Clear all data", "Delete all events (security rules are kept)"),
        ("HTML report", "Create a shareable report with charts  (Ctrl+R)"),
        ("Export CSV", "Save the visible rows to a CSV file  (Ctrl+E)"),
        ("Route to selected", "Plan the fastest route to the selected alert"),
        ("Review next", "Review the highest-priority / oldest alert")]


def _rgb(h):
    return [int(h[i:i + 2], 16) for i in (1, 3, 5)]


def lerp(c1, c2, t):
    """Blend two #rrggbb colours (t = 0..1)."""
    t = max(0.0, min(1.0, t))
    a, b = _rgb(c1), _rgb(c2)
    return "#%02x%02x%02x" % tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


class Tooltip:
    """Small hover hint for any widget."""

    def __init__(self, widget, text):
        self.widget, self.text, self.tip = widget, text, None
        widget.bind("<Enter>", self._show, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _show(self, _e=None):
        if self.tip is not None:
            return
        x = self.widget.winfo_rootx() + 12
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
        self.tip = tk.Toplevel(self.widget)
        self.tip.overrideredirect(True)
        self.tip.attributes("-topmost", True)
        tk.Label(self.tip, text=self.text, bg="#111827", fg="#ffffff", font=("Segoe UI", 9),
                 padx=8, pady=4, relief="solid", borderwidth=1).pack()
        self.tip.geometry(f"+{x}+{y}")

    def _hide(self, _e=None):
        if self.tip is not None:
            self.tip.destroy()
            self.tip = None


# ===========================================================================
# Campus map widget (animated)
# ===========================================================================
class MapCanvas(tk.Canvas):
    """Draws the campus graph; pulses alert nodes, animates the route, shows hover tooltips."""
    W, H, PAD = 640, 430, 45

    def __init__(self, parent, graph: CampusGraph, info_fn=None, click_fn=None):
        super().__init__(parent, width=self.W, height=self.H, bg=P["panel"],
                         highlightthickness=1, highlightbackground=P["edge"])
        self.graph, self.info_fn, self.click_fn = graph, info_fn, click_fn
        self.path, self.alerts, self.phase = [], set(), 0
        self._pts, self._total, self._tip_node = [], 0.0, None
        self.bind("<Motion>", self._hover)
        self.bind("<Leave>", lambda _e: (self.delete("tip"), setattr(self, "_tip_node", None)))
        self.bind("<Button-1>", lambda e: self._click(e, 1))
        self.bind("<Button-3>", lambda e: self._click(e, 2))

    def _sync_colors(self):
        """Canvas background/border must follow the active theme (was fixed at start-up)."""
        self.configure(bg=P["panel"], highlightbackground=P["edge"])

    def _label(self, x, y, text, font, fill):
        """Text with a small panel-coloured backing so lines never strike through it."""
        t = self.create_text(x, y, text=text, font=font, fill=fill)
        bx = self.bbox(t)
        if bx:
            r = self.create_rectangle(bx[0] - 2, bx[1], bx[2] + 2, bx[3],
                                      fill=P["panel"], outline="")
            self.tag_lower(r, t)
        return t

    def _xy(self, name):
        x, y = self.graph.pos[name]
        return (self.PAD + x / 100 * (self.W - 2 * self.PAD),
                self.PAD + y / 100 * (self.H - 2 * self.PAD))

    def _node_at(self, x, y):
        for name in self.graph.g.nodes:
            nx, ny = self._xy(name)
            if (nx - x) ** 2 + (ny - y) ** 2 <= 15 ** 2:
                return name
        return None

    def _click(self, e, button):
        name = self._node_at(e.x, e.y)
        if name and self.click_fn:
            self.click_fn(name, button)

    def _hover(self, e):
        name = self._node_at(e.x, e.y)
        if name == self._tip_node:
            return
        self._tip_node = name
        self.delete("tip")
        self.configure(cursor="hand2" if name else "")
        if not name or not self.info_fn:
            return
        x, y = self._xy(name)
        t = self.create_text(x + 16, y - 16, text=self.info_fn(name), anchor="sw", tags="tip",
                             font=("Segoe UI", 9), fill="#ffffff", justify="left")
        bx = self.bbox(t)
        r = self.create_rectangle(bx[0] - 6, bx[1] - 4, bx[2] + 6, bx[3] + 4, tags="tip",
                                  fill="#111827", outline=P["accent2"])
        self.tag_raise(t, r)

    def draw(self, path=None, explored=(), alert_locations=()):
        self._sync_colors()
        self.delete("all")
        path = path or []
        self.path, self.alerts = path, set(alert_locations)
        self._pts = [self._xy(n) for n in path]
        self._total = sum(math.dist(a, b) for a, b in zip(self._pts, self._pts[1:]))
        path_edges = {frozenset(e) for e in zip(path, path[1:])}
        weight_labels = []
        for a, b in self.graph.g.edges:
            on_path = frozenset((a, b)) in path_edges
            (x1, y1), (x2, y2) = self._xy(a), self._xy(b)
            self.create_line(x1, y1, x2, y2, width=4 if on_path else 1,
                             fill="#f97316" if on_path else P["edge"])
            weight_labels.append(((x1 + x2) / 2, (y1 + y2) / 2 - 7, str(self.graph.weight(a, b))))
        for wx, wy, wt in weight_labels:
            self._label(wx, wy, wt, ("Segoe UI", 8), P["pmuted"])
        for name in self.graph.g.nodes:
            x, y = self._xy(name)
            if name in self.alerts:
                color, r = "#ef4444", 11
            elif name in path:
                color, r = "#22c55e", 9
            elif name in explored:
                color, r = "#facc15", 9
            else:
                color, r = "#38bdf8", 9
            self.create_oval(x - r - 3, y - r - 3, x + r + 3, y + r + 3, outline=color,
                             width=1, dash=(2, 3))
            self.create_oval(x - r, y - r, x + r, y + r, fill=color, outline=P["pfg"])
            self._label(x, y + 22, name, ("Segoe UI", 9, "bold"), P["pfg"])
        self.tag_raise("tip")

    def tick(self):
        """Animation frame: pulsing rings on alert nodes + a dot travelling along the route."""
        self.delete("anim")
        self.phase += 1
        for name in self.alerts:
            x, y = self._xy(name)
            r = 12 + (self.phase % 18) * 1.2
            self.create_oval(x - r, y - r, x + r, y + r, outline="#ef4444", width=2, tags="anim")
        if self._total > 0:
            for trail in range(4):
                d = (self.phase * 5 - trail * 9) % self._total
                for (x1, y1), (x2, y2) in zip(self._pts, self._pts[1:]):
                    seg = math.dist((x1, y1), (x2, y2))
                    if d <= seg and seg > 0:
                        t = d / seg
                        px, py = x1 + (x2 - x1) * t, y1 + (y2 - y1) * t
                        rr = 6 - trail
                        self.create_oval(px - rr, py - rr, px + rr, py + rr, tags="anim",
                                         fill="#fde047" if trail == 0 else "#f97316", outline="")
                        break
                    d -= seg
        self.tag_raise("anim")
        self.tag_raise("tip")


class HeatCanvas(MapCanvas):
    """Small campus map where node colour/size shows how many events happened there."""
    W, H, PAD = 340, 250, 36

    def draw_heat(self, counts):
        self._sync_colors()
        self.delete("all")
        self.path, self.alerts, self._total = [], set(), 0
        mx = max(counts.values(), default=0)
        for a, b in self.graph.g.edges:
            (x1, y1), (x2, y2) = self._xy(a), self._xy(b)
            self.create_line(x1, y1, x2, y2, fill=P["edge"])
        for name in self.graph.g.nodes:
            x, y = self._xy(name)
            c = counts.get(name, 0)
            t = c / mx if mx else 0
            color = lerp(P["accent2"], P["bad"], t) if c else P["edge"]
            r = 7 + t * 11
            if c:
                self.create_oval(x - r - 6, y - r - 6, x + r + 6, y + r + 6, outline=color, dash=(2, 3))
            self.create_oval(x - r, y - r, x + r, y + r, fill=color, outline=P["pfg"])
            if c:
                self.create_text(x, y, text=str(c), fill="#ffffff", font=("Segoe UI", 8, "bold"))
            self._label(x, y + r + 9, name, ("Segoe UI", 8), P["pfg"])


# ===========================================================================
# Main application
# ===========================================================================
class App(tk.Tk):
    def __init__(self, db_path: str = "campus_security.db"):
        super().__init__()
        self.withdraw()                                   # hidden until the splash screen is done
        self.configure(bg=P["bg"])
        self.title("AI Smart Campus Security System")
        self.geometry("1300x840")
        self.minsize(1120, 720)
        step, close_splash = self._splash()

        # --- core components -------------------------------------------
        step(15, "Opening database...")
        self.db = Database(db_path)
        self.graph = CampusGraph()
        step(35, "Loading security rules...")
        if not self.db.get_rules():
            for r in DEFAULT_RULES:
                self.db.save_rule(r)
        self.engine = RuleEngine(self.db.get_rules())
        self.manager = AlertManager()
        self.history = LinkedList()
        for a in self.db.get_events(newest_first=False):
            self.history.append(a)
            if a.status == "pending":
                self.manager.add(a)
        step(60, "Training event classifier...")
        self.classifier = EventClassifier()
        self.classifier.train()
        self.detector = None

        # --- video state -----------------------------------------------
        self.cap = None
        self._after_id = None
        self.frame_idx = 0
        self.last_dets = []
        self.video_path = ""
        self._last_alert = {}
        self._photo = None
        self.paused = False
        self._last_shown = None
        self._fps = 0.0
        self._t_prev = None
        self.people_hist = deque(maxlen=150)
        self.recording, self.writer, self._rec_path = False, None, ""
        self._flash_until = 0.0

        # --- misc ------------------------------------------------------
        self.theme_name = "Neon Night"
        self._themed = []
        self._blink = False
        self._rules_cache = {}
        self.live_sim = False
        self._live_job = None
        self._card_target, self._card_cur, self._card_vars = {}, {}, {}
        self._score_target, self._score_cur = 100.0, 0.0
        self._hero_phase = 0
        self._stats = dict(today=0, score=100)

        step(85, "Building interface...")
        self._setup_style()
        self._build_menu()
        self._build_ui()
        self._bind_shortcuts()
        self.refresh_all()
        self._tick()
        self._animate()
        step(100, "Ready")
        _time.sleep(0.25)
        close_splash()
        self.deiconify()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # =====================================================================
    # Splash screen
    # =====================================================================
    def _splash(self):
        """Start-up window with a progress bar. Falls back silently if it cannot be shown."""
        try:
            sp = tk.Toplevel(self, bg=P["bg"], highlightbackground=P["accent"], highlightthickness=2)
            sp.overrideredirect(True)
            w, h = 500, 300
            sp.geometry(f"{w}x{h}+{(sp.winfo_screenwidth() - w) // 2}+{(sp.winfo_screenheight() - h) // 2}")
            tk.Label(sp, text="🛡", font=("Segoe UI", 46), bg=P["bg"], fg=P["accent"]).pack(pady=(30, 0))
            tk.Label(sp, text="AI Smart Campus Security", font=("Segoe UI", 19, "bold"),
                     bg=P["bg"], fg=P["fg"]).pack()
            msg = tk.Label(sp, text="Starting...", font=("Segoe UI", 10), bg=P["bg"], fg=P["muted"])
            msg.pack(pady=(6, 16))
            bar = tk.Canvas(sp, width=340, height=6, bg=P["edge"], highlightthickness=0)
            bar.pack()
            fill = bar.create_rectangle(0, 0, 0, 6, fill=P["accent2"], width=0)
            sp.update()

            def step(pct, text):
                bar.coords(fill, 0, 0, 340 * pct / 100, 6)
                msg.configure(text=text)
                sp.update()
            return step, sp.destroy
        except tk.TclError:
            return (lambda *_a: None), (lambda: None)

    # =====================================================================
    # Style / theming
    # =====================================================================
    def _reg(self, widget, **opts):
        """Register a plain-tk widget so it is re-coloured on theme change."""
        self._themed.append((widget, opts))
        widget.configure(**{k: P[v] for k, v in opts.items()})
        return widget

    def _setup_style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        self.configure(bg=P["bg"])
        self.option_add("*TCombobox*Listbox.background", P["panel"])
        self.option_add("*TCombobox*Listbox.foreground", P["pfg"])
        self.option_add("*TCombobox*Listbox.selectBackground", P["accent"])
        self.option_add("*TCombobox*Listbox.selectForeground", P["onaccent"])
        s.configure(".", background=P["bg"], foreground=P["fg"], fieldbackground=P["panel"],
                    font=("Segoe UI", 10), bordercolor=P["edge"])
        s.configure("Muted.TLabel", foreground=P["muted"])
        s.configure("TNotebook", borderwidth=0, background=P["bg"])
        s.configure("TNotebook.Tab", padding=(16, 8), background=P["panel"], foreground=P["pmuted"])
        s.map("TNotebook.Tab", background=[("selected", P["accent"])],
              foreground=[("selected", P["onaccent"])])
        s.configure("TButton", padding=(10, 5), background=P["panel"], foreground=P["pfg"])
        s.map("TButton", background=[("active", P["edge"])])
        s.configure("Accent.TButton", background=P["accent"], foreground=P["onaccent"])
        s.map("Accent.TButton", background=[("active", P["accent2"])],
              foreground=[("active", "#0b1220")])
        s.configure("Danger.TButton", background="#b91c1c", foreground="#ffffff")
        s.map("Danger.TButton", background=[("active", "#ef4444")])
        s.configure("Good.TButton", background=P["good"], foreground="#06130d")
        s.map("Good.TButton", background=[("active", P["accent2"])])
        for w in ("TEntry", "TCombobox", "TSpinbox"):
            s.configure(w, fieldbackground=P["panel"], foreground=P["pfg"])
        s.configure("TCombobox", background=P["panel"], arrowcolor=P["pfg"],
                    insertcolor=P["pfg"], selectbackground=P["panel"], selectforeground=P["pfg"])
        s.configure("TSpinbox", arrowcolor=P["pfg"], background=P["panel"], insertcolor=P["pfg"],
                    selectbackground=P["accent"], selectforeground=P["onaccent"])
        s.configure("TEntry", insertcolor=P["pfg"],
                    selectbackground=P["accent"], selectforeground=P["onaccent"])
        # readonly / disabled states otherwise fall back to clam's grey -> dim text
        s.map("TCombobox",
              fieldbackground=[("readonly", P["panel"]), ("disabled", P["panel"])],
              foreground=[("readonly", P["pfg"]), ("disabled", P["pmuted"])],
              selectbackground=[("readonly", P["panel"])],
              selectforeground=[("readonly", P["pfg"])],
              background=[("active", P["edge"]), ("readonly", P["panel"])],
              arrowcolor=[("disabled", P["pmuted"])])
        for w in ("TEntry", "TSpinbox"):
            s.map(w, fieldbackground=[("readonly", P["panel"]), ("disabled", P["panel"])],
                  foreground=[("readonly", P["pfg"]), ("disabled", P["pmuted"])])
        s.configure("TCheckbutton", background=P["bg"], foreground=P["fg"])
        s.configure("TRadiobutton", background=P["bg"], foreground=P["fg"])
        s.configure("TLabelframe", background=P["bg"], bordercolor=P["edge"])
        s.configure("TLabelframe.Label", background=P["bg"], foreground=P["accent2"],
                    font=("Segoe UI", 10, "bold"))
        s.configure("Vertical.TScrollbar", background=P["edge"], troughcolor=P["panel"],
                    arrowcolor=P["pfg"])
        s.configure("Treeview", background=P["panel"], fieldbackground=P["panel"],
                    foreground=P["pfg"], rowheight=26, borderwidth=0)
        s.configure("Treeview.Heading", background=P["edge"], foreground=P["pfg"],
                    font=("Segoe UI", 10, "bold"), padding=5)
        s.map("Treeview", background=[("selected", P["accent"])],
              foreground=[("selected", P["onaccent"])])
        s.configure("Header.TFrame", background=P["header"])
        s.configure("Header.TLabel", background=P["header"], foreground="#ffffff")
        s.configure("Sub.TLabel", background=P["header"], foreground=P["accent2"],
                    font=("Segoe UI", 9))
        s.configure("Banner.TLabel", background="#166534", foreground="#ffffff",
                    font=("Segoe UI", 10, "bold"), padding=(12, 4))
        s.configure("BannerWarn.TLabel", background="#b45309", foreground="#ffffff",
                    font=("Segoe UI", 10, "bold"), padding=(12, 4))
        s.configure("BannerAlert.TLabel", background="#b91c1c", foreground="#ffffff",
                    font=("Segoe UI", 10, "bold"), padding=(12, 4))
        s.configure("BannerAlert2.TLabel", background="#ef4444", foreground="#ffffff",
                    font=("Segoe UI", 10, "bold"), padding=(12, 4))
        s.configure("Video.TLabel", background=P["header"], foreground=P["muted"])
        s.configure("Result.TLabel", background=P["bg"], foreground=P["accent2"],
                    font=("Segoe UI", 10, "bold"))

    def _apply_theme(self, name):
        self.theme_name = name
        self.theme_var.set(name)
        P.clear()
        P.update(THEMES[name])
        self._setup_style()
        for w, opts in self._themed:
            try:
                w.configure(**{k: P[v] for k, v in opts.items()})
            except tk.TclError:
                pass
        self._retheme_popdowns()
        self._tag_trees()
        self._draw_strip()
        self._draw_gauge()
        self.refresh_all()
        self.status_var.set(f"Theme: {name}")

    def _retheme_popdowns(self):
        """Combobox drop-down lists are created once; option_add alone won't recolour them."""
        def walk(w):
            for c in w.winfo_children():
                if isinstance(c, ttk.Combobox):
                    try:
                        pd = self.tk.call("ttk::combobox::PopdownWindow", str(c))
                        self.tk.call(f"{pd}.f.l", "configure",
                                     "-background", P["panel"], "-foreground", P["pfg"],
                                     "-selectbackground", P["accent"],
                                     "-selectforeground", P["onaccent"])
                    except tk.TclError:
                        pass
                walk(c)
        walk(self)

    def toggle_theme(self):
        names = list(THEMES)
        self._apply_theme(names[(names.index(self.theme_name) + 1) % len(names)])

    def _draw_strip(self, _e=None):
        """Horizontal two-colour gradient line under the header."""
        c = self.strip
        c.delete("all")
        w = max(c.winfo_width(), 2)
        steps = min(w, 200)
        for i in range(steps):
            col = lerp(P["accent"], P["accent2"], i / max(steps - 1, 1))
            c.create_rectangle(i * w / steps, 0, (i + 1) * w / steps + 1, 5, fill=col, outline=col)

    def _make_text(self, parent, **kw):
        t = tk.Text(parent, relief="flat", highlightthickness=1,
                    font=("Consolas", 10), **kw)
        return self._reg(t, bg="panel", fg="pfg", insertbackground="pfg", highlightbackground="edge")

    def _tag_trees(self):
        for tree in (self.alert_tree, self.hist_tree, self.feed_tree):
            tree.tag_configure("High", background=P["high"], foreground=P["pfg"])
            tree.tag_configure("Medium", background=P["med"], foreground=P["pfg"])
            tree.tag_configure("Low", background=P["low"], foreground=P["pfg"])

    # =====================================================================
    # Menu / shortcuts / toast
    # =====================================================================
    def _build_menu(self):
        mb = tk.Menu(self)
        f = tk.Menu(mb, tearoff=0)
        f.add_command(label="Refresh all   F5", command=self.refresh_all)
        f.add_command(label="Export history to CSV   Ctrl+E", command=self.export_csv)
        f.add_command(label="Generate HTML report   Ctrl+R", command=self.generate_report)
        f.add_command(label="Generate demo data", command=self.generate_demo_data)
        f.add_command(label="Clear all data...", command=self.clear_all_data)
        f.add_separator()
        f.add_command(label="Exit", command=self._on_close)
        mb.add_cascade(label="File", menu=f)
        v = tk.Menu(mb, tearoff=0)
        for n in THEMES:
            v.add_command(label=f"Theme: {n}", command=lambda n=n: self._apply_theme(n))
        v.add_command(label="Next theme   Ctrl+T", command=self.toggle_theme)
        v.add_separator()
        v.add_command(label="Fullscreen   F11", command=self.toggle_fullscreen)
        mb.add_cascade(label="View", menu=v)
        h = tk.Menu(mb, tearoff=0)
        h.add_command(label="Keyboard shortcuts   F1", command=self.show_help)
        h.add_command(label="About", command=lambda: messagebox.showinfo(
            "About", "AI Smart Campus Security System\n\nYOLO person detection + rule engine,\n"
                     "priority/FIFO alert queues, A*/BFS route planning,\nevent classification "
                     "and live analytics."))
        mb.add_cascade(label="Help", menu=h)
        self.configure(menu=mb)

    def show_help(self):
        messagebox.showinfo("Keyboard shortcuts",
                            "F1\tthis help\nF5\trefresh everything\nF11\tfullscreen\n"
                            "Ctrl+1..8\tswitch tabs\nCtrl+T\tnext theme\nCtrl+E\texport CSV\n"
                            "Ctrl+R\tHTML report\nCtrl+F\tfocus search box\nSpace\tpause/resume video\n\n"
                            "Route tab: left-click a node = FROM, right-click = TO.")

    def toggle_fullscreen(self):
        self.attributes("-fullscreen", not self.attributes("-fullscreen"))

    def _bind_shortcuts(self):
        self.bind("<F5>", lambda _e: self.refresh_all())
        self.bind("<F1>", lambda _e: self.show_help())
        self.bind("<F11>", lambda _e: self.toggle_fullscreen())
        self.bind("<Control-t>", lambda _e: self.toggle_theme())
        self.bind("<Control-e>", lambda _e: self.export_csv())
        self.bind("<Control-r>", lambda _e: self.generate_report())
        self.bind("<Control-f>", self._focus_search)
        for i, name in enumerate(self.tabs, 1):
            self.bind(f"<Control-Key-{i}>", lambda _e, n=name: self.nb.select(self.tabs[n]))

    def _focus_search(self, _e=None):
        cur = self.nb.select()
        if cur == str(self.tabs["Security Alerts"]):
            self.alert_search_entry.focus_set()
        elif cur == str(self.tabs["Event History"]):
            self.hist_search_entry.focus_set()

    def _toast(self, text, sev_name):
        """Small auto-closing pop-up in the bottom-right corner of the window."""
        try:
            t = tk.Toplevel(self)
            t.overrideredirect(True)
            t.attributes("-topmost", True)
            outer = tk.Frame(t, bg=SEV_COLORS.get(sev_name, "#38bdf8"), padx=4)
            outer.pack()
            inner = tk.Frame(outer, bg=P["header"], padx=12, pady=8)
            inner.pack()
            tk.Label(inner, text=f"⚠  {sev_name.upper()} ALERT", bg=P["header"],
                     fg=SEV_COLORS.get(sev_name, "#38bdf8"),
                     font=("Segoe UI", 10, "bold")).pack(anchor="w")
            tk.Label(inner, text=text, bg=P["header"], fg="#ffffff", wraplength=300,
                     justify="left", font=("Segoe UI", 9)).pack(anchor="w")
            t.update_idletasks()
            x = self.winfo_rootx() + self.winfo_width() - t.winfo_reqwidth() - 24
            y = self.winfo_rooty() + self.winfo_height() - t.winfo_reqheight() - 50
            t.geometry(f"+{x}+{y}")
            t.after(4000, t.destroy)
        except tk.TclError:
            pass

    def _alert_sound(self, severity):
        """Different system sound for high vs. normal alerts (Windows); bell() elsewhere."""
        if winsound is not None:
            try:
                winsound.MessageBeep(winsound.MB_ICONHAND if severity >= 3
                                     else winsound.MB_ICONEXCLAMATION)
                return
            except Exception:
                pass
        self.bell()

    def _add_tooltips(self, widget=None):
        """Attach hover hints to the main buttons (matched by their text)."""
        for w in (widget or self).winfo_children():
            if isinstance(w, ttk.Button):
                text = str(w.cget("text"))
                for key, tip in TIPS:
                    if key in text:
                        Tooltip(w, tip)
                        break
            self._add_tooltips(w)

    # =====================================================================
    # UI construction
    # =====================================================================
    def _build_ui(self):
        sb = ttk.Frame(self)
        sb.pack(side="bottom", fill="x")
        self.status_var = tk.StringVar(value="Ready.  (F1 help | F5 refresh | Ctrl+1..8 tabs)")
        ttk.Label(sb, textvariable=self.status_var, relief="sunken", anchor="w",
                  padding=4).pack(side="left", fill="x", expand=True)
        self.backend_var = tk.StringVar(value="AI: not loaded")
        ttk.Label(sb, textvariable=self.backend_var, relief="sunken", padding=4,
                  width=26).pack(side="right")

        header = ttk.Frame(self, style="Header.TFrame", padding=(12, 8))
        header.pack(side="top", fill="x")
        tbox = ttk.Frame(header, style="Header.TFrame")
        tbox.pack(side="left")
        ttk.Label(tbox, text="🛡  AI Smart Campus Security", style="Header.TLabel",
                  font=("Segoe UI", 16, "bold")).pack(anchor="w")
        ttk.Label(tbox, text="Real-time AI surveillance  •  rule engine  •  smart routing",
                  style="Sub.TLabel").pack(anchor="w")
        self.theme_var = tk.StringVar(value=self.theme_name)
        tc = ttk.Combobox(header, textvariable=self.theme_var, values=list(THEMES),
                          state="readonly", width=18)
        tc.pack(side="right", padx=(8, 0))
        tc.bind("<<ComboboxSelected>>", lambda _e: self._apply_theme(self.theme_var.get()))
        ttk.Label(header, text="🎨", style="Header.TLabel").pack(side="right")
        self.clock_var = tk.StringVar()
        ttk.Label(header, textvariable=self.clock_var, style="Header.TLabel",
                  font=("Consolas", 11)).pack(side="right", padx=12)
        self.banner_var = tk.StringVar(value="SECURE")
        self.banner = ttk.Label(header, textvariable=self.banner_var, style="Banner.TLabel")
        self.banner.pack(side="right", padx=12)

        self.strip = tk.Canvas(self, height=5, highlightthickness=0, bd=0)
        self.strip.pack(side="top", fill="x")
        self.strip.bind("<Configure>", self._draw_strip)

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=8, pady=8)
        self.tabs = {}
        for icon, name, builder in [("📊", "Dashboard", self._tab_dashboard),
                                    ("🎥", "Video Monitoring", self._tab_video),
                                    ("🚨", "Security Alerts", self._tab_alerts),
                                    ("🗺", "Campus Map", self._tab_map),
                                    ("🧭", "Route Planning", self._tab_route),
                                    ("🗂", "Event History", self._tab_history),
                                    ("📈", "Analytics", self._tab_analytics),
                                    ("⚙", "Security Rules", self._tab_rules)]:
            frame = ttk.Frame(self.nb, padding=10)
            self.nb.add(frame, text=f"{icon} {name}")
            self.tabs[name] = frame
            builder(frame)
        self._tag_trees()
        self.nb.bind("<<NotebookTabChanged>>", self._on_tab_change)
        self._add_tooltips()

    def _on_tab_change(self, _e=None):
        cur = self.nb.select()
        if cur == str(self.tabs["Dashboard"]):
            self._refresh_dashboard()
        elif cur == str(self.tabs["Analytics"]):
            self._refresh_analytics()

    def _tick(self):
        """Every second: clock + threat-level banner (blinks when critical)."""
        self.clock_var.set(datetime.now().strftime("%a %d %b %Y   %H:%M:%S"))
        pending = self.manager.pending_count()
        self._blink = not self._blink
        if not pending:
            self.banner_var.set("● SECURE")
            self.banner.configure(style="Banner.TLabel")
        else:
            high = any(a.severity >= 3 for a in self.manager.pending_priority())
            if high:
                self.banner_var.set(f"⚠ CRITICAL  •  {pending} pending")
                self.banner.configure(style="BannerAlert2.TLabel" if self._blink
                                      else "BannerAlert.TLabel")
            else:
                self.banner_var.set(f"▲ ELEVATED  •  {pending} pending")
                self.banner.configure(style="BannerWarn.TLabel")
        self.after(1000, self._tick)

    def _animate(self):
        """Animation driver (70 ms): map pulses, dashboard counters, gauge, hero radar."""
        for c in (self.map_canvas, self.route_canvas):
            if c.winfo_ismapped():
                c.tick()
        if self.tabs["Dashboard"].winfo_ismapped():
            self._anim_cards()
            if abs(self._score_target - self._score_cur) > 0.4:
                self._score_cur += (self._score_target - self._score_cur) * 0.2
                self._draw_gauge()
            self._draw_hero()
        self.after(70, self._animate)

    def _rebuild_manager(self):
        self.manager = AlertManager()
        for a in self.db.get_events(newest_first=False):
            if a.status == "pending":
                self.manager.add(a)

    def _rebuild_history(self):
        self.history = LinkedList()
        for a in self.db.get_events(newest_first=False):
            self.history.append(a)

    # ---- generic helpers -------------------------------------------------
    @staticmethod
    def _sort_tree(tree, col, reverse):
        def key(item):
            try:
                return (0, float(item[0]))
            except ValueError:
                return (1, item[0].lower())
        rows = sorted(((tree.set(k, col), k) for k in tree.get_children("")), key=key, reverse=reverse)
        for i, (_v, k) in enumerate(rows):
            tree.move(k, "", i)
        tree.heading(col, command=lambda: App._sort_tree(tree, col, not reverse))

    def _make_tree(self, parent, cols, widths, height=16):
        wrap = ttk.Frame(parent)
        tree = ttk.Treeview(wrap, columns=cols, show="headings", height=height)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        for c, w in zip(cols, widths):
            tree.heading(c, text=c.replace("_", " ").title(),
                         command=lambda c=c: self._sort_tree(tree, c, False))
            tree.column(c, width=w, anchor="w")
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        return wrap, tree

    def _attach_menu(self, tree, items):
        """Right-click context menu for a Treeview."""
        menu = tk.Menu(self, tearoff=0)
        self._reg(menu, bg="panel", fg="pfg", activebackground="accent")
        for label, fn in items:
            if label is None:
                menu.add_separator()
            else:
                menu.add_command(label=label, command=fn)

        def popup(e):
            row = tree.identify_row(e.y)
            if row:
                tree.selection_set(row)
                menu.tk_popup(e.x_root, e.y_root)
        tree.bind("<Button-3>", popup)

    def _copy_row(self, tree):
        sel = tree.selection()
        if sel:
            self.clipboard_clear()
            self.clipboard_append(" | ".join(str(v) for v in tree.item(sel[0])["values"]))
            self.status_var.set("Row copied to clipboard.")

    @staticmethod
    def _matches(a, query, sev):
        if sev != "All" and a.severity_name != sev:
            return False
        return query.strip().lower() in f"{a.location} {a.description} {a.category}".lower()

    @staticmethod
    def _ago(ts):
        s = (datetime.now() - ts).total_seconds()
        if s < 0:
            return "sim"
        if s < 60:
            return "just now"
        if s < 3600:
            return f"{int(s // 60)}m ago"
        if s < 86400:
            return f"{int(s // 3600)}h ago"
        return f"{int(s // 86400)}d ago"

    # ---- Dashboard ------------------------------------------------------
    def _stat_card(self, parent, key, icon, title, color_key):
        box = tk.Frame(parent, highlightthickness=1)
        self._reg(box, bg="panel", highlightbackground="edge")
        box.pack(side="left", expand=True, fill="x", padx=4)
        bar = tk.Frame(box, height=3)
        self._reg(bar, bg=color_key)
        bar.pack(fill="x")
        inner = tk.Frame(box)
        self._reg(inner, bg="panel")
        inner.pack(fill="x", padx=10, pady=6)
        ic = tk.Label(inner, text=icon, font=("Segoe UI", 20))
        self._reg(ic, bg="panel", fg=color_key)
        ic.pack(side="left", padx=(0, 10))
        col = tk.Frame(inner)
        self._reg(col, bg="panel")
        col.pack(side="left")
        t = tk.Label(col, text=title, font=("Segoe UI", 8, "bold"))
        self._reg(t, bg="panel", fg="pmuted")
        t.pack(anchor="w")
        var = tk.StringVar(value="0")
        v = tk.Label(col, textvariable=var, font=("Segoe UI", 20, "bold"))
        self._reg(v, bg="panel", fg="pfg")
        v.pack(anchor="w")
        self._card_vars[key] = var

    def _set_card(self, key, value):
        if isinstance(value, str):
            self._card_target.pop(key, None)
            self._card_vars[key].set(value)
        else:
            self._card_target[key] = value
            self._card_cur.setdefault(key, 0.0)

    def _anim_cards(self):
        for key, target in self._card_target.items():
            cur = self._card_cur.get(key, 0.0)
            cur += (target - cur) * 0.3
            if abs(target - cur) < 0.5:
                cur = target
            self._card_cur[key] = cur
            self._card_vars[key].set(str(int(round(cur))))

    def _tab_dashboard(self, f):
        self.hero = tk.Canvas(f, height=100, highlightthickness=0)
        self._reg(self.hero, bg="header")
        self.hero.pack(fill="x", pady=(0, 8))

        cards = ttk.Frame(f)
        cards.pack(fill="x")
        for key, icon, title, ck in [("total", "📁", "TOTAL EVENTS", "accent"),
                                     ("today", "📅", "EVENTS TODAY", "accent2"),
                                     ("pending", "⏳", "PENDING ALERTS", "warn"),
                                     ("high", "🔥", "HIGH-SEVERITY", "bad"),
                                     ("streak", "🏆", "SAFE STREAK (DAYS)", "good"),
                                     ("hotspot", "📍", "HOTSPOT", "accent")]:
            self._stat_card(cards, key, icon, title, ck)

        body = ttk.Frame(f)
        body.pack(fill="both", expand=True, pady=8)

        left = ttk.Frame(body)
        left.pack(side="left", fill="y", padx=(0, 8))
        gbox = ttk.LabelFrame(left, text="  Campus safety score  ", padding=6)
        gbox.pack(fill="x")
        self.gauge = tk.Canvas(gbox, width=250, height=150, highlightthickness=0)
        self._reg(self.gauge, bg="bg")
        self.gauge.pack()
        ibox = ttk.LabelFrame(left, text="  🤖 AI insights  ", padding=6)
        ibox.pack(fill="both", expand=True, pady=(8, 0))
        self.insights = self._make_text(ibox, width=34, height=9, wrap="word")
        self.insights.configure(font=("Segoe UI", 10), padx=8, pady=6, cursor="arrow")
        self.insights.pack(fill="both", expand=True)

        right = ttk.Frame(body)
        right.pack(side="right", fill="y", padx=(8, 0))
        inner = ttk.Notebook(right)
        inner.pack(fill="both", expand=True)
        feed_f = ttk.Frame(inner, padding=6)
        inner.add(feed_f, text="📡 Live feed")
        wrap, self.feed_tree = self._make_tree(feed_f, ("time", "location", "severity"),
                                               (55, 120, 70), height=12)
        wrap.pack(fill="both", expand=True)
        self.feed_tree.bind("<Double-1>", lambda _e: self._show_detail(self.feed_tree))
        heat_f = ttk.Frame(inner, padding=6)
        inner.add(heat_f, text="🔥 Heatmap")
        self.heat = HeatCanvas(heat_f, self.graph, info_fn=self._node_info)
        self.heat.pack()
        ttk.Label(heat_f, text="Bigger / redder node = more events", style="Muted.TLabel").pack(pady=4)

        self.fig = Figure(figsize=(6, 4.2), dpi=100)
        self.canvas_stats = FigureCanvasTkAgg(self.fig, master=body)
        self.canvas_stats.get_tk_widget().pack(side="left", fill="both", expand=True)

        bar = ttk.Frame(f)
        bar.pack(fill="x")
        ttk.Button(bar, text="🎲 Generate demo data", style="Accent.TButton",
                   command=self.generate_demo_data).pack(side="left", padx=3)
        self.live_btn = ttk.Button(bar, text="▶ Start live simulation", style="Good.TButton",
                                   command=self.toggle_live_sim)
        self.live_btn.pack(side="left", padx=3)
        ttk.Button(bar, text="📄 HTML report", command=self.generate_report).pack(side="left", padx=3)
        ttk.Button(bar, text="Refresh (F5)", command=self.refresh_all).pack(side="right")
        ttk.Button(bar, text="Clear all data", style="Danger.TButton",
                   command=self.clear_all_data).pack(side="right", padx=8)

    # ---- hero banner (greeting + radar) ----------------------------------
    def _draw_hero(self):
        c = self.hero
        c.delete("all")
        w, h = max(c.winfo_width(), 700), 100
        self._hero_phase += 1
        ph = self._hero_phase
        # drifting particles
        for i in range(14):
            x = (ph * (1.2 + i % 3 * 0.6) + i * w / 14) % w
            y = 12 + (i * 37) % 76
            c.create_oval(x - 2, y - 2, x + 2, y + 2, fill=lerp(P["header"], P["accent"], 0.45), outline="")
        hr = datetime.now().hour
        greet = "Good morning" if hr < 12 else "Good afternoon" if hr < 17 else "Good evening"
        pending = self.manager.pending_count()
        if pending:
            msg, col = f"⚠  {pending} alert(s) need attention", P["warn"]
        else:
            msg, col = "✔  All zones secure", P["good"]
        c.create_text(24, 26, anchor="w", text=f"{greet}, Officer 👋", fill="#ffffff",
                      font=("Segoe UI", 18, "bold"))
        c.create_text(24, 56, anchor="w", text=msg, fill=col, font=("Segoe UI", 12, "bold"))
        c.create_text(24, 80, anchor="w", fill=P["accent2"], font=("Segoe UI", 9),
                      text=f"{self._stats['today']} events today   •   safety score "
                           f"{int(self._score_cur)}/100   •   theme: {self.theme_name}")
        # radar
        cx, cy, R = w - 70, 50, 40
        for k in (1, 2 / 3, 1 / 3):
            c.create_oval(cx - R * k, cy - R * k, cx + R * k, cy + R * k,
                          outline=lerp(P["header"], P["good"], 0.5))
        c.create_line(cx - R, cy, cx + R, cy, fill=lerp(P["header"], P["good"], 0.35))
        c.create_line(cx, cy - R, cx, cy + R, fill=lerp(P["header"], P["good"], 0.35))
        sweep = (ph * 7) % 360
        for i in range(9):
            a = math.radians(sweep - i * 5)
            c.create_line(cx, cy, cx + R * math.cos(a), cy - R * math.sin(a), width=2,
                          fill=lerp(P["good"], P["header"], i / 9))
        seen = set()
        for al in self.manager.pending_fifo():
            if al.location in seen:
                continue
            seen.add(al.location)
            seed = sum(map(ord, al.location))
            ang, rad = (seed * 47) % 360, 0.3 + ((seed * 13) % 60) / 100 * 0.65
            diff = (sweep - ang) % 360
            glow = max(0.25, 1 - diff / 140)
            bx = cx + R * rad * math.cos(math.radians(ang))
            by = cy - R * rad * math.sin(math.radians(ang))
            c.create_oval(bx - 4, by - 4, bx + 4, by + 4, fill=lerp(P["header"], P["bad"], glow), outline="")

    # ---- safety gauge -----------------------------------------------------
    def _draw_gauge(self):
        c = self.gauge
        c.delete("all")
        w, h = int(c["width"]), int(c["height"])
        cx, cy, r = w / 2, h - 22, 100
        score = max(0.0, min(100.0, self._score_cur))
        col = P["good"] if score >= 75 else P["warn"] if score >= 40 else P["bad"]
        c.create_arc(cx - r, cy - r, cx + r, cy + r, start=180, extent=-180, style="arc",
                     width=16, outline=P["edge"])
        if score > 0.5:
            c.create_arc(cx - r, cy - r, cx + r, cy + r, start=180, extent=-1.8 * score,
                         style="arc", width=16, outline=col)
        ang = math.radians(180 - 1.8 * score)
        c.create_line(cx, cy, cx + (r - 26) * math.cos(ang), cy - (r - 26) * math.sin(ang),
                      width=3, fill=P["fg"])
        c.create_oval(cx - 6, cy - 6, cx + 6, cy + 6, fill=P["fg"], outline="")
        c.create_text(cx, cy - 42, text=str(int(round(score))), fill=col, font=("Segoe UI", 28, "bold"))
        label = "SECURE" if score >= 75 else "CAUTION" if score >= 40 else "DANGER"
        c.create_text(cx, cy + 14, text=label, fill=col, font=("Segoe UI", 9, "bold"))

    def _compute_score(self):
        weights = {3: 12, 2: 6, 1: 2}
        penalty = sum(weights.get(a.severity, 3) for a in self.manager.pending_fifo())
        return max(0, 100 - penalty)

    # ---- AI insights -------------------------------------------------------
    def _build_insights(self, events, loc_count):
        if not events:
            return ["📭  No data yet.", "Click “🎲 Generate demo data”, start the live simulation or "
                    "open Video Monitoring to begin."]
        out = []
        hours = Counter(a.timestamp.hour for a in events)
        bh, bn = hours.most_common(1)[0]
        hl, hn = loc_count.most_common(1)[0]
        out.append(f"🕒  Busiest hour is {bh:02d}:00 with {bn} events.")
        out.append(f"📍  {hl} is the hotspot ({hn / len(events):.0%} of all events).")
        high_share = sum(1 for a in events if a.severity >= 3) / len(events)
        out.append(f"🔥  {high_share:.0%} of events are high severity.")
        today, yday = date.today(), date.today() - timedelta(days=1)
        t_n = sum(1 for a in events if a.timestamp.date() == today)
        y_n = sum(1 for a in events if a.timestamp.date() == yday)
        arrow = "▲" if t_n > y_n else "▼" if t_n < y_n else "■"
        out.append(f"{arrow}  Today {t_n} vs yesterday {y_n} events.")
        pend = self.manager.pending_priority()
        if pend:
            out.append(f"⏳  {len(pend)} pending. Top priority: {pend[0].location}.")
        out.append(f"💡  Tip: add a patrol at {hl} around {bh:02d}:00.")
        return out

    def _refresh_dashboard(self):
        events = self.db.get_events()
        today = date.today()
        loc_count = Counter(a.location for a in events)
        today_n = sum(1 for a in events if a.timestamp.date() == today)
        high_events = [a for a in events if a.severity >= 3]
        self._set_card("total", self.db.count_events())
        self._set_card("today", today_n)
        self._set_card("pending", self.manager.pending_count())
        self._set_card("high", self.db.count_events(min_severity=3))
        if not events:
            self._set_card("streak", "-")
        elif not high_events:
            self._set_card("streak", "∞")
        else:
            self._set_card("streak", max(0, (today - max(a.timestamp.date() for a in high_events)).days))
        self._set_card("hotspot", loc_count.most_common(1)[0][0] if loc_count else "-")
        self.backend_var.set(f"AI: {self.detector.backend}" if self.detector else "AI: not loaded")

        self._score_target = float(self._compute_score())
        self._stats["today"] = today_n
        self._draw_gauge()

        t = self.insights
        t.configure(state="normal")
        t.delete("1.0", "end")
        t.insert("end", "\n\n".join(self._build_insights(events, loc_count)))
        t.configure(state="disabled")

        self.feed_tree.delete(*self.feed_tree.get_children())
        for a in events[:15]:
            self.feed_tree.insert("", "end", tags=(a.severity_name,), values=(
                f"{a.timestamp:%H:%M}", a.location, a.severity_name))
        self.heat.draw_heat(loc_count)

        self.fig.clear()
        self.fig.patch.set_facecolor(P["panel"])
        if not events:
            ax = self.fig.add_subplot(111)
            ax.text(0.5, 0.5, "No events recorded yet", ha="center", va="center",
                    fontsize=14, color=P["pfg"])
            ax.axis("off")
        else:
            ax1 = self.fig.add_subplot(221)
            items = sorted(loc_count.items(), key=lambda kv: kv[1])[-7:]
            mx = max(v for _, v in items)
            ax1.barh([k for k, _ in items], [v for _, v in items],
                     color=[lerp(P["accent2"], P["bad"], v / mx) for _, v in items])
            ax1.set_title("Events by location")
            self._style_ax(ax1)

            ax2 = self.fig.add_subplot(222)
            hours = Counter(a.timestamp.hour for a in events)
            hv = [hours.get(h, 0) for h in range(24)]
            hm = max(hv) or 1
            ax2.bar(range(24), hv, color=[lerp(P["accent"], P["bad"], v / hm) for v in hv])
            ax2.set_title("Events by hour of day")
            self._style_ax(ax2)

            ax3 = self.fig.add_subplot(223)
            counts = Counter(a.severity_name for a in events)
            ax3.pie(list(counts.values()), labels=list(counts), autopct="%1.0f%%",
                    colors=[SEV_COLORS.get(k, "#94a3b8") for k in counts],
                    wedgeprops=dict(width=0.45, edgecolor=P["panel"]),
                    textprops={"color": P["pfg"], "fontsize": 8})
            ax3.set_title("Severity split", color=P["pfg"], fontsize=10)

            ax4 = self.fig.add_subplot(224)
            days = [today - timedelta(days=i) for i in range(6, -1, -1)]
            per_day = Counter(a.timestamp.date() for a in events)
            vals = [per_day.get(d, 0) for d in days]
            ax4.plot(range(7), vals, marker="o", color=P["accent2"], linewidth=2)
            ax4.fill_between(range(7), vals, color=P["accent2"], alpha=0.25)
            ax4.set_xticks(range(7))
            ax4.set_xticklabels([d.strftime("%a") for d in days])
            ax4.set_title("Last 7 days")
            self._style_ax(ax4)
            try:
                self.fig.tight_layout()
            except Exception:
                pass
        self.canvas_stats.draw()

    @staticmethod
    def _style_ax(ax):
        ax.set_facecolor(P["panel"])
        ax.tick_params(colors=P["pfg"], labelsize=8)
        ax.title.set_color(P["pfg"])
        ax.title.set_fontsize(10)
        for sp in ax.spines.values():
            sp.set_color(P["edge"])
        ax.grid(color=P["edge"], alpha=0.4, linewidth=0.5)
        ax.set_axisbelow(True)

    # ---- demo data / live simulation ---------------------------------------
    def generate_demo_data(self, n=60):
        """Fill the database with realistic-looking events for the last 7 days."""
        locs = self.graph.locations()
        made = tries = 0
        hours = [0, 1, 2, 3, 4, 5, 6, 7, 12, 15, 19, 21, 22, 23]
        while made < n and tries < n * 20:
            tries += 1
            loc = random.choice(locs)
            day = random.choices(range(7), weights=[5, 4, 3, 3, 2, 2, 1])[0]
            when = datetime.combine(date.today() - timedelta(days=day),
                                    dtime(random.choice(hours), random.randint(0, 59)))
            count = random.choices([1, 2, 3, 4, 6], weights=[50, 25, 12, 8, 5])[0]
            alert = self.engine.evaluate(loc, count, when)
            if alert is None:
                continue
            try:
                alert.timestamp = when
            except Exception:
                pass
            alert.category = self.classifier.predict(when.hour, count, alert.severity)
            alert.id = self.db.add_event(alert)
            if day > 0 or random.random() < 0.4:
                self.db.set_status(alert.id, "reviewed")
            made += 1
        self._rebuild_manager()
        self._rebuild_history()
        self.refresh_all()
        self.status_var.set(f"Generated {made} demo events." if made else
                            "No demo events generated - check that rules are enabled.")

    def toggle_live_sim(self):
        self.live_sim = not self.live_sim
        self.live_btn.configure(text="⏹ Stop live simulation" if self.live_sim
                                else "▶ Start live simulation",
                                style="Danger.TButton" if self.live_sim else "Good.TButton")
        if self.live_sim:
            self.status_var.set("Live simulation running - random incidents will appear.")
            self._live_step()
        elif self._live_job:
            self.after_cancel(self._live_job)
            self._live_job = None

    def _live_step(self):
        if not self.live_sim:
            return
        locs = self.graph.locations()
        for _ in range(30):
            loc = random.choice(locs)
            when = datetime.combine(date.today(), dtime(random.choice([0, 2, 4, 6, 21, 22, 23, 12, 15]),
                                                       random.randint(0, 59)))
            count = random.choices([1, 2, 3, 5], weights=[50, 25, 15, 10])[0]
            if self.engine.evaluate(loc, count, when) is not None:
                self._process_detection(loc, count, "sim", when=when)
                break
        self._live_job = self.after(random.randint(2500, 6000), self._live_step)

    def clear_all_data(self):
        """Delete every recorded event (rules are kept) and reset all in-memory state."""
        total = self.db.count_events()
        if total == 0:
            messagebox.showinfo("Clear data", "There is no data to clear.")
            return
        if not messagebox.askyesno(
                "Clear all data",
                f"This will permanently delete all {total} recorded events "
                "(alerts and history).\nSecurity rules will NOT be deleted.\n\n"
                "Tip: use Event History > Export CSV first if you want a backup.\n\n"
                "Continue?", icon="warning"):
            return
        self.db.conn.execute("DELETE FROM events")
        try:
            self.db.conn.execute("DELETE FROM sqlite_sequence WHERE name='events'")
        except Exception:
            pass
        self.db.conn.commit()
        self.manager = AlertManager()
        self.history = LinkedList()
        self._last_alert.clear()
        self._card_cur.clear()
        self._score_cur = 0.0
        self.refresh_all()
        self.status_var.set("All events cleared. Dashboard reset.")

    # ---- Video Monitoring ----------------------------------------------
    def _tab_video(self, f):
        top = ttk.Frame(f)
        top.pack(fill="x")
        self.source_var = tk.StringVar(value="Video file")
        ttk.Label(top, text="Source:").grid(row=0, column=0, padx=3)
        ttk.Combobox(top, textvariable=self.source_var, values=["Webcam", "Video file"],
                     state="readonly", width=11).grid(row=0, column=1)
        ttk.Button(top, text="📂 Import video...", style="Accent.TButton",
                   command=self._browse_video).grid(row=0, column=2, padx=4)
        ttk.Label(top, text="Camera location:").grid(row=0, column=3, padx=3)
        self.cam_loc_var = tk.StringVar(value="Computer Lab")
        ttk.Combobox(top, textvariable=self.cam_loc_var, values=self.graph.locations(),
                     state="readonly", width=16).grid(row=0, column=4)
        ttk.Label(top, text="Simulated time (HH:MM, empty = now):").grid(row=0, column=5, padx=3)
        self.sim_time_var = tk.StringVar(value="")
        ttk.Entry(top, textvariable=self.sim_time_var, width=7).grid(row=0, column=6)
        self.video_info_var = tk.StringVar(
            value="No video imported yet - click “Import video...” (or choose Webcam as the source).")
        ttk.Label(top, textvariable=self.video_info_var, style="Muted.TLabel").grid(
            row=1, column=0, columnspan=7, sticky="w", padx=3, pady=(6, 0))

        sett = ttk.Frame(f)
        sett.pack(fill="x", pady=(8, 0))
        self.detect_every_var = tk.IntVar(value=DETECT_EVERY)
        self.cooldown_var = tk.IntVar(value=ALERT_COOLDOWN)
        self.sound_var = tk.BooleanVar(value=True)
        self.toast_var = tk.BooleanVar(value=True)
        self.overlay_var = tk.BooleanVar(value=True)
        ttk.Label(sett, text="Detect every N frames:").pack(side="left", padx=3)
        ttk.Spinbox(sett, from_=1, to=30, width=4, textvariable=self.detect_every_var).pack(side="left")
        ttk.Label(sett, text="Alert cooldown (s):").pack(side="left", padx=(14, 3))
        ttk.Spinbox(sett, from_=0, to=300, width=5, textvariable=self.cooldown_var).pack(side="left")
        ttk.Checkbutton(sett, text="Sound", variable=self.sound_var).pack(side="left", padx=(14, 0))
        ttk.Checkbutton(sett, text="Pop-ups", variable=self.toast_var).pack(side="left", padx=8)
        ttk.Checkbutton(sett, text="Overlay", variable=self.overlay_var).pack(side="left")
        self.fps_var = tk.StringVar(value="FPS: -   People: -")
        ttk.Label(sett, textvariable=self.fps_var, style="Muted.TLabel").pack(side="right")

        btns = ttk.Frame(f)
        btns.pack(fill="x", pady=6)
        ttk.Button(btns, text="▶ Start", style="Accent.TButton", command=self.start_video).pack(side="left", padx=3)
        self.pause_btn = ttk.Button(btns, text="⏸ Pause", command=self.toggle_pause)
        self.pause_btn.pack(side="left", padx=3)
        ttk.Button(btns, text="⏹ Stop", command=self.stop_video).pack(side="left", padx=3)
        ttk.Button(btns, text="📸 Snapshot", command=self.save_snapshot).pack(side="left", padx=3)
        self.rec_btn = ttk.Button(btns, text="⏺ Record", command=self.toggle_record)
        self.rec_btn.pack(side="left", padx=3)
        ttk.Separator(btns, orient="vertical").pack(side="left", fill="y", padx=10)
        ttk.Label(btns, text="No video? Simulate:").pack(side="left")
        self.sim_count_var = tk.IntVar(value=1)
        ttk.Spinbox(btns, from_=1, to=10, width=4, textvariable=self.sim_count_var).pack(side="left", padx=3)
        ttk.Label(btns, text="person(s)").pack(side="left")
        ttk.Button(btns, text="Simulate detection", command=self.simulate_detection).pack(side="left", padx=6)

        self.video_label = ttk.Label(f, text="Video preview appears here", anchor="center",
                                     style="Video.TLabel")
        self.video_label.pack(fill="both", expand=True)

        spark_box = ttk.Frame(f)
        spark_box.pack(fill="x", pady=(6, 0))
        ttk.Label(spark_box, text="People in frame (live):", style="Muted.TLabel").pack(anchor="w")
        self.spark = tk.Canvas(spark_box, height=56, highlightthickness=1)
        self._reg(self.spark, bg="panel", highlightbackground="edge")
        self.spark.pack(fill="x")
        self.bind_all("<space>", self._space_pause)

    def _space_pause(self, e):
        if isinstance(e.widget, (tk.Entry, ttk.Entry, ttk.Spinbox, ttk.Combobox, tk.Text)):
            return
        if self.nb.select() == str(self.tabs["Video Monitoring"]):
            self.toggle_pause()

    def _draw_spark(self):
        c = self.spark
        c.delete("all")
        data = list(self.people_hist)
        w, h = max(c.winfo_width(), 100), int(c["height"])
        if len(data) < 2:
            return
        top = max(max(data), 3)
        step = w / (self.people_hist.maxlen - 1)
        x0 = w - step * (len(data) - 1)
        pts = [(x0 + i * step, h - 6 - (v / top) * (h - 14)) for i, v in enumerate(data)]
        c.create_polygon([(pts[0][0], h)] + pts + [(pts[-1][0], h)],
                         fill=lerp(P["panel"], P["accent"], 0.45), outline="")
        c.create_line(*[co for p in pts for co in p], fill=P["accent2"], width=2)
        c.create_text(6, 4, anchor="nw", fill=P["pmuted"], font=("Segoe UI", 8),
                      text=f"max {max(data)}  now {data[-1]}")

    def _show_frame(self, bgr):
        """Display one BGR frame in the video preview area."""
        img = Image.fromarray(cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB))
        img.thumbnail((max(self.video_label.winfo_width(), 320),
                       max(self.video_label.winfo_height(), 240)))
        self._photo = ImageTk.PhotoImage(img)
        self.video_label.configure(image=self._photo, text="")

    def _browse_video(self):
        path = filedialog.askopenfilename(
            title="Select sample CCTV video",
            filetypes=[("Video files", "*.mp4 *.avi *.mov *.mkv"), ("All files", "*.*")])
        if not path:
            return
        self.video_path = path
        self.source_var.set("Video file")
        self.status_var.set(f"Selected video: {path}")
        name = os.path.basename(path)
        cap = cv2.VideoCapture(path)
        try:
            if cap.isOpened():
                fps = cap.get(cv2.CAP_PROP_FPS) or 0
                total = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
                w = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH) or 0)
                h = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0)
                ok, frame = cap.read()
                dur = f"{total / fps:.0f}s" if fps and total else "?"
                self.video_info_var.set(f"📁 {name}   •   {w}x{h}   •   {fps:.0f} fps   •   {dur}"
                                        "   •   press ▶ Start")
                if ok and self.cap is None:
                    self._show_frame(frame)             # preview of the first frame
            else:
                self.video_info_var.set(f"📁 {name}   (could not read a preview - it may still play)")
        finally:
            cap.release()

    def _now(self) -> datetime:
        text = self.sim_time_var.get().strip()
        if text:
            try:
                return datetime.combine(date.today(), parse_time(text))
            except ValueError:
                self.status_var.set("Invalid simulated time - use HH:MM. Using real time.")
        return datetime.now()

    def start_video(self):
        if self.cap is not None:
            return
        if self.source_var.get() == "Webcam":
            source = 0
        else:
            if not self.video_path:
                messagebox.showinfo("No video", "Please click 'Import video...' first.")
                return
            source = self.video_path
        cap = cv2.VideoCapture(source)
        if not cap.isOpened():
            messagebox.showerror("Error", "Could not open the video source.")
            return
        if self.detector is None:
            self.status_var.set("Loading AI model (first time may download it)...")
            self.update_idletasks()
            self.detector = PersonDetector()
        self.cap, self.frame_idx, self.last_dets = cap, 0, []
        self.paused, self._t_prev = False, None
        self.people_hist.clear()
        self.pause_btn.configure(text="⏸ Pause")
        self.status_var.set(f"Monitoring started - AI backend: {self.detector.backend}")
        self._refresh_dashboard()
        self._video_step()

    def toggle_pause(self):
        if self.cap is None:
            return
        self.paused = not self.paused
        self.pause_btn.configure(text="▶ Resume" if self.paused else "⏸ Pause")
        self.status_var.set("Monitoring paused." if self.paused else "Monitoring resumed.")

    def toggle_record(self):
        if self.recording:
            self._stop_recording()
            return
        if self.cap is None:
            messagebox.showinfo("Record", "Start the video first, then press Record.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".mp4", initialfile=f"recording_{datetime.now():%Y%m%d_%H%M%S}.mp4",
            filetypes=[("MP4 video", "*.mp4")])
        if path:
            self._rec_path, self.recording = path, True
            self.rec_btn.configure(text="⏹ Stop rec")
            self.status_var.set(f"Recording to {path}")

    def _stop_recording(self):
        if self.writer is not None:
            self.writer.release()
        if self.recording:
            self.status_var.set(f"Recording saved: {self._rec_path}")
        self.writer, self.recording = None, False
        self.rec_btn.configure(text="⏺ Record")

    def save_snapshot(self):
        if self._last_shown is None:
            messagebox.showinfo("Snapshot", "No frame available yet - start the video first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".png", initialfile=f"snapshot_{datetime.now():%Y%m%d_%H%M%S}.png",
            filetypes=[("PNG image", "*.png"), ("JPEG image", "*.jpg")])
        if path:
            cv2.imwrite(path, self._last_shown)
            self.status_var.set(f"Snapshot saved: {path}")

    def stop_video(self):
        if self._after_id:
            self.after_cancel(self._after_id)
            self._after_id = None
        self._stop_recording()
        if self.cap is not None:
            self.cap.release()
            self.cap = None
        self.paused = False
        self.pause_btn.configure(text="⏸ Pause")
        self.fps_var.set("FPS: -   People: -")
        self.video_label.configure(image="", text="Video stopped")
        self._photo = None

    def _video_step(self):
        if self.cap is None:
            return
        if self.paused:
            self._after_id = self.after(120, self._video_step)
            return
        ok, frame = self.cap.read()
        if not ok:
            self.stop_video()
            self.status_var.set("Video finished.")
            return
        self.frame_idx += 1
        try:
            n = max(1, int(self.detect_every_var.get()))
        except (tk.TclError, ValueError):
            n = DETECT_EVERY
        if (self.frame_idx - 1) % n == 0:
            self.last_dets = self.detector.detect(frame)
            self._process_detection(self.cam_loc_var.get(), len(self.last_dets), source="video")
        shown = self.detector.draw(frame, self.last_dets)

        now = _time.time()
        if self._t_prev is not None:
            inst = 1.0 / max(now - self._t_prev, 1e-6)
            self._fps = inst if self._fps == 0 else 0.9 * self._fps + 0.1 * inst
        self._t_prev = now
        people = len(self.last_dets)
        self.people_hist.append(people)
        self.fps_var.set(f"FPS: {self._fps:.1f}   People: {people}")
        if self.overlay_var.get():
            cv2.putText(shown, f"{self.cam_loc_var.get()} | People: {people} | "
                               f"{datetime.now():%H:%M:%S}",
                        (10, 25), cv2.FONT_HERSHEY_SIMPLEX, 0.65, (0, 255, 255), 2)

        if self.recording:
            if self.writer is None:
                h, w = shown.shape[:2]
                self.writer = cv2.VideoWriter(self._rec_path, cv2.VideoWriter_fourcc(*"mp4v"),
                                              20, (w, h))
            self.writer.write(shown)
            if int(now * 2) % 2 == 0:
                cv2.circle(shown, (shown.shape[1] - 30, 28), 9, (0, 0, 255), -1)
                cv2.putText(shown, "REC", (shown.shape[1] - 85, 34),
                            cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 0, 255), 2)
        if now < self._flash_until:
            h, w = shown.shape[:2]
            cv2.rectangle(shown, (2, 2), (w - 3, h - 3), (0, 0, 255), 8)
        self._last_shown = shown

        self._show_frame(shown)
        if self.frame_idx % 2 == 0:
            self._draw_spark()
        self._after_id = self.after(15, self._video_step)

    def simulate_detection(self):
        self._process_detection(self.cam_loc_var.get(), self.sim_count_var.get(), source="sim")

    def _process_detection(self, location: str, count: int, source: str, when=None):
        """The pipeline step: detection -> rule check -> alert -> queues/DB/GUI."""
        if count <= 0:
            return
        now = when or self._now()
        alert = self.engine.evaluate(location, count, now)
        if alert is None:
            self.status_var.set(f"{count} person(s) in {location} at {now:%H:%M} - access allowed.")
            return
        if source == "video":
            try:
                cooldown = int(self.cooldown_var.get())
            except (tk.TclError, ValueError):
                cooldown = ALERT_COOLDOWN
            if _time.time() - self._last_alert.get(location, 0) < cooldown:
                return
            self._last_alert[location] = _time.time()
        alert.category = self.classifier.predict(now.hour, count, alert.severity)
        alert.id = self.db.add_event(alert)
        self.manager.add(alert)
        self.history.append(alert)
        self._flash_until = _time.time() + 1.5
        if self.sound_var.get():
            self._alert_sound(alert.severity)
        if self.toast_var.get():
            self._toast(alert.description, alert.severity_name)
        self.status_var.set(f"ALERT [{alert.severity_name}]: {alert.description}")
        self.refresh_all()

    # ---- Security Alerts -------------------------------------------------
    def _tab_alerts(self, f):
        top = ttk.Frame(f)
        top.pack(fill="x")
        self.alert_mode = tk.StringVar(value="priority")
        ttk.Radiobutton(top, text="Priority order (Priority Queue)", value="priority",
                        variable=self.alert_mode, command=self._refresh_alerts).pack(side="left", padx=4)
        ttk.Radiobutton(top, text="Arrival order (FIFO Queue)", value="fifo",
                        variable=self.alert_mode, command=self._refresh_alerts).pack(side="left", padx=4)
        ttk.Button(top, text="Review next alert", style="Accent.TButton",
                   command=self.review_next).pack(side="right", padx=4)
        ttk.Button(top, text="Mark selected reviewed", command=self.review_selected).pack(side="right", padx=4)
        ttk.Button(top, text="Mark ALL reviewed", command=self.review_all).pack(side="right", padx=4)

        top2 = ttk.Frame(f)
        top2.pack(fill="x", pady=(6, 0))
        ttk.Button(top2, text="Route to selected alert", command=self.route_to_alert).pack(side="right", padx=4)
        ttk.Button(top2, text="🚓 Patrol ALL alerts", style="Accent.TButton",
                   command=self.patrol_route).pack(side="right", padx=4)

        flt = ttk.Frame(top2)
        flt.pack(side="left")
        ttk.Label(flt, text="Search:").pack(side="left")
        self.alert_search = tk.StringVar()
        self.alert_search_entry = ttk.Entry(flt, textvariable=self.alert_search, width=26)
        self.alert_search_entry.pack(side="left", padx=4)
        self.alert_search.trace_add("write", lambda *_: self._refresh_alerts())
        ttk.Label(flt, text="Severity:").pack(side="left", padx=(12, 0))
        self.alert_sev = tk.StringVar(value="All")
        cb = ttk.Combobox(flt, textvariable=self.alert_sev, state="readonly", width=10,
                          values=["All"] + list(SEVERITY_NAMES.values()))
        cb.pack(side="left", padx=4)
        cb.bind("<<ComboboxSelected>>", lambda _e: self._refresh_alerts())
        self.alert_count = ttk.Label(f, text="", style="Muted.TLabel")
        self.alert_count.pack(anchor="w", pady=(6, 0))

        cols = ("id", "priority", "location", "description", "time", "age", "category")
        wrap, self.alert_tree = self._make_tree(f, cols, (50, 80, 130, 450, 140, 80, 90), height=18)
        wrap.pack(fill="both", expand=True, pady=6)
        self.alert_tree.bind("<Double-1>", lambda _e: self._show_detail(self.alert_tree))
        self._attach_menu(self.alert_tree, [
            ("Details", lambda: self._show_detail(self.alert_tree)),
            ("Mark reviewed", self.review_selected),
            ("Route to this location", self.route_to_alert),
            (None, None),
            ("Copy row", lambda: self._copy_row(self.alert_tree))])
        ttk.Label(f, text="Tip: double-click for details, right-click for actions, "
                          "click a column heading to sort.", style="Muted.TLabel").pack(anchor="w")

    def _refresh_alerts(self):
        self.alert_tree.delete(*self.alert_tree.get_children())
        items = (self.manager.pending_priority() if self.alert_mode.get() == "priority"
                 else self.manager.pending_fifo())
        shown = 0
        for a in items:
            if not self._matches(a, self.alert_search.get(), self.alert_sev.get()):
                continue
            shown += 1
            self.alert_tree.insert("", "end", iid=str(a.id), tags=(a.severity_name,),
                                   values=(a.id, a.severity_name, a.location, a.description,
                                           f"{a.timestamp:%Y-%m-%d %H:%M}", self._ago(a.timestamp),
                                           a.category))
        c = Counter(a.severity_name for a in items)
        self.alert_count.configure(
            text=f"Showing {shown} of {len(items)} pending   |   "
                 f"🔴 High {c.get('High', 0)}   🟠 Medium {c.get('Medium', 0)}   🟢 Low {c.get('Low', 0)}")

    def _show_detail(self, tree):
        """Details window: coloured header, key/value grid and quick actions."""
        sel = tree.selection()
        if not sel:
            return
        data = dict(zip(tree["columns"], tree.item(sel[0])["values"]))
        sev = str(data.get("severity") or data.get("priority") or "")
        color = SEV_COLORS.get(sev, P["accent"])
        win = tk.Toplevel(self)
        win.title("Event details")
        win.configure(bg=P["bg"])
        win.geometry("560x400")
        win.transient(self)
        head = tk.Frame(win, bg=color)
        head.pack(fill="x")
        tk.Label(head, text=f"{'⚠  ' + sev.upper() + '  •  ' if sev else ''}{data.get('location', 'Event')}",
                 bg=color, fg="#ffffff", font=("Segoe UI", 13, "bold"), anchor="w",
                 padx=16, pady=12).pack(fill="x")
        body = tk.Frame(win, bg=P["panel"], highlightthickness=1, highlightbackground=P["edge"])
        body.pack(fill="both", expand=True, padx=12, pady=12)
        for i, (c, v) in enumerate(data.items()):
            tk.Label(body, text=c.replace("_", " ").title(), bg=P["panel"], fg=P["pmuted"],
                     font=("Segoe UI", 9, "bold"), anchor="w", width=14).grid(
                row=i, column=0, sticky="nw", padx=10, pady=4)
            tk.Label(body, text=str(v), bg=P["panel"], fg=P["pfg"], font=("Segoe UI", 10),
                     anchor="w", justify="left", wraplength=380).grid(row=i, column=1, sticky="w", pady=4)
        btns = ttk.Frame(win)
        btns.pack(fill="x", padx=12, pady=(0, 12))
        ttk.Button(btns, text="Close", command=win.destroy).pack(side="right")
        if data.get("location"):
            ttk.Button(btns, text="Route here", style="Accent.TButton",
                       command=lambda: (win.destroy(), self._route_to(str(data["location"])))
                       ).pack(side="right", padx=6)

    def review_next(self):
        mode = self.alert_mode.get()
        alert = self.manager.next_priority() if mode == "priority" else self.manager.next_fifo()
        if alert is None:
            messagebox.showinfo("Alerts", "No pending alerts.")
            return
        self.db.set_status(alert.id, "reviewed")
        self.status_var.set(f"Reviewed alert #{alert.id}: {alert.description}")
        self.refresh_all()

    def review_selected(self):
        sel = self.alert_tree.selection()
        if not sel:
            messagebox.showinfo("Alerts", "Select an alert from the list first.")
            return
        self.db.set_status(int(sel[0]), "reviewed")
        self._rebuild_manager()
        self.status_var.set(f"Alert #{sel[0]} marked as reviewed.")
        self.refresh_all()

    def review_all(self):
        pending = self.manager.pending_fifo()
        if not pending:
            messagebox.showinfo("Alerts", "No pending alerts.")
            return
        if not messagebox.askyesno("Mark all reviewed", f"Mark all {len(pending)} pending alerts as reviewed?"):
            return
        for a in pending:
            self.db.set_status(a.id, "reviewed")
        self._rebuild_manager()
        self.status_var.set(f"{len(pending)} alerts marked as reviewed.")
        self.refresh_all()

    def _route_to(self, target):
        """Plan the A* route from the security office to `target` and show it."""
        self.route_start.set(SECURITY_BASE)
        self.route_end.set(target)
        self.route_algo.set("A*")
        self.nb.select(self.tabs["Route Planning"])
        self.find_route()

    def route_to_alert(self):
        sel = self.alert_tree.selection()
        if sel:
            target = self.alert_tree.item(sel[0])["values"][2]
        else:
            pending = self.manager.pending_priority()
            if not pending:
                messagebox.showinfo("Alerts", "No pending alerts.")
                return
            target = pending[0].location
        self._route_to(target)

    def patrol_route(self):
        """Greedy nearest-neighbour patrol: visit every pending-alert location starting from base."""
        targets = []
        for a in self.manager.pending_priority():
            if a.location not in targets and a.location != SECURITY_BASE:
                targets.append(a.location)
        if not targets:
            messagebox.showinfo("Patrol", "No pending alerts to patrol.")
            return
        cur, full, total, order = SECURITY_BASE, [SECURITY_BASE], 0, []
        remaining = list(targets)
        while remaining:
            best = None
            for t in remaining:
                r = self.graph.astar(cur, t)
                if r.found and (best is None or r.cost < best[1].cost):
                    best = (t, r)
            if best is None:
                break
            t, r = best
            full += r.path[1:]
            total += r.cost
            order.append(t)
            remaining.remove(t)
            cur = t
        self.nb.select(self.tabs["Route Planning"])
        self.route_start.set(SECURITY_BASE)
        tx = self.route_text
        tx.delete("1.0", "end")
        tx.insert("end", "[PATROL ROUTE - nearest-neighbour using A*]\n\n")
        tx.insert("end", "Visit order:\n" + "\n".join(f"  {i}. {n}" for i, n in enumerate(order, 1)))
        tx.insert("end", f"\n\nFull path:\n{' -> '.join(full)}\n\nTotal distance: {total}")
        if remaining:
            tx.insert("end", "\n\nUnreachable: " + ", ".join(remaining))
        self._draw_maps(path=full)
        self.status_var.set(f"Patrol route planned for {len(order)} alert location(s).")

    # ---- Campus Map ------------------------------------------------------
    def _node_info(self, name):
        n = sum(1 for a in self.manager.pending_fifo() if a.location == name)
        rule = self._rules_cache.get(name)
        line = f"{name}\n{n} pending alert(s)"
        if rule:
            line += f"\nAllowed {rule.allowed_from:%H:%M}-{rule.allowed_to:%H:%M}" \
                    f"{'' if rule.enabled else ' (rule off)'}"
        return line

    def _tab_map(self, f):
        self.map_canvas = MapCanvas(f, self.graph, info_fn=self._node_info,
                                    click_fn=lambda n, _b: self.trav_start.set(n))
        self.map_canvas.pack(side="left", padx=4)
        side = ttk.Frame(f)
        side.pack(side="left", fill="both", expand=True, padx=8)
        ttk.Label(side, text="Traversal start (or click a node):").pack(anchor="w")
        self.trav_start = tk.StringVar(value=SECURITY_BASE)
        ttk.Combobox(side, textvariable=self.trav_start, values=self.graph.locations(),
                     state="readonly").pack(fill="x")
        ttk.Button(side, text="Show BFS order", command=lambda: self._traverse("BFS")).pack(fill="x", pady=3)
        ttk.Button(side, text="Show DFS order", command=lambda: self._traverse("DFS")).pack(fill="x")
        ttk.Button(side, text="Clear highlight", command=lambda: self._draw_maps()).pack(fill="x", pady=3)
        self.trav_text = self._make_text(side, height=14, width=34, wrap="word")
        self.trav_text.pack(fill="both", expand=True, pady=6)
        legend = ttk.Frame(side)
        legend.pack(anchor="w")
        for color, label in [("#ef4444", "Pending alert (pulsing)"), ("#22c55e", "On route"),
                             ("#facc15", "Explored"), ("#38bdf8", "Normal")]:
            row = ttk.Frame(legend)
            row.pack(anchor="w")
            dot = tk.Canvas(row, width=14, height=14, highlightthickness=0)
            self._reg(dot, bg="bg")
            dot.create_oval(2, 2, 12, 12, fill=color, outline="")
            dot.pack(side="left")
            ttk.Label(row, text=label, style="Muted.TLabel").pack(side="left", padx=4)

    def _traverse(self, kind):
        start = self.trav_start.get()
        order = self.graph.bfs_order(start) if kind == "BFS" else self.graph.dfs_order(start)
        self.trav_text.delete("1.0", "end")
        self.trav_text.insert("end", f"{kind} from {start}:\n\n" + "\n".join(
            f"{i}. {n}" for i, n in enumerate(order, 1)))
        self._draw_maps(explored=order)

    def _draw_maps(self, path=None, explored=()):
        alerts = {a.location for a in self.manager.pending_fifo()}
        self.map_canvas.draw(path, explored, alerts)
        if hasattr(self, "route_canvas"):
            self.route_canvas.draw(path, explored, alerts)

    # ---- Route Planning --------------------------------------------------
    def _route_click(self, name, button):
        # Map clicks can change the starting point only; the destination
        # always follows the camera location selected in Video Monitoring.
        if button == 1:
            self.route_start.set(name)
            self.status_var.set(f"Route FROM set to {name}.")

    def _tab_route(self, f):
        top = ttk.Frame(f)
        top.pack(fill="x")
        locs = self.graph.locations()

        self.route_start = tk.StringVar(value=SECURITY_BASE)
        self.route_end = tk.StringVar(value=self.cam_loc_var.get())
        self.route_algo = tk.StringVar(value="A*")

        # Keep the route destination synchronized with the selected camera.
        self.cam_loc_var.trace_add(
            "write", lambda *_: self.route_end.set(self.cam_loc_var.get())
        )

        ttk.Label(top, text="From:").pack(side="left", padx=3)
        ttk.Combobox(top, textvariable=self.route_start, values=locs,
                     state="readonly", width=16).pack(side="left")

        ttk.Label(top, text="To:").pack(side="left", padx=3)
        ttk.Label(top, textvariable=self.route_end, width=18,
                  style="Result.TLabel").pack(side="left", padx=(0, 8))

        ttk.Label(top, text="Algorithm:").pack(side="left", padx=3)
        ttk.Combobox(top, textvariable=self.route_algo, values=["A*"],
                     state="readonly", width=6).pack(side="left")

        ttk.Button(top, text="Find route", style="Accent.TButton",
                   command=self.find_route).pack(side="left", padx=8)
        ttk.Button(top, text="Copy route", command=self._copy_route).pack(side="left")

        ttk.Label(
            f,
            text="Destination is automatically linked to the camera location selected in Video Monitoring. "
                 "Click a map node to change the starting location.",
            style="Muted.TLabel", wraplength=900, justify="left"
        ).pack(anchor="w", pady=(4, 0))

        body = ttk.Frame(f)
        body.pack(fill="both", expand=True, pady=6)
        self.route_canvas = MapCanvas(body, self.graph, info_fn=self._node_info,
                                      click_fn=self._route_click)
        self.route_canvas.pack(side="left", padx=4)
        self.route_text = self._make_text(body, width=40, wrap="word")
        self.route_text.pack(side="left", fill="both", expand=True, padx=8)

    def _copy_route(self):
        txt = self.route_text.get("1.0", "end").strip()
        if txt:
            self.clipboard_clear()
            self.clipboard_append(txt)
            self.status_var.set("Route details copied to clipboard.")

    def find_route(self):
        s, e = self.route_start.get(), self.route_end.get()
        if not s or not e:
            return

        result = self.graph.astar(s, e)
        t = self.route_text
        t.delete("1.0", "end")
        t.insert("end", "[A* ROUTE]\n\n")

        if result.found:
            t.insert("end", "Route: " + " -> ".join(result.path) + "\n"
                     f"Stops: {len(result.path) - 1}   Distance: {result.cost}\n"
                     f"Nodes explored: {len(result.explored)}\n")
            self._draw_maps(path=result.path, explored=result.explored)
        else:
            t.insert("end", f"No route found from {s} to {e}.\n")
            self._draw_maps(explored=result.explored)

    # ---- Event History ---------------------------------------------------
    def _tab_history(self, f):
        top = ttk.Frame(f)
        top.pack(fill="x")
        ttk.Label(top, text="Status:").pack(side="left")
        self.hist_filter = tk.StringVar(value="all")
        cb = ttk.Combobox(top, textvariable=self.hist_filter, values=["all", "pending", "reviewed"],
                          state="readonly", width=10)
        cb.pack(side="left", padx=4)
        cb.bind("<<ComboboxSelected>>", lambda _e: self._refresh_history())
        ttk.Label(top, text="Severity:").pack(side="left", padx=(10, 0))
        self.hist_sev = tk.StringVar(value="All")
        cb2 = ttk.Combobox(top, textvariable=self.hist_sev, state="readonly", width=10,
                           values=["All"] + list(SEVERITY_NAMES.values()))
        cb2.pack(side="left", padx=4)
        cb2.bind("<<ComboboxSelected>>", lambda _e: self._refresh_history())
        ttk.Label(top, text="Search:").pack(side="left", padx=(10, 0))
        self.hist_search = tk.StringVar()
        self.hist_search_entry = ttk.Entry(top, textvariable=self.hist_search, width=22)
        self.hist_search_entry.pack(side="left", padx=4)
        self.hist_search.trace_add("write", lambda *_: self._refresh_history())
        ttk.Button(top, text="Export CSV", style="Accent.TButton",
                   command=self.export_csv).pack(side="right")
        ttk.Button(top, text="Delete selected", style="Danger.TButton",
                   command=self.delete_selected_events).pack(side="right", padx=6)
        ttk.Button(top, text="Mark selected reviewed",
                   command=self.history_mark_reviewed).pack(side="right")

        cols = ("id", "time", "location", "severity", "people", "category", "status", "description")
        wrap, self.hist_tree = self._make_tree(
            f, cols, (50, 140, 120, 70, 55, 90, 80, 420), height=16)
        wrap.pack(fill="both", expand=True, pady=6)
        self.hist_tree.bind("<Double-1>", lambda _e: self._show_detail(self.hist_tree))
        self._attach_menu(self.hist_tree, [
            ("Details", lambda: self._show_detail(self.hist_tree)),
            ("Mark reviewed", self.history_mark_reviewed),
            ("Delete", self.delete_selected_events),
            (None, None),
            ("Copy row", lambda: self._copy_row(self.hist_tree))])
        self.hist_count = ttk.Label(f, text="", style="Muted.TLabel")
        self.hist_count.pack(anchor="w")
        ttk.Label(f, text="Latest 5 events (linked-list traversal):").pack(anchor="w", pady=(6, 0))
        self.ll_label = ttk.Label(f, text="", style="Muted.TLabel", justify="left")
        self.ll_label.pack(anchor="w")

    def _refresh_history(self):
        self.hist_tree.delete(*self.hist_tree.get_children())
        flt = self.hist_filter.get()
        events = self.db.get_events(status=None if flt == "all" else flt)
        shown = 0
        for a in events:
            if not self._matches(a, self.hist_search.get(), self.hist_sev.get()):
                continue
            shown += 1
            self.hist_tree.insert("", "end", tags=(a.severity_name,), values=(
                a.id, f"{a.timestamp:%Y-%m-%d %H:%M}", a.location, a.severity_name,
                a.person_count, a.category, a.status, a.description))
        self.hist_count.configure(text=f"Showing {shown} of {len(events)} events")
        latest = self.history.last(5)
        self.ll_label.configure(text="\n".join(
            f"#{a.id}  {a.timestamp:%H:%M}  {a.location}" for a in reversed(latest)) or "(none)")

    def _selected_history_ids(self):
        return [int(self.hist_tree.item(k)["values"][0]) for k in self.hist_tree.selection()]

    def history_mark_reviewed(self):
        ids = self._selected_history_ids()
        if not ids:
            messagebox.showinfo("History", "Select one or more events first.")
            return
        for i in ids:
            self.db.set_status(i, "reviewed")
        self._rebuild_manager()
        self.status_var.set(f"{len(ids)} event(s) marked as reviewed.")
        self.refresh_all()

    def delete_selected_events(self):
        ids = self._selected_history_ids()
        if not ids:
            messagebox.showinfo("History", "Select one or more events first.")
            return
        if not messagebox.askyesno("Delete events", f"Permanently delete {len(ids)} event(s)?",
                                   icon="warning"):
            return
        for i in ids:
            self.db.conn.execute("DELETE FROM events WHERE id=?", (i,))
        self.db.conn.commit()
        self._rebuild_manager()
        self._rebuild_history()
        self.status_var.set(f"{len(ids)} event(s) deleted.")
        self.refresh_all()

    def export_csv(self):
        """Exports exactly the rows currently visible in the history table."""
        rows = [self.hist_tree.item(k)["values"] for k in self.hist_tree.get_children()]
        if not rows:
            messagebox.showinfo("Export", "No events to export.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if path:
            with open(path, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(self.hist_tree["columns"])
                w.writerows(rows)
            self.status_var.set(f"Exported {len(rows)} events to {path}")

    # ---- Analytics -------------------------------------------------------
    def _tab_analytics(self, f):
        top = ttk.Frame(f)
        top.pack(fill="x")
        ttk.Label(top, text="Range:").pack(side="left")
        self.an_range = tk.StringVar(value="All time")
        cb = ttk.Combobox(top, textvariable=self.an_range, state="readonly", width=14,
                          values=["All time", "Last 30 days", "Last 7 days", "Today"])
        cb.pack(side="left", padx=6)
        cb.bind("<<ComboboxSelected>>", lambda _e: self._refresh_analytics())
        ttk.Button(top, text="💾 Save chart as image", command=self.save_analytics_png).pack(side="right")
        ttk.Button(top, text="📄 HTML report", style="Accent.TButton",
                   command=self.generate_report).pack(side="right", padx=6)

        cards = ttk.Frame(f)
        cards.pack(fill="x", pady=8)
        for key, icon, title, ck in [("k_avg", "👥", "AVG PEOPLE / EVENT", "accent2"),
                                     ("k_peak", "📈", "PEAK DAY", "warn"),
                                     ("k_rate", "✅", "REVIEW RATE", "good"),
                                     ("k_cat", "🏷", "TOP CATEGORY", "accent")]:
            self._stat_card(cards, key, icon, title, ck)

        self.fig_an = Figure(figsize=(9, 5), dpi=100)
        self.canvas_an = FigureCanvasTkAgg(self.fig_an, master=f)
        self.canvas_an.get_tk_widget().pack(fill="both", expand=True)

    def _analytics_events(self):
        events = self.db.get_events()
        days = {"Today": 0, "Last 7 days": 6, "Last 30 days": 29}.get(self.an_range.get())
        if days is not None:
            cutoff = datetime.combine(date.today() - timedelta(days=days), dtime(0, 0))
            events = [a for a in events if a.timestamp >= cutoff]
        return events

    def _refresh_analytics(self):
        ev = self._analytics_events()
        fig = self.fig_an
        fig.clear()
        fig.patch.set_facecolor(P["panel"])
        if not ev:
            for k in ("k_avg", "k_peak", "k_rate", "k_cat"):
                self._set_card(k, "-")
            ax = fig.add_subplot(111)
            ax.text(0.5, 0.5, "No events in this range", ha="center", va="center",
                    fontsize=14, color=P["pfg"])
            ax.axis("off")
            self.canvas_an.draw()
            return
        n = len(ev)
        per_day = Counter(a.timestamp.date() for a in ev)
        peak_day, peak_n = per_day.most_common(1)[0]
        cats = Counter((a.category or "unknown") for a in ev)
        self._set_card("k_avg", f"{sum(a.person_count for a in ev) / n:.1f}")
        self._set_card("k_peak", f"{peak_day:%a %d %b} ({peak_n})")
        self._set_card("k_rate", f"{sum(1 for a in ev if a.status == 'reviewed') / n:.0%}")
        self._set_card("k_cat", cats.most_common(1)[0][0])

        # 1) weekday x hour heat-map
        ax1 = fig.add_subplot(221)
        mat = [[0] * 24 for _ in range(7)]
        for a in ev:
            mat[a.timestamp.weekday()][a.timestamp.hour] += 1
        cmap = LinearSegmentedColormap.from_list("heat", [P["panel"], P["accent"], P["bad"]])
        ax1.imshow(mat, aspect="auto", cmap=cmap)
        ax1.set_yticks(range(7))
        ax1.set_yticklabels(["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"])
        ax1.set_xticks(range(0, 24, 3))
        ax1.set_title("When do events happen? (weekday x hour)")
        self._style_ax(ax1)
        ax1.grid(False)

        # 2) categories
        ax2 = fig.add_subplot(222)
        items = cats.most_common(6)[::-1]
        ax2.barh([k for k, _ in items], [v for _, v in items], color=P["accent2"], height=0.6)
        ax2.set_title("Event categories")
        self._style_ax(ax2)

        # 3) severity per location (stacked)
        ax3 = fig.add_subplot(223)
        loc_count = Counter(a.location for a in ev)
        locs = [k for k, _ in loc_count.most_common(6)]
        sev_rank = {a.severity_name: a.severity for a in ev}
        bottom = [0] * len(locs)
        for name in sorted(sev_rank, key=sev_rank.get):
            vals = [sum(1 for a in ev if a.location == loc and a.severity_name == name) for loc in locs]
            ax3.bar(range(len(locs)), vals, bottom=bottom, label=name,
                    color=SEV_COLORS.get(name, P["muted"]), width=0.6)
            bottom = [b + v for b, v in zip(bottom, vals)]
        ax3.set_xticks(range(len(locs)))
        ax3.set_xticklabels([loc[:11] for loc in locs], rotation=20, ha="right")
        ax3.set_title("Severity by location")
        self._style_ax(ax3)
        leg = ax3.legend(fontsize=8, facecolor=P["panel"], edgecolor=P["edge"])
        for txt in leg.get_texts():
            txt.set_color(P["pfg"])

        # 4) cumulative events over the last 14 days
        ax4 = fig.add_subplot(224)
        days = [date.today() - timedelta(days=i) for i in range(13, -1, -1)]
        run, cum = 0, []
        for d in days:
            run += per_day.get(d, 0)
            cum.append(run)
        ax4.plot(range(14), cum, color=P["accent"], linewidth=2, marker="o", markersize=3)
        ax4.fill_between(range(14), cum, color=P["accent"], alpha=0.25)
        ax4.set_xticks(range(0, 14, 2))
        ax4.set_xticklabels([days[i].strftime("%d %b") for i in range(0, 14, 2)])
        ax4.set_title("Cumulative events (14 days)")
        self._style_ax(ax4)
        try:
            fig.tight_layout()
        except Exception:
            pass
        self.canvas_an.draw()

    def save_analytics_png(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".png", initialfile=f"analytics_{datetime.now():%Y%m%d_%H%M}.png",
            filetypes=[("PNG image", "*.png")])
        if path:
            self._refresh_analytics()
            self.fig_an.savefig(path, dpi=150, facecolor=self.fig_an.get_facecolor())
            self.status_var.set(f"Chart saved: {path}")

    # ---- HTML report -------------------------------------------------------
    @staticmethod
    def _fig_png(fig):
        """Render a matplotlib figure to a base64 PNG string (for embedding in HTML)."""
        FigureCanvasAgg(fig)
        buf = io.BytesIO()
        fig.savefig(buf, format="png", dpi=110, bbox_inches="tight")
        return base64.b64encode(buf.getvalue()).decode("ascii")

    def generate_report(self):
        """Create a self-contained HTML report (KPIs, charts, tables) and open it in the browser."""
        events = self.db.get_events()
        if not events:
            messagebox.showinfo("Report", "No events yet. Use 'Generate demo data' or run a "
                                          "detection first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".html", initialfile=f"security_report_{datetime.now():%Y%m%d_%H%M}.html",
            filetypes=[("HTML report", "*.html")])
        if not path:
            return
        try:
            page = self._build_report(events)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(page)
        except Exception as exc:
            messagebox.showerror("Report", f"Could not create the report:\n{exc}")
            return
        self.status_var.set(f"Report saved: {path}")
        try:
            webbrowser.open(Path(path).resolve().as_uri())
        except Exception:
            pass

    def _build_report(self, events):
        esc = html.escape
        n = len(events)
        today = date.today()
        loc_count = Counter(a.location for a in events)
        sev_count = Counter(a.severity_name for a in events)
        hours = Counter(a.timestamp.hour for a in events)
        per_day = Counter(a.timestamp.date() for a in events)
        pending = self.manager.pending_priority()
        reviewed = sum(1 for a in events if a.status == "reviewed")

        # ---- charts (white background so they print well)
        charts = []
        fig = Figure(figsize=(5.4, 3.4), facecolor="white")
        ax = fig.add_subplot(111)
        items = sorted(loc_count.items(), key=lambda kv: kv[1])[-8:]
        ax.barh([k for k, _ in items], [v for _, v in items], color=P["accent"])
        ax.set_title("Events by location", loc="left", fontweight="bold")
        charts.append(self._fig_png(fig))

        fig = Figure(figsize=(5.4, 3.4), facecolor="white")
        ax = fig.add_subplot(111)
        ax.bar(range(24), [hours.get(h, 0) for h in range(24)], color=P["accent2"])
        ax.set_title("Events by hour of day", loc="left", fontweight="bold")
        charts.append(self._fig_png(fig))

        fig = Figure(figsize=(5.4, 3.4), facecolor="white")
        ax = fig.add_subplot(111)
        ax.pie(list(sev_count.values()), labels=list(sev_count), autopct="%1.0f%%",
               colors=[SEV_COLORS.get(k, "#94a3b8") for k in sev_count],
               wedgeprops=dict(width=0.45, edgecolor="white"))
        ax.set_title("Severity split", fontweight="bold")
        charts.append(self._fig_png(fig))

        fig = Figure(figsize=(5.4, 3.4), facecolor="white")
        ax = fig.add_subplot(111)
        days = [today - timedelta(days=i) for i in range(6, -1, -1)]
        vals = [per_day.get(d, 0) for d in days]
        ax.plot(range(7), vals, marker="o", color=P["accent"], linewidth=2)
        ax.fill_between(range(7), vals, color=P["accent"], alpha=0.2)
        ax.set_xticks(range(7))
        ax.set_xticklabels([d.strftime("%a") for d in days])
        ax.set_title("Last 7 days", loc="left", fontweight="bold")
        charts.append(self._fig_png(fig))

        # ---- html pieces
        kpis = [("Total events", n), ("Pending alerts", len(pending)),
                ("High severity", sum(1 for a in events if a.severity >= 3)),
                ("Reviewed", f"{reviewed / n:.0%}"),
                ("Avg people / event", f"{sum(a.person_count for a in events) / n:.1f}"),
                ("Hotspot", loc_count.most_common(1)[0][0])]
        kpi_html = "".join(f"<div class='kpi'><div class='kl'>{esc(str(k))}</div>"
                           f"<div class='kv'>{esc(str(v))}</div></div>" for k, v in kpis)
        chart_html = "".join(f"<div class='chart'><img src='data:image/png;base64,{b}'></div>"
                             for b in charts)

        def table(headers, rows):
            head = "".join(f"<th>{esc(h)}</th>" for h in headers)
            body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
            return f"<table><tr>{head}</tr>{body}</table>"

        def sev_badge(name):
            return (f"<span class='badge' style='background:{SEV_COLORS.get(name, '#64748b')}'>"
                    f"{esc(name)}</span>")

        pend_rows = [(esc(a.location), sev_badge(a.severity_name), f"{a.timestamp:%Y-%m-%d %H:%M}",
                      esc(a.description)) for a in pending[:15]]
        recent_rows = [(f"{a.timestamp:%Y-%m-%d %H:%M}", esc(a.location), sev_badge(a.severity_name),
                        a.person_count, esc(a.category or "-"), esc(a.status), esc(a.description))
                       for a in events[:20]]
        rule_rows = [(esc(r.location), f"{r.allowed_from:%H:%M} - {r.allowed_to:%H:%M}",
                      esc(SEVERITY_NAMES[r.severity]), "yes" if r.enabled else "no")
                     for r in self._rules_cache.values()]

        css = ("body{font-family:'Segoe UI',Arial,sans-serif;background:#eef2f7;margin:0;color:#0f172a}"
               ".wrap{max-width:1040px;margin:auto;padding:28px}"
               ".hero{color:#fff;border-radius:18px;padding:28px 32px;margin-bottom:22px}"
               ".hero h1{margin:0 0 6px;font-size:28px}.hero p{margin:0;opacity:.9}"
               ".kpis{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:22px}"
               ".kpi{flex:1;min-width:150px;background:#fff;border-radius:14px;padding:16px 18px;"
               "box-shadow:0 2px 10px rgba(15,23,42,.08)}"
               ".kl{font-size:12px;color:#64748b;text-transform:uppercase;letter-spacing:.5px}"
               ".kv{font-size:24px;font-weight:700;margin-top:4px}"
               ".charts{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:22px}"
               ".chart{background:#fff;border-radius:14px;padding:12px;box-shadow:0 2px 10px rgba(15,23,42,.08)}"
               ".chart img{width:100%}"
               "h2{margin:26px 0 10px}"
               "table{width:100%;border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden;"
               "box-shadow:0 2px 10px rgba(15,23,42,.08);font-size:14px}"
               "th{background:#0f172a;color:#fff;text-align:left;padding:10px 12px}"
               "td{padding:9px 12px;border-bottom:1px solid #e2e8f0}"
               ".badge{color:#fff;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:600}"
               ".foot{color:#64748b;font-size:12px;margin-top:26px;text-align:center}"
               "@media(max-width:760px){.charts{grid-template-columns:1fr}}")
        hero = (f"<div class='hero' style='background:linear-gradient(120deg,{P['accent']},{P['accent2']})'>"
                f"<h1>AI Smart Campus Security - Report</h1>"
                f"<p>Generated {datetime.now():%A, %d %B %Y at %H:%M}  |  {n} recorded events</p></div>")
        pend_html = (table(["Location", "Severity", "Time", "Description"], pend_rows)
                     if pend_rows else "<p>No pending alerts - all clear.</p>")
        return ("<!doctype html><html><head><meta charset='utf-8'>"
                "<title>Campus Security Report</title><style>" + css + "</style></head><body><div class='wrap'>"
                + hero + f"<div class='kpis'>{kpi_html}</div><div class='charts'>{chart_html}</div>"
                + "<h2>Pending alerts (by priority)</h2>" + pend_html
                + "<h2>Most recent events</h2>"
                + table(["Time", "Location", "Severity", "People", "Category", "Status", "Description"],
                        recent_rows)
                + "<h2>Security rules</h2>"
                + table(["Location", "Allowed window", "Severity", "Enabled"], rule_rows)
                + "<div class='foot'>AI Smart Campus Security System</div></div></body></html>")

    # ---- Security Rules --------------------------------------------------
    def _tab_rules(self, f):
        cols = ("location", "allowed_from", "allowed_to", "severity", "enabled")
        wrap, self.rule_tree = self._make_tree(f, cols, (160,) * 5, height=9)
        wrap.pack(fill="x")
        self.rule_tree.bind("<<TreeviewSelect>>", self._rule_selected)

        form = ttk.LabelFrame(f, text="Add / update rule", padding=10)
        form.pack(fill="x", pady=8)
        self.r_loc = tk.StringVar(value="Computer Lab")
        self.r_from = tk.StringVar(value="08:00")
        self.r_to = tk.StringVar(value="20:00")
        self.r_sev = tk.StringVar(value="High")
        self.r_en = tk.BooleanVar(value=True)
        ttk.Label(form, text="Location:").grid(row=0, column=0)
        ttk.Combobox(form, textvariable=self.r_loc, values=self.graph.locations(),
                     state="readonly", width=16).grid(row=0, column=1, padx=4)
        ttk.Label(form, text="Allowed from:").grid(row=0, column=2)
        ttk.Entry(form, textvariable=self.r_from, width=7).grid(row=0, column=3, padx=4)
        ttk.Label(form, text="to:").grid(row=0, column=4)
        ttk.Entry(form, textvariable=self.r_to, width=7).grid(row=0, column=5, padx=4)
        ttk.Label(form, text="Severity:").grid(row=0, column=6)
        ttk.Combobox(form, textvariable=self.r_sev, values=list(SEVERITY_NAMES.values()),
                     state="readonly", width=8).grid(row=0, column=7, padx=4)
        ttk.Checkbutton(form, text="Enabled", variable=self.r_en).grid(row=0, column=8, padx=4)
        ttk.Button(form, text="Save rule", style="Accent.TButton",
                   command=self.save_rule).grid(row=0, column=9, padx=6)

        btns = ttk.Frame(f)
        btns.pack(fill="x")
        ttk.Button(btns, text="Toggle enabled", command=self.toggle_rule).pack(side="left")
        ttk.Button(btns, text="Delete selected rule", style="Danger.TButton",
                   command=self.delete_rule).pack(side="left", padx=8)

        test = ttk.LabelFrame(f, text="🧪 Rule tester (what-if simulator, no alert is saved)", padding=10)
        test.pack(fill="x", pady=10)
        self.t_loc = tk.StringVar(value="Computer Lab")
        self.t_time = tk.StringVar(value=datetime.now().strftime("%H:%M"))
        self.t_count = tk.IntVar(value=1)
        ttk.Label(test, text="Location:").grid(row=0, column=0)
        ttk.Combobox(test, textvariable=self.t_loc, values=self.graph.locations(),
                     state="readonly", width=16).grid(row=0, column=1, padx=4)
        ttk.Label(test, text="Time:").grid(row=0, column=2)
        ttk.Entry(test, textvariable=self.t_time, width=7).grid(row=0, column=3, padx=4)
        ttk.Label(test, text="People:").grid(row=0, column=4)
        ttk.Spinbox(test, from_=1, to=50, width=4, textvariable=self.t_count).grid(row=0, column=5, padx=4)
        ttk.Button(test, text="Test", style="Accent.TButton",
                   command=self.test_rule).grid(row=0, column=6, padx=8)
        self.test_result = ttk.Label(test, text="", style="Result.TLabel")
        self.test_result.grid(row=1, column=0, columnspan=8, sticky="w", pady=(8, 0))

        ttk.Label(f, text="A rule defines WHEN people are allowed in a location (a window like "
                          "22:00 to 06:00 may cross midnight).\nDetecting people outside that "
                          "window raises an alert.", style="Muted.TLabel").pack(anchor="w", pady=4)

    def test_rule(self):
        try:
            when = datetime.combine(date.today(), parse_time(self.t_time.get()))
        except ValueError:
            messagebox.showerror("Invalid time", "Use 24-hour format HH:MM, e.g. 23:30")
            return
        alert = self.engine.evaluate(self.t_loc.get(), int(self.t_count.get()), when)
        if alert is None:
            self.test_result.configure(text="✅ Access ALLOWED - no alert would be raised.")
        else:
            self.test_result.configure(text=f"🚨 ALERT [{alert.severity_name}]: {alert.description}")

    def _rule_selected(self, _e):
        sel = self.rule_tree.selection()
        if sel:
            loc, a, b, sev, en = self.rule_tree.item(sel[0])["values"]
            self.r_loc.set(loc); self.r_from.set(a); self.r_to.set(b)
            self.r_sev.set(sev); self.r_en.set(en == "yes")

    def toggle_rule(self):
        if not self.rule_tree.selection():
            messagebox.showinfo("Rules", "Select a rule first.")
            return
        self.r_en.set(not self.r_en.get())
        self.save_rule()

    def save_rule(self):
        try:
            rule = Rule(self.r_loc.get(), parse_time(self.r_from.get()), parse_time(self.r_to.get()),
                        {v: k for k, v in SEVERITY_NAMES.items()}[self.r_sev.get()], self.r_en.get())
        except ValueError:
            messagebox.showerror("Invalid time", "Use 24-hour format HH:MM, e.g. 08:00")
            return
        self.db.save_rule(rule)
        self.engine.set_rule(rule)
        self._refresh_rules()
        self.status_var.set(f"Rule saved for {rule.location}")

    def delete_rule(self):
        sel = self.rule_tree.selection()
        if not sel:
            return
        loc = self.rule_tree.item(sel[0])["values"][0]
        if not messagebox.askyesno("Delete rule", f"Delete the rule for '{loc}'?"):
            return
        self.db.delete_rule(loc)
        self.engine.remove_rule(loc)
        self._refresh_rules()

    def _refresh_rules(self):
        self.rule_tree.delete(*self.rule_tree.get_children())
        rules = self.db.get_rules()
        self._rules_cache = {r.location: r for r in rules}
        for r in rules:
            self.rule_tree.insert("", "end", values=(
                r.location, f"{r.allowed_from:%H:%M}", f"{r.allowed_to:%H:%M}",
                SEVERITY_NAMES[r.severity], "yes" if r.enabled else "no"))

    # =====================================================================
    def refresh_all(self):
        self._refresh_rules()
        self._refresh_dashboard()
        self._refresh_alerts()
        self._refresh_history()
        self._draw_maps()
        if self.nb.select() == str(self.tabs["Analytics"]):
            self._refresh_analytics()

    def _on_close(self):
        self.live_sim = False
        self.stop_video()
        self.db.close()
        self.destroy()


def run(db_path: str = "campus_security.db"):
    App(db_path).mainloop()


if __name__ == "__main__":
    run()

    # -python gui.py