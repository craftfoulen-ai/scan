# -*- coding: utf-8 -*-
"""
SCG Scanner - application Windows native (Tkinter), sans serveur web ni navigateur.
Dépendances : pip install pypdf pillow zeroconf
"""
import os, sys, re, io, json, ssl, time, ctypes, threading, tempfile, traceback, subprocess
import urllib.request, urllib.error
from urllib.parse import urlparse, urljoin
import xml.etree.ElementTree as ET
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

APP_NAME = "SCG Scanner"
APP_VERSION = "2.0"
FROZEN = getattr(sys, "frozen", False)
BASE = Path(sys.executable).resolve().parent if FROZEN else Path(__file__).resolve().parent
RES_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))

DEFAULT = {"output": str(BASE / "output"), "prefix": "Document_", "autosave": True,
           "openAfter": False, "onExists": "number",
           "scan": {"res": "300", "col": "RGB24", "dup": False}, "scanner_ip": "", "theme": "light"}

try:
    from pypdf import PdfReader, PdfWriter
except Exception:
    PdfReader = PdfWriter = None
try:
    from PIL import Image, ImageSequence, ImageOps, ImageTk
except Exception:
    Image = ImageSequence = ImageOps = ImageTk = None


# --------------------------------------------------------------------------- #
#  Configuration et utilitaires
# --------------------------------------------------------------------------- #
def data_dir():
    """Dossier Data à côté de l'exe ; repli sur %LOCALAPPDATA% s'il n'est pas inscriptible."""
    primary = BASE / "Data"
    try:
        primary.mkdir(parents=True, exist_ok=True)
        probe = primary / ".write_test"
        probe.write_text("x"); probe.unlink()
        return primary
    except Exception:
        fb = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "SCG_Scanner"
        fb.mkdir(parents=True, exist_ok=True)
        return fb

def log_error(text):
    try:
        with open(data_dir() / "error.log", "a", encoding="utf-8") as f:
            f.write(time.strftime("[%Y-%m-%d %H:%M:%S]\n") + text + "\n")
    except Exception:
        pass

def load_config():
    cfg = json.loads(json.dumps(DEFAULT))
    try:
        d = json.loads((data_dir() / "config.json").read_text(encoding="utf-8"))
        if isinstance(d, dict):
            for k, v in d.items():
                if k == "scan":
                    if isinstance(v, dict):
                        cfg["scan"].update({a: b for a, b in v.items() if a in cfg["scan"]})
                elif k in cfg and isinstance(v, type(cfg[k])):
                    cfg[k] = v
    except Exception:
        pass
    cfg["scan"]["res"] = str(cfg["scan"]["res"])
    if "--output" in sys.argv:
        try: cfg["output"] = sys.argv[sys.argv.index("--output") + 1]
        except Exception: pass
    return cfg

def save_config(cfg):
    (data_dir() / "config.json").write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")

def safe_name(s):
    return re.sub(r'[\\/:*?"<>|\s]+', "_", str(s)).strip("._ ") or "Document"

def clean_prefix(s):
    """Nettoie le préfixe SANS supprimer l'underscore final (Document_ doit rester Document_)."""
    return re.sub(r'[\\/:*?"<>|\s]+', "_", str(s)).lstrip("._ ")

def unique_path(path, mode="number"):
    p = Path(path)
    if mode == "replace" or not p.exists():
        return p
    n = 2
    while True:
        q = p.with_name(f"{p.stem}_{n}{p.suffix}")
        if not q.exists():
            return q
        n += 1

def open_folder(path):
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        os.startfile(str(p))
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(p)])
    else:
        subprocess.Popen(["xdg-open", str(p)])


# --------------------------------------------------------------------------- #
#  Réseau : eSCL / AirScan
# --------------------------------------------------------------------------- #
def norm_root(ip):
    ip = ip.strip()
    if "://" not in ip:
        ip = "http://" + ip
    return ip.rstrip("/")

def http(base, path="", method="GET", data=None, headers=None, timeout=30):
    root = norm_root(base)
    url = root + ("/" + path.lstrip("/") if path else "")
    ctx = ssl._create_unverified_context() if url.startswith("https") else None  # scanners = certificats auto-signés
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read(), {k.lower(): v for k, v in e.headers.items()}

def discover_scanners(wait=3.0):
    try:
        from zeroconf import ServiceBrowser, Zeroconf
    except Exception:
        return [], "Le module zeroconf n'est pas installé (pip install zeroconf)."
    found = {}
    class Listener:
        def add_service(self, zc, typ, name):
            try:
                info = zc.get_service_info(typ, name, 2000)
                if not info: return
                ips = [x for x in info.parsed_addresses() if ":" not in x]
                if not ips: return
                props = {}
                for k, v in (info.properties or {}).items():
                    k = k.decode(errors="ignore") if isinstance(k, bytes) else str(k)
                    props[k] = v.decode(errors="ignore") if isinstance(v, bytes) else ("" if v is None else str(v))
                secure = typ.startswith("_uscans")
                prev = found.get(ips[0])
                if prev and not prev["secure"] and secure:
                    return  # on préfère la version non chiffrée si elle existe
                found[ips[0]] = {"name": props.get("ty") or name.split("._")[0], "ip": ips[0],
                                 "port": info.port, "rs": props.get("rs") or "eSCL", "secure": secure}
            except Exception:
                pass
        def update_service(self, *a): pass
        def remove_service(self, *a): pass
    z = Zeroconf()
    try:
        ServiceBrowser(z, ["_uscan._tcp.local.", "_uscans._tcp.local."], Listener())
        time.sleep(wait)
    finally:
        z.close()
    return list(found.values()), ""

def localname(tag): return tag.split("}")[-1].split(":")[-1]

def scan_caps(xml):
    root = ET.fromstring(xml)
    allnodes = list(root.iter())
    adf = next((x for x in allnodes if localname(x.tag) == "AdfSimplexInputCaps"), None)
    src = list(adf.iter()) if adf is not None else allnodes
    def vals(name):
        return [x.text.strip() for x in src if localname(x.tag) == name and x.text]
    def num(name, default):
        try: return int(vals(name)[0])
        except Exception: return default
    return {"adf": adf is not None,
            "duplex": any(localname(x.tag) == "AdfDuplexInputCaps" for x in allnodes),
            "maxW": num("MaxWidth", 2550), "maxH": num("MaxHeight", 3507),
            "colors": list(dict.fromkeys(vals("ColorMode"))),
            "res": [int(x) for x in dict.fromkeys(vals("XResolution")) if x.isdigit()],
            "formats": list(dict.fromkeys(vals("DocumentFormat")))}

def scan_xml(cap, color, dpi, duplex, minimal=False):
    if cap["colors"] and color not in cap["colors"]: color = cap["colors"][0]
    if cap["res"] and dpi not in cap["res"]: dpi = min(cap["res"], key=lambda x: abs(x - dpi))
    fmts = cap["formats"]
    fmt = "application/pdf" if not fmts or "application/pdf" in fmts else (
        "image/jpeg" if "image/jpeg" in fmts else "image/png")
    body = "<pwg:Version>2.0</pwg:Version>"
    if not minimal:
        body += ("<pwg:ScanRegions><pwg:ScanRegion><pwg:ContentRegionUnits>escl:ThreeHundredthsOfInches</pwg:ContentRegionUnits>"
                 f"<pwg:XOffset>0</pwg:XOffset><pwg:YOffset>0</pwg:YOffset><pwg:Width>{min(2480, cap['maxW'])}</pwg:Width>"
                 f"<pwg:Height>{min(3507, cap['maxH'])}</pwg:Height></pwg:ScanRegion></pwg:ScanRegions>")
    body += "<pwg:InputSource>Feeder</pwg:InputSource>"
    if not minimal:
        body += f"<scan:ColorMode>{color}</scan:ColorMode><scan:XResolution>{dpi}</scan:XResolution><scan:YResolution>{dpi}</scan:YResolution>"
    body += f"<pwg:DocumentFormat>{fmt}</pwg:DocumentFormat>"
    if duplex and not minimal: body += "<scan:Duplex>true</scan:Duplex>"
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            '<scan:ScanSettings xmlns:scan="http://schemas.hp.com/imaging/escl/2011/05/03" '
            'xmlns:pwg="http://www.pwg.org/schemas/2010/12/sm" '
            'xmlns:escl="http://schemas.hp.com/imaging/escl/2011/05/03">' + body + '</scan:ScanSettings>'), fmt

def find_escl(root, preferred=""):
    last = None
    for base in dict.fromkeys([preferred, "eSCL", "escl"]):
        if not base: continue
        try:
            status, data, _ = http(root, base + "/ScannerCapabilities", timeout=8)
            if status == 200:
                return base, data.decode("utf-8", "replace")
            last = f"HTTP {status}"
        except Exception as e:
            last = str(e)
    raise RuntimeError("Scanner introuvable ou protocole eSCL/AirScan non pris en charge."
                       + (f" ({last})" if last else ""))

def resolve_job_url(root, base, loc):
    """Adresse du travail de scan, quel que soit le format de l'en-tête Location."""
    u = urlparse(loc)
    if u.scheme:
        if u.hostname in ("localhost", "127.0.0.1", "::1"):
            r = urlparse(root)
            u = u._replace(scheme=r.scheme, netloc=r.netloc)
        return u.geturl()
    return urljoin(root + "/" + base + "/ScanJobs/", loc)


# --------------------------------------------------------------------------- #
#  PDF
# --------------------------------------------------------------------------- #
def pages_to_reader(files):
    """Fusionne PDF / images en un seul PDF en mémoire et renvoie un PdfReader."""
    if PdfWriter is None:
        raise RuntimeError("Installez pypdf : python -m pip install pypdf")
    writer = PdfWriter()
    for path in files:
        ext = Path(path).suffix.lower()
        if ext == ".pdf":
            reader = PdfReader(path)
            if reader.is_encrypted and not reader.decrypt(""):
                raise RuntimeError(f"PDF protégé par mot de passe : {Path(path).name}")
            for p in reader.pages: writer.add_page(p)
        elif ext in (".jpg", ".jpeg", ".png", ".tif", ".tiff", ".bmp"):
            if Image is None:
                raise RuntimeError("Installez Pillow pour importer les images.")
            with Image.open(path) as im:
                for frame in ImageSequence.Iterator(im):  # TIFF multi-pages
                    fr = ImageOps.exif_transpose(frame.copy()).convert("RGB")
                    dpi = 200
                    try:
                        d = float(im.info.get("dpi", (200, 200))[0])
                        if 72 <= d <= 1200: dpi = d
                    except Exception:
                        pass
                    buf = io.BytesIO()
                    fr.save(buf, "PDF", resolution=dpi)
                    buf.seek(0)
                    for p in PdfReader(buf).pages: writer.add_page(p)
        else:
            raise RuntimeError("Format non pris en charge : " + (ext or Path(path).name))
    out = io.BytesIO()
    writer.write(out)
    out.seek(0)
    return PdfReader(out)


# --------------------------------------------------------------------------- #
#  Thème
# --------------------------------------------------------------------------- #
THEMES = {
    "dark": {"bg": "#0c1322", "sidebar": "#091020", "nav_hover": "#101a30", "nav_active": "#15233f",
             "surface": "#131d33", "surface2": "#1b2944", "line": "#25365a", "field": "#0e172a",
             "text": "#eaf1ff", "muted": "#8da0c0", "faint": "#5f7396",
             "accent": "#2cc4d4", "accent_hover": "#4bd8e6", "accent_press": "#1ba8b8", "on_accent": "#04202a",
             "acc_dis_bg": "#1a4a52", "acc_dis_fg": "#3c6a73",
             "green": "#4fd6a0", "green_bg": "#12372e", "amber": "#f2c96b", "amber_bg": "#3a3220",
             "red": "#ff8d9b", "red_bg": "#40222b", "blue_bg": "#10303a"},
    "light": {"bg": "#f2f5fa", "sidebar": "#ffffff", "nav_hover": "#eef3fa", "nav_active": "#dff3f6",
              "surface": "#ffffff", "surface2": "#e9eff7", "line": "#d3dcea", "field": "#f6f8fc",
              "text": "#14213a", "muted": "#5b6b88", "faint": "#93a1bb",
              "accent": "#0b8fa3", "accent_hover": "#0aa3b9", "accent_press": "#087789", "on_accent": "#ffffff",
              "acc_dis_bg": "#a9d3db", "acc_dis_fg": "#eef7f9",
              "green": "#12805c", "green_bg": "#d8f3e7", "amber": "#8a5a00", "amber_bg": "#fbecc8",
              "red": "#b3263a", "red_bg": "#fbe0e4", "blue_bg": "#d6eff4"}}
C = dict(THEMES["light"])
def apply_theme(name):
    C.update(THEMES.get(name, THEMES["light"]))
THEME_LABELS = {"light": "Clair", "dark": "Sombre"}
FONT = "Segoe UI"
STATES = {"ready": ("Prêt", "green", "green_bg"), "busy": ("En cours", "accent", "blue_bg"),
          "done": ("Terminé", "green", "green_bg"), "warn": ("À vérifier", "amber", "amber_bg"),
          "error": ("Erreur", "red", "red_bg")}
COLOR_LABELS = {"RGB24": "Couleur", "Grayscale8": "Niveaux de gris"}
EXISTS_LABELS = {"number": "Numéroter (_2, _3…)", "replace": "Remplacer le fichier existant"}
PAGES = {"scan": ("Nouveau scan", "Numérisez un lot, nommez chaque document et laissez l'application le découper."),
         "edit": ("Édition PDF", "Réorganisez, pivotez ou retirez des pages d'un PDF existant."),
         "settings": ("Paramètres", "Choisissez où et comment vos documents sont enregistrés.")}

def alive(w):
    try: return w is not None and bool(w.winfo_exists())
    except Exception: return False

def enable_dpi_awareness():
    if os.name != "nt": return
    try: ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try: ctypes.windll.user32.SetProcessDPIAware()
        except Exception: pass

def dark_titlebar(win, dark=True):
    if os.name != "nt": return
    try:
        hwnd = ctypes.windll.user32.GetParent(win.winfo_id())
        val = ctypes.c_int(1 if dark else 0)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE (Win11/Win10 2004+, anciennes builds)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(val), ctypes.sizeof(val))
    except Exception:
        pass


class Card(tk.Frame):
    """Carte : surface, fine bordure, titre et zone d'actions à droite."""
    def __init__(self, parent, title, subtitle=None, pad=18):
        super().__init__(parent, bg=C["surface"], highlightthickness=1,
                         highlightbackground=C["line"], highlightcolor=C["line"])
        head = tk.Frame(self, bg=C["surface"])
        head.pack(fill="x", padx=pad, pady=(pad - 2, 0))
        titles = tk.Frame(head, bg=C["surface"]); titles.pack(side="left")
        tk.Label(titles, text=title, bg=C["surface"], fg=C["text"], font=(FONT, 12, "bold")).pack(anchor="w")
        if subtitle:
            tk.Label(titles, text=subtitle, bg=C["surface"], fg=C["muted"], font=(FONT, 9)).pack(anchor="w", pady=(2, 0))
        self.title_label = titles.winfo_children()[0]
        self.actions = tk.Frame(head, bg=C["surface"]); self.actions.pack(side="right")
        self.body = tk.Frame(self, bg=C["surface"])
        self.body.pack(fill="both", expand=True, padx=pad, pady=(12, pad))


class ScrollFrame(tk.Frame):
    """Zone défilante dont la barre n'apparaît que si nécessaire."""
    def __init__(self, parent, bg, height=120):
        super().__init__(parent, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0, height=height)
        self.vbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self._on_scroll)
        self.inner = tk.Frame(self.canvas, bg=bg)
        self._win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.inner.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self._win, width=e.width))
        self.canvas.bind_all("<MouseWheel>", self._wheel, add="+")
        self._need = False
    def _on_scroll(self, lo, hi):
        self.vbar.set(lo, hi)
        need = not (float(lo) <= 0.0 and float(hi) >= 1.0)
        if need != self._need:
            self._need = need
            if need: self.vbar.pack(side="right", fill="y", padx=(6, 0))
            else: self.vbar.pack_forget()
    def _wheel(self, e):
        try:
            w = self.winfo_containing(e.x_root, e.y_root)
            if self._need and w is not None and str(w).startswith(str(self)):
                self.canvas.yview_scroll(int(-e.delta / 120), "units")
        except Exception:
            pass


# --------------------------------------------------------------------------- #
#  Application
# --------------------------------------------------------------------------- #
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.cfg = load_config()
        self.busy = False
        self.scale = max(1.0, self.winfo_fpixels("1i") / 96.0)
        self.scanners = []; self.rs = ""
        self.results = []                 # [(document, pages, statut, tag)]
        self.out_dir = None
        self.edit_path = None; self.edit_items = []
        self._pil_cache = {}; self._photo_cache = {}; self._thumbs = {}
        self._preview_seq = 0; self._thumb_seq = 0
        self.action_buttons = []

        self.title(f"{APP_NAME}")
        self.configure(bg=C["bg"])
        w, h = self.px(1240), self.px(820)
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w, h = min(w, sw - 60), min(h, sh - 90)
        self.geometry(f"{w}x{h}+{max(0, (sw - w) // 2)}+{max(0, (sh - h) // 3)}")
        self.minsize(min(self.px(1020), sw - 60), min(self.px(700), sh - 90))
        try: self.iconbitmap(default=str(RES_DIR / "icon.ico"))
        except Exception: pass

        # Modèle (conservé quand on change de page)
        s = self.cfg["scan"]
        self.ip = tk.StringVar(value=self.cfg.get("scanner_ip", ""))
        self.res = tk.StringVar(value=s["res"])
        self.col = tk.StringVar(value=COLOR_LABELS.get(s["col"], "Couleur"))
        self.dup = tk.BooleanVar(value=bool(s["dup"]))
        self.plan = []
        for i in range(5): self._new_plan_row(str(48213 + i))

        apply_theme(self.cfg.get("theme", "light")); self.configure(bg=C["bg"])
        self._style(); self._layout()
        self.protocol("WM_DELETE_WINDOW", self._quit)
        self.bind_all("<Control-Key-1>", lambda e: self.navigate("scan"))
        self.bind_all("<Control-Key-2>", lambda e: self.navigate("edit"))
        self.bind_all("<Control-Key-3>", lambda e: self.navigate("settings"))
        self.report_callback_exception = self._unhandled
        self.update_idletasks(); dark_titlebar(self, self.cfg.get("theme") == "dark")

    def px(self, n): return int(round(n * self.scale))

    def set_theme(self, name):
        if name == self.cfg.get("theme"): return
        self.cfg["theme"] = name
        try: save_config(self.cfg)
        except Exception as e: log_error(f"save_config: {e}")
        self._status_text = self.status.get(); kind = getattr(self, "state_kind", "ready")
        apply_theme(name); self.configure(bg=C["bg"])
        self.shell.destroy(); self._style(); self._layout()
        self.set_busy(self.busy); self.navigate("settings")
        if not self.busy: self.set_state(kind)
        self.update_idletasks(); dark_titlebar(self, name == "dark")

    def _unhandled(self, exc, val, tb):
        text = "".join(traceback.format_exception(exc, val, tb))
        log_error(text)
        self.set_busy(False); self.set_state("error")
        self.status.set("Erreur inattendue : " + str(val))
        messagebox.showerror(APP_NAME, f"Une erreur inattendue s'est produite.\n\n{val}\n\nDétails : Data\\error.log")

    def _quit(self):
        if self.busy and not messagebox.askyesno(APP_NAME, "Une opération est en cours. Quitter quand même ?"):
            return
        self.destroy()

    # ---------------------------------------------------------------- style
    def _style(self):
        st = ttk.Style(self); st.theme_use("clam")
        self.option_add("*TCombobox*Listbox.background", C["surface2"])
        self.option_add("*TCombobox*Listbox.foreground", C["text"])
        self.option_add("*TCombobox*Listbox.selectBackground", C["accent"])
        self.option_add("*TCombobox*Listbox.selectForeground", C["on_accent"])
        self.option_add("*TCombobox*Listbox.font", (FONT, 10))
        st.configure(".", font=(FONT, 10), background=C["bg"], foreground=C["text"])
        st.configure("TFrame", background=C["bg"])
        st.configure("Card.TFrame", background=C["surface"])
        st.configure("TLabel", background=C["bg"], foreground=C["text"])
        st.configure("Muted.TLabel", background=C["bg"], foreground=C["muted"])
        st.configure("Card.TLabel", background=C["surface"], foreground=C["text"])
        st.configure("CardMuted.TLabel", background=C["surface"], foreground=C["muted"], font=(FONT, 9))
        pad = (self.px(14), self.px(8))
        def button(name, bg, fg, hover, press, border, padding=pad, disabled_fg=C["faint"], disabled_bg=C["surface"]):
            st.configure(name, background=bg, foreground=fg, bordercolor=border, lightcolor=bg, darkcolor=bg,
                         focuscolor=bg, font=(FONT, 10, "bold"), padding=padding, relief="flat", borderwidth=1)
            st.map(name, background=[("disabled", disabled_bg), ("pressed", press), ("active", hover)],
                   foreground=[("disabled", disabled_fg)], bordercolor=[("disabled", C["line"]), ("active", hover)],
                   lightcolor=[("pressed", press), ("active", hover)], darkcolor=[("pressed", press), ("active", hover)])
        button("TButton", C["surface2"], C["text"], C["line"], C["line"], C["line"])
        button("Accent.TButton", C["accent"], C["on_accent"], C["accent_hover"], C["accent_press"], C["accent"],
               padding=(self.px(18), self.px(9)), disabled_fg=C["acc_dis_fg"], disabled_bg=C["acc_dis_bg"])
        button("Ghost.TButton", C["surface2"], C["muted"], C["line"], C["line"], C["surface2"])
        st.map("Ghost.TButton", foreground=[("disabled", C["faint"]), ("active", C["text"])])
        button("Icon.TButton", C["surface"], C["muted"], C["red_bg"], C["red_bg"], C["surface"], padding=(self.px(8), self.px(6)))
        st.map("Icon.TButton", foreground=[("active", C["red"])])
        for name, cls in (("Field.TEntry", "TEntry"), ("Field.TSpinbox", "TSpinbox"), ("Field.TCombobox", "TCombobox")):
            st.configure(name, fieldbackground=C["field"], foreground=C["text"], insertcolor=C["text"],
                         bordercolor=C["line"], lightcolor=C["line"], darkcolor=C["line"],
                         selectbackground=C["accent"], selectforeground=C["on_accent"],
                         padding=(self.px(8), self.px(7)), arrowcolor=C["muted"], background=C["surface2"])
            st.map(name, bordercolor=[("focus", C["accent"])], lightcolor=[("focus", C["accent"])],
                   darkcolor=[("focus", C["accent"])], arrowcolor=[("active", C["text"])])
        st.map("Field.TCombobox", fieldbackground=[("readonly", C["field"])],
               selectbackground=[("readonly", C["field"])], selectforeground=[("readonly", C["text"])],
               foreground=[("readonly", C["text"])], background=[("active", C["line"])])
        st.configure("Card.TCheckbutton", background=C["surface"], foreground=C["text"], focuscolor=C["surface"],
                     indicatorbackground=C["field"], indicatorforeground=C["on_accent"],
                     upperbordercolor=C["line"], lowerbordercolor=C["line"], indicatorsize=self.px(16))
        st.map("Card.TCheckbutton", background=[("active", C["surface"])],
               indicatorbackground=[("selected", C["accent"]), ("active", C["surface2"])],
               upperbordercolor=[("selected", C["accent"])], lowerbordercolor=[("selected", C["accent"])])
        st.configure("Treeview", rowheight=self.px(36), background=C["surface"], fieldbackground=C["surface"],
                     foreground=C["text"], borderwidth=0, font=(FONT, 10))
        st.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        st.configure("Treeview.Heading", background=C["surface2"], foreground=C["muted"], font=(FONT, 9, "bold"),
                     relief="flat", borderwidth=0, padding=(self.px(10), self.px(8)))
        st.map("Treeview", background=[("selected", C["accent"])], foreground=[("selected", C["on_accent"])])
        st.map("Treeview.Heading", background=[("active", C["surface2"])])
        st.configure("Vertical.TScrollbar", background=C["surface2"], troughcolor=C["surface"], bordercolor=C["surface"],
                     lightcolor=C["surface2"], darkcolor=C["surface2"], arrowcolor=C["muted"], gripcount=0, relief="flat")
        st.map("Vertical.TScrollbar", background=[("active", C["line"])])
        st.configure("Accent.Horizontal.TProgressbar", troughcolor=C["surface2"], background=C["accent"],
                     bordercolor=C["bg"], lightcolor=C["accent"], darkcolor=C["accent"], thickness=self.px(4))

    # --------------------------------------------------------------- layout
    def _layout(self):
        shell = self.shell = tk.Frame(self, bg=C["bg"]); shell.pack(fill="both", expand=True)
        self.sidebar = tk.Frame(shell, bg=C["sidebar"], width=self.px(232))
        self.sidebar.pack(side="left", fill="y"); self.sidebar.pack_propagate(False)

        brand = tk.Frame(self.sidebar, bg=C["sidebar"]); brand.pack(fill="x", padx=self.px(20), pady=(self.px(26), self.px(30)))
        sz = self.px(42)
        logo = tk.Canvas(brand, width=sz, height=sz, bg=C["sidebar"], highlightthickness=0); logo.pack(side="left")
        logo.create_oval(1, 1, sz - 1, sz - 1, fill=C["accent"], outline="")
        logo.create_text(sz // 2, sz // 2, text="S", fill=C["on_accent"], font=(FONT, 19, "bold"))
        bt = tk.Frame(brand, bg=C["sidebar"]); bt.pack(side="left", padx=12)
        tk.Label(bt, text="SCG Scanner", bg=C["sidebar"], fg=C["text"], font=(FONT, 14, "bold")).pack(anchor="w")
        tk.Label(bt, text="Gestion documentaire", bg=C["sidebar"], fg=C["muted"], font=(FONT, 9)).pack(anchor="w")

        self.nav = {}
        for key, glyph, label in (("scan", "▣", "Nouveau scan"), ("edit", "▤", "Édition PDF"), ("settings", "⚙", "Paramètres")):
            self._nav_item(key, glyph, label)

        foot = tk.Frame(self.sidebar, bg=C["sidebar"]); foot.pack(side="bottom", fill="x", padx=20, pady=18)
        tk.Frame(foot, bg=C["line"], height=1).pack(fill="x", pady=(0, 12))
        tk.Label(foot, text="Application Windows native", bg=C["sidebar"], fg=C["muted"], font=(FONT, 9)).pack(anchor="w")
        tk.Label(foot, text=f"Version {APP_VERSION}", bg=C["sidebar"], fg=C["faint"], font=(FONT, 8)).pack(anchor="w", pady=(2, 0))

        main = tk.Frame(shell, bg=C["bg"]); main.pack(side="left", fill="both", expand=True)
        top = tk.Frame(main, bg=C["bg"], height=self.px(88)); top.pack(fill="x", padx=self.px(30), pady=(self.px(16), 0))
        top.pack_propagate(False)
        tb = tk.Frame(top, bg=C["bg"]); tb.pack(side="left", fill="y", pady=self.px(8))
        self.page_title = tk.Label(tb, bg=C["bg"], fg=C["text"], font=(FONT, 21, "bold")); self.page_title.pack(anchor="w")
        self.page_subtitle = tk.Label(tb, bg=C["bg"], fg=C["muted"], font=(FONT, 10)); self.page_subtitle.pack(anchor="w", pady=(2, 0))
        self.chip = tk.Label(top, font=(FONT, 9, "bold"), padx=self.px(14), pady=self.px(6)); self.chip.pack(side="right", anchor="center")
        self.set_state("ready")

        footer = tk.Frame(main, bg=C["bg"]); footer.pack(side="bottom", fill="x", padx=self.px(30), pady=(0, self.px(12)))
        tk.Frame(footer, bg=C["line"], height=1).pack(fill="x", pady=(0, 8))
        self.status = tk.StringVar(value=getattr(self, "_status_text", "Prêt. Connectez votre scanner ou importez un document."))
        self.progress = ttk.Progressbar(footer, style="Accent.Horizontal.TProgressbar", mode="indeterminate", length=self.px(140))
        tk.Label(footer, textvariable=self.status, bg=C["bg"], fg=C["muted"], font=(FONT, 9), anchor="w").pack(side="left", fill="x", expand=True)
        self.footer = footer

        self.body = tk.Frame(main, bg=C["bg"])
        self.body.pack(fill="both", expand=True, padx=self.px(30), pady=(self.px(10), self.px(12)))
        self.navigate("scan")

    def _nav_item(self, key, glyph, label):
        row = tk.Frame(self.sidebar, bg=C["sidebar"], cursor="hand2")
        row.pack(fill="x", padx=self.px(10), pady=2)
        ind = tk.Frame(row, bg=C["sidebar"], width=self.px(3)); ind.pack(side="left", fill="y")
        lbl = tk.Label(row, text=f"{glyph}    {label}", anchor="w", bg=C["sidebar"], fg=C["muted"],
                       font=(FONT, 10, "bold"), padx=self.px(14), pady=self.px(11))
        lbl.pack(side="left", fill="x", expand=True)
        self.nav[key] = (row, ind, lbl)
        for w in (row, lbl):
            w.bind("<Button-1>", lambda e, k=key: self.navigate(k))
            w.bind("<Enter>", lambda e, k=key: self._paint_nav(hover=k))
            w.bind("<Leave>", lambda e: self._paint_nav())

    def _paint_nav(self, hover=None):
        cur = getattr(self, "page", None)
        for k, (row, ind, lbl) in self.nav.items():
            bg = C["nav_active"] if k == cur else (C["nav_hover"] if k == hover else C["sidebar"])
            for w in (row, lbl): w.configure(bg=bg)
            ind.configure(bg=C["accent"] if k == cur else bg)
            lbl.configure(fg=C["text"] if k == cur else C["muted"])

    def navigate(self, key):
        self.page = key
        self.page_title.configure(text=PAGES[key][0]); self.page_subtitle.configure(text=PAGES[key][1])
        self._paint_nav()
        for w in self.body.winfo_children(): w.destroy()
        for i in range(3):
            self.body.columnconfigure(i, weight=0, minsize=0); self.body.rowconfigure(i, weight=0, minsize=0)
        self.action_buttons = []
        if not self.busy: self.set_state("ready")
        getattr(self, "page_" + key)()
        self._apply_busy()

    def set_state(self, kind):
        text, fg, bg = STATES[kind]
        self.state_kind = kind
        self.chip.configure(text=f"●  {text}", fg=C[fg], bg=C[bg])

    def set_busy(self, flag):
        self.busy = flag
        if flag:
            self.progress.pack(side="right", padx=(10, 0)); self.progress.start(14)
        else:
            self.progress.stop(); self.progress.pack_forget()
        self._apply_busy()

    def _apply_busy(self):
        for b in self.action_buttons:
            if alive(b): b.configure(state="disabled" if self.busy else "normal")

    def field_label(self, parent, text, **kw):
        return ttk.Label(parent, text=text, style="Card.TLabel", **kw)

    # ----------------------------------------------------------- page : scan
    def _new_plan_row(self, ref=""):
        ref_v, n_v = tk.StringVar(value=ref), tk.StringVar(value="1")
        ref_v.trace_add("write", lambda *a: self.update_summary()); n_v.trace_add("write", lambda *a: self.update_summary())
        self.plan.append((ref_v, n_v))

    def page_scan(self):
        b = self.body
        b.columnconfigure(0, weight=0, minsize=self.px(370)); b.columnconfigure(1, weight=1)
        b.rowconfigure(0, weight=3); b.rowconfigure(1, weight=2)

        # Scanner
        left = Card(b, "Scanner", "Adresse réseau et réglages de numérisation")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 14), pady=(0, 14))
        f = left.body; f.columnconfigure(0, weight=1)
        self.field_label(f, "Adresse IP ou nom du scanner").grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Entry(f, textvariable=self.ip, style="Field.TEntry").grid(row=1, column=0, sticky="ew", pady=(5, 0))
        btn = ttk.Button(f, text="Rechercher", command=self.search_scanners); btn.grid(row=1, column=1, padx=(8, 0), pady=(5, 0))
        self.search_btn = btn
        self.field_label(f, "Scanners détectés").grid(row=2, column=0, columnspan=2, sticky="w", pady=(12, 0))
        self.scanner_combo = ttk.Combobox(f, state="readonly", style="Field.TCombobox", values=[f'{x["name"]} — {x["ip"]}' for x in self.scanners])
        self.scanner_combo.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(5, 0))
        self.scanner_combo.bind("<<ComboboxSelected>>", self.select_scanner)
        if not self.scanners: self.scanner_combo.set("Cliquez sur Rechercher")
        opts = tk.Frame(f, bg=C["surface"]); opts.grid(row=4, column=0, columnspan=2, sticky="ew", pady=(12, 0))
        opts.columnconfigure(0, weight=1, uniform="o"); opts.columnconfigure(1, weight=1, uniform="o")
        self.field_label(opts, "Résolution (dpi)").grid(row=0, column=0, sticky="w")
        self.field_label(opts, "Couleur").grid(row=0, column=1, sticky="w", padx=(10, 0))
        ttk.Combobox(opts, textvariable=self.res, values=["200", "300", "600"], state="readonly", style="Field.TCombobox", width=10).grid(row=1, column=0, sticky="ew", pady=(5, 0))
        ttk.Combobox(opts, textvariable=self.col, values=list(COLOR_LABELS.values()), state="readonly", style="Field.TCombobox", width=14).grid(row=1, column=1, sticky="ew", padx=(10, 0), pady=(5, 0))
        ttk.Checkbutton(f, text="Recto-verso (si le scanner le permet)", variable=self.dup, style="Card.TCheckbutton").grid(row=5, column=0, columnspan=2, sticky="w", pady=(14, 0))

        # Découpage
        right = Card(b, "Documents à produire", "Chaque ligne devient un PDF, dans l'ordre du lot")
        right.grid(row=0, column=1, sticky="nsew", pady=(0, 14))
        p = right.body; p.columnconfigure(0, weight=1); p.rowconfigure(1, weight=1)
        head = tk.Frame(p, bg=C["surface"]); head.grid(row=0, column=0, sticky="ew")
        self._plan_columns(head)
        ttk.Label(head, text="Référence du document", style="CardMuted.TLabel").grid(row=0, column=1, sticky="w")
        ttk.Label(head, text="Pages", style="CardMuted.TLabel").grid(row=0, column=2, sticky="w", padx=(8, 0))
        self.plan_scroll = ScrollFrame(p, C["surface"], height=self.px(170))
        self.plan_scroll.grid(row=1, column=0, sticky="nsew", pady=(6, 0))
        self.render_plan()
        bar = tk.Frame(p, bg=C["surface"]); bar.grid(row=2, column=0, sticky="ew", pady=(10, 0))
        ttk.Button(bar, text="+ Ajouter un document", style="Ghost.TButton", command=self.add_plan_row).pack(side="left")
        self.summary_lbl = ttk.Label(bar, style="CardMuted.TLabel"); self.summary_lbl.pack(side="right")
        bar2 = tk.Frame(p, bg=C["surface"]); bar2.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        go = ttk.Button(bar2, text="Scanner et découper", style="Accent.TButton", command=self.start_scan); go.pack(side="right")
        imp = ttk.Button(bar2, text="Importer des fichiers", command=self.import_files); imp.pack(side="right", padx=(0, 8))
        self.action_buttons += [go, imp, btn]
        self.update_summary()

        # Résultats
        res = Card(b, "Documents créés")
        res.grid(row=1, column=0, columnspan=2, sticky="nsew")
        ttk.Button(res.actions, text="Ouvrir le dossier", style="Ghost.TButton", command=self.open_output).pack()
        r = res.body; r.columnconfigure(0, weight=1); r.rowconfigure(0, weight=1)
        self.res_tree = ttk.Treeview(r, columns=("doc", "pages", "state"), show="headings", height=3, selectmode="browse")
        for col, text, w, anc in (("doc", "Document", 330, "w"), ("pages", "Pages", 80, "center"), ("state", "Statut", 380, "w")):
            self.res_tree.heading(col, text=text, anchor=anc)
            self.res_tree.column(col, width=self.px(w), anchor=anc, stretch=(col != "pages"))
        self.res_tree.tag_configure("ok", foreground=C["green"]); self.res_tree.tag_configure("warn", foreground=C["amber"])
        self.res_tree.tag_configure("empty", foreground=C["faint"])
        self.res_tree.grid(row=0, column=0, sticky="nsew")
        sb = ttk.Scrollbar(r, orient="vertical", command=self.res_tree.yview); sb.grid(row=0, column=1, sticky="ns", padx=(6, 0))
        self.res_tree.configure(yscrollcommand=sb.set)
        self.render_results()

    def _plan_columns(self, frame):
        frame.columnconfigure(0, minsize=self.px(32)); frame.columnconfigure(1, weight=1)
        frame.columnconfigure(2, minsize=self.px(92)); frame.columnconfigure(3, minsize=self.px(40))

    def render_plan(self):
        inner = self.plan_scroll.inner
        for w in inner.winfo_children(): w.destroy()
        self._plan_columns(inner)
        for i, (ref, n) in enumerate(self.plan):
            ttk.Label(inner, text=str(i + 1), style="CardMuted.TLabel", anchor="center").grid(row=i, column=0, pady=3)
            ent = ttk.Entry(inner, textvariable=ref, style="Field.TEntry"); ent.grid(row=i, column=1, sticky="ew", pady=3)
            ttk.Spinbox(inner, textvariable=n, from_=1, to=999, width=5, style="Field.TSpinbox").grid(row=i, column=2, sticky="w", padx=(8, 0), pady=3)
            ttk.Button(inner, text="✕", style="Icon.TButton", width=2, command=lambda pair=(ref, n): self.remove_plan_row(pair)).grid(row=i, column=3, padx=(4, 0), pady=3)
            if i == len(self.plan) - 1: self._last_entry = ent

    def add_plan_row(self):
        last = self.plan[-1][0].get().strip() if self.plan else ""
        nxt = str(int(last) + 1) if last.isdigit() else ""
        self._new_plan_row(nxt); self.render_plan(); self.update_idletasks()
        self.plan_scroll.canvas.yview_moveto(1.0)
        try: self._last_entry.focus_set(); self._last_entry.icursor("end")
        except Exception: pass

    def remove_plan_row(self, pair):
        if len(self.plan) <= 1:
            pair[0].set(""); pair[1].set("1"); return
        self.plan = [x for x in self.plan if x is not pair and not (x[0] is pair[0])]
        self.render_plan()

    def update_summary(self):
        if not alive(getattr(self, "summary_lbl", None)): return
        docs = pages = 0
        for ref, n in self.plan:
            if ref.get().strip():
                docs += 1
                try: pages += max(0, int(n.get()))
                except Exception: pass
        self.summary_lbl.configure(text=f"{docs} document{'s' if docs > 1 else ''}, {pages} page{'s' if pages > 1 else ''} attendue{'s' if pages > 1 else ''}")

    def get_plan(self):
        plan = []
        for ref, n in self.plan:
            if ref.get().strip():
                try: count = int(n.get())
                except Exception: raise ValueError(f"Le nombre de pages du document « {ref.get().strip()} » doit être un entier.")
                if count < 1: raise ValueError(f"Le document « {ref.get().strip()} » doit avoir au moins une page.")
                plan.append((ref.get().strip(), count))
        if not plan: raise ValueError("Renseignez au moins une référence de document.")
        return plan

    def render_results(self):
        if not alive(getattr(self, "res_tree", None)): return
        t = self.res_tree; t.delete(*t.get_children())
        if not self.results:
            t.insert("", "end", values=("Les documents créés apparaîtront ici.", "", ""), tags=("empty",))
            return
        for name, pages, state, tag in self.results:
            t.insert("", "end", values=(name, pages, state), tags=(tag,))

    def open_output(self):
        try: open_folder(self.out_dir or self.cfg["output"])
        except Exception as e: messagebox.showerror(APP_NAME, f"Impossible d'ouvrir le dossier.\n\n{e}")

    def search_scanners(self):
        if self.busy: return
        self.set_busy(True); self.set_state("busy"); self.status.set("Recherche des scanners sur le réseau…")
        def work():
            items, err = discover_scanners()
            self.after(0, lambda: done(items, err))
        def done(items, err):
            self.set_busy(False); self.set_state("ready")
            self.scanners = items
            if not items:
                self.status.set(err or "Aucun scanner détecté. Saisissez son adresse IP manuellement."); return
            if alive(getattr(self, "scanner_combo", None)):
                self.scanner_combo["values"] = [f'{x["name"]} — {x["ip"]}' for x in items]
                self.scanner_combo.current(0); self.select_scanner()
            self.status.set(f"{len(items)} scanner{'s' if len(items) > 1 else ''} trouvé{'s' if len(items) > 1 else ''}.")
        threading.Thread(target=work, daemon=True).start()

    def select_scanner(self, event=None):
        try:
            s = self.scanners[self.scanner_combo.current()]
            scheme = "https://" if s.get("secure") else ""
            default = 443 if s.get("secure") else 80
            self.ip.set(scheme + s["ip"] + (f':{s["port"]}' if s["port"] != default else ""))
            self.rs = s["rs"]
        except Exception:
            pass

    def start_scan(self):
        if self.busy: return
        try: plan = self.get_plan()
        except Exception as e: messagebox.showerror("Plan de scan", str(e)); return
        ip = self.ip.get().strip()
        if not ip: messagebox.showwarning("Scanner", "Saisissez l'adresse IP du scanner."); return
        try: dpi = int(self.res.get())
        except Exception: dpi = 300
        color = next((k for k, v in COLOR_LABELS.items() if v == self.col.get()), "RGB24")
        duplex = bool(self.dup.get())
        self.cfg["scanner_ip"] = ip; self.cfg["scan"] = {"res": str(dpi), "col": color, "dup": duplex}
        try: save_config(self.cfg)
        except Exception as e: log_error(f"save_config: {e}")
        self.set_busy(True); self.set_state("busy"); self.status.set("Connexion au scanner…")
        threading.Thread(target=self._scan_worker, args=(ip, plan, color, dpi, duplex, self.rs), daemon=True).start()

    def _scan_worker(self, ip, plan, color, dpi, duplex, rs):
        files = []
        try:
            root = norm_root(ip)
            base, xml = find_escl(root, rs)
            cap = scan_caps(xml)
            if not cap["adf"]: raise RuntimeError("Ce scanner n'indique pas de chargeur automatique (ADF).")
            settings, fmt = scan_xml(cap, color, dpi, duplex and cap["duplex"])
            hdrs = {"Content-Type": "text/xml"}
            status, data, hdr = http(root, base + "/ScanJobs", "POST", settings.encode(), hdrs, 60)
            if status == 400:
                settings, fmt = scan_xml(cap, color, dpi, False, True)
                status, data, hdr = http(root, base + "/ScanJobs", "POST", settings.encode(), hdrs, 60)
            if status != 201:
                raise RuntimeError(f"Le scanner a refusé le travail (HTTP {status}). Vérifiez le chargeur, le papier et les réglages.")
            loc = hdr.get("location")
            if not loc: raise RuntimeError("Réponse du scanner sans adresse de travail (Location).")
            job = resolve_job_url(root, base, loc)
            ext = ".pdf" if fmt == "application/pdf" else (".png" if fmt == "image/png" else ".jpg")
            waits = 0
            while len(files) < 500:
                st, body, _ = http(job, "NextDocument", timeout=120)
                if st in (404, 410): break
                if st == 503:
                    waits += 1
                    if waits > 60: raise RuntimeError("Le scanner met trop de temps à répondre (occupé).")
                    time.sleep(1); continue
                if st != 200: raise RuntimeError(f"Erreur de lecture du scanner (HTTP {st}).")
                waits = 0
                p = Path(tempfile.gettempdir()) / f"scg_scan_{time.time_ns()}{ext}"
                p.write_bytes(body); files.append(str(p))
                self.after(0, lambda k=len(files): self.status.set(f"Numérisation en cours : {k} page{'s' if k > 1 else ''}…"))
            if not files: raise RuntimeError("Aucune page reçue : vérifiez le chargeur.")
            self.after(0, lambda: self._begin_split(files, plan, True))
        except Exception as e:
            self._drop(files)
            self.after(0, lambda m=str(e): self._error(m))

    def import_files(self):
        if self.busy: return
        files = filedialog.askopenfilenames(title="Importer les documents scannés",
            filetypes=[("PDF et images", "*.pdf *.jpg *.jpeg *.png *.tif *.tiff *.bmp"), ("Tous les fichiers", "*.*")])
        if not files: return
        try: plan = self.get_plan()
        except Exception as e: messagebox.showerror("Plan de scan", str(e)); return
        self._begin_split(list(files), plan, False)

    @staticmethod
    def _drop(files):
        for p in files:
            try: Path(p).unlink()
            except Exception: pass

    def _begin_split(self, files, plan, cleanup):
        chosen = self.cfg["output"] if self.cfg["autosave"] else filedialog.askdirectory(title="Choisir le dossier de destination")
        if not chosen:
            if cleanup: self._drop(files)
            self._error("Enregistrement annulé : aucun dossier choisi."); return
        self.set_busy(True); self.set_state("busy"); self.status.set("Découpage et enregistrement des documents…")
        threading.Thread(target=self._split_worker, args=(files, plan, cleanup, Path(chosen), dict(self.cfg)), daemon=True).start()

    def _split_worker(self, files, plan, cleanup, out, cfg):
        try:
            reader = pages_to_reader(files)
            total = len(reader.pages); expected = sum(n for _, n in plan)
            out.mkdir(parents=True, exist_ok=True)
            off = 0; rows = []
            for ref, n in plan:
                name = safe_name(cfg["prefix"] + ref) + ".pdf"
                if off + n > total:
                    got = max(0, total - off)
                    rows.append((name, got, f"Incomplet : {got} page(s) reçue(s) sur {n}, non enregistré", "warn"))
                    off += n; continue
                w = PdfWriter()
                for pg in reader.pages[off:off + n]: w.add_page(pg)
                target = unique_path(out / name, cfg["onExists"])
                with open(target, "wb") as fh: w.write(fh)
                rows.append((target.name, n, "Enregistré", "ok")); off += n
            self.after(0, lambda: self._split_done(rows, total, expected, out))
        except Exception as e:
            self.after(0, lambda m=str(e): self._error(m))
        finally:
            if cleanup: self._drop(files)

    def _split_done(self, rows, total, expected, out):
        self.results = rows; self.out_dir = str(out)
        self.render_results(); self.set_busy(False)
        made = sum(1 for r in rows if r[3] == "ok")
        problem = total != expected or made != len(rows)
        msg = f"Terminé : {made} document{'s' if made > 1 else ''}, {total} page{'s' if total > 1 else ''}."
        if total != expected: msg += f" Attention : {total} page(s) reçue(s), {expected} attendue(s)."
        self.status.set(msg); self.set_state("warn" if problem else "done")
        if self.cfg["openAfter"] and made:
            try: open_folder(out)
            except Exception as e: log_error(f"open_folder: {e}")

    def _error(self, msg):
        self.set_busy(False); self.set_state("error"); self.status.set("Erreur : " + msg)
        messagebox.showerror(APP_NAME, msg)

    # ----------------------------------------------------------- page : édition
    def page_edit(self):
        b = self.body; b.columnconfigure(0, weight=1); b.rowconfigure(0, weight=1)
        card = Card(b, "Pages du PDF"); card.grid(row=0, column=0, sticky="nsew")
        self.edit_title = card.title_label
        ttk.Button(card.actions, text="Ouvrir un PDF", command=self.open_pdf).pack(side="left")
        ttk.Button(card.actions, text="Enregistrer sous…", style="Accent.TButton", command=self.save_pdf).pack(side="left", padx=(8, 0))
        body = card.body; body.columnconfigure(0, weight=1); body.rowconfigure(1, weight=1)
        bar = tk.Frame(body, bg=C["surface"]); bar.grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))
        for text, fn in (("↺  Pivoter à gauche", lambda: self.rotate(-90)), ("↻  Pivoter à droite", lambda: self.rotate(90)),
                         ("↑  Monter", lambda: self.move_page(-1)), ("↓  Descendre", lambda: self.move_page(1)),
                         ("Supprimer la page", self.delete_page)):
            ttk.Button(bar, text=text, style="Ghost.TButton", command=fn).pack(side="left", padx=(0, 8))
        t = ttk.Treeview(body, columns=("pos", "src", "rot"), show="tree headings", selectmode="browse")
        t.heading("#0", text="")
        t.column("#0", width=self.px(150), minwidth=self.px(110), anchor="w", stretch=False)
        for col, text, w in (("pos", "Position", 110), ("src", "Page d'origine", 190), ("rot", "Rotation", 130)):
            anc = "center" if col == "pos" else "w"
            t.heading(col, text=text, anchor=anc); t.column(col, width=self.px(w), anchor=anc, stretch=(col == "src"))
        t.tag_configure("empty", foreground=C["faint"]); t.tag_configure("changed", foreground=C["accent"])
        t.grid(row=1, column=0, sticky="nsew")
        sb = ttk.Scrollbar(body, orient="vertical", command=t.yview); sb.grid(row=1, column=1, sticky="ns", padx=(6, 0))
        t.configure(yscrollcommand=sb.set)
        t.bind("<Delete>", lambda e: self.delete_page())
        t.bind("<<TreeviewSelect>>", lambda e: self._show_preview())
        prev = tk.Frame(body, bg=C["surface2"], width=self.px(300), highlightthickness=1,
                        highlightbackground=C["line"], highlightcolor=C["line"])
        prev.grid(row=1, column=2, sticky="nsew", padx=(12, 0))
        prev.pack_propagate(False)
        tk.Label(prev, text="Aperçu", bg=C["surface2"], fg=C["muted"],
                 font=(FONT, 9, "bold")).pack(fill="x", padx=self.px(12), pady=(self.px(10), 2))
        self.preview_holder = prev
        self.preview_label = tk.Label(prev, bg=C["surface2"], fg=C["muted"], font=(FONT, 9), justify="center")
        self.preview_label.pack(expand=True, fill="both")
        self.edit_tree = t; self.refresh_edit()

    def refresh_edit(self, select=None):
        if not alive(getattr(self, "edit_tree", None)): return
        t = self.edit_tree; t.delete(*t.get_children())
        if alive(getattr(self, "edit_title", None)):
            self.edit_title.configure(text=Path(self.edit_path).name if self.edit_path else "Pages du PDF")
        if not self.edit_items:
            t.insert("", "end", values=("", "Ouvrez un PDF pour réorganiser ses pages.", ""), tags=("empty",))
            self._preview_text("Ouvrez un PDF pour afficher son aperçu."); return
        for pos, it in enumerate(self.edit_items):
            changed = it["rot"] != it["orig"] or it["src"] != pos
            row = {"values": (pos + 1, f"Page {it['src'] + 1}", f"{it['rot']}°"),
                   "tags": ("changed",) if changed else ()}
            thumb = self._thumbs.get((it["src"], it["rot"]))
            if thumb is not None: row["image"] = thumb
            t.insert("", "end", iid=str(pos), **row)
        if select is not None and 0 <= select < len(self.edit_items):
            t.selection_set(str(select)); t.see(str(select))
        self._show_preview(); self._queue_thumbs()

    def _sel(self):
        if not self.edit_items or not self.edit_tree.selection(): return None
        try: return int(self.edit_tree.selection()[0])
        except Exception: return None

    def open_pdf(self):
        p = filedialog.askopenfilename(filetypes=[("PDF", "*.pdf")])
        if not p: return
        try:
            r = PdfReader(p)
            if r.is_encrypted and not r.decrypt(""): raise RuntimeError("Ce PDF est protégé par un mot de passe.")
            items = [{"src": i, "orig": int(pg.rotation) % 360, "rot": int(pg.rotation) % 360} for i, pg in enumerate(r.pages)]
            if not items: raise RuntimeError("Ce PDF ne contient aucune page.")
            self.edit_path, self.edit_items = p, items
            self._pil_cache.clear(); self._photo_cache.clear(); self._thumbs.clear()
            self._preview_seq += 1; self._thumb_seq += 1
            self.refresh_edit(0); self.status.set(f"{len(items)} page(s) chargée(s) depuis {Path(p).name}.")
        except Exception as e: messagebox.showerror("PDF", str(e))

    def rotate(self, deg):
        i = self._sel()
        if i is None: return
        self.edit_items[i]["rot"] = (self.edit_items[i]["rot"] + deg) % 360; self.refresh_edit(i)

    def move_page(self, delta):
        i = self._sel()
        if i is None: return
        j = i + delta
        if j < 0 or j >= len(self.edit_items): return
        self.edit_items[i], self.edit_items[j] = self.edit_items[j], self.edit_items[i]; self.refresh_edit(j)

    def delete_page(self):
        i = self._sel()
        if i is None: return
        if len(self.edit_items) <= 1:
            messagebox.showinfo("PDF", "Un PDF doit conserver au moins une page."); return
        del self.edit_items[i]; self.refresh_edit(min(i, len(self.edit_items) - 1))

    # ------------------------------------------------ aperçu des pages (édition)
    def _new_reader(self):
        r = PdfReader(self.edit_path)
        if r.is_encrypted: r.decrypt("")
        return r

    def _extract_page(self, reader, src):
        """Image incorporée d'une page (les PDF scannés contiennent une image par page)."""
        pil = self._pil_cache.get(src)
        if pil is not None: return pil
        try:
            raw = next(iter(reader.pages[src].images)).data
            pil = Image.open(io.BytesIO(raw)); pil.load()
        except Exception:
            return None
        pil = ImageOps.exif_transpose(pil)
        if max(pil.size) > 1600: pil.thumbnail((1600, 1600))
        if pil.mode not in ("RGB", "RGBA"): pil = pil.convert("RGB")
        if len(self._pil_cache) >= 32: self._pil_cache.clear()
        self._pil_cache[src] = pil
        return pil

    @staticmethod
    def _oriented(pil, rot):
        return pil.copy() if rot % 360 == 0 else pil.rotate(-rot, expand=True)

    def _preview_text(self, msg):
        if alive(getattr(self, "preview_label", None)):
            self.preview_label.configure(image="", text=msg)

    def _set_preview(self, photo, caption):
        self.preview_label.configure(image=photo, text=caption, compound="bottom", pady=6)
        self._preview_photo = photo

    def _show_preview(self):
        if ImageTk is None or not alive(getattr(self, "preview_label", None)): return
        if not self.edit_items: return
        i = self._sel()
        if i is None:
            self._preview_text("Sélectionnez une page\npour afficher son aperçu."); return
        it = self.edit_items[i]
        photo = self._photo_cache.get((it["src"], it["rot"]))
        if photo is not None:
            self._set_preview(photo, f"Page {it['src'] + 1}  ·  {it['rot']}°"); return
        self._preview_text("Génération de l'aperçu…")
        self._preview_seq += 1
        threading.Thread(target=self._preview_worker,
                         args=(it["src"], it["rot"], self._preview_seq), daemon=True).start()

    def _preview_worker(self, src, rot, seq):
        try:
            pil = self._extract_page(self._new_reader(), src)
            if pil is None:
                self.after(0, lambda: self._preview_failed(seq)); return
            img = self._oriented(pil, rot)
            self.after(0, lambda: self._preview_ready(seq, src, rot, img))
        except Exception:
            self.after(0, lambda: self._preview_failed(seq))

    def _preview_ready(self, seq, src, rot, img):
        if seq != self._preview_seq or not alive(getattr(self, "preview_label", None)): return
        pw = self.preview_holder.winfo_width(); ph = self.preview_holder.winfo_height()
        if pw <= 2: pw = self.px(300)
        if ph <= 2: ph = self.px(430)
        view = img.copy(); view.thumbnail((max(1, pw - self.px(28)), max(1, ph - self.px(60))))
        if len(self._photo_cache) >= 128: self._photo_cache.clear()
        photo = ImageTk.PhotoImage(view)
        self._photo_cache[(src, rot)] = photo
        self._set_preview(photo, f"Page {src + 1}  ·  {rot}°")

    def _preview_failed(self, seq):
        if seq != self._preview_seq: return
        self._preview_text("Aperçu indisponible\npour cette page.")

    def _queue_thumbs(self):
        if not self.edit_items: return
        self._thumb_seq += 1
        seq = self._thumb_seq
        def work():
            try: r = self._new_reader()
            except Exception: return
            for pos, it in enumerate(list(self.edit_items)):
                try:
                    if seq != self._thumb_seq: return
                    key = (it["src"], it["rot"])
                    if key in self._thumbs: continue
                    pil = self._extract_page(r, it["src"])
                    if pil is None:
                        self._thumbs[key] = None; continue
                    img = self._oriented(pil, it["rot"])
                    self.after(0, lambda p=pos, k=key, im=img, s=seq: self._thumb_ready(p, k, im, s))
                except Exception:
                    continue
        threading.Thread(target=work, daemon=True).start()

    def _thumb_ready(self, pos, key, img, seq):
        if seq != self._thumb_seq or not alive(getattr(self, "edit_tree", None)): return
        h = self.px(30)
        th = img.copy(); th.thumbnail((h * 3, h))
        photo = ImageTk.PhotoImage(th)
        self._thumbs[key] = photo
        try:
            if (self.edit_tree.exists(str(pos)) and pos < len(self.edit_items)
                    and (self.edit_items[pos]["src"], self.edit_items[pos]["rot"]) == key):
                self.edit_tree.item(str(pos), image=photo)
        except Exception:
            pass

    def save_pdf(self):
        if not self.edit_path: messagebox.showinfo("PDF", "Ouvrez d'abord un PDF."); return
        dest = filedialog.asksaveasfilename(defaultextension=".pdf", initialfile=Path(self.edit_path).stem + "_modifie.pdf", filetypes=[("PDF", "*.pdf")])
        if not dest: return
        try:
            r = PdfReader(self.edit_path)
            if r.is_encrypted: r.decrypt("")
            w = PdfWriter()
            for it in self.edit_items:           # l'ordre d'affichage = l'ordre d'écriture
                page = r.pages[it["src"]]
                delta = (it["rot"] - it["orig"]) % 360
                if delta: page.rotate(delta)
                w.add_page(page)
            with open(dest, "wb") as fh: w.write(fh)
            self.status.set("PDF enregistré : " + dest); self.set_state("done")
            messagebox.showinfo("Terminé", "PDF enregistré.")
        except Exception as e: messagebox.showerror("PDF", str(e))

    # ----------------------------------------------------------- page : paramètres
    def page_settings(self):
        b = self.body; b.columnconfigure(0, weight=1)
        c0 = Card(b, "Apparence"); c0.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        self.theme_var = tk.StringVar(value=THEME_LABELS.get(self.cfg.get("theme"), "Clair"))
        self.field_label(c0.body, "Thème de l'application").grid(row=0, column=0, sticky="w")
        tc = ttk.Combobox(c0.body, textvariable=self.theme_var, values=list(THEME_LABELS.values()), state="readonly", style="Field.TCombobox", width=18)
        tc.grid(row=1, column=0, sticky="w", pady=(5, 0))
        tc.bind("<<ComboboxSelected>>", lambda e: self.set_theme(next(k for k, v in THEME_LABELS.items() if v == self.theme_var.get())))
        c1 = Card(b, "Dossier d'enregistrement"); c1.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        f = c1.body; f.columnconfigure(0, weight=1)
        self.field_label(f, "Les documents découpés sont enregistrés dans ce dossier").grid(row=0, column=0, columnspan=2, sticky="w")
        self.out = tk.StringVar(value=self.cfg["output"])
        ttk.Entry(f, textvariable=self.out, style="Field.TEntry").grid(row=1, column=0, sticky="ew", pady=(5, 0))
        ttk.Button(f, text="Parcourir…", command=self.browse).grid(row=1, column=1, padx=(8, 0), pady=(5, 0))
        self.autos = tk.BooleanVar(value=self.cfg["autosave"]); self.openafter = tk.BooleanVar(value=self.cfg["openAfter"])
        ttk.Checkbutton(f, text="Enregistrer sans demander le dossier à chaque scan", variable=self.autos, style="Card.TCheckbutton").grid(row=2, column=0, columnspan=2, sticky="w", pady=(14, 0))
        ttk.Checkbutton(f, text="Ouvrir le dossier à la fin du traitement", variable=self.openafter, style="Card.TCheckbutton").grid(row=3, column=0, columnspan=2, sticky="w", pady=(8, 0))

        c2 = Card(b, "Nom des fichiers"); c2.grid(row=2, column=0, sticky="ew", pady=(0, 14))
        g = c2.body; g.columnconfigure(0, weight=1, uniform="s"); g.columnconfigure(1, weight=1, uniform="s")
        self.field_label(g, "Début du nom").grid(row=0, column=0, sticky="w")
        self.field_label(g, "Si le fichier existe déjà").grid(row=0, column=1, sticky="w", padx=(14, 0))
        self.prefix = tk.StringVar(value=self.cfg["prefix"])
        ttk.Entry(g, textvariable=self.prefix, style="Field.TEntry").grid(row=1, column=0, sticky="ew", pady=(5, 0))
        self.exists = tk.StringVar(value=EXISTS_LABELS.get(self.cfg["onExists"], EXISTS_LABELS["number"]))
        ttk.Combobox(g, textvariable=self.exists, values=list(EXISTS_LABELS.values()), state="readonly", style="Field.TCombobox").grid(row=1, column=1, sticky="ew", padx=(14, 0), pady=(5, 0))
        self.example = ttk.Label(g, style="CardMuted.TLabel"); self.example.grid(row=2, column=0, columnspan=2, sticky="w", pady=(10, 0))
        self.prefix.trace_add("write", lambda *a: self._example())
        self._example()

        actions = tk.Frame(b, bg=C["bg"]); actions.grid(row=3, column=0, sticky="ew")
        ttk.Button(actions, text="Enregistrer les paramètres", style="Accent.TButton", command=self.save_settings).pack(side="right")
        ttk.Button(actions, text="Ouvrir le dossier", command=self.open_output).pack(side="right", padx=(0, 8))
        tk.Label(b, text="Recherche automatique par mDNS/eSCL (AirScan) : sans serveur, sans navigateur, sans Internet.",
                 bg=C["bg"], fg=C["muted"], font=(FONT, 9)).grid(row=4, column=0, sticky="w", pady=(10, 0))

    def _example(self):
        if alive(getattr(self, "example", None)):
            self.example.configure(text=f"Exemple : {safe_name(clean_prefix(self.prefix.get()) + '48213')}.pdf")

    def browse(self):
        p = filedialog.askdirectory(initialdir=self.out.get())
        if p: self.out.set(p)

    def save_settings(self):
        p = Path(self.out.get().strip()).expanduser()
        try: p.mkdir(parents=True, exist_ok=True)
        except Exception as e: messagebox.showerror("Dossier", str(e)); return
        on_exists = next((k for k, v in EXISTS_LABELS.items() if v == self.exists.get()), "number")
        self.cfg.update({"output": str(p), "prefix": clean_prefix(self.prefix.get()), "autosave": bool(self.autos.get()),
                         "openAfter": bool(self.openafter.get()), "onExists": on_exists})
        try: save_config(self.cfg)
        except Exception as e: messagebox.showerror("Paramètres", f"Impossible d'enregistrer la configuration.\n\n{e}"); return
        self.status.set("Paramètres enregistrés."); self.set_state("ready")


def main():
    enable_dpi_awareness()
    try:
        if PdfReader is None:
            raise RuntimeError("Dépendance manquante : installez pypdf, Pillow et zeroconf avec :\npython -m pip install pypdf pillow zeroconf")
        App().mainloop()
    except Exception:
        log_error(traceback.format_exc())
        try:
            r = tk.Tk(); r.withdraw()
            messagebox.showerror(APP_NAME, "L'application n'a pas pu démarrer.\n\n" + traceback.format_exc(limit=3))
        except Exception:
            pass

if __name__ == "__main__":
    main()
