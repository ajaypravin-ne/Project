import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import tkinter.scrolledtext as st
import threading
import hashlib
import time
import os
import shutil
import winsound
from datetime import datetime
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import collections

# ── Credentials (username → hashed password) ─────────────────────────────────
# Default: admin / admin123
USERS = {
    "admin": hashlib.sha256("admin123".encode()).hexdigest(),
}

# ── Global State ────────────────────────────────────────────────────
state = {
    "files":             {},
    "is_monitoring":     False,
    "stop_event":        threading.Event(),
    "monitor_thread":    None,
    "verification_done": None,
    "anim_step":         0,
    "status_history":    collections.deque([1] * 30, maxlen=30),
    "logged_in_user":    None,
    "system_password":   "admin123",
}

colors = {
    "bg":        "#0B0C10",
    "panel":     "#1F2833",
    "text":      "#66FCF1",
    "text_dim":  "#C5C6C7",
    "alert":     "#FF003C",
    "warn":      "#F39C12",
    "safe":      "#00C853",
    "button_bg": "#45A29E",
    "button_fg": "#0B0C10",
    "log_bg":    "#000000",
    "log_fg":    "#45A29E",
    "input_bg":  "#101820",
}

# ── Root window ───────────────────────────────────────────────────────────────
root = tk.Tk()
root.title("FIM — Cyber Security Multi-File Integrity Monitor")
root.configure(bg=colors["bg"])
root.attributes("-fullscreen", True)
root.bind("<F11>", lambda e: root.attributes(
    "-fullscreen", not root.attributes("-fullscreen")))
root.bind("<Escape>", lambda e: root.attributes("-fullscreen", False))

status_var  = tk.StringVar(value="STATUS: SYSTEM IDLE")
login_error = tk.StringVar(value="")

login_frame  = None
main_frame   = None
btn_add      = None
btn_remove   = None
btn_start    = None
btn_stop     = None
btn_restore  = None
log_area     = None
status_label = None
file_tree    = None
fig = ax = canvas = line = None


# ===============================================================================
#  LOGGING  (always use root.after so it is thread-safe)
# ===============================================================================

def log_event(message, level="INFO"):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] [{level}] {message}\n"

    def _update():
        if log_area:
            log_area.config(state=tk.NORMAL)
            log_area.insert(tk.END, entry)
            if level in ("ALERT", "ERROR", "WARNING"):
                s = log_area.index("end-2c linestart")
                e = log_area.index("end-1c")
                log_area.tag_add("hl", s, e)
                c = colors["alert"] if level != "WARNING" else colors["warn"]
                log_area.tag_config("hl", foreground=c,
                                    font=("Consolas", 10, "bold"))
            log_area.see(tk.END)
            log_area.config(state=tk.DISABLED)

    root.after(0, _update)


# ===============================================================================
#  ALERT SOUND
# ===============================================================================

def trigger_alert():
    def _beep():
        try:
            for _ in range(3):
                winsound.Beep(2500, 300)
                time.sleep(0.1)
        except Exception:
            pass
    threading.Thread(target=_beep, daemon=True).start()


# ===============================================================================
#  INTRUDER WEBCAM CAPTURE
#  - Runs entirely in a background daemon thread
#  - All GUI calls go through root.after() — never called directly from thread
#  - Uses cv2.CAP_DSHOW (Windows DirectShow) for fast reliable open
#  - Tries camera indices 0, 1, 2 automatically
#  - Warms up 15 frames so exposure/focus settles before saving
#  - Saves 3 JPEG photos to  <script_dir>/intruder_photos/
# ===============================================================================

def capture_intruder_photo(filepath):

    def _run():
        # Step 1: import cv2
        try:
            import cv2
        except ImportError:
            root.after(0, lambda: log_event(
                "WEBCAM FAILED — cv2 not found. Run: pip install opencv-python",
                "ERROR"))
            return

        root.after(0, lambda: log_event(
            "BREACH CONFIRMED — webcam opening to photograph intruder...", "ALERT"))

        # Step 2: prepare save folder
        try:
            base_dir = os.path.dirname(os.path.abspath(__file__))
        except Exception:
            base_dir = os.path.expanduser("~")

        save_folder = os.path.join(base_dir, "intruder_photos")
        try:
            os.makedirs(save_folder, exist_ok=True)
        except Exception as ex:
            root.after(0, lambda e=ex: log_event(
                f"WEBCAM FAILED — cannot create folder: {e}", "ERROR"))
            return

        root.after(0, lambda f=save_folder: log_event(
            f"Photos will be saved to: {f}", "INFO"))

        # Step 3: open webcam — try indices 0, 1, 2 with DirectShow backend
        cam     = None
        cam_idx = -1
        for idx in [0, 1, 2]:
            try:
                c = cv2.VideoCapture(idx, cv2.CAP_DSHOW)
                if c.isOpened():
                    cam     = c
                    cam_idx = idx
                    break
                c.release()
            except Exception:
                pass

        if cam is None:
            root.after(0, lambda: log_event(
                "WEBCAM FAILED — no camera found on indices 0/1/2. "
                "Check Device Manager > Cameras.", "ERROR"))
            return

        root.after(0, lambda i=cam_idx: log_event(
            f"Camera opened (index {i}). Warming up...", "INFO"))

        # Step 4: set resolution and discard startup frames
        cam.set(cv2.CAP_PROP_FRAME_WIDTH,  640)
        cam.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
        for _ in range(15):
            cam.read()
            time.sleep(0.04)

        # Step 5: capture 3 photos
        safe_name    = os.path.basename(filepath).replace(".", "_")
        photos_saved = 0

        for shot in range(1, 4):
            time.sleep(0.7)
            ret, frame = cam.read()

            if not ret or frame is None:
                root.after(0, lambda n=shot: log_event(
                    f"Webcam: shot {n}/3 — frame read failed.", "ERROR"))
                continue

            ts        = datetime.now().strftime("%Y%m%d_%H%M%S")
            fname     = f"intruder_{safe_name}_{ts}_shot{shot}.jpg"
            full_path = os.path.join(save_folder, fname)

            ok = cv2.imwrite(full_path, frame)

            if ok and os.path.isfile(full_path):
                photos_saved += 1
                root.after(0, lambda p=full_path, n=shot: log_event(
                    f"INTRUDER PHOTO {n}/3 SAVED  -->  {p}", "ALERT"))
            else:
                root.after(0, lambda n=shot: log_event(
                    f"Webcam: cv2.imwrite failed on shot {n} — check permissions.",
                    "ERROR"))

        cam.release()

        # Step 6: summary
        if photos_saved > 0:
            root.after(0, lambda n=photos_saved, f=save_folder: log_event(
                f"Webcam done — {n}/3 intruder photo(s) in: {f}", "ALERT"))
        else:
            root.after(0, lambda: log_event(
                "Webcam done — 0 photos saved. Camera may be covered or blocked.",
                "ERROR"))

    threading.Thread(target=_run, daemon=True).start()


# ===============================================================================
#  FILE MANAGEMENT
# ===============================================================================

def add_files():
    filenames = filedialog.askopenfilenames(title="Select Files to Monitor")
    for filename in filenames:
        fp = os.path.normpath(filename)
        if fp not in state["files"]:
            state["files"][fp] = {"hash": None, "size": None,
                                  "backup": None, "status": "Pending"}
            file_tree.insert("", tk.END, iid=fp,
                             values=(os.path.basename(fp), fp, "Pending"))
            log_event(f"Added: {fp}", "INFO")
        else:
            log_event(f"Already listed: {fp}", "WARNING")


def remove_file():
    selected = file_tree.selection()
    if not selected:
        messagebox.showwarning("Warning", "Select a file to remove.")
        return
    if state["is_monitoring"]:
        messagebox.showwarning("Warning", "Stop monitoring first.")
        return
    for iid in selected:
        del state["files"][iid]
        file_tree.delete(iid)
        log_event(f"Removed: {iid}", "INFO")


def update_tree_status(filepath, text):
    def _u():
        if file_tree and file_tree.exists(filepath):
            file_tree.set(filepath, "status", text)
    root.after(0, _u)


# ===============================================================================
#  HASHING
# ===============================================================================

def calculate_hash_and_size(filepath):
    hasher = hashlib.sha256()
    try:
        size = os.path.getsize(filepath)
        with open(filepath, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        return hasher.hexdigest(), size
    except FileNotFoundError:
        log_event(f"File not found: {filepath}", "ALERT")
        trigger_alert()
        return None, None
    except PermissionError:
        log_event(f"Permission denied: {filepath}", "ERROR")
        return None, None
    except Exception as ex:
        log_event(f"Read error {filepath}: {ex}", "ERROR")
        return None, None


# ===============================================================================
#  TAMPER VERIFICATION DIALOG
# ===============================================================================

def ask_password_dialog(filepath, attempt_count):
    dialog = tk.Toplevel(root)
    dialog.title("Authorization Required")
    dialog.geometry("480x240")
    dialog.configure(bg=colors["bg"])
    dialog.transient(root)
    dialog.grab_set()
    dialog.geometry("+%d+%d" % (
        root.winfo_rootx() + root.winfo_width() // 2 - 240,
        root.winfo_rooty() + root.winfo_height() // 2 - 120))

    pwd_res = [None]

    tk.Label(dialog,
             text=(f"TAMPER DETECTED\n"
                   f"{os.path.basename(filepath)}\n"
                   f"Enter system password  --  {3 - attempt_count} attempt(s) left"),
             font=("Consolas", 11, "bold"),
             bg=colors["bg"], fg=colors["alert"],
             justify="center").pack(pady=20)

    pwd_e = tk.Entry(dialog, show="*", font=("Consolas", 14), width=28,
                     bg=colors["input_bg"], fg=colors["text"],
                     insertbackground=colors["text"], relief=tk.FLAT)
    pwd_e.pack(ipady=6, pady=8)
    pwd_e.focus_set()

    def submit(e=None):
        pwd_res[0] = pwd_e.get()
        dialog.destroy()

    dialog.protocol("WM_DELETE_WINDOW", lambda: dialog.destroy())
    pwd_e.bind("<Return>", submit)
    tk.Button(dialog, text="VERIFY", font=("Consolas", 12, "bold"),
              command=submit, bg=colors["button_bg"],
              fg=colors["button_fg"], width=16, relief=tk.FLAT).pack(pady=6)

    root.wait_window(dialog)
    return pwd_res[0]


def prompt_verification(filepath, new_hash, new_size):
    trigger_alert()
    attempts = 0
    success  = False

    while attempts < 3:
        pwd = ask_password_dialog(filepath, attempts)
        if pwd is None:
            attempts += 1
            if attempts < 3:
                messagebox.showerror("Error",
                    f"Cancelled. {3 - attempts} attempt(s) left.")
            continue
        if pwd == state["system_password"]:
            success = True
            break
        else:
            attempts += 1
            if attempts < 3:
                messagebox.showerror("Error",
                    f"Wrong password. {3 - attempts} attempt(s) left.")

    if success:
        log_event(f"Authorized: {os.path.basename(filepath)}", "INFO")
        state["files"][filepath].update(
            {"hash": new_hash, "size": new_size, "status": "Safe"})
        update_tree_status(filepath, "  Safe")
        state["status_history"].append(1)

    else:
        # ── ALL 3 ATTEMPTS FAILED ─────────────────────────────────────────────
        log_event(f"BREACH CONFIRMED: {os.path.basename(filepath)}", "ALERT")
        trigger_alert()

        # Fire webcam capture immediately
        capture_intruder_photo(filepath)

        state["files"][filepath]["status"] = "BREACH"
        update_tree_status(filepath, "X BREACH")
        state["status_history"].append(-1)

        # Auto-restore from backup if available
        backup = state["files"][filepath].get("backup")
        if backup and os.path.exists(backup):
            try:
                shutil.copy2(backup, filepath)
                h, s = calculate_hash_and_size(filepath)
                state["files"][filepath].update(
                    {"hash": h, "size": s, "status": "Restored"})
                update_tree_status(filepath, "Restored")
                log_event(f"Auto-restored: {os.path.basename(filepath)}", "INFO")
                messagebox.showerror("SECURITY ALARM",
                    f"BREACH BLOCKED\n"
                    f"{os.path.basename(filepath)} has been restored.\n"
                    f"Intruder photos being saved to intruder_photos/ folder.")
            except Exception as ex:
                log_event(f"Restore failed: {ex}", "ERROR")
        else:
            messagebox.showerror("SECURITY ALARM",
                f"BREACH DETECTED\n"
                f"{os.path.basename(filepath)}\n"
                f"No backup available.\n"
                f"Intruder photos being saved to intruder_photos/ folder.")

    root.after(0, update_graph)
    if state["verification_done"]:
        state["verification_done"].set()


# ===============================================================================
#  GRAPH
# ===============================================================================

def update_graph():
    if line and canvas:
        line.set_ydata(list(state["status_history"]))
        canvas.draw_idle()


# ===============================================================================
#  MONITOR LOOP
# ===============================================================================

def monitor_loop():
    log_event("Multi-file monitoring active.", "INFO")
    spinner = ["|", "/", "-", "\\"]

    while not state["stop_event"].is_set():
        for fp, info in list(state["files"].items()):
            if state["stop_event"].is_set():
                break

            cur_hash, cur_size = calculate_hash_and_size(fp)

            if cur_hash is None:
                update_tree_status(fp, "! Missing")
                state["status_history"].append(-1)
                root.after(0, update_graph)
                continue

            if cur_hash != info["hash"] or cur_size != info["size"]:
                update_tree_status(fp, "! Changed")
                log_event(f"MODIFICATION DETECTED: {os.path.basename(fp)}", "WARNING")
                state["status_history"].append(0)
                root.after(0, update_graph)

                state["verification_done"] = threading.Event()
                root.after(0, prompt_verification, fp, cur_hash, cur_size)
                state["verification_done"].wait()
            else:
                if info["status"] != "BREACH":
                    update_tree_status(fp, "  Safe")
                    state["status_history"].append(1)

        if not state["stop_event"].is_set():
            ch = spinner[state["anim_step"] % len(spinner)]
            state["anim_step"] += 1
            n = len(state["files"])
            root.after(0, lambda c=ch, m=n: status_var.set(
                f"STATUS: MONITORING {m} FILE(S) [ {c} ]  --  "
                f"User: {state['logged_in_user']}"))
            root.after(0, update_graph)

        time.sleep(1)


# ===============================================================================
#  START / STOP / RESTORE / LOGOUT
# ===============================================================================

def start_monitoring():
    if not state["files"]:
        messagebox.showerror("Error", "Add at least one file to monitor.")
        return
    if state["is_monitoring"]:
        return

    for fp, info in state["files"].items():
        backup = fp + ".bak"
        try:
            shutil.copy2(fp, backup)
            info["backup"] = backup
            log_event(f"Backup created: {os.path.basename(backup)}", "INFO")
        except Exception as ex:
            messagebox.showerror("Backup Error", str(ex))
            return

        h, s = calculate_hash_and_size(fp)
        if not h:
            return
        info.update({"hash": h, "size": s, "status": "Safe"})
        update_tree_status(fp, "  Safe")
        log_event(f"Baseline: {os.path.basename(fp)} | {h[:16]}... | {s} B", "INFO")

    state["is_monitoring"] = True
    state["stop_event"].clear()

    btn_start.config(state=tk.DISABLED)
    btn_stop.config(state=tk.NORMAL, cursor="hand2")
    btn_add.config(state=tk.DISABLED)
    btn_remove.config(state=tk.DISABLED)
    status_label.config(fg=colors["text"])

    state["monitor_thread"] = threading.Thread(target=monitor_loop, daemon=True)
    state["monitor_thread"].start()


def stop_monitoring():
    if not state["is_monitoring"]:
        return
    log_event("Stopping monitor...", "INFO")
    state["stop_event"].set()
    if state["verification_done"]:
        state["verification_done"].set()
    state["is_monitoring"] = False

    btn_start.config(state=tk.NORMAL)
    btn_stop.config(state=tk.DISABLED, cursor="arrow")
    btn_add.config(state=tk.NORMAL)
    btn_remove.config(state=tk.NORMAL)
    status_var.set("STATUS: SYSTEM IDLE")
    status_label.config(fg=colors["text_dim"])
    log_event("Monitoring stopped.", "INFO")


def restore_backup():
    if state["is_monitoring"]:
        messagebox.showwarning("Warning", "Stop monitoring first.")
        return
    selected = file_tree.selection()
    if not selected:
        messagebox.showwarning("Warning", "Select a file in the list.")
        return
    for fp in selected:
        info = state["files"].get(fp, {})
        bk   = info.get("backup")
        if not bk or not os.path.exists(bk):
            messagebox.showerror("Error", f"No backup for {os.path.basename(fp)}.")
            continue
        try:
            shutil.copy2(bk, fp)
            update_tree_status(fp, "Restored")
            log_event(f"Restored: {os.path.basename(fp)}", "INFO")
            messagebox.showinfo("Success", f"{os.path.basename(fp)} restored.")
        except Exception as ex:
            messagebox.showerror("Error", str(ex))


def logout():
    if state["is_monitoring"]:
        stop_monitoring()
    main_frame.destroy()
    state["logged_in_user"] = None
    build_login()


# ===============================================================================
#  LOGIN PAGE
# ===============================================================================

def build_login():
    global login_frame

    login_frame = tk.Frame(root, bg=colors["bg"])
    login_frame.place(relx=0, rely=0, relwidth=1, relheight=1)

    card = tk.Frame(login_frame, bg=colors["panel"], bd=0)
    card.place(relx=0.5, rely=0.5, anchor="center", width=420, height=500)

    icon_cvs = tk.Canvas(card, width=80, height=80, bg=colors["panel"],
                         highlightthickness=0)
    icon_cvs.pack(pady=(36, 0))
    icon_cvs.create_polygon(
        40, 5, 75, 20, 75, 45, 40, 75, 5, 45, 5, 20,
        fill=colors["button_bg"], outline=colors["text"], width=2)
    icon_cvs.create_text(40, 42, text="FIM", fill=colors["button_fg"],
                         font=("Consolas", 14, "bold"))

    tk.Label(card, text="INTEGRITY MONITOR",
             font=("Consolas", 15, "bold"),
             bg=colors["panel"], fg=colors["text"]).pack(pady=(10, 2))

    tk.Label(card, text="Cyber Security Access Portal",
             font=("Consolas", 10),
             bg=colors["panel"], fg=colors["text_dim"]).pack(pady=(0, 20))

    tk.Label(card, text="USERNAME", font=("Consolas", 9, "bold"),
             bg=colors["panel"], fg=colors["text_dim"],
             anchor="w").pack(fill=tk.X, padx=40)

    user_entry = tk.Entry(card, font=("Consolas", 13), width=28,
                          bg=colors["input_bg"], fg=colors["text"],
                          insertbackground=colors["text"],
                          relief=tk.FLAT, bd=0)
    user_entry.pack(ipady=8, padx=40, fill=tk.X)
    tk.Frame(card, bg=colors["button_bg"], height=1).pack(fill=tk.X, padx=40)

    tk.Label(card, bg=colors["panel"], text="").pack(pady=6)

    tk.Label(card, text="PASSWORD", font=("Consolas", 9, "bold"),
             bg=colors["panel"], fg=colors["text_dim"],
             anchor="w").pack(fill=tk.X, padx=40)

    pwd_entry = tk.Entry(card, font=("Consolas", 13), width=28,
                         show="*", bg=colors["input_bg"], fg=colors["text"],
                         insertbackground=colors["text"],
                         relief=tk.FLAT, bd=0)
    pwd_entry.pack(ipady=8, padx=40, fill=tk.X)
    tk.Frame(card, bg=colors["button_bg"], height=1).pack(fill=tk.X, padx=40)

    err_lbl = tk.Label(card, textvariable=login_error,
                       font=("Consolas", 10),
                       bg=colors["panel"], fg=colors["alert"])
    err_lbl.pack(pady=(10, 0))

    def attempt_login(e=None):
        username = user_entry.get().strip()
        password = pwd_entry.get()
        hashed   = hashlib.sha256(password.encode()).hexdigest()
        if username in USERS and USERS[username] == hashed:
            state["logged_in_user"] = username
            state["system_password"] = password
            login_error.set("")
            login_frame.destroy()
            build_main()
        else:
            login_error.set("  Invalid username or password")
            pwd_entry.delete(0, tk.END)

    pwd_entry.bind("<Return>", attempt_login)
    user_entry.bind("<Return>", lambda e: pwd_entry.focus_set())

    tk.Button(card, text="LOGIN  ->",
              font=("Consolas", 12, "bold"),
              bg=colors["button_bg"], fg=colors["button_fg"],
              activebackground=colors["text"],
              activeforeground=colors["bg"],
              relief=tk.FLAT, cursor="hand2",
              command=attempt_login).pack(pady=16, ipadx=20, ipady=6)

    tk.Label(card, text="Press F11 to toggle fullscreen  |  Esc to exit fullscreen",
             font=("Consolas", 8),
             bg=colors["panel"], fg=colors["text_dim"]).pack(pady=(0, 16))

    user_entry.focus_set()


# ===============================================================================
#  MAIN UI
# ===============================================================================

def build_main():
    global main_frame, btn_add, btn_remove, btn_start, btn_stop, btn_restore
    global log_area, status_label, file_tree
    global fig, ax, canvas, line

    main_frame = tk.Frame(root, bg=colors["bg"])
    main_frame.place(relx=0, rely=0, relwidth=1, relheight=1)

    # Top bar
    topbar = tk.Frame(main_frame, bg=colors["panel"], height=52)
    topbar.pack(fill=tk.X, side=tk.TOP)
    topbar.pack_propagate(False)

    tk.Label(topbar, text="  CYBER SECURITY  -  MULTI-FILE INTEGRITY MONITOR",
             font=("Consolas", 14, "bold"),
             bg=colors["panel"], fg=colors["text"]).pack(side=tk.LEFT,
                                                          padx=20, pady=12)

    tk.Button(topbar, text="LOGOUT",
              font=("Consolas", 10, "bold"),
              bg=colors["alert"], fg="#ffffff",
              activebackground="#cc0030",
              relief=tk.FLAT, cursor="hand2",
              command=logout).pack(side=tk.RIGHT, padx=16, pady=10)

    tk.Label(topbar, text=f"[ {state['logged_in_user'].upper()} ]",
             font=("Consolas", 10),
             bg=colors["panel"], fg=colors["text_dim"]).pack(side=tk.RIGHT,
                                                              padx=4, pady=12)

    # Webcam status indicator
    try:
        import cv2 as _cv2
        _cam_ready = True
    except ImportError:
        _cam_ready = False

    cam_label = "WEBCAM: READY" if _cam_ready else "WEBCAM: OFFLINE -- pip install opencv-python"
    cam_color = colors["safe"] if _cam_ready else colors["warn"]
    tk.Label(topbar, text=cam_label,
             font=("Consolas", 8, "bold"),
             bg=colors["panel"], fg=cam_color).pack(side=tk.RIGHT, padx=16, pady=12)

    tk.Label(topbar, text="F11 fullscreen  |  Esc exit fullscreen",
             font=("Consolas", 8),
             bg=colors["panel"], fg=colors["text_dim"]).pack(side=tk.RIGHT,
                                                              padx=12, pady=12)

    # Body
    body = tk.Frame(main_frame, bg=colors["bg"])
    body.pack(fill=tk.BOTH, expand=True, padx=24, pady=10)

    tk.Label(body, text="MONITORED FILES",
             font=("Consolas", 10, "bold"),
             bg=colors["bg"], fg=colors["text_dim"],
             anchor="w").pack(fill=tk.X, pady=(0, 4))

    list_frame = tk.Frame(body, bg=colors["panel"])
    list_frame.pack(fill=tk.X, pady=(0, 8))

    cols = ("name", "path", "status")
    file_tree = ttk.Treeview(list_frame, columns=cols, show="headings",
                              height=7, selectmode="extended")
    file_tree.heading("name",   text="File Name")
    file_tree.heading("path",   text="Full Path")
    file_tree.heading("status", text="Status")
    file_tree.column("name",   width=220, anchor="w")
    file_tree.column("path",   anchor="w")
    file_tree.column("status", width=130, anchor="center")

    sty = ttk.Style()
    sty.theme_use("clam")
    sty.configure("Treeview",
                   background=colors["log_bg"], foreground=colors["text_dim"],
                   fieldbackground=colors["log_bg"], rowheight=26,
                   font=("Consolas", 10))
    sty.configure("Treeview.Heading",
                   background=colors["panel"], foreground=colors["text"],
                   font=("Consolas", 10, "bold"))
    sty.map("Treeview",
            background=[("selected", "#1F2833")],
            foreground=[("selected", colors["text"])])

    vsb = ttk.Scrollbar(list_frame, orient="vertical", command=file_tree.yview)
    file_tree.configure(yscrollcommand=vsb.set)
    file_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(10, 0), pady=8)
    vsb.pack(side=tk.LEFT, fill=tk.Y, pady=8, padx=(0, 10))

    def mk_btn(parent, text, cmd, col, **kw):
        b = tk.Button(parent, text=text, font=("Consolas", 10, "bold"),
                      bg=colors["button_bg"], fg=colors["button_fg"],
                      relief=tk.FLAT, cursor="hand2",
                      activebackground=colors["text"],
                      activeforeground=colors["bg"],
                      command=cmd, **kw)
        b.grid(row=0, column=col, padx=6)
        return b

    btn_row = tk.Frame(body, bg=colors["bg"])
    btn_row.pack(fill=tk.X, pady=(0, 6))
    btn_add    = mk_btn(btn_row, "+ ADD FILES", add_files,   col=0)
    btn_remove = mk_btn(btn_row, "- REMOVE",    remove_file, col=1)

    ctrl = tk.Frame(body, bg=colors["bg"])
    ctrl.pack(fill=tk.X, pady=(0, 6))
    btn_start   = mk_btn(ctrl, ">  START MONITOR",  start_monitoring, col=0, width=18)
    btn_stop    = mk_btn(ctrl, "=  STOP MONITOR",   stop_monitoring,  col=1, width=18)
    btn_restore = mk_btn(ctrl, "^  RESTORE BACKUP", restore_backup,   col=2, width=18)
    btn_stop.config(state=tk.DISABLED, cursor="arrow")

    status_label = tk.Label(body, textvariable=status_var,
                             font=("Consolas", 12, "bold"),
                             bg=colors["bg"], fg=colors["text_dim"], anchor="w")
    status_label.pack(fill=tk.X, pady=(2, 6))

    tk.Label(body, text="REAL-TIME STATUS GRAPH",
             font=("Consolas", 10, "bold"),
             bg=colors["bg"], fg=colors["text_dim"], anchor="w").pack(fill=tk.X)

    graph_frame = tk.Frame(body, bg=colors["bg"])
    graph_frame.pack(fill=tk.BOTH, expand=True, pady=(2, 6))

    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(12, 2.4), dpi=90)
    fig.patch.set_facecolor(colors["bg"])
    ax.set_facecolor(colors["log_bg"])
    ax.set_ylim(-1.5, 1.5)
    ax.set_yticks([-1, 0, 1])
    ax.set_yticklabels(["Unsafe", "Warning", "Safe"],
                       color=colors["text_dim"],
                       fontdict={"family": "Consolas", "size": 9})
    ax.set_xticks([])
    for sp in ax.spines.values():
        sp.set_color(colors["panel"])
    ax.axhline(0,  color=colors["warn"],  linewidth=0.5, linestyle="--", alpha=0.5)
    ax.axhline(-1, color=colors["alert"], linewidth=0.5, linestyle="--", alpha=0.5)
    ax.axhline(1,  color=colors["safe"],  linewidth=0.5, linestyle="--", alpha=0.5)
    line, = ax.plot(list(range(30)), list(state["status_history"]),
                    color=colors["safe"], linewidth=2.5)

    canvas = FigureCanvasTkAgg(fig, master=graph_frame)
    canvas.draw()
    canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)

    tk.Label(body, text="REAL-TIME ACTIVITY LOG",
             font=("Consolas", 10, "bold"),
             bg=colors["bg"], fg=colors["text_dim"], anchor="w").pack(fill=tk.X)

    log_area = st.ScrolledText(body, height=8, font=("Consolas", 10),
                                bg=colors["log_bg"], fg=colors["log_fg"],
                                state=tk.DISABLED, relief=tk.FLAT,
                                insertbackground=colors["text"])
    log_area.pack(fill=tk.BOTH, expand=True, pady=(2, 10))

    log_event(f"Session started. Welcome, {state['logged_in_user']}.", "INFO")
    if _cam_ready:
        log_event("Webcam module ready. On breach: photos saved to intruder_photos/ folder.", "INFO")
    else:
        log_event("OpenCV not found — webcam disabled. Run: pip install opencv-python", "WARNING")


# ===============================================================================
#  ENTRY POINT
# ===============================================================================

if __name__ == "__main__":
    build_login()
    root.mainloop()
