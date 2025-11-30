# gui_modern_opt.py — Optimized Persistence Detector GUI (with hash view)
import threading
import queue
import time
import json
import csv
import os
import sys
import tkinter as tk
from tkinter import filedialog, messagebox
import ttkbootstrap as ttk
from ttkbootstrap.constants import CENTER, W, LEFT, RIGHT, X, Y, BOTH, VERTICAL

import collector
import analyzer
import remediator

class PersistenceGUI(ttk.Window):
    def __init__(self):
        super().__init__(themename="cyborg")
        self.title("Persistence Detector — Modern Edition")
        self.geometry("1200x760")
        self.minsize(980, 620)
        self._style_obj = ttk.Style()

        self.q = queue.Queue()
        self.scan_thread = None
        self.stop_flag = threading.Event()
        self.results = []
        self.row_to_artifact = {}
        self.dry_run = tk.BooleanVar(value=True)

        self._build_title()
        self._build_toolbar()
        self._build_filterbar()
        self._build_table()
        self._build_status()
        self._build_theme_toggle()
        self._build_context_menu()

        self.after(100, self._drain_queue)

    def _build_title(self):
        frame = ttk.Frame(self)
        frame.pack(fill=X, pady=(15, 5))
        ttk.Label(frame, text="Persistence Detector",
                  font=("Segoe UI Semibold", 22), bootstyle="info").pack(side=LEFT, padx=20)
        ttk.Label(frame, text="Rule-Based Malware Persistence Analyzer",
                  font=("Segoe UI", 11), bootstyle="secondary").pack(side=LEFT, padx=10)

    def _build_toolbar(self):
        bar = ttk.Frame(self, padding=10)
        bar.pack(fill=X, padx=15, pady=(5, 8))
        def b(t, s, c): ttk.Button(bar, text=t, bootstyle=s, command=c, padding=6, width=14).pack(side=LEFT, padx=5)
        b("Start Scan", "success", self.on_scan)
        b("Stop Scan", "danger", self.on_stop)
        b("Export CSV", "info", self.on_export)
        b("Clear Data", "secondary", self.on_clear)

        ttk.Separator(bar, orient=VERTICAL).pack(side=LEFT, fill=Y, padx=10)
        b("Remove Selected", "warning", self.on_remove_selected)
        self.chk_dry = ttk.Checkbutton(bar, text="Dry-Run (no real delete)",
                                       bootstyle="round-toggle", variable=self.dry_run)
        self.chk_dry.pack(side=LEFT, padx=5)
        b("Open Log", "primary", self.on_open_log)

    def _build_filterbar(self):
        frm = ttk.Labelframe(self, text="Filters & Options", padding=10, bootstyle="secondary")
        frm.pack(fill=X, padx=15, pady=(0, 10))
        ttk.Label(frm, text="Type:", font=("Segoe UI", 10)).pack(side=LEFT, padx=(0, 5))
        self.var_filter = tk.StringVar(value="All")
        self.cbo_filter = ttk.Combobox(frm, textvariable=self.var_filter, state="readonly", width=22)
        self.cbo_filter.pack(side=LEFT)
        self.cbo_filter.bind("<<ComboboxSelected>>", lambda e: self.refresh_table())

        ttk.Label(frm, text="Search:", font=("Segoe UI", 10)).pack(side=LEFT, padx=(15, 5))
        self.var_search = tk.StringVar()
        entry = ttk.Entry(frm, textvariable=self.var_search, width=38, bootstyle="dark")
        entry.pack(side=LEFT)
        entry.bind("<Return>", lambda e: self.refresh_table())

        ttk.Button(frm, text="Apply", bootstyle="primary", command=self.refresh_table).pack(side=LEFT, padx=5)
        ttk.Button(frm, text="Reset", bootstyle="secondary", command=lambda: self.refresh_table(reset=True)).pack(side=LEFT, padx=5)

        self.hide_info_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(frm, text="Hide Info", variable=self.hide_info_var,
                        bootstyle="round-toggle", command=self.refresh_table).pack(side=LEFT, padx=(20, 0))

    def _build_table(self):
        frame = ttk.Labelframe(self, text="Scan Results", padding=8, bootstyle="info")
        frame.pack(fill=BOTH, expand=True, padx=15, pady=(0, 10))

        cols = ("risk", "score", "type", "name", "value", "rules", "action")
        self.tree = ttk.Treeview(frame, columns=cols, show="headings", bootstyle="info")
        self.tree.pack(side=LEFT, fill=BOTH, expand=True, padx=(0, 5))

        heads = {
            "risk": 120, "score": 120, "type": 120, "name": 220,
            "value": 420, "rules": 160, "action": 100
        }
        for c, w in heads.items():
            self.tree.heading(c, text=c.capitalize(), command=lambda x=c: self._sort_column(x, False))
            self.tree.column(c, anchor=CENTER if c != "value" else W, width=w, stretch=True)

        scroll = ttk.Scrollbar(frame, orient=VERTICAL, command=self.tree.yview)
        scroll.pack(side=RIGHT, fill=Y)
        self.tree.configure(yscrollcommand=scroll.set)

        try:
            self.tree.tag_configure("High", foreground="#ff5555", font=("Segoe UI", 10))
            self.tree.tag_configure("Medium", foreground="#ffaa00", font=("Segoe UI", 10))
            self.tree.tag_configure("Low", foreground="#f9e65d", font=("Segoe UI", 10))
            self.tree.tag_configure("Info", foreground="#9aa0a6", font=("Segoe UI", 10))
        except Exception:
            pass

        self.tree.bind("<Button-1>", self._on_tree_click)
        self.tree.bind("<Double-Button-1>", self._view_details)

    def _build_context_menu(self):
        self.ctx = tk.Menu(self, tearoff=0)
        self.ctx.add_command(label="View details…", command=self._ctx_view)
        self.ctx.add_command(label="Remove", command=self._ctx_remove)
        self.tree.bind("<Button-3>", self._show_ctx)

    def _build_status(self):
        bar = ttk.Frame(self, bootstyle="secondary")
        bar.pack(fill=X, side="bottom")
        self.var_status = tk.StringVar(value="Ready to scan.")
        ttk.Label(bar, textvariable=self.var_status).pack(side=LEFT, padx=10, pady=4)
        self.var_counts = tk.StringVar(value="High:0  Medium:0  Low:0  Info:0")
        ttk.Label(bar, textvariable=self.var_counts).pack(side=RIGHT, padx=10, pady=4)

    def _build_theme_toggle(self):
        ttk.Button(self, text="Theme", width=6, bootstyle="info",
                   command=self.toggle_theme).place(relx=0.975, y=12, anchor="ne")

    def toggle_theme(self):
        cur = self._style_obj.theme_use()
        self._style_obj.theme_use("cosmo" if cur == "cyborg" else "cyborg")

    def on_scan(self):
        if self.scan_thread and self.scan_thread.is_alive():
            return messagebox.showinfo("Scanning", "A scan is already running.")
        self.on_clear()
        self.stop_flag.clear()
        self.var_status.set("Scanning system for persistence mechanisms...")
        self.scan_thread = threading.Thread(target=self._scan_worker, daemon=True)
        self.scan_thread.start()

    def on_stop(self):
        if self.scan_thread and self.scan_thread.is_alive():
            self.stop_flag.set()
            self.var_status.set("Stopping scan...")
        else:
            self.var_status.set("No active scan.")

    def _scan_worker(self):
        collectors = [
            ("Registry", collector.collect_registry_run),
            ("Services", collector.collect_services),
            ("Startup", collector.collect_startup_folder),
            ("ScheduledTasks", collector.collect_schtasks),
            ("WMI", collector.collect_wmi_consumers),
            ("COM", collector.collect_com_hijack),
            ("RecentFiles", lambda: collector.collect_recent_files(12))
        ]
        for name, fn in collectors:
            if self.stop_flag.is_set():
                break
            self.q.put(("status", f"Scanning {name}..."))
            try:
                for art in fn():
                    if self.stop_flag.is_set(): break
                    try:
                        analyzed = analyzer.analyze_artifact(art)
                        if isinstance(analyzed, dict):
                            self.q.put(("artifact", analyzed))
                        else:
                            self.q.put(("artifact", {"artifact": art, "risk": "Info", "score": 0, "matched_rules": []}))
                    except Exception as e:
                        self.q.put(("artifact", {"artifact": art, "risk": "Info", "score": 0, "matched_rules": [str(e)]}))
                    time.sleep(0.005)
            except Exception as e:
                self.q.put(("artifact", {"artifact": {"type": "error", "source": name}, "risk": "Info", "score": 0, "matched_rules": [str(e)]}))
        self.q.put(("done", None))

    def _drain_queue(self):
        while not self.q.empty():
            msg, data = self.q.get()
            if msg == "artifact":
                self.results.append(data)
                if self._filter_check(data):
                    self._add_row(data)
            elif msg == "status":
                self.var_status.set(data)
            elif msg == "done":
                self.var_status.set("Scan completed.")
                self.refresh_table()
        self.after(100, self._drain_queue)

    def _filter_check(self, r):
        art, risk = r.get("artifact", {}), r.get("risk", "Info")
        q = self.var_search.get().lower().strip()
        if self.hide_info_var.get() and risk == "Info":
            return False
        if self.var_filter.get() != "All" and art.get("type", "").lower() != self.var_filter.get().lower():
            return False
        return (not q) or (q in json.dumps(art).lower())

    def refresh_table(self, reset=False):
        if reset:
            self.var_filter.set("All"); self.var_search.set(""); self.hide_info_var.set(False)
        self.tree.delete(*self.tree.get_children())
        self.row_to_artifact.clear()
        types = set()
        count = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for r in self.results:
            if self._filter_check(r):
                self._add_row(r)
            t = r.get("artifact", {}).get("type")
            if t:
                types.add(t)
            count[r.get("risk", "Info")] = count.get(r.get("risk", "Info"), 0) + 1
        try:
            self.cbo_filter.configure(values=["All"] + sorted(types))
        except Exception:
            pass
        self.var_counts.set(f"High:{count.get('High',0)}  Medium:{count.get('Medium',0)}  Low:{count.get('Low',0)}  Info:{count.get('Info',0)}")

    def _add_row(self, r):
        a = r.get("artifact", {})
        name = a.get("name") or a.get("taskname") or a.get("path") or a.get("key_path") or ""
        value = a.get("value") or a.get("image_path") or a.get("dll_path") or ""
        rules = ";".join(r.get("matched_rules", []))
        iid = self.tree.insert("", "end", values=(r.get("risk"), r.get("score"), a.get("type", ""), name, value, rules, "Remove"), tags=(r.get("risk"),))
        self.row_to_artifact[iid] = dict(a)
        # attach analyzer details for popup
        self.row_to_artifact[iid]["_analysis"] = {
            "snippets": r.get("snippets", []),
            "hash_result": r.get("hash_result", {}),
            "enrichment": r.get("enrichment", {})
        }

    def _sort_column(self, col, rev):
        children = self.tree.get_children("")
        data = []
        for k in children:
            v = self.tree.set(k, col)
            data.append((v, k))
        if col == "score":
            def keyfn(x):
                try: return float(x[0])
                except Exception: return 0.0
            data.sort(key=keyfn, reverse=rev)
        else:
            data.sort(key=lambda x: x[0].lower() if isinstance(x[0], str) else x[0], reverse=rev)
        for i, (_, k) in enumerate(data):
            self.tree.move(k, "", i)
        self.tree.heading(col, command=lambda: self._sort_column(col, not rev))

    def _confirm(self, art):
        n = art.get("name") or art.get("taskname") or art.get("path") or ""
        v = art.get("value") or art.get("image_path") or art.get("dll_path") or ""
        mode = "Dry-Run (no real delete)" if self.dry_run.get() else "LIVE (will modify system)"
        return messagebox.askyesno("Confirm removal", f"Remove the following artifact?\n\nType: {art.get('type')}\nName: {n}\nValue/Path: {v}\n\nMode: {mode}")

    def _remove(self, art):
        try:
            if self.dry_run.get():
                # simulate success by logging via remediator without destructive action
                res = remediator.remediate_artifact({"type": "noop", **art})
                return isinstance(res, dict)
            else:
                res = remediator.remediate_artifact(art)
                if isinstance(res, dict):
                    r = res.get("result")
                    return (r == "OK") or (res.get("action") and res.get("action") != "noop")
        except Exception:
            return False
        return False

    def handle_remove(self, art, iid=None):
        if not art:
            return
        if not self._confirm(art):
            return
        ok = self._remove(art)
        if ok:
            if iid and iid in self.row_to_artifact:
                try:
                    self.tree.item(iid, tags=("Info",))
                except Exception:
                    pass
            self.var_status.set("Removed (check remediation log).")
        else:
            self.var_status.set("Remove failed (check logs).")

    def on_remove_selected(self):
        sel = self.tree.selection()
        if not sel:
            return messagebox.showinfo("Remove", "Select at least one row to remove.")
        for iid in sel:
            art = self.row_to_artifact.get(iid)
            self.handle_remove(art, iid=iid)

    def _on_tree_click(self, e):
        col = self.tree.identify_column(e.x)
        if col == "#7":
            iid = self.tree.identify_row(e.y)
            art = self.row_to_artifact.get(iid)
            if art:
                self.handle_remove(art, iid=iid)

    def _view_details(self, _):
        iid = self.tree.focus()
        if not iid:
            return
        art = self.row_to_artifact.get(iid, {})
        details = {
            "artifact": art,
            "analysis": art.get("_analysis", {})
        }
        text = json.dumps(details, indent=2, ensure_ascii=False)
        self._show_dialog("Artifact details", text)

    def _show_ctx(self, e):
        iid = self.tree.identify_row(e.y)
        if iid:
            self.tree.selection_set(iid)
            self.ctx.post(e.x_root, e.y_root)

    def _ctx_view(self):
        iid = self.tree.focus()
        if iid:
            art = self.row_to_artifact.get(iid, {})
            details = {"artifact": art, "analysis": art.get("_analysis", {})}
            self._show_dialog("Artifact details", json.dumps(details, indent=2, ensure_ascii=False))

    def _ctx_remove(self):
        iid = self.tree.focus()
        if iid:
            art = self.row_to_artifact.get(iid, {})
            self.handle_remove(art, iid=iid)

    def _show_dialog(self, title, text):
        win = ttk.Toplevel(self)
        win.title(title)
        win.geometry("700x520")
        txt = tk.Text(win, wrap="word")
        txt.pack(fill=BOTH, expand=True)
        txt.insert("1.0", text)
        txt.config(state="disabled")
        ttk.Button(win, text="Close", command=win.destroy).pack(pady=6)

    def on_export(self):
        if not self.results:
            return messagebox.showwarning("Export", "No data to export.")
        p = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files", "*.csv")])
        if not p:
            return
        try:
            with open(p, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["Risk", "Score", "Type", "Name", "Value", "SHA256", "Matched Rules"])
                for r in self.results:
                    a = r.get("artifact", {})
                    w.writerow([
                        r.get("risk"), r.get("score"), a.get("type", ""),
                        a.get("name") or a.get("taskname") or a.get("path") or a.get("key_path") or "",
                        a.get("value") or a.get("image_path") or a.get("dll_path") or "",
                        a.get("sha256") or "",
                        ";".join(r.get("matched_rules", []))
                    ])
            messagebox.showinfo("Export", f"Exported to {p}")
        except Exception as e:
            messagebox.showerror("Export failed", str(e))

    def on_clear(self):
        self.tree.delete(*self.tree.get_children())
        self.results.clear()
        self.row_to_artifact.clear()
        self.var_counts.set("High:0  Medium:0  Low:0  Info:0")
        self.var_status.set("Cleared all data.")
        try:
            self.cbo_filter.configure(values=["All"])
        except Exception:
            pass
        self.var_filter.set("All")

    def on_open_log(self):
        path = getattr(remediator, "LOG_FILE", None)
        if path is None:
            for candidate in ("remediation_log.jsonl", "remediation_log.txt", "remediation_log.json"):
                if os.path.exists(candidate):
                    path = candidate
                    break
        if not path:
            return messagebox.showinfo("Log", "No remediation log found.")
        path = os.path.abspath(str(path))
        try:
            if os.name == "nt":
                os.startfile(path)
            elif sys.platform == "darwin":
                os.system(f'open "{path}"')
            else:
                os.system(f'xdg-open "{path}"')
        except Exception as e:
            messagebox.showerror("Open log failed", str(e))

if __name__ == "__main__":
    app = PersistenceGUI()
    app.mainloop()
