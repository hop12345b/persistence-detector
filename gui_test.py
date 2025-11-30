# gui.py — Persistence Detector (Final Enhanced Edition)
import threading
import queue
import time
import json
import csv
import os
import webbrowser
import ttkbootstrap as ttk
from ttkbootstrap.constants import *
from tkinter import filedialog, messagebox
import tkinter as tk

import collector
import analyzer
import remediator
import reporter

DRY_RUN = True  # đổi sang False để thực thi thật

class PersistenceGUI(ttk.Window):
    def __init__(self):
        super().__init__(themename="cyborg")
        self.title("🧠 Persistence Detector — Final Enhanced Edition")
        self.geometry("1150x720")
        self.minsize(950, 600)

        self.q = queue.Queue()
        self.scan_thread = None
        self.stop_flag = threading.Event()
        self.results = []

        self._build_header()
        self._build_toolbar()
        self._build_filterbar()
        self._build_table()
        self._build_status()
        self._build_theme_toggle()

        self.after(100, self._drain_queue)

    # ========== HEADER ==========
    def _build_header(self):
        frame = ttk.Frame(self)
        frame.pack(fill=X, pady=(15, 5))
        ttk.Label(frame, text="💻 Persistence Detector", font=("Segoe UI Semibold", 22), bootstyle=INFO).pack(side=LEFT, padx=20)
        ttk.Label(frame, text="Rule-Based Malware Persistence Analyzer", font=("Segoe UI", 11), bootstyle=SECONDARY).pack(side=LEFT, padx=10)

    # ========== TOOLBAR ==========
    def _build_toolbar(self):
        bar = ttk.Frame(self, padding=10)
        bar.pack(fill=X, padx=15, pady=(5, 8))
        style = {"padding": 6, "width": 14}

        ttk.Button(bar, text="🔍 Start Scan", bootstyle=SUCCESS, command=self.on_scan, **style).pack(side=LEFT, padx=5)
        ttk.Button(bar, text="🛑 Stop", bootstyle=DANGER, command=self.on_stop, **style).pack(side=LEFT, padx=5)
        ttk.Button(bar, text="💾 Export CSV", bootstyle=INFO, command=self.on_export, **style).pack(side=LEFT, padx=5)
        ttk.Button(bar, text="📊 Export Report", bootstyle=PRIMARY, command=self.on_report, **style).pack(side=LEFT, padx=5)
        ttk.Button(bar, text="🧹 Clear", bootstyle=SECONDARY, command=self.on_clear, **style).pack(side=LEFT, padx=5)

    # ========== FILTER BAR ==========
    def _build_filterbar(self):
        frm = ttk.Labelframe(self, text="Filters & Options", padding=10, bootstyle=SECONDARY)
        frm.pack(fill=X, padx=15, pady=(0, 10))

        ttk.Label(frm, text="Type:", font=("Segoe UI", 10)).pack(side=LEFT, padx=(0, 5))
        self.var_filter = tk.StringVar(value="All")
        self.cbo_filter = ttk.Combobox(frm, textvariable=self.var_filter, state="readonly", values=["All"], width=20)
        self.cbo_filter.pack(side=LEFT)
        self.cbo_filter.bind("<<ComboboxSelected>>", lambda e: self._apply_filters())

        ttk.Label(frm, text="Search:", font=("Segoe UI", 10)).pack(side=LEFT, padx=(15, 5))
        self.var_search = tk.StringVar()
        entry = ttk.Entry(frm, textvariable=self.var_search, width=35, bootstyle="dark")
        entry.pack(side=LEFT)
        entry.bind("<Return>", lambda e: self._apply_filters())

        ttk.Button(frm, text="Apply", bootstyle=PRIMARY, command=self._apply_filters).pack(side=LEFT, padx=5)
        ttk.Button(frm, text="Reset", bootstyle=SECONDARY, command=self._reset_filters).pack(side=LEFT, padx=5)

        self.hide_info_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(frm, text="Hide Info", variable=self.hide_info_var, bootstyle="round-toggle", command=self._apply_filters).pack(side=LEFT, padx=(20, 0))

    # ========== TABLE ==========
    def _build_table(self):
        frame = ttk.Labelframe(self, text="Scan Results", padding=8, bootstyle=INFO)
        frame.pack(fill=BOTH, expand=True, padx=15, pady=(0, 10))

        cols = ("risk", "score", "type", "name", "value", "rules", "action")
        self.tree = ttk.Treeview(frame, columns=cols, show="headings", bootstyle=INFO)
        self.tree.pack(side=LEFT, fill=BOTH, expand=True, padx=(0, 5))

        headers = {
            "risk": "Risk",
            "score": "Score",
            "type": "Type",
            "name": "Artifact / Task",
            "value": "Path / Value",
            "rules": "Matched Rules",
            "action": "Gỡ bỏ"
        }

        for col, text in headers.items():
            if col in ("risk", "score", "action", "rules"):
                anchor = CENTER
                width = 120
            else:
                anchor = W
                width = 180 if col != "value" else 400
            self.tree.heading(col, text=text, command=lambda c=col: self._sort_column(c, False))
            self.tree.column(col, anchor=anchor, width=width, stretch=True)

        scroll = ttk.Scrollbar(frame, orient=VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side=RIGHT, fill=Y)

        self.tree.tag_configure("High", foreground="#ff5555", font=("Segoe UI Semibold", 10))
        self.tree.tag_configure("Medium", foreground="#ffaa00", font=("Segoe UI", 10))
        self.tree.tag_configure("Low", foreground="#f9e65d", font=("Segoe UI", 10))
        self.tree.tag_configure("Info", foreground="#bbbbbb", font=("Segoe UI", 10))

        self.tree.bind("<Double-1>", self.on_double_click)

    # ========== SORTING ==========
    def _sort_column(self, col, reverse=False):
        def sort_key(item_id):
            v = self.tree.set(item_id, col)
            if col == "score":
                try:
                    return int(v)
                except Exception:
                    return 0
            if col == "risk":
                order = {"High": 3, "Medium": 2, "Low": 1, "Info": 0}
                return order.get(v, -1)
            return (v or "").lower()

        items = list(self.tree.get_children(""))
        items.sort(key=sort_key, reverse=reverse)
        for idx, iid in enumerate(items):
            self.tree.move(iid, "", idx)

        self.tree.heading(col, command=lambda: self._sort_column(col, not reverse))
        self.var_status.set(f"Sorted by '{col}' ({'desc' if reverse else 'asc'})")

    # ========== STATUS ==========
    def _build_status(self):
        bar = ttk.Frame(self, bootstyle=SECONDARY)
        bar.pack(fill=X, side=BOTTOM)
        self.var_status = tk.StringVar(value="🟢 Ready to scan.")
        ttk.Label(bar, textvariable=self.var_status, font=("Segoe UI", 10)).pack(side=LEFT, padx=10, pady=4)
        self.var_counts = tk.StringVar(value="High:0  Medium:0  Low:0  Info:0")
        ttk.Label(bar, textvariable=self.var_counts, font=("Segoe UI", 10)).pack(side=RIGHT, padx=10, pady=4)

    # ========== THEME ==========
    def _build_theme_toggle(self):
        btn = ttk.Button(self, text="🌙", width=3, bootstyle=INFO, command=self.toggle_theme)
        btn.place(relx=0.975, y=12, anchor="ne")

    def toggle_theme(self):
        current = self.style.theme.name
        self.style.theme_use("cosmo" if current == "cyborg" else "cyborg")

    # ========== CORE ==========
    def on_scan(self):
        if self.scan_thread and self.scan_thread.is_alive():
            messagebox.showinfo("Scanning", "A scan is already running.")
            return
        self.on_clear()
        self.stop_flag.clear()
        self.var_status.set("🔍 Scanning system for persistence mechanisms...")
        self.scan_thread = threading.Thread(target=self._scan_worker, daemon=True)
        self.scan_thread.start()

    def on_stop(self):
        if self.scan_thread and self.scan_thread.is_alive():
            self.stop_flag.set()
            self.var_status.set("⏹ Stopping scan...")
        else:
            self.var_status.set("No active scan.")

    def _scan_worker(self):
        phases = [
            ("Registry", collector.collect_registry_run),
            ("Services", collector.collect_services),
            ("Startup", collector.collect_startup_folder),
            ("Tasks", collector.collect_schtasks),
        ]
        for name, fn in phases:
            if self.stop_flag.is_set(): break
            self.q.put(("status", f"Scanning {name}..."))
            try:
                items = fn()
            except Exception as e:
                items = [{"type": "error", "source": name, "error": str(e)}]
            for art in items:
                if self.stop_flag.is_set(): break
                analyzed = analyzer.analyze_artifact(art)
                self.q.put(("artifact", analyzed))
                time.sleep(0.02)
        self.q.put(("done", None))

    # ========== QUEUE HANDLER ==========
    def _drain_queue(self):
        try:
            while True:
                msg, payload = self.q.get_nowait()
                if msg == "artifact":
                    self.results.append(payload)
                    if self._should_show(payload): self._add_row(payload)
                elif msg == "status": self.var_status.set(payload)
                elif msg == "done":
                    self.var_status.set("✅ Scan completed successfully.")
                    self._update_counts(); self._update_type_filter()
                    try:
                        self._sort_column("score", True)
                    except Exception:
                        pass
        except queue.Empty:
            pass
        self.after(100, self._drain_queue)

    # ========== TABLE OPS ==========
    def _add_row(self, res):
        art = res.get("artifact", {})
        risk = res.get("risk", "Info")
        score = res.get("score", 0)
        typ = art.get("type", "")
        name = art.get("name") or art.get("taskname") or art.get("path") or art.get("key_path") or ""
        val = art.get("value") or art.get("image_path") or ""
        rules = ";".join(res.get("matched_rules", []))
        self.tree.insert("", "end", values=(risk, score, typ, name, val, rules, "Gỡ"), tags=(risk,))

    def on_double_click(self, event):
        item = self.tree.selection()
        if not item: return
        idx = self.tree.index(item)
        if idx >= len(self.results): return
        selected = self.results[idx]
        art = selected.get("artifact", {})
        risk = selected.get("risk", "Info")

        if DRY_RUN:
            messagebox.showinfo("Mô phỏng", f"[DRY RUN] Sẽ gỡ bỏ artifact loại {art.get('type')} ({risk})")
            return

        confirm = messagebox.askyesno("Xác nhận gỡ bỏ", f"Gỡ bỏ {art.get('type')} ({risk}) này?")
        if confirm:
            res = remediator.remediate_artifact(art)
            self.var_status.set(f"Đã xử lý: {res.get('result')}")
            messagebox.showinfo("Kết quả", json.dumps(res, indent=2, ensure_ascii=False))

    # ========== FILTER ==========
    def _should_show(self, res):
        art = res.get("artifact", {})
        risk = res.get("risk", "Info")
        typ = art.get("type", "")
        blob = json.dumps(art).lower()
        if self.hide_info_var.get() and risk == "Info": return False
        if self.var_filter.get() != "All" and typ.lower() != self.var_filter.get().lower(): return False
        if self.var_search.get().strip() and self.var_search.get().lower() not in blob: return False
        return True

    def _update_counts(self):
        c = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for r in self.results:
            c[r.get("risk", "Info")] += 1
        self.var_counts.set(f"High:{c['High']}  Medium:{c['Medium']}  Low:{c['Low']}  Info:{c['Info']}")

    def _update_type_filter(self):
        types = sorted({r.get("artifact", {}).get("type", "") for r in self.results if r.get("artifact", {}).get("type")})
        self.cbo_filter.configure(values=["All"] + types)

    def _apply_filters(self):
        for i in self.tree.get_children(): self.tree.delete(i)
        count = 0
        for r in self.results:
            if self._should_show(r): self._add_row(r); count += 1
        self.var_status.set(f"Filtered results: {count}")

    def _reset_filters(self):
        self.var_filter.set("All"); self.var_search.set(""); self.hide_info_var.set(False)
        self._apply_filters()
        self.var_status.set("Filters reset.")

    # ========== EXPORT ==========
    def on_export(self):
        if not self.results:
            messagebox.showwarning("Export", "No data to export."); return
        path = filedialog.asksaveasfilename(title="Save CSV", defaultextension=".csv", filetypes=[("CSV files", "*.csv")])
        if not path: return
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Risk", "Score", "Type", "Name", "Value", "Matched Rules"])
            for r in self.results:
                art = r.get("artifact", {})
                w.writerow([r.get("risk"), r.get("score"), art.get("type"), art.get("name") or art.get("path"),
                            art.get("value") or art.get("image_path"), ";".join(r.get("matched_rules", []))])
        messagebox.showinfo("Export", f"Exported to {path}")

    def on_report(self):
        if not self.results:
            messagebox.showwarning("Report", "Không có dữ liệu để tạo báo cáo."); return
        path = filedialog.askopenfilename(title="Chọn file phân tích", filetypes=[("JSON Files", "*.json")])
        if not path: path = "analysis_output.json"
        html_path = reporter.generate_report(path)
        webbrowser.open_new_tab(str(html_path))
        self.var_status.set("📊 Báo cáo đã được tạo và mở trong trình duyệt.")

    # ========== CLEAR ==========
    def on_clear(self):
        for i in self.tree.get_children(): self.tree.delete(i)
        self.results.clear()
        self.var_status.set("🧹 Cleared all data.")
        self.var_counts.set("High:0  Medium:0  Low:0  Info:0")
        self.cbo_filter.configure(values=["All"])
        self.var_filter.set("All")
        self.hide_info_var.set(False)


if __name__ == "__main__":
    app = PersistenceGUI()
    app.mainloop()
