"""
mArUnGuard Desktop Antivirus GUI (Tkinter).
Fulfills the Part B pedagogical host antivirus specification:
  - File and Directory Scanning
  - Threat Detection & Automated Quarantine
  - Quarantine Vault Management (Restore & Purge)
  - Remote Signature Updates & Log Viewer
"""

from __future__ import annotations

import json
import os
import sys
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from typing import Optional

current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

from scanner import FileScanner
from signature_db import SignatureDatabase
from quarantine_manager import QuarantineManager


class AntivirusApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("mArUnGuard - Host Antivirus & Quarantine Engine")
        self.root.geometry("820x540")
        self.root.minsize(750, 480)

        # Apply dark/cyber theme styling
        self.style = ttk.Style()
        self.style.theme_use("clam")

        self.sig_db = SignatureDatabase()
        self.quarantine_mgr = QuarantineManager()
        self.scanner = FileScanner(self.sig_db, self.quarantine_mgr)

        self._build_ui()
        self.refresh_quarantine_list()

    def _build_ui(self):
        # Header banner
        header_frame = tk.Frame(self.root, bg="#0f172a", height=60)
        header_frame.pack(fill="x", side="top")

        title_lbl = tk.Label(
            header_frame,
            text="🛡️ mArUnGuard Endpoint Protection",
            font=("Segoe UI", 16, "bold"),
            fg="#38bdf8",
            bg="#0f172a",
        )
        title_lbl.pack(side="left", padx=20, pady=12)

        self.status_lbl = tk.Label(
            header_frame,
            text=f"Signatures Active: {len(self.sig_db._hash_set)}",
            font=("Segoe UI", 10),
            fg="#94a3b8",
            bg="#0f172a",
        )
        self.status_lbl.pack(side="right", padx=20)

        # Tabbed notebook
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=12, pady=12)

        # TAB 1: Scan
        self.scan_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.scan_tab, text="  📁 Scanner  ")
        self._build_scan_tab()

        # TAB 2: Quarantine
        self.quar_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.quar_tab, text="  🔒 Quarantine Vault  ")
        self._build_quarantine_tab()

        # TAB 3: Logs
        self.logs_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.logs_tab, text="  📜 Activity Logs  ")
        self._build_logs_tab()

        # TAB 4: Signature Updates
        self.update_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.update_tab, text="  🔄 Signature Updates  ")
        self._build_update_tab()

    def _build_scan_tab(self):
        ctrl_frame = ttk.LabelFrame(self.scan_tab, text="Scan Controls", padding=14)
        ctrl_frame.pack(fill="x", padx=10, pady=10)

        btn_scan_file = ttk.Button(ctrl_frame, text="Scan Single File...", command=self._scan_file_action)
        btn_scan_file.pack(side="left", padx=6)

        btn_scan_dir = ttk.Button(ctrl_frame, text="Scan Directory...", command=self._scan_dir_action)
        btn_scan_dir.pack(side="left", padx=6)

        self.auto_quar_var = tk.BooleanVar(value=True)
        chk_quar = ttk.Checkbutton(ctrl_frame, text="Auto-Quarantine Threats", variable=self.auto_quar_var)
        chk_quar.pack(side="left", padx=14)

        # Scan Output Display
        results_frame = ttk.LabelFrame(self.scan_tab, text="Inspection Results", padding=10)
        results_frame.pack(fill="both", expand=True, padx=10, pady=6)

        self.scan_text = tk.Text(results_frame, wrap="word", bg="#090d16", fg="#f1f5f9", font=("Consolas", 10))
        self.scan_text.pack(fill="both", expand=True, side="left")

        scroll = ttk.Scrollbar(results_frame, command=self.scan_text.yview)
        scroll.pack(side="right", fill="y")
        self.scan_text.config(yscrollcommand=scroll.set)

    def _scan_file_action(self):
        file_path = filedialog.askopenfilename()
        if not file_path:
            return

        self.scan_text.delete("1.0", tk.END)
        self.scan_text.insert(tk.END, f"[*] Inspecting file: {file_path}\n")

        res = self.scanner.scan_file(file_path, auto_quarantine=self.auto_quar_var.get())
        if res.get("is_threat"):
            self.scan_text.insert(tk.END, f"\n[!] MALWARE DETECTED!\n", "threat")
            self.scan_text.insert(tk.END, f"Threat Name: {res['threat_info']['threat_name']}\n")
            self.scan_text.insert(tk.END, f"Severity:    {res['threat_info']['severity']}\n")
            self.scan_text.insert(tk.END, f"SHA-256:     {res['sha256']}\n")
            if res.get("quarantined"):
                self.scan_text.insert(tk.END, f"[✓] Automatically isolated to Quarantine Vault (ID: {res['quarantine_id']})\n")
                self.refresh_quarantine_list()
        else:
            self.scan_text.insert(tk.END, f"\n[✓] Clean. No malicious signatures matched.\nSHA-256: {res.get('sha256')}\n")

    def _scan_dir_action(self):
        dir_path = filedialog.askdirectory()
        if not dir_path:
            return

        self.scan_text.delete("1.0", tk.END)
        self.scan_text.insert(tk.END, f"[*] Initiating recursive directory scan on: {dir_path}\n...\n")

        def run_bg():
            summary = self.scanner.scan_directory(dir_path, auto_quarantine=self.auto_quar_var.get())
            self.root.after(0, lambda: self._display_dir_summary(summary))

        threading.Thread(target=run_bg, daemon=True).start()

    def _display_dir_summary(self, summary):
        self.scan_text.insert(tk.END, f"\n=== SCAN SUMMARY ===\n")
        self.scan_text.insert(tk.END, f"Total Files Scanned: {summary['total_files_scanned']}\n")
        self.scan_text.insert(tk.END, f"Threats Detected:    {summary['threats_count']}\n")
        self.scan_text.insert(tk.END, f"Duration:            {summary['scan_duration_seconds']}s\n\n")

        for t in summary["threats"]:
            self.scan_text.insert(tk.END, f" • {t['file_name']} -> {t['threat_info']['threat_name']} (Quarantined: {t['quarantined']})\n")

        self.refresh_quarantine_list()

    def _build_quarantine_tab(self):
        ctrls = ttk.Frame(self.quar_tab, padding=8)
        ctrls.pack(fill="x")

        ttk.Button(ctrls, text="Restore Selected File", command=self._restore_selected).pack(side="left", padx=4)
        ttk.Button(ctrls, text="Purge (Delete) Selected", command=self._delete_selected).pack(side="left", padx=4)
        ttk.Button(ctrls, text="Refresh Vault", command=self.refresh_quarantine_list).pack(side="right", padx=4)

        cols = ("qid", "filename", "threat", "severity", "sha256", "timestamp")
        self.quar_tree = ttk.Treeview(self.quar_tab, columns=cols, show="headings")
        self.quar_tree.heading("qid", text="Quarantine ID")
        self.quar_tree.heading("filename", text="Filename")
        self.quar_tree.heading("threat", text="Threat")
        self.quar_tree.heading("severity", text="Severity")
        self.quar_tree.heading("sha256", text="SHA-256")
        self.quar_tree.heading("timestamp", text="Timestamp")

        self.quar_tree.column("qid", width=120)
        self.quar_tree.column("filename", width=160)
        self.quar_tree.column("threat", width=140)
        self.quar_tree.column("severity", width=80)
        self.quar_tree.column("sha256", width=140)
        self.quar_tree.column("timestamp", width=130)

        self.quar_tree.pack(fill="both", expand=True, padx=8, pady=8)

    def refresh_quarantine_list(self):
        for item in self.quar_tree.get_children():
            self.quar_tree.delete(item)

        items = self.quarantine_mgr.list_quarantine()
        for it in items:
            self.quar_tree.insert(
                "",
                "end",
                values=(
                    it.get("quarantine_id"),
                    it.get("original_filename"),
                    it.get("threat_name"),
                    it.get("severity"),
                    it.get("sha256")[:16] + "...",
                    it.get("timestamp"),
                ),
            )

    def _restore_selected(self):
        selected = self.quar_tree.selection()
        if not selected:
            messagebox.showinfo("Select Item", "Please select a quarantined item from the list.")
            return

        qid = self.quar_tree.item(selected[0])["values"][0]
        if messagebox.askyesno("Confirm Restore", f"Restore {qid} to original location?"):
            res = self.quarantine_mgr.restore_file(qid)
            if res.get("success"):
                messagebox.showinfo("Success", f"File restored to: {res['restored_path']}")
                self.refresh_quarantine_list()
            else:
                messagebox.showerror("Error", res.get("error", "Restoration failed"))

    def _delete_selected(self):
        selected = self.quar_tree.selection()
        if not selected:
            messagebox.showinfo("Select Item", "Please select a quarantined item from the list.")
            return

        qid = self.quar_tree.item(selected[0])["values"][0]
        if messagebox.askyesno("Confirm Purge", f"Permanently destroy {qid} from quarantine vault?"):
            res = self.quarantine_mgr.delete_permanently(qid)
            if res.get("success"):
                self.refresh_quarantine_list()

    def _build_logs_tab(self):
        top = ttk.Frame(self.logs_tab, padding=8)
        top.pack(fill="x")
        ttk.Button(top, text="Reload Logs", command=self._load_logs).pack(side="left")

        self.log_text = tk.Text(self.logs_tab, wrap="none", bg="#090d16", fg="#94a3b8", font=("Consolas", 9))
        self.log_text.pack(fill="both", expand=True, padx=8, pady=8)
        self._load_logs()

    def _load_logs(self):
        self.log_text.delete("1.0", tk.END)
        base_dir = os.path.dirname(os.path.abspath(__file__))
        log_file = os.path.join(base_dir, "..", "backend", "data", "logs", "av_log.txt")
        if os.path.exists(log_file):
            with open(log_file, "r", encoding="utf-8") as f:
                self.log_text.insert(tk.END, f.read())
        else:
            self.log_text.insert(tk.END, "No scan events logged yet.")

    def _build_update_tab(self):
        frame = ttk.LabelFrame(self.update_tab, text="Signature Synchronization", padding=16)
        frame.pack(fill="both", expand=True, padx=12, pady=12)

        lbl = ttk.Label(
            frame,
            text="mArUnGuard supports remote synchronization with the centralized Flask/FastAPI signature server.\n"
                 "Click below to pull the latest SHA-256 threat definitions.",
            font=("Segoe UI", 10),
        )
        lbl.pack(pady=10)

        self.srv_url_var = tk.StringVar(value="http://127.0.0.1:8000/api/v1/signatures")
        entry_srv = ttk.Entry(frame, textvariable=self.srv_url_var, width=50)
        entry_srv.pack(pady=6)

        btn_sync = ttk.Button(frame, text="Sync Latest Signatures", command=self._sync_signatures)
        btn_sync.pack(pady=10)

        self.update_status = ttk.Label(frame, text="", font=("Segoe UI", 10, "italic"))
        self.update_status.pack(pady=10)

    def _sync_signatures(self):
        url = self.srv_url_var.get().strip()
        self.update_status.config(text="Connecting to update server...", foreground="#38bdf8")

        def run_bg():
            success = self.sig_db.sync_with_remote_server(url)
            if success:
                msg = f"Successfully updated! Total Signatures: {len(self.sig_db._hash_set)}"
                color = "#10b981"
            else:
                msg = "Update failed. Ensure backend server is running on port 8000."
                color = "#ef4444"

            self.root.after(0, lambda: self._finish_sync(msg, color))

        threading.Thread(target=run_bg, daemon=True).start()

    def _finish_sync(self, msg, color):
        self.update_status.config(text=msg, foreground=color)
        self.status_lbl.config(text=f"Signatures Active: {len(self.sig_db._hash_set)}")


def launch_gui():
    root = tk.Tk()
    app = AntivirusApp(root)
    root.mainloop()


if __name__ == "__main__":
    launch_gui()
