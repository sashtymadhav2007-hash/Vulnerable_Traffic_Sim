"""Tkinter user interface for the traffic simulator."""

import queue
import tkinter as tk
from tkinter import ttk

from config import (ACCENT, APP_TITLE, BACKGROUND, DEFAULT_EPS, DEFAULT_SERVER,
                    DEFAULT_VULNERABLE_PERCENT, DURATION_DEFAULT, EPS_RANGE,
                    LOG_PANEL_BACKGROUND, NORMAL_LOG_COLOR, PANEL_BACKGROUND,
                    SERVER_TYPES, TEXT_BACKGROUND, VULNERABLE_LOG_COLOR,
                    VULNERABLE_PERCENT_RANGE, WINDOW_SIZE)
from metrics import SimulationMetrics
from traffic import SimulationEngine


class SimulatorApp:
    """Application controller that keeps all Tkinter operations on the main thread."""

    def __init__(self, root_window):
        self.root = root_window
        self.root.title(APP_TITLE)
        self.root.geometry(WINDOW_SIZE)
        self.root.configure(bg=BACKGROUND)
        self.log_queue = queue.Queue()
        self.engine = SimulationEngine(self.log_queue)
        self.metrics = SimulationMetrics()
        self._build_ui()
        self._check_queue()

    def _build_ui(self):
        tk.Label(self.root, text="Vulnerable Traffic Simulator", bg="#2b2b2b", fg="white", font=("Segoe UI", 22, "bold"), pady=10).pack(fill="x")
        main = tk.Frame(self.root, bg=BACKGROUND)
        main.pack(fill="both", expand=True, padx=15, pady=15)
        self.left = tk.Frame(main, bg=PANEL_BACKGROUND, width=320)
        self.left.pack(side="left", fill="y", padx=(0, 10))
        self.right = tk.Frame(main, bg=LOG_PANEL_BACKGROUND)
        self.right.pack(side="right", fill="both", expand=True)
        self._build_controls()
        self._build_log_panel()
        self._build_mitre_panel()
        self.status = tk.Label(self.root, text="Status : Idle", anchor="w", bg=TEXT_BACKGROUND, fg="lime", font=("Segoe UI", 10), padx=10, pady=4)
        self.status.pack(fill="x")

    def _label(self, text, parent=None, **options):
        tk.Label(parent or self.left, text=text, bg=PANEL_BACKGROUND, fg="white", **options).pack(anchor="w", padx=20, pady=(10, 0))

    def _build_controls(self):
        tk.Label(self.left, text="Configuration", bg=PANEL_BACKGROUND, fg=ACCENT, font=("Segoe UI", 16, "bold")).pack(pady=15)
        self._label("Server Log Format")
        self.server_combo = ttk.Combobox(self.left, values=SERVER_TYPES, state="readonly")
        self.server_combo.set(DEFAULT_SERVER)
        self.server_combo.pack(fill="x", padx=20, pady=5)
        self._label("Events Per Second (EPS)")
        self.eps_scale = tk.Scale(self.left, from_=EPS_RANGE[0], to=EPS_RANGE[1], orient="horizontal", bg=PANEL_BACKGROUND, fg="white", highlightthickness=0)
        self.eps_scale.set(DEFAULT_EPS)
        self.eps_scale.pack(fill="x", padx=20)
        self._label("Duration (Seconds)")
        self.duration_entry = tk.Entry(self.left, bg=BACKGROUND, fg="white", insertbackground="white")
        self.duration_entry.insert(0, str(DURATION_DEFAULT))
        self.duration_entry.pack(fill="x", padx=20, pady=5)
        self._label("Vulnerable Traffic (%)")
        self.vuln_scale = tk.Scale(self.left, from_=VULNERABLE_PERCENT_RANGE[0], to=VULNERABLE_PERCENT_RANGE[1], resolution=0.5, orient="horizontal", bg=PANEL_BACKGROUND, fg="white", highlightthickness=0)
        self.vuln_scale.set(DEFAULT_VULNERABLE_PERCENT)
        self.vuln_scale.pack(fill="x", padx=20)
        for text, color, command in (("Start", "#2e7d32", self.start_simulation), ("Stop", "#c62828", self.stop_simulation), ("Reset", "#424242", self.reset_simulation)):
            tk.Button(self.left, text=text, bg=color, fg="white", font=("Segoe UI", 10, "bold"), command=command).pack(fill="x", padx=20, pady=5 if text != "Start" else (20, 5))

    def _build_log_panel(self):
        tk.Label(self.right, text="Live Log Stream", bg=LOG_PANEL_BACKGROUND, fg=ACCENT, font=("Segoe UI", 16, "bold")).pack(pady=10)
        self.logbox = tk.Text(self.right, bg=TEXT_BACKGROUND, fg="#00ff00", font=("Consolas", 10), wrap="none")
        self.logbox.pack(fill="both", expand=True, padx=15, pady=10)
        self.logbox.tag_config("NORMAL", foreground=NORMAL_LOG_COLOR)
        self.logbox.tag_config("VULN", foreground=VULNERABLE_LOG_COLOR)

    def _build_mitre_panel(self):
        frame = tk.Frame(self.root, bg=PANEL_BACKGROUND, height=100)
        frame.pack(fill="x", padx=15, pady=(0, 10))
        tk.Label(frame, text="MITRE ATT&CK Stages Summary", bg=PANEL_BACKGROUND, fg=ACCENT, font=("Segoe UI", 13, "bold")).pack(pady=(5, 0))
        self.stats_label = tk.Label(frame, bg=PANEL_BACKGROUND, fg="white", font=("Segoe UI", 11))
        self.stats_label.pack(pady=5)
        self._update_mitre_display()

    def start_simulation(self):
        if self.engine.running:
            return
        try:
            duration = int(self.duration_entry.get())
            if duration <= 0:
                raise ValueError
        except ValueError:
            self.status.config(text="Status : Invalid duration! Enter positive integer.", fg="orange")
            return
        server, eps, vulnerable_pct = self.server_combo.get(), int(self.eps_scale.get()), float(self.vuln_scale.get())
        self.status.config(text=f"Status : Running ({server} @ {eps} EPS)", fg="lime")
        self.engine.start(server, eps, duration, vulnerable_pct)

    def stop_simulation(self):
        if self.engine.running:
            self.engine.stop()
            self.status.config(text="Status : Stopped", fg=VULNERABLE_LOG_COLOR)

    def reset_simulation(self):
        self.stop_simulation()
        self.logbox.delete(1.0, tk.END)
        self.metrics.reset()
        self._update_mitre_display()
        self.status.config(text="Status : Idle", fg="lime")

    def _update_mitre_display(self):
        self.stats_label.config(text=self.metrics.summary())

    def _check_queue(self):
        while not self.log_queue.empty():
            item = self.log_queue.get()
            if item["type"] == "LOG":
                tag = "VULN" if item["is_vulnerable"] else "NORMAL"
                prefix = f"[{item['stage'] or 'OK'}] " if item["is_vulnerable"] else "[NORMAL] "
                self.logbox.insert(tk.END, f"{prefix}{item['log']}\n", tag)
                self.logbox.see(tk.END)
                self.metrics.record(item)
                self._update_mitre_display()
            elif item["type"] == "COMPLETED":
                self.status.config(text="Status : Simulation Completed", fg=ACCENT)
        self.root.after(100, self._check_queue)
