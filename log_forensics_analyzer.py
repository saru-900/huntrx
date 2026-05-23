"""
Cross-Platform GUI Log Forensics Analyzer
==========================================
Author  : [Your Name]
Version : 1.0.0
Python  : 3.8+
Deps    : tkinter (stdlib), csv (stdlib), re (stdlib), collections (stdlib)

Description:
    Parses Windows Event Log CSV exports and Linux /var/log/auth.log files
    to detect brute-force attacks and unauthorized access attempts.

Usage:
    python log_forensics_analyzer.py
"""

import csv
import re
import tkinter as tk
from collections import defaultdict
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

APP_TITLE = "Log Forensics Analyzer v1.0"
BRUTE_FORCE_THRESHOLD = 5          # Failed attempts to flag as brute-force
BRUTE_FORCE_WINDOW_SEC = 60        # Time window in seconds
MAX_DISPLAY_LINES = 1_000          # Lazy-load limit for raw log view

# Regex patterns for log parsing
LINUX_FAILED_RE = re.compile(
    r"(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r"\s+\S+\s+\S+:\s+Failed password for (?:invalid user )?(?P<user>\S+)"
    r" from (?P<source_ip>[\d.]+)"
)

WINDOWS_CSV_FIELDS = {
    "event_id_col": 0,    # Column index for Event ID  (e.g. "4625")
    "description_col": 1, # Column index for description
    "ip_col": 2,          # Column index for source IP
    "user_col": 3,        # Column index for target username
    "timestamp_col": 4,   # Column index for timestamp
}


# ---------------------------------------------------------------------------
# Data Model
# ---------------------------------------------------------------------------

class LogEntry:
    """Normalised internal representation of a single log event."""

    __slots__ = ("timestamp", "source_ip", "username", "status", "raw_line")

    def __init__(
        self,
        timestamp: str,
        source_ip: str,
        username: str,
        status: str,
        raw_line: str = "",
    ) -> None:
        self.timestamp = timestamp
        self.source_ip = source_ip
        self.username = username
        self.status = status        # "FAILED" | "SUCCESS" | "UNKNOWN"
        self.raw_line = raw_line

    def to_tuple(self) -> tuple:
        """Return values suitable for insertion into a Treeview row."""
        return (self.timestamp, self.source_ip, self.username, self.status)


# ---------------------------------------------------------------------------
# Parser Module
# ---------------------------------------------------------------------------

def detect_log_format(file_path: str) -> str:
    """
    Peek at the first non-empty line of the file to determine its format.

    Returns:
        "linux"   — Linux auth.log style
        "windows" — Windows CSV Event Log export
        "unknown" — Cannot be determined
    """
    with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            # Windows CSV exports begin with a quoted numeric Event ID
            if stripped.startswith('"') and stripped.split(",")[0].strip('"').isdigit():
                return "windows"
            # Linux auth.log begins with an abbreviated month name
            if re.match(r"^[A-Z][a-z]{2}\s+\d", stripped):
                return "linux"
    return "unknown"


def parse_linux_line(line: str) -> LogEntry | None:
    """
    Parse a single Linux auth.log line.

    Example input:
        Oct 11 22:10:05 server sshd[1234]: Failed password for root from 192.168.1.1

    Returns a LogEntry on match, else None.
    """
    match = LINUX_FAILED_RE.search(line)
    if match:
        ts = f"{match.group('month')} {match.group('day'):>2} {match.group('time')}"
        return LogEntry(
            timestamp=ts,
            source_ip=match.group("source_ip"),
            username=match.group("user"),
            status="FAILED",
            raw_line=line.rstrip(),
        )
    return None


def parse_windows_row(row: list[str]) -> LogEntry | None:
    """
    Parse a single row from a Windows Event Log CSV export.

    Expected CSV column order (zero-indexed):
        0 – Event ID  (e.g. "4625" = failed logon)
        1 – Description / Keyword
        2 – Source IP address
        3 – Target username
        4 – Timestamp

    Returns a LogEntry on match, else None.
    """
    try:
        event_id = row[WINDOWS_CSV_FIELDS["event_id_col"]].strip().strip('"')
        # 4625 = An account failed to log on
        if event_id != "4625":
            return None
        ip = row[WINDOWS_CSV_FIELDS["ip_col"]].strip().strip('"') or "N/A"
        user = row[WINDOWS_CSV_FIELDS["user_col"]].strip().strip('"') or "N/A"
        ts = row[WINDOWS_CSV_FIELDS["timestamp_col"]].strip().strip('"') if len(row) > 4 else "N/A"
        return LogEntry(
            timestamp=ts,
            source_ip=ip,
            username=user,
            status="FAILED",
            raw_line=",".join(row),
        )
    except IndexError:
        return None


def parse_log_file(file_path: str) -> tuple[list[LogEntry], str]:
    """
    Auto-detect format and parse an entire log file.

    Args:
        file_path: Absolute path to the log file.

    Returns:
        Tuple of (list[LogEntry], format_string).

    Performance note:
        Only MAX_DISPLAY_LINES entries are stored for the Raw Log view.
        All entries are parsed for forensic analysis to ensure no events
        are missed even in large (50 MB+) files.
    """
    fmt = detect_log_format(file_path)
    entries: list[LogEntry] = []

    with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
        if fmt == "windows":
            reader = csv.reader(fh)
            next(reader, None)          # Skip header row
            for row in reader:
                entry = parse_windows_row(row)
                if entry:
                    entries.append(entry)
        else:
            # Linux or unknown — attempt line-by-line regex parsing
            for line in fh:
                entry = parse_linux_line(line)
                if entry:
                    entries.append(entry)

    return entries, fmt


# ---------------------------------------------------------------------------
# Forensics Engine
# ---------------------------------------------------------------------------

def _timestamp_to_seconds(ts: str) -> float | None:
    """
    Convert a timestamp string to total seconds since epoch (best-effort).
    Supports Linux format (e.g. 'Oct 11 22:10:05') and ISO-like Windows
    formats (e.g. '2024-10-11 22:10:05').
    Returns None if unparseable.
    """
    formats = [
        "%b %d %H:%M:%S",           # Linux auth.log (no year)
        "%Y-%m-%d %H:%M:%S",        # Windows ISO
        "%m/%d/%Y %I:%M:%S %p",     # Windows US locale
        "%d/%m/%Y %H:%M:%S",        # Windows EU locale
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(ts.strip(), fmt)
            # For formats without a year, default to current year
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now().year)
            return dt.timestamp()
        except ValueError:
            continue
    return None


def detect_brute_force(
    entries: list[LogEntry],
    threshold: int = BRUTE_FORCE_THRESHOLD,
    window_sec: int = BRUTE_FORCE_WINDOW_SEC,
) -> list[dict]:
    """
    Sliding-window brute-force detection algorithm.

    For each source IP, collect the timestamps of all FAILED attempts.
    Slide a window of `window_sec` seconds across these timestamps.
    If any window contains >= `threshold` attempts, flag the IP.

    Args:
        entries    : List of parsed LogEntry objects.
        threshold  : Minimum failed attempts to trigger an alert.
        window_sec : Duration of the detection window in seconds.

    Returns:
        List of alert dictionaries, each containing:
            source_ip  – The offending IP address
            count      – Number of failed attempts in the window
            first_seen – Timestamp of the first event in the window
            last_seen  – Timestamp of the last event in the window
            severity   – "HIGH" | "MEDIUM"
    """
    # Group FAILED entries by source IP, preserving timestamps
    ip_times: dict[str, list[tuple[float, str]]] = defaultdict(list)

    for entry in entries:
        if entry.status != "FAILED":
            continue
        epoch = _timestamp_to_seconds(entry.timestamp)
        if epoch is not None:
            ip_times[entry.source_ip].append((epoch, entry.timestamp))

    alerts = []
    for ip, time_entries in ip_times.items():
        time_entries.sort(key=lambda x: x[0])   # Sort chronologically
        epochs = [t[0] for t in time_entries]
        raw_ts = [t[1] for t in time_entries]

        # Sliding window: anchor on each event, look forward `window_sec`
        for i, start_epoch in enumerate(epochs):
            window_end = start_epoch + window_sec
            count = sum(1 for e in epochs[i:] if e <= window_end)
            if count >= threshold:
                severity = "HIGH" if count >= threshold * 2 else "MEDIUM"
                alerts.append({
                    "source_ip": ip,
                    "count": count,
                    "first_seen": raw_ts[i],
                    "last_seen": raw_ts[min(i + count - 1, len(raw_ts) - 1)],
                    "severity": severity,
                })
                break   # One alert per IP (the worst window found)

    # Sort by count descending so highest threats appear first
    alerts.sort(key=lambda a: a["count"], reverse=True)
    return alerts


# ---------------------------------------------------------------------------
# Export Module
# ---------------------------------------------------------------------------

def export_alerts_to_csv(alerts: list[dict], output_path: str) -> None:
    """
    Write the list of alert dictionaries to a CSV report file.

    Args:
        alerts      : Output from detect_brute_force().
        output_path : Destination file path for the CSV report.
    """
    fieldnames = ["source_ip", "count", "first_seen", "last_seen", "severity"]
    with open(output_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)


# ---------------------------------------------------------------------------
# GUI Application
# ---------------------------------------------------------------------------

class LogForensicsApp(tk.Tk):
    """
    Main application window.

    Layout (top → bottom):
        MenuBar
        ──────────────────────────────────
        PanedWindow (resizable, horizontal)
          Left pane  : Raw Log Text view
          Right pane : Security Alerts Treeview
        ──────────────────────────────────
        StatusBar
    """

    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1280x720")
        self.minsize(900, 500)

        # Application state
        self._entries: list[LogEntry] = []
        self._alerts: list[dict] = []
        self._log_format: str = "unknown"

        self._build_menu()
        self._build_main_layout()
        self._build_status_bar()

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------

    def _build_menu(self) -> None:
        """Construct the top-level menu bar."""
        menubar = tk.Menu(self)

        # File menu
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="Open Log File…", accelerator="Ctrl+O",
                              command=self._open_file)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.quit)
        menubar.add_cascade(label="File", menu=file_menu)

        # Analysis menu
        analysis_menu = tk.Menu(menubar, tearoff=0)
        analysis_menu.add_command(label="Run Brute-Force Detection",
                                  command=self._run_analysis)
        analysis_menu.add_command(label="Clear Results",
                                  command=self._clear_all)
        menubar.add_cascade(label="Analysis", menu=analysis_menu)

        # Export menu
        export_menu = tk.Menu(menubar, tearoff=0)
        export_menu.add_command(label="Export Alerts to CSV…",
                                command=self._export_csv)
        menubar.add_cascade(label="Export", menu=export_menu)

        # Help menu
        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="About", command=self._show_about)
        menubar.add_cascade(label="Help", menu=help_menu)

        self.config(menu=menubar)
        self.bind_all("<Control-o>", lambda _e: self._open_file())

    def _build_main_layout(self) -> None:
        """Construct the two-panel dashboard."""
        # Outer frame
        outer = ttk.Frame(self, padding=6)
        outer.pack(fill=tk.BOTH, expand=True)

        # Dashboard label
        ttk.Label(outer, text="Dashboard", font=("Arial", 11, "bold")).pack(anchor="w")
        ttk.Separator(outer, orient="horizontal").pack(fill="x", pady=(2, 6))

        # Resizable paned window
        pane = ttk.PanedWindow(outer, orient=tk.HORIZONTAL)
        pane.pack(fill=tk.BOTH, expand=True)

        # ── Left panel: Raw Log View ──────────────────────────────────
        left_frame = ttk.LabelFrame(pane, text="Raw Log  (first 1 000 lines)")
        pane.add(left_frame, weight=1)

        self._raw_text = tk.Text(
            left_frame,
            wrap=tk.NONE,
            font=("Courier New", 9),
            state=tk.DISABLED,
            background="#1e1e1e",
            foreground="#d4d4d4",
            insertbackground="white",
        )
        raw_vsb = ttk.Scrollbar(left_frame, orient="vertical",
                                command=self._raw_text.yview)
        raw_hsb = ttk.Scrollbar(left_frame, orient="horizontal",
                                command=self._raw_text.xview)
        self._raw_text.configure(yscrollcommand=raw_vsb.set,
                                 xscrollcommand=raw_hsb.set)
        raw_vsb.pack(side=tk.RIGHT, fill=tk.Y)
        raw_hsb.pack(side=tk.BOTTOM, fill=tk.X)
        self._raw_text.pack(fill=tk.BOTH, expand=True)

        # ── Right panel: Security Alerts Treeview ────────────────────
        right_frame = ttk.LabelFrame(pane, text="Security Alerts")
        pane.add(right_frame, weight=1)

        columns = ("source_ip", "count", "first_seen", "last_seen", "severity")
        self._tree = ttk.Treeview(
            right_frame,
            columns=columns,
            show="headings",
            selectmode="browse",
        )

        col_config = {
            "source_ip":  ("Source IP",      140),
            "count":      ("Attempts",        80),
            "first_seen": ("First Seen",     160),
            "last_seen":  ("Last Seen",      160),
            "severity":   ("Severity",        80),
        }
        for col, (heading, width) in col_config.items():
            self._tree.heading(col, text=heading,
                               command=lambda c=col: self._sort_tree(c, False))
            self._tree.column(col, width=width, anchor="center")

        # Colour tags for severity levels
        self._tree.tag_configure("HIGH",   background="#ffcccc", foreground="#8b0000")
        self._tree.tag_configure("MEDIUM", background="#fff0cc", foreground="#7a5000")

        tree_vsb = ttk.Scrollbar(right_frame, orient="vertical",
                                 command=self._tree.yview)
        self._tree.configure(yscrollcommand=tree_vsb.set)
        tree_vsb.pack(side=tk.RIGHT, fill=tk.Y)
        self._tree.pack(fill=tk.BOTH, expand=True)

    def _build_status_bar(self) -> None:
        """Construct the bottom status bar."""
        self._status_var = tk.StringVar(value="Ready — open a log file to begin.")
        status_bar = ttk.Label(
            self,
            textvariable=self._status_var,
            relief=tk.SUNKEN,
            anchor="w",
            padding=(6, 2),
        )
        status_bar.pack(side=tk.BOTTOM, fill=tk.X)

    # ------------------------------------------------------------------
    # Event Handlers
    # ------------------------------------------------------------------

    def _open_file(self) -> None:
        """Prompt the user for a log file and load it."""
        file_path = filedialog.askopenfilename(
            title="Open Log File",
            filetypes=[
                ("All log files", "*.log *.txt *.csv"),
                ("Linux auth.log", "*.log"),
                ("Windows CSV export", "*.csv"),
                ("Text files", "*.txt"),
                ("All files", "*.*"),
            ],
        )
        if not file_path:
            return

        self._clear_all()
        self._status_var.set(f"Loading: {file_path} …")
        self.update_idletasks()

        try:
            entries, fmt = parse_log_file(file_path)
        except OSError as exc:
            messagebox.showerror("File Error", str(exc))
            self._status_var.set("Error loading file.")
            return

        self._entries = entries
        self._log_format = fmt
        self._populate_raw_view(file_path)
        self._status_var.set(
            f"Loaded {len(entries)} FAILED events from {file_path}  "
            f"[format: {fmt.upper()}]  — run Analysis > Brute-Force Detection."
        )

    def _run_analysis(self) -> None:
        """Execute brute-force detection and populate the Treeview."""
        if not self._entries:
            messagebox.showinfo("No Data", "Load a log file first.")
            return

        self._status_var.set("Running brute-force detection …")
        self.update_idletasks()

        self._alerts = detect_brute_force(self._entries)
        self._populate_tree()

        count = len(self._alerts)
        self._status_var.set(
            f"Analysis complete — {count} suspicious IP(s) detected "
            f"(threshold: {BRUTE_FORCE_THRESHOLD} attempts / {BRUTE_FORCE_WINDOW_SEC}s)."
        )

    def _export_csv(self) -> None:
        """Export the current Treeview contents to a CSV file."""
        if not self._alerts:
            messagebox.showinfo("No Alerts", "Run analysis first to generate alerts.")
            return

        out_path = filedialog.asksaveasfilename(
            title="Save Alert Report",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            initialfile="forensics_report.csv",
        )
        if not out_path:
            return

        try:
            export_alerts_to_csv(self._alerts, out_path)
            messagebox.showinfo("Export Complete",
                                f"Report saved to:\n{out_path}")
            self._status_var.set(f"Report exported → {out_path}")
        except OSError as exc:
            messagebox.showerror("Export Error", str(exc))

    def _clear_all(self) -> None:
        """Reset UI and internal state."""
        self._entries = []
        self._alerts = []
        self._log_format = "unknown"

        self._raw_text.configure(state=tk.NORMAL)
        self._raw_text.delete("1.0", tk.END)
        self._raw_text.configure(state=tk.DISABLED)

        for row in self._tree.get_children():
            self._tree.delete(row)

        self._status_var.set("Ready — open a log file to begin.")

    def _show_about(self) -> None:
        messagebox.showinfo(
            "About",
            f"{APP_TITLE}\n\n"
            "Detects brute-force SSH/RDP attacks from:\n"
            "  • Linux /var/log/auth.log\n"
            "  • Windows Event Log CSV exports\n\n"
            "Forensics threshold: "
            f"{BRUTE_FORCE_THRESHOLD} failures / {BRUTE_FORCE_WINDOW_SEC}s",
        )

    # ------------------------------------------------------------------
    # UI Population Helpers
    # ------------------------------------------------------------------

    def _populate_raw_view(self, file_path: str) -> None:
        """
        Load the first MAX_DISPLAY_LINES lines of the file into the
        Raw Log text widget (lazy loading for performance).
        """
        self._raw_text.configure(state=tk.NORMAL)
        self._raw_text.delete("1.0", tk.END)

        with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= MAX_DISPLAY_LINES:
                    self._raw_text.insert(
                        tk.END,
                        f"\n… (display limited to {MAX_DISPLAY_LINES} lines "
                        "for performance — full file is analysed) …",
                    )
                    break
                self._raw_text.insert(tk.END, line)

        self._raw_text.configure(state=tk.DISABLED)

    def _populate_tree(self) -> None:
        """Insert alert rows into the Treeview, coloured by severity."""
        for row in self._tree.get_children():
            self._tree.delete(row)

        for alert in self._alerts:
            tag = alert.get("severity", "MEDIUM")
            self._tree.insert(
                "",
                tk.END,
                values=(
                    alert["source_ip"],
                    alert["count"],
                    alert["first_seen"],
                    alert["last_seen"],
                    alert["severity"],
                ),
                tags=(tag,),
            )

    def _sort_tree(self, col: str, reverse: bool) -> None:
        """Allow column-header click to sort the Treeview."""
        data = [
            (self._tree.set(child, col), child)
            for child in self._tree.get_children("")
        ]
        try:
            data.sort(key=lambda t: int(t[0]), reverse=reverse)
        except ValueError:
            data.sort(reverse=reverse)

        for index, (_, child) in enumerate(data):
            self._tree.move(child, "", index)

        self._tree.heading(col, command=lambda: self._sort_tree(col, not reverse))


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------

def main() -> None:
    app = LogForensicsApp()
    app.mainloop()


if __name__ == "__main__":
    main()
