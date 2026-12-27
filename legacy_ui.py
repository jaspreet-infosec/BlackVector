# ui_main.py - Upgraded BLACK VECTOR UI with polished styling and UX enhancements

from PySide6.QtWidgets import (
    QWidget, QPushButton, QVBoxLayout, QLabel, QHBoxLayout, QStackedWidget, QFrame,
    QTextEdit, QLineEdit, QTableWidget, QTableWidgetItem, QFileDialog, QComboBox,
    QMessageBox, QTabWidget, QHeaderView, QInputDialog, QApplication, QGroupBox, 
    QGridLayout, QFormLayout, QCheckBox, QMenu, QDialog, QProgressBar
)
from PySide6.QtGui import QFont, QPixmap, QIcon, QPainter, QColor, QCursor
from PySide6.QtCore import Qt, QEvent, QThread, Signal, QObject, QTimer, QPropertyAnimation, QEasingCurve, QPoint
from modules import secure_vault
from modules.secure_vault import (
    encrypt_and_store, decrypt_file, delete_file, get_encrypted_files,
    get_file_details, get_vault_stats, set_file_note, get_file_note,
    search_files, password_strength, random_password, export_metadata,
    import_metadata, log_audit, VERSIONS_DIR, VAULT_DIR
)
import modules.mil_nikto as mil_nikto  # Fix import for NiktoScanner
from modules.mil_nikto import NiktoScanner
from modules.network_audit import NetworkAudit
import logging
import shutil
from pathlib import Path
import datetime
import os
import json
import psutil
from PySide6.QtGui import QTextCursor
import json


class UiMain(QWidget):
    def __init__(self):
        super().__init__()
        # Optimize for 15.6" 1920x1080 display
        screen = QApplication.primaryScreen().geometry()
        target_width = int(screen.width() * 0.85)
        target_height = int(screen.height() * 0.85)
        self.setMinimumSize(1280, 720)
        self.resize(target_width, target_height)
        
        # Enable mouse tracking and animations
        self.setMouseTracking(True)
        self._setup_animations()
        
        # Set window properties
        self.setWindowTitle("BLACK VECTOR :: Black Ops")
        self.setWindowIcon(QIcon("assets/icon.png"))
        
        # Initialize status indicators
        self._setup_status_indicators()
        
        # Apply modern theme
        self._apply_theme("Night Ops")
        
        # Build the UI
        self._build_ui()

    def _setup_animations(self):
        """Setup UI animations and effects"""
        # Fade effect for status messages
        self.fade_timer = QTimer(self)
        self.fade_timer.timeout.connect(self._update_fade_effects)
        self.fade_timer.start(50)
        
        # Pulse effect for critical elements
        self.pulse_timer = QTimer(self)
        self.pulse_timer.timeout.connect(self._update_pulse_effects)
        self.pulse_timer.start(1000)
        
        # Progress animations
        self.progress_animations = {}
        
        self._fade_opacity = 1.0
        self._pulse_size = 1.0
        self._fade_direction = -1

    def _setup_status_indicators(self):
        """Initialize status indicators and HUD elements"""
        self.status_bar = QFrame(self)
        status_layout = QHBoxLayout(self.status_bar)
        
        # CPU Usage
        self.cpu_label = QLabel("CPU: 0%")
        self.cpu_label.setStyleSheet("color: #00ff99;")
        
        # Memory Usage
        self.ram_label = QLabel("RAM: 0%")
        self.ram_label.setStyleSheet("color: #00ff99;")
        
        # Mission Timer
        self.mission_timer = QLabel("Mission Time: 00:00:00")
        self.mission_timer.setStyleSheet("color: #ff00aa;")
        
        # Status Message
        self.status_msg = QLabel("System Ready")
        self.status_msg.setStyleSheet("color: #2affc3;")
        
        status_layout.addWidget(self.cpu_label)
        status_layout.addWidget(self.ram_label)
        status_layout.addWidget(self.mission_timer)
        status_layout.addStretch()
        status_layout.addWidget(self.status_msg)
        
        # Start HUD update timer
        self.hud_timer = QTimer(self)
        self.hud_timer.timeout.connect(self._update_hud)
        self.hud_timer.start(1000)  # Update every second

    def _update_fade_effects(self):
        """Update fading animations for UI elements"""
        self._fade_opacity += 0.05 * self._fade_direction
        if self._fade_opacity <= 0.7:
            self._fade_direction = 1
        elif self._fade_opacity >= 1.0:
            self._fade_direction = -1
        
        # Update any elements that need fading
        if hasattr(self, 'mission_status_label'):
            self.mission_status_label.setStyleSheet(
                f"color: rgba(0, 255, 153, {self._fade_opacity});"
                f"font-size: 16px; font-weight: bold;"
            )

    def _update_pulse_effects(self):
        """Update pulsing animations for UI elements"""
        self._pulse_size = 1.1 if self._pulse_size == 1.0 else 1.0
        # Update any elements that need pulsing
        if hasattr(self, 'alert_banner'):
            self.alert_banner.setStyleSheet(
                f"font-size: {14 * self._pulse_size}px;"
                "color: #ff3366; font-weight: bold;"
            )

    def _get_global_stylesheet(self):
        return """
        QWidget { 
            background-color: #0a0e14; 
            color: #00ff99; 
            font-family: 'Consolas', monospace;
        }
        
        QPushButton { 
            background-color: #141a23; 
            color: #00ff88; 
            border: 2px solid #2affc3; 
            border-radius: 8px; 
            padding: 8px 16px; 
            font-weight: bold; 
            font-size: 14px;
            margin: 2px;
        }
        
        QPushButton:hover { 
            background-color: #1f2733; 
            border-color: #ff007f;
            color: #ffffff;
            padding: 7px 15px;
        }
        
        QPushButton:pressed { 
            background-color: #0d121a;
            padding: 9px 17px;
        }
        
        QLineEdit, QComboBox, QTextEdit { 
            background-color: #0f141e; 
            border: 1.5px solid #00ff99; 
            border-radius: 6px; 
            padding: 6px; 
            font-size: 13px; 
            color: #aaffbb;
            selection-background-color: #2affc3;
            selection-color: #000000;
        }
        
        QLineEdit:focus, QComboBox:focus, QTextEdit:focus { 
            border-color: #ff00aa;
            background-color: #151c28;
        }
        
        QTabWidget::pane { 
            border: 1.5px solid #2affc3; 
            border-radius: 8px; 
            margin-top: 8px; 
            background-color: #0d121a;
        }
        
        QTabBar::tab { 
            background: #141a23; 
            color: #00ff99; 
            padding: 8px 16px; 
            border-top-left-radius: 8px; 
            border-top-right-radius: 8px; 
            font-size: 13px; 
            font-weight: 600; 
            min-width: 100px; 
            margin-right: 4px;
        }
        
        QTabBar::tab:selected { 
            background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #ff00aa, stop:1 #2affc3);
            color: #111111; 
            font-weight: 700;
        }
        
        QTableWidget { 
            background-color: #0d121a; 
            border: 1.5px solid #2affc3; 
            border-radius: 8px; 
            gridline-color: #00ff99;
        }
        
        QHeaderView::section { 
            background-color: #1f2733; 
            color: #00ff88; 
            font-weight: bold; 
            font-size: 13px; 
            border: none; 
            padding: 6px;
        }
        
        QScrollBar:vertical {
            border: none;
            background: #141a23;
            width: 10px;
            border-radius: 5px;
        }
        
        QScrollBar::handle:vertical {
            background: #2affc3;
            border-radius: 5px;
        }
        
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
            height: 0px;
        }
        
        QLabel#titleLabel { 
            font-size: 22px; 
            font-weight: 800; 
            color: #ff00aa; 
            letter-spacing: 2px;
            text-transform: uppercase;
        }
        
        QLabel#subtitleLabel { 
            font-size: 14px; 
            font-weight: 600; 
            color: #00ff99; 
            letter-spacing: 1.5px;
        }
        
        QFrame#SidebarFrame { 
            border-right: 2px solid #1f2733;
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #10151c, stop:1 #0a0e14);
        }
        """

    def _get_cyber_theme(self):
        """Get enhanced cyber-military theme styles"""
        return """
        /* Global Styles */
        QWidget {
            background-color: #0a0e14;
            color: #00ff99;
            font-family: 'Consolas', monospace;
            selection-background-color: #2affc3;
            selection-color: #000000;
        }
        
        /* Buttons */
        QPushButton {
            background-color: #141a23;
            color: #00ff88;
            border: 2px solid #2affc3;
            border-radius: 8px;
            padding: 8px 16px;
            font-weight: bold;
            font-size: 14px;
            margin: 2px;
        }
        
        QPushButton:hover {
            background-color: #1f2733;
            border-color: #ff00aa;
            color: #ffffff;
        }
        
        QPushButton:pressed {
            background-color: #0d121a;
            border-width: 3px;
        }
        
        /* Text Inputs */
        QLineEdit, QTextEdit, QComboBox {
            background-color: #0f141e;
            border: 2px solid #2affc3;
            border-radius: 6px;
            padding: 8px;
            font-size: 13px;
            color: #aaffbb;
        }
        
        QLineEdit:focus, QTextEdit:focus, QComboBox:focus {
            border-color: #ff00aa;
            background-color: #151c28;
        }
        
        /* Tabs */
        QTabWidget::pane {
            border: 2px solid #2affc3;
            border-radius: 8px;
            top: -2px;
        }
        
        QTabBar::tab {
            background: #141a23;
            color: #00ff99;
            padding: 10px 20px;
            border-top-left-radius: 8px;
            border-top-right-radius: 8px;
            font-size: 13px;
            font-weight: 600;
            min-width: 140px;
        }
        
        QTabBar::tab:selected {
            background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #ff00aa, stop:1 #2affc3);
            color: #000000;
            font-weight: 700;
        }
        
        /* Tables */
        QTableWidget {
            background-color: #0d121a;
            border: 2px solid #2affc3;
            border-radius: 8px;
            gridline-color: #1f2733;
        }
        
        QTableWidget::item {
            padding: 8px;
            border: none;
        }
        
        QTableWidget::item:selected {
            background-color: #2affc3;
            color: #000000;
        }
        
        QHeaderView::section {
            background-color: #1f2733;
            color: #00ff88;
            font-weight: bold;
            padding: 8px;
            border: none;
        }
        
        /* Scrollbars */
        QScrollBar:vertical {
            background: #141a23;
            width: 12px;
            border-radius: 6px;
            margin: 0;
        }
        
        QScrollBar::handle:vertical {
            background: #2affc3;
            border-radius: 6px;
            min-height: 30px;
        }
        
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
            height: 0;
        }
        
        /* Progress Bars */
        QProgressBar {
            border: 2px solid #2affc3;
            border-radius: 6px;
            text-align: center;
            color: #000000;
            font-weight: bold;
            background-color: #0f141e;
        }
        
        QProgressBar::chunk {
            background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #2affc3, stop:1 #ff00aa);
            border-radius: 4px;
        }
        
        /* Status Bar */
        QStatusBar {
            background-color: #0d121a;
            color: #00ff99;
        }
        
        /* Group Boxes */
        QGroupBox {
            border: 2px solid #2affc3;
            border-radius: 8px;
            margin-top: 1em;
            padding-top: 1em;
            font-weight: bold;
        }
        
        QGroupBox::title {
            subcontrol-origin: margin;
            subcontrol-position: top center;
            padding: 0 10px;
            background-color: #0a0e14;
            color: #ff00aa;
        }
        
        /* Labels */
        QLabel#titleLabel {
            font-size: 22px;
            font-weight: 800;
            color: #ff00aa;
            letter-spacing: 2px;
            text-transform: uppercase;
        }
        
        QLabel#subtitleLabel {
            font-size: 14px;
            font-weight: 600;
            color: #00ff99;
            letter-spacing: 1.5px;
        }
        """

    def _build_ui(self):
        main_layout = QHBoxLayout(self)
        main_layout.setContentsMargins(0, 0, 0, 0)

        # Sidebar
        sidebar = QVBoxLayout()
        sidebar.setContentsMargins(20, 30, 20, 30)
        sidebar.setSpacing(18)
        sidebar.setAlignment(Qt.AlignmentFlag.AlignTop)

        logo = QLabel()
        logo.setPixmap(QPixmap("assets/icon.png").scaled(100, 100, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        logo.setAlignment(Qt.AlignCenter)

        title = QLabel("BLACK VECTOR")
        title.setObjectName("titleLabel")
        title.setAlignment(Qt.AlignCenter)

        subtitle = QLabel("Advanced Cyber Operations")
        subtitle.setObjectName("subtitleLabel")
        subtitle.setAlignment(Qt.AlignCenter)

        self.buttons = {}
        self.page_titles = [
            ("Operation Center", self.show_network_monitor),
            ("Secure Vault", lambda: self.content.setCurrentIndex(1)),
            ("Terminal Ops", lambda: self.content.setCurrentIndex(2)),
            ("Reports Viewer", lambda: self.content.setCurrentIndex(3)),
            ("Disconnect", self.exit_application)
        ]

        sidebar.addWidget(logo)
        sidebar.addWidget(title)
        sidebar.addWidget(subtitle)
        sidebar.addSpacing(10)

        for text, action in self.page_titles:
            btn = QPushButton(text)
            btn.setMinimumHeight(50)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(action)
            sidebar.addWidget(btn)
            self.buttons[text] = btn

        sidebar.addStretch()

        sidebar_frame = QFrame()
        sidebar_frame.setLayout(sidebar)
        sidebar_frame.setMaximumWidth(320)
        sidebar_frame.setStyleSheet("border-right: 2px solid #1f2733;")

        # Content Area (Stacked Pages)
        self.content = QStackedWidget()
        self.content.addWidget(self._build_network_monitor_page())
        self.content.addWidget(self._build_secure_vault_page())
        self.content.addWidget(self._build_terminal_ops_page())
        self.content.addWidget(self._placeholder_page("Reports Viewer Coming Soon..."))

        main_layout.addWidget(sidebar_frame)
        main_layout.addWidget(self.content)

    def _placeholder_page(self, message):
        page = QWidget()
        layout = QVBoxLayout(page)
        label = QLabel(message)
        label.setAlignment(Qt.AlignCenter)
        label.setFont(QFont("Consolas", 20, QFont.Weight.Bold))
        layout.addStretch()
        layout.addWidget(label)
        layout.addStretch()
        return page

    def _build_network_monitor_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)

        tabs = QTabWidget()
        tabs.setTabPosition(QTabWidget.North)
        tabs.setStyleSheet("QTabBar::tab { min-width: 140px; }")

        # --- Network Audit Tab (existing UI) ---
        net_tab = QWidget()
        net_layout = QVBoxLayout(net_tab)
        net_layout.setContentsMargins(0, 0, 0, 0)
        net_layout.setSpacing(10)
        label = QLabel("Operation Center: Network Audit")
        label.setAlignment(Qt.AlignCenter)
        label.setFont(QFont("Consolas", 18, QFont.Weight.Bold))
        net_layout.addWidget(label)
        # Target input
        target_row = QHBoxLayout()
        target_label = QLabel("Target IP/Host:")
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("e.g. 192.168.1.1 or example.com")
        target_row.addWidget(target_label)
        target_row.addWidget(self.target_input)
        net_layout.addLayout(target_row)
        # Scan type selection
        scan_type_row = QHBoxLayout()
        scan_type_label = QLabel("Scan Type:")
        self.scan_type_combo = QComboBox()
        self.scan_type_combo.addItems([
            "Ping Scan", "Port Scan (TCP)", "Port Scan (UDP)", "Full Connect Scan",
            "FIN Scan", "XMAS Scan", "NULL Scan", "ACK Scan", "Window Scan",
            "Maimon Scan", "Idle Scan", "Version Scan", "OS Detection", "Traceroute",
            "Vuln Scan", "Brute Scan", "Discovery Scan", "DoS Scan", "Malware Scan",
            "Exploit Scan", "Safe Scan", "Auth Scan", "Broadcast Scan", "External Scan",
            "Fuzzer Scan", "Intrusive Scan", "Malware All Scan", "Custom Scan"
        ])
        scan_type_row.addWidget(scan_type_label)
        scan_type_row.addWidget(self.scan_type_combo)
        net_layout.addLayout(scan_type_row)
        # Ports input (optional)
        ports_row = QHBoxLayout()
        ports_label = QLabel("Ports (optional):")
        self.ports_input = QLineEdit()
        self.ports_input.setPlaceholderText("e.g. 22,80,443 or 1-1024")
        ports_row.addWidget(ports_label)
        ports_row.addWidget(self.ports_input)
        net_layout.addLayout(ports_row)
        # Arguments input (for custom scan)
        args_row = QHBoxLayout()
        args_label = QLabel("Arguments (custom scan):")
        self.args_input = QLineEdit()
        self.args_input.setPlaceholderText("e.g. -sS -T4 --top-ports 1000")
        args_row.addWidget(args_label)
        args_row.addWidget(self.args_input)
        net_layout.addLayout(args_row)
        # Scan button
        scan_btn = QPushButton("Run Scan")
        scan_btn.setStyleSheet("background-color:#2affc3;color:#111;font-weight:bold;font-size:15px;")
        scan_btn.clicked.connect(self._run_network_audit)
        net_layout.addWidget(scan_btn)
        # Output area
        self.network_output = QTextEdit()
        self.network_output.setReadOnly(True)
        self.network_output.setMinimumHeight(130)
        self.network_output.setStyleSheet("background-color:#0a0e14;color:#00ff99;font-family:Consolas;font-size:14px;border:1.5px solid #2affc3;border-radius:8px;")
        net_layout.addWidget(self.network_output)
        tabs.addTab(net_tab, "Network Audit")

        # --- Web Audit Tab (Nikto) ---
        web_tab = QWidget()
        web_layout = QVBoxLayout(web_tab)
        web_layout.setContentsMargins(0, 0, 0, 0)
        web_layout.setSpacing(10)
        web_label = QLabel("Operation Center: Web Audit (Nikto)")
        web_label.setAlignment(Qt.AlignCenter)
        web_label.setFont(QFont("Consolas", 18, QFont.Weight.Bold))
        web_layout.addWidget(web_label)
        # Target input
        web_target_row = QHBoxLayout()
        web_target_label = QLabel("Target URL/IP:")
        self.web_target_input = QLineEdit()
        self.web_target_input.setPlaceholderText("e.g. http://example.com or 192.168.1.10")
        web_target_row.addWidget(web_target_label)
        web_target_row.addWidget(self.web_target_input)
        web_layout.addLayout(web_target_row)
        # Port
        web_port_row = QHBoxLayout()
        web_port_label = QLabel("Port (optional):")
        self.web_port_input = QLineEdit()
        self.web_port_input.setPlaceholderText("80, 443, etc.")
        web_port_row.addWidget(web_port_label)
        web_port_row.addWidget(self.web_port_input)
        web_layout.addLayout(web_port_row)
        # SSL checkbox
        ssl_row = QHBoxLayout()
        self.web_ssl_checkbox = QCheckBox("Use SSL (https)")
        ssl_row.addWidget(self.web_ssl_checkbox)
        web_layout.addLayout(ssl_row)
        # Options
        web_opts_row = QHBoxLayout()
        web_opts_label = QLabel("Nikto Options:")
        self.web_opts_input = QLineEdit()
        self.web_opts_input.setPlaceholderText("e.g. -Tuning 123b -Plugins apache")
        web_opts_row.addWidget(web_opts_label)
        web_opts_row.addWidget(self.web_opts_input)
        web_layout.addLayout(web_opts_row)
        # Output format
        fmt_row = QHBoxLayout()
        fmt_label = QLabel("Output Format:")
        self.web_fmt_combo = QComboBox()
        self.web_fmt_combo.addItems(["txt", "json", "html", "csv"])
        fmt_row.addWidget(fmt_label)
        fmt_row.addWidget(self.web_fmt_combo)
        web_layout.addLayout(fmt_row)
        # Scan button
        web_scan_btn = QPushButton("Run Nikto Scan")
        web_scan_btn.setStyleSheet("background-color:#2affc3;color:#111;font-weight:bold;font-size:15px;")
        web_scan_btn.clicked.connect(self._run_web_audit)
        web_layout.addWidget(web_scan_btn)
        self.web_progress = QProgressBar()
        self.web_progress.hide()
        web_layout.addWidget(self.web_progress)
        # Advanced features row
        adv_row = QHBoxLayout()
        self.web_plugins_btn = QPushButton("List Plugins")
        self.web_plugins_btn.clicked.connect(self._list_nikto_plugins)
        self.web_tests_btn = QPushButton("List Tests")
        self.web_tests_btn.clicked.connect(self._list_nikto_tests)
        self.web_reports_btn = QPushButton("Load Report")
        self.web_reports_btn.clicked.connect(self._load_nikto_report)
        adv_row.addWidget(self.web_plugins_btn)
        adv_row.addWidget(self.web_tests_btn)
        adv_row.addWidget(self.web_reports_btn)
        web_layout.addLayout(adv_row)
        # Output area
        self.web_output = QTextEdit()
        self.web_output.setReadOnly(True)
        self.web_output.setMinimumHeight(130)
        self.web_output.setStyleSheet("background-color:#0a0e14;color:#00ff99;font-family:Consolas;font-size:14px;border:1.5px solid #2affc3;border-radius:8px;")
        web_layout.addWidget(self.web_output)
        tabs.addTab(web_tab, "Web Audit")

        layout.addWidget(tabs)
        page.setWindowTitle("Cyber Operations Center")
        return page

    def browse_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select file to encrypt")
        if path:
            self.file_input.setText(path)

    def encrypt_file(self):
        """Encrypt file with password only (AES-256, no options)"""
        filepath = self.file_input.text().strip()
        password = self.password_input.text()
        if not filepath or not Path(filepath).is_file():
            self._show_warning("Please select a file to encrypt.")
            return
        if not password:
            self._show_warning("Please enter a password.")
            return
        note, ok = QInputDialog.getMultiLineText(self, "File Note (Optional)", "Enter a note for this file (optional):", "")
        if not ok:
            note = ""
        try:
            from vault_worker import run_local_task
            encrypted_name = run_local_task(self, "Encrypting file", lambda: encrypt_and_store(filepath, password))
            if note:
                # Set note for the encrypted file
                # encrypted_name is like 'filename.AES.enc' (see secure_vault.py)
                set_file_note(encrypted_name, note)
            self._show_info("File encrypted successfully!")
            self.file_input.clear()
            self.password_input.clear()
            self.pass_strength.setText("Password Strength")
            self.refresh_vault_files()
            self._update_audit_log()
        except Exception as e:
            self._show_warning(f"Encryption failed: {e}")

    def decrypt_file(self, filename):
        meta = get_file_details(filename)
        password, ok = QInputDialog.getText(self, "Vault Password", f"Enter password to decrypt '{filename}':", QLineEdit.Password)
        if not ok or not password:
            return
        save_path, _ = QFileDialog.getSaveFileName(self, "Save decrypted file as", meta["original_name"] if meta else filename)
        if not save_path:
            return
        try:
            from vault_worker import run_local_task
            run_local_task(self, "Decrypting file", lambda: decrypt_file(filename, save_path, password))
            self._show_info(f"File '{filename}' decrypted successfully!")
            self.refresh_vault_files()
        except Exception as e:
            self._show_warning(f"Decryption failed: {e}")

    def delete_file(self, filename):
        confirm = QMessageBox.question(
            self, "Confirm Delete",
            f"Are you sure you want to delete '{filename}'?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if confirm == QMessageBox.StandardButton.Yes:
            try:
                delete_file(filename)
                self._show_info(f"File '{filename}' deleted successfully!")
                self.refresh_vault_files()
            except Exception as e:
                self._show_warning(f"Delete failed: {e}")

    def refresh_vault_files(self, files=None):
        self.vault_table.setRowCount(0)
        if files is None:
            try:
                files = secure_vault.list_files()
            except (OSError, ValueError, TypeError):
                logging.exception("Vault metadata could not be loaded")
                return
        for i, filename in enumerate(files):
            try:
                details = get_file_details(filename)
            except (OSError, ValueError, TypeError):
                logging.warning("Unreadable vault entry omitted")
                continue
            i = self.vault_table.rowCount()
            self.vault_table.insertRow(i)
            
            # Filename
            name_item = QTableWidgetItem(str(details.get('original_name') or filename))
            name_item.setData(Qt.ItemDataRole.UserRole, filename)
            name_item.setFlags(Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsEnabled)
            self.vault_table.setItem(i, 0, name_item)
            
            # Size
            size_kb = details['size'] / 1024
            size_str = f"{size_kb:.1f} KB" if size_kb < 1024 else f"{size_kb/1024:.1f} MB"
            self.vault_table.setItem(i, 1, QTableWidgetItem(size_str))
            
            # Date
            date = str(details.get("date") or "Unknown").replace("T", " ")[:16]
            self.vault_table.setItem(i, 2, QTableWidgetItem(date))
            
            # Notes
            note = str(get_file_note(filename) or "")
            note_item = QTableWidgetItem(note[:50] + "..." if len(note) > 50 else note)
            self.vault_table.setItem(i, 3, note_item)
            
            # Actions
            actions = QWidget()
            actions_layout = QHBoxLayout(actions)
            actions_layout.setContentsMargins(2, 2, 2, 2)
            
            # Action buttons
            action_btn = QPushButton("≡")
            action_btn.setFixedWidth(30)
            action_btn.clicked.connect(lambda checked, f=filename: self._show_file_actions(f))
            actions_layout.addWidget(action_btn)
            self.vault_table.setCellWidget(i, 4, actions)
            
            # Versions (not used in new backend, show '-')
            version_btn = QPushButton("-")
            version_btn.setFixedWidth(30)
            version_btn.setEnabled(False)
            self.vault_table.setCellWidget(i, 5, version_btn)
            
        self._update_vault_stats()

    def _update_vault_stats(self):
        """Update vault statistics display"""
        try:
            stats = get_vault_stats()
        except Exception:
            stats_label = self.findChild(QLabel, "vault_stats_label")
            if stats_label:
                stats_label.setText("Vault metadata needs attention")
            return
        size_mb = stats['total_size'] / 1024 / 1024
        last_activity = datetime.datetime.fromisoformat(stats['last_activity']).strftime("%Y-%m-%d %H:%M") if stats['last_activity'] else "Never"
        
        stats_text = f"Files: {stats['total_files']} | Size: {size_mb:.1f} MB | Last Activity: {last_activity}"
        stats_label = self.findChild(QLabel, "vault_stats_label")
        if stats_label:
            stats_label.setText(stats_text)
            
    def _update_audit_log(self):
        """Update the audit log display"""
        try:
            with open(VAULT_DIR / "vault_audit.log", "r") as f:
                entries = [json.loads(line) for line in f.readlines()]
            
            # Show last 10 entries, newest first
            recent = sorted(entries, key=lambda x: x['timestamp'], reverse=True)[:10]
            
            log_text = ""
            for entry in recent:
                timestamp = datetime.datetime.fromisoformat(entry['timestamp']).strftime("%Y-%m-%d %H:%M:%S")
                action = entry['action'].replace('_', ' ').title()
                file = entry['file'] if entry['file'] else ''
                details = f" ({entry['details']})" if entry['details'] else ''
                
                log_text += f"{timestamp} - {action}: {file}{details}\n"
            
            self.audit_log.setPlainText(log_text)
        except Exception as e:
            self.audit_log.setPlainText("No readable audit records yet.")

    # Sidebar button actions
    def show_network_monitor(self):
        self.content.setCurrentIndex(0)

    def show_terminal_ops(self):
        # Show the Operation Center page and select the Terminal Ops tab (index 3)
        self.content.setCurrentIndex(0)
        # Find the QTabWidget and set current tab to Terminal Ops
        page = self.content.widget(0)
        tabs = page.findChild(QTabWidget)
        if tabs:
            tabs.setCurrentIndex(3)

    def exit_application(self):
        confirm = QMessageBox.question(
            self, "Confirm Exit", "Are you sure you want to disconnect and exit?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if confirm == QMessageBox.StandardButton.Yes:
            QApplication.quit()
        # Do not call self.close() directly, as it can cause a black screen in some PySide6/Windows setups.

    # Utility message boxes
    def _show_warning(self, message):
        QMessageBox.warning(self, "Warning", message)

    def _show_info(self, message):
        QMessageBox.information(self, "Info", message)

    def _build_secure_vault_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(30, 30, 30, 30)
        layout.setSpacing(18)

        # Title and stats
        title_row = QHBoxLayout()
        title = QLabel("SECURE VAULT: Encrypted File Storage")
        title.setFont(QFont("Consolas", 16, QFont.Weight.Bold))
        title.setStyleSheet("color:#2affc3;")
        title.setAlignment(Qt.AlignCenter)
        title_row.addWidget(title)
        try:
            stats = get_vault_stats()
        except Exception:
            stats = {"total_files": 0, "total_size": 0}
        stats_label = QLabel(f"Files: {stats['total_files']} | Size: {stats['total_size'] / 1024 / 1024:.1f} MB")
        stats_label.setObjectName("vault_stats_label")
        stats_label.setStyleSheet("color:#00bfff;font-size:14px;")
        title_row.addWidget(stats_label)
        layout.addLayout(title_row)

        # Search bar
        search_layout = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("🔍 Search files...")
        self.search_input.textChanged.connect(self._search_vault_files)
        search_layout.addWidget(self.search_input)
        import_btn = QPushButton("📥 Import Vault")
        import_btn.clicked.connect(self._import_vault_metadata)
        export_btn = QPushButton("📤 Export Vault")
        export_btn.clicked.connect(self._export_vault_metadata)
        search_layout.addWidget(import_btn)
        search_layout.addWidget(export_btn)
        layout.addLayout(search_layout)

        # File input and encryption options
        file_group = QGroupBox("Add File to Vault")
        file_layout = QVBoxLayout()
        input_row = QHBoxLayout()
        self.file_input = QLineEdit()
        self.file_input.setPlaceholderText("Select file to encrypt...")
        self.file_input.setMinimumHeight(35)
        input_row.addWidget(self.file_input)
        browse_btn = QPushButton("Browse")
        browse_btn.clicked.connect(self.browse_file)
        input_row.addWidget(browse_btn)
        file_layout.addLayout(input_row)
        pass_row = QHBoxLayout()
        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Enter encryption password...")
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.textChanged.connect(self._check_password_strength)
        pass_row.addWidget(self.password_input)
        gen_pass_btn = QPushButton("🎲 Generate")
        gen_pass_btn.clicked.connect(self._generate_password)
        pass_row.addWidget(gen_pass_btn)
        reveal = QCheckBox("Show")
        reveal.toggled.connect(lambda checked: self.password_input.setEchoMode(QLineEdit.Normal if checked else QLineEdit.Password))
        pass_row.addWidget(reveal)
        self.pass_strength = QLabel("Password Strength")
        self.pass_strength.setStyleSheet("")
        pass_row.addWidget(self.pass_strength)
        file_layout.addLayout(pass_row)
        encrypt_btn = QPushButton("🔒 Encrypt & Store in Vault")
        encrypt_btn.setMinimumHeight(40)
        encrypt_btn.setStyleSheet("background-color:#2affc3;color:#111;font-weight:bold;font-size:15px;")
        encrypt_btn.clicked.connect(self.encrypt_file)
        file_layout.addWidget(encrypt_btn)
        file_group.setLayout(file_layout)
        layout.addWidget(file_group)

        # Enhanced vault table
        table_layout = QVBoxLayout()
        table_label = QLabel("🔐 Encrypted Files in Vault:")
        table_label.setStyleSheet("font-weight: bold; font-size: 14px;")
        table_layout.addWidget(table_label)
        self.vault_table = QTableWidget(0, 6)
        self.vault_table.setHorizontalHeaderLabels([
            "Filename", "Size", "Date Added", "Notes", "Actions", "Versions"
        ])
        self.vault_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.vault_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.vault_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.vault_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.vault_table.setMinimumHeight(160)
        self.vault_table.itemClicked.connect(self._handle_table_click)
        table_layout.addWidget(self.vault_table)
        audit_label = QLabel("📋 Vault Activity Log:")
        audit_label.setStyleSheet("font-weight: bold; font-size: 14px;")
        table_layout.addWidget(audit_label)
        self.audit_log = QTextEdit()
        self.audit_log.setReadOnly(True)
        self.audit_log.setMaximumHeight(150)
        self.audit_log.setStyleSheet("""
            QTextEdit {
                background-color: #0a0e14;
                color: #00ff99;
                border: 1px solid #2affc3;
                font-family: 'Consolas', monospace;
                font-size: 12px;
            }
        """)
        table_layout.addWidget(self.audit_log)
        layout.addLayout(table_layout)
        self.refresh_vault_files()
        self._update_audit_log()
        return page

    def launch_real_terminal(self):
        import os
        import os
        shell = self.terminal_shell_combo.currentText()
        try:
            if shell.startswith("PowerShell"):
                os.system("start powershell.exe")
                self.status_console.append("[OK] PowerShell terminal launched.")
            elif shell.startswith("CMD"):
                os.system("start cmd.exe")
                self.status_console.append("[OK] CMD terminal launched.")
            elif shell.startswith("Bash"):
                os.system("start bash")
                self.status_console.append("[OK] Bash terminal launched.")
        except Exception as e:
            self.status_console.append(f"[ERROR] Failed to launch terminal: {e}")

    def secure_wipe_file(self):
        from modules import utils
        path = self.wipe_file_input.text().strip()
        result = utils.secure_wipe(path)
        self.wipe_output.append(str(result))
        self.status_console.append(f"[WIPE] {result}")

    def run_utils_function(self):
        from modules import utils
        func_name = self.utils_combo.currentText()
        args = self.utils_args_input.text().strip()
        arg_list = [a.strip() for a in args.split(',')] if args else []
        try:
            func = getattr(utils, func_name)
            result = func(*arg_list)
            self.utils_output.append(f"Result: {result}")
            self.status_console.append(f"[UTIL] Ran {func_name} with args {arg_list}")
        except Exception as e:
            self.utils_output.append(f"[ERROR] {e}")
            self.status_console.append(f"[ERROR] {e}")

    def set_terminal_font_size(self, size):
        font = QFont("Consolas", int(size))
        self.launcher_output.setFont(font)
        self.audit_output.setFont(font)
        self.nikto_output.setFont(font)
        self.shell_output.setFont(font)
        self.utils_output.setFont(font)
        self.wipe_output.setFont(font)
        self.status_console.setFont(font)

    def _build_terminal_ops_page(self):
        """Build an enhanced terminal operations page with better scaling and interactivity."""
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)

        # Top status bar with interactive elements
        status_row = QHBoxLayout()
        self.operator_rank = QLabel("Local terminal")
        self.operator_rank.setStyleSheet("""
            color: #ffd700;
            font-weight: bold;
            font-size: 14px;
            padding: 5px 10px;
            border: 1px solid #ffd700;
            border-radius: 4px;
        """)
        
        self.operator_name = QLabel("User: " + __import__("getpass").getuser())
        self.operator_name.setStyleSheet("""
            color: #00ff99;
            font-weight: bold;
            font-size: 14px;
            padding: 5px 10px;
            border: 1px solid #00ff99;
            border-radius: 4px;
        """)
        
        self.mission_timer = QLabel("Mission Time: 00:00:00")
        self.mission_timer.setStyleSheet("""
            color: #00bfff;
            font-weight: bold;
            font-size: 14px;
            padding: 5px 10px;
            border: 1px solid #00bfff;
            border-radius: 4px;
        """)
        
        status_row.addWidget(self.operator_rank)
        status_row.addSpacing(15)
        status_row.addWidget(self.operator_name)
        status_row.addSpacing(15)
        status_row.addWidget(self.mission_timer)
        status_row.addStretch()
        layout.addLayout(status_row)

        # Theme switcher with interactive preview
        theme_row = QHBoxLayout()
        theme_label = QLabel("Theme:")
        theme_label.setStyleSheet("font-size: 14px; font-weight: bold;")
        self.theme_combo = QComboBox()
        self.theme_combo.addItems(list(self.themes))
        self.theme_combo.setMaximumWidth(160)
        self.theme_combo.setStyleSheet("""
            QComboBox {
                font-weight: bold;
                padding: 5px 10px;
                border: 1.5px solid #2affc3;
            }
            QComboBox::drop-down {
                border: none;
                width: 24px;
            }
            QComboBox::down-arrow {
                image: url(assets/down-arrow.png);
                width: 12px;
                height: 12px;
            }
        """)
        self.theme_combo.currentTextChanged.connect(self._switch_terminal_theme)
        theme_row.addWidget(theme_label)
        theme_row.addWidget(self.theme_combo)
        
        # Add macro selector
        macro_label = QLabel("Macro:")
        macro_label.setStyleSheet("font-size: 14px; font-weight: bold;")
        self.macro_combo = QComboBox()
        self.macro_combo.addItem("-- Quick Macro --")
        self.macro_combo.addItem("⚡ Recon Sweep", "ipconfig && netstat -ano && whoami /all")
        self.macro_combo.addItem("🔍 System Info", "systeminfo && wmic cpu get name && wmic memorychip get capacity")
        self.macro_combo.addItem("👥 List Users", "net user")
        self.macro_combo.addItem("⚙️ List Services", "net start")
        self.macro_combo.addItem("🌐 Network Status", "ping 8.8.8.8 -n 4 && tracert 8.8.8.8")
        self.macro_combo.addItem("💻 System Resources", "tasklist /v && wmic cpu get loadpercentage")
        self.macro_combo.addItem("🛡️ Admin Accounts", "net localgroup administrators")
        self.macro_combo.addItem("🧠 Auto Start Apps", "wmic startup get caption,command")
        self.macro_combo.addItem("📦 Installed Software", "wmic product get name,version")
        self.macro_combo.addItem("🧰 Driver Status", "driverquery /v /fo list")
        self.macro_combo.addItem("📁 Shared Folders", "net share")
        self.macro_combo.addItem("📶 Wireless Profiles", "netsh wlan show profiles")
        self.macro_combo.addItem("🧬 DNS Cache", "ipconfig /displaydns")
        self.macro_combo.addItem("🧨 Open Ports", "netstat -an | find \":80\"")
        self.macro_combo.addItem("🕵️ ARP Table", "arp -a")
        self.macro_combo.addItem("📌 Group Policy Export", "secedit /export /cfg %TEMP%\\pol.cfg && type %TEMP%\\pol.cfg")
        self.macro_combo.addItem("🗂️ Running Services", "sc queryex type= service state= all")
        self.macro_combo.addItem("🧿 USB Devices", "wmic path CIM_LogicalDevice where \"Description like '%USB%'\" get /value")
        self.macro_combo.addItem("📑 Task Scheduler", "schtasks /query /fo LIST /v")
        self.macro_combo.setMaximumWidth(200)
        self.macro_combo.setStyleSheet("""
            QComboBox {
                font-weight: bold;
                padding: 5px 10px;
                border: 1.5px solid #2affc3;
            }
            QComboBox::drop-down {
                border: none;
                width: 24px;
            }
            QComboBox::down-arrow {
                image: url(assets/down-arrow.png);
                width: 12px;
                height: 12px;
            }
        """)
        
        edit_macro_btn = QPushButton("✏️ Edit")
        edit_macro_btn.setMaximumWidth(80)
        edit_macro_btn.clicked.connect(self._edit_macros)
        
        run_macro_btn = QPushButton("▶️ Run")
        run_macro_btn.setMaximumWidth(80)
        run_macro_btn.clicked.connect(self._run_terminal_macro)
        
        theme_row.addSpacing(20)
        theme_row.addWidget(macro_label)
        theme_row.addWidget(self.macro_combo)
        theme_row.addWidget(edit_macro_btn)
        theme_row.addWidget(run_macro_btn)
        theme_row.addStretch()
        layout.addLayout(theme_row)

        # Terminal tabs with improved styling
        self.terminal_tabs = QTabWidget()
        self.terminal_tabs.setTabPosition(QTabWidget.North)
        self.terminal_tabs.setMovable(False)
        self.terminal_tabs.setTabsClosable(True)
        self.terminal_tabs.tabCloseRequested.connect(self._close_terminal_tab)
        self.terminal_tabs.setStyleSheet("""
            QTabBar::tab {
                height: 28px;
                font: 13pt 'Consolas';
                background: #181c22;
                color: #00ff33;
                border-radius: 6px;
                padding: 6px 16px;
                margin: 2px;
            }
            QTabBar::tab:selected {
                background: #00ff33;
                color: #111;
                font-weight: 700;
                border: none;
            }
            QTabBar::tab:hover {
                background: #1f2733;
                border: 1px solid #00ff99;
            }
        """)
        layout.addWidget(self.terminal_tabs, stretch=1)  # Give terminal area more vertical space

        # Add terminal tab and controls
        self._terminal_sessions = []
        self._terminal_histories = []
        self._terminal_history_idxs = []
        self._terminal_timers = []
        self._add_terminal_tab()

        # Quick access buttons with hover effects
        quick_access = QHBoxLayout()
        add_tab_btn = QPushButton("+ NEW TERMINAL")
        add_tab_btn.setStyleSheet("""
            QPushButton {
                background-color: #00ff33;
                color: #111;
                font-weight: bold;
                border: 2px solid #00ff33;
                padding: 8px 16px;
                border-radius: 6px;
            }
            QPushButton:hover {
                background-color: #00cc29;
                border-color: #00cc29;
            }
        """)
        add_tab_btn.setMaximumWidth(160)
        add_tab_btn.setCursor(Qt.PointingHandCursor)
        add_tab_btn.clicked.connect(self._add_terminal_tab)
        quick_access.addWidget(add_tab_btn)
        quick_access.addStretch()
        layout.addLayout(quick_access)

        # System metrics with live updates
        metrics_row = QHBoxLayout()
        self.cpu_label = QLabel("CPU: 0%")
        self.ram_label = QLabel("RAM: 0%")
        self.net_label = QLabel("NET: 0 KB/s")
        
        for label in [self.cpu_label, self.ram_label, self.net_label]:
            label.setStyleSheet("""
                color: #00bfff;
                font-weight: bold;
                font-size: 13px;
                padding: 4px 12px;
                border: 1px solid #00bfff;
                border-radius: 4px;
                min-width: 100px;
            """)
            metrics_row.addWidget(label)
        
        metrics_row.addStretch()
        layout.addLayout(metrics_row)

        # Start the HUD update timer
        self._hud_timer = QTimer(self)
        self._hud_timer.setInterval(1000)
        self._hud_timer.timeout.connect(self._update_hud)
        self._hud_timer.start()
        self._last_net = psutil.net_io_counters()

        return page

    def _add_terminal_tab(self):
        from PySide6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QComboBox, QPushButton, QTextEdit, QLineEdit, QFileDialog, QLabel
        from PySide6.QtCore import QTimer
        from modules.utils import RealTerminalSession
        tab = QWidget()
        vbox = QVBoxLayout(tab)
        # Shell selector and connect/disconnect
        shell_row = QHBoxLayout()
        shell_select = QComboBox()
        shell_select.addItems(["PowerShell", "CMD"] if os.name == "nt" else ["Bash (if available)"])
        shell_select.setMaximumWidth(220)
        shell_select.setStyleSheet("background:#181c22;color:#00ff33;font-weight:bold;")
        connect_btn = QPushButton("CONNECT")
        connect_btn.setStyleSheet("background-color:#00ff33;color:#111;font-weight:bold;border:2px solid #00ff33;")
        connect_btn.setMaximumWidth(120)
        disconnect_btn = QPushButton("DISCONNECT")
        disconnect_btn.setStyleSheet("background-color:#ff2222;color:#fff;font-weight:bold;border:2px solid #ff2222;")
        disconnect_btn.setMaximumWidth(120)
        disconnect_btn.setEnabled(False)
        shell_row.addWidget(QLabel("Shell:"))
        shell_row.addWidget(shell_select)
        shell_row.addWidget(connect_btn)
        shell_row.addWidget(disconnect_btn)
        shell_row.addStretch()
        vbox.addLayout(shell_row)
        # Terminal output
        terminal_output = QTextEdit()
        terminal_output.setReadOnly(True)
        terminal_output.setStyleSheet("background-color:#000; color:#00ff33; font-family:Consolas,monospace; font-size:16px; border:2px solid #00ff33; border-radius:8px;")
        terminal_output.setMinimumHeight(130)
        vbox.addWidget(terminal_output)
        # Terminal input row
        input_row = QHBoxLayout()
        terminal_input = QLineEdit()
        terminal_input.setObjectName("terminal_input")
        terminal_input.setPlaceholderText("Type command and press SEND or Enter...")
        terminal_input.setStyleSheet("background:#181c22;color:#00ff33;font-family:Consolas;font-size:15px;border:2px solid #00ff33;border-radius:8px;")
        terminal_input.setEnabled(False)
        send_btn = QPushButton("SEND")
        send_btn.setStyleSheet("background-color:#007fff;color:#fff;font-weight:bold;border:2px solid #007fff;")
        send_btn.setMaximumWidth(100)
        send_btn.setEnabled(False)
        clear_btn = QPushButton("CLEAR TERMINAL")
        clear_btn.setStyleSheet("background-color:#222;color:#ffd700;font-weight:bold;border:2px solid #ffd700;")
        clear_btn.setMaximumWidth(160)
        copy_btn = QPushButton("COPY OUTPUT")
        copy_btn.setStyleSheet("background-color:#222;color:#00ff99;font-weight:bold;border:2px solid #00ff99;")
        copy_btn.setMaximumWidth(140)
        paste_btn = QPushButton("PASTE")
        paste_btn.setStyleSheet("background-color:#222;color:#00ff99;font-weight:bold;border:2px solid #00ff99;")
        paste_btn.setMaximumWidth(100)
        log_btn = QPushButton("SAVE LOG")
        log_btn.setStyleSheet("background-color:#222;color:#ffd700;font-weight:bold;border:2px solid #ffd700;")
        log_btn.setMaximumWidth(120)
        upload_btn = QPushButton("UPLOAD FILE")
        upload_btn.setStyleSheet("background-color:#222;color:#00bfff;font-weight:bold;border:2px solid #00bfff;")
        upload_btn.setMaximumWidth(120)
        download_btn = QPushButton("DOWNLOAD FILE")
        download_btn.setStyleSheet("background-color:#222;color:#00bfff;font-weight:bold;border:2px solid #00bfff;")
        download_btn.setMaximumWidth(140)
        input_row.addWidget(terminal_input)
        input_row.addWidget(send_btn)
        controls_row = QHBoxLayout()
        controls_row.addWidget(clear_btn)
        controls_row.addWidget(copy_btn)
        controls_row.addWidget(paste_btn)
        controls_row.addWidget(log_btn)
        controls_row.addWidget(upload_btn)
        controls_row.addWidget(download_btn)
        vbox.addLayout(input_row)
        vbox.addLayout(controls_row)
        # Status bar
        terminal_status = QLabel("Status: DISCONNECTED")
        terminal_status.setStyleSheet("color:#ffd700;font-weight:bold;background:#181c22;padding:4px 12px;border-radius:6px;")
        vbox.addWidget(terminal_status)
        # Logic for this tab
        session = None
        timer = QTimer(tab)
        timer.setInterval(350)
        def connect():
            nonlocal session
            shell_map = {"PowerShell": "powershell.exe", "CMD": "cmd.exe", "Bash (if available)": "bash"}
            shell = shell_map.get(shell_select.currentText(), "powershell.exe")
            if session and session.is_alive():
                disconnect()
            try:
                session = RealTerminalSession(shell)
            except Exception as exc:
                terminal_output.append(f"Unable to start shell: {exc}")
                return
            terminal_status.setText(f"Status: {session.connect_status}")
            connect_btn.setEnabled(False)
            disconnect_btn.setEnabled(True)
            terminal_input.setEnabled(True)
            send_btn.setEnabled(True)
            timer.start()
            terminal_output.append(f"[CONNECTED] {shell} session started.")
        def disconnect():
            nonlocal session
            if session:
                session.close()
                session = None
            terminal_status.setText("Status: DISCONNECTED")
            connect_btn.setEnabled(True)
            disconnect_btn.setEnabled(False)
            terminal_input.setEnabled(False)
            send_btn.setEnabled(False)
            timer.stop()
            terminal_output.append("[DISCONNECTED] Terminal session closed.")
        def send():
            cmd = terminal_input.text().strip()
            if not cmd or not session or not session.is_alive():
                return
            session.send_command(cmd)
            terminal_input.clear()
            terminal_output.append(f"$ {cmd}")
            # Command history
            idx = self.terminal_tabs.indexOf(tab)
            if not self._terminal_histories[idx] or (self._terminal_histories[idx] and self._terminal_histories[idx][-1] != cmd):
                self._terminal_histories[idx].append(cmd)
            self._terminal_history_idxs[idx] = len(self._terminal_histories[idx])
        def poll():
            if session and session.is_alive():
                out = session.get_output()
                if out:
                    terminal_output.moveCursor(QTextCursor.End)
                    terminal_output.insertPlainText(out)
                    terminal_output.moveCursor(QTextCursor.End)
                terminal_status.setText(f"Status: {session.connect_status}")
            else:
                disconnect()
        def clear():
            terminal_output.clear()
        def copy():
            clipboard = QApplication.clipboard()
            clipboard.setText(terminal_output.toPlainText())
        def paste():
            clipboard = QApplication.clipboard()
            terminal_input.insert(clipboard.text())
        def log():
            now = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            default_name = f"terminal_log_{now}.txt"
            path, _ = QFileDialog.getSaveFileName(self, "Save Terminal Log", default_name, "Text Files (*.txt)")
            if path:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(terminal_output.toPlainText())
        def upload():
            path, _ = QFileDialog.getOpenFileName(self, "Select file to upload")
            if path and session and session.is_alive():
                filename = os.path.basename(path)
                with open(path, "rb") as f:
                    data = f.read()
                # Use base64 for safe transfer
                import base64
                b64 = base64.b64encode(data).decode()
                session.send_command(f"echo {b64} > {filename}.b64")
                terminal_output.append(f"[UPLOAD] Sent {filename} as base64. Manual decode required on target.")
        def download():
            # Download a file from the target by reading and saving its base64 content
            if session and session.is_alive():
                filename, ok = QInputDialog.getText(self, "Download File", "Enter filename to download from target:")
                if ok and filename:
                    session.send_command(f"certutil -encode {filename} {filename}.b64")
                    import time
                    time.sleep(1)
                    session.send_command(f"type {filename}.b64")
                    import time
                    time.sleep(1)
                    b64 = session.get_output()
                    save_path, _ = QFileDialog.getSaveFileName(self, "Save Downloaded File", filename, "All Files (*)")
                    if save_path:
                        import base64
                        try:
                            # Extract only base64 content
                            b64_content = ''.join([line for line in b64.splitlines() if line and not line.startswith('=') and not line.startswith('-----')])
                            data = base64.b64decode(b64_content)
                            with open(save_path, "wb") as f:
                                f.write(data)
                            terminal_output.append(f"[DOWNLOAD] Saved {save_path}")
                        except Exception as e:
                            terminal_output.append(f"[ERROR] Download failed: {e}")
        connect_btn.clicked.connect(connect)
        disconnect_btn.clicked.connect(disconnect)
        send_btn.clicked.connect(send)
        clear_btn.clicked.connect(clear)
        copy_btn.clicked.connect(copy)
        paste_btn.clicked.connect(paste)
        log_btn.clicked.connect(log)
        upload_btn.clicked.connect(upload)
        download_btn.clicked.connect(download)
        terminal_input.returnPressed.connect(send)
        timer.timeout.connect(poll)
        # Command history for this tab
        self._terminal_histories.append([])
        self._terminal_history_idxs.append(-1)
        def eventFilter(obj, event):
            idx = self.terminal_tabs.indexOf(tab)
            if obj == terminal_input and event.type() == QEvent.Type.KeyPress:
                if event.key() == 16777235:  # Up arrow
                    if self._terminal_histories[idx] and self._terminal_history_idxs[idx] > 0:
                        self._terminal_history_idxs[idx] -= 1
                        terminal_input.setText(self._terminal_histories[idx][self._terminal_history_idxs[idx]])
                        return True
                elif event.key() == 16777237:  # Down arrow
                    if self._terminal_histories[idx] and self._terminal_history_idxs[idx] < len(self._terminal_histories[idx]) - 1:
                        self._terminal_history_idxs[idx] += 1
                        terminal_input.setText(self._terminal_histories[idx][self._terminal_history_idxs[idx]])
                        return True
                    elif self._terminal_history_idxs[idx] == len(self._terminal_histories[idx]) - 1:
                        self._terminal_history_idxs[idx] += 1
                        terminal_input.clear()
                        return True
            return False
        class HistoryFilter(QObject):
            def eventFilter(self, obj, event):
                return eventFilter(obj, event)
        terminal_input._history_filter = HistoryFilter(terminal_input)
        terminal_input.installEventFilter(terminal_input._history_filter)
        tab.disconnect_session = disconnect
        self.terminal_tabs.addTab(tab, f"Terminal {self.terminal_tabs.count() + 1}")
        self._terminal_sessions.append(session)
        self._terminal_timers.append(timer)

    def _close_terminal_tab(self, idx):
        if not 0 <= idx < self.terminal_tabs.count():
            return
        tab = self.terminal_tabs.widget(idx)
        tab.disconnect_session()
        self.terminal_tabs.removeTab(idx)
        tab.deleteLater()
        del self._terminal_sessions[idx]
        del self._terminal_histories[idx]
        del self._terminal_history_idxs[idx]
        del self._terminal_timers[idx]

    def _get_theme_styles(self, theme_name="Night Ops"):
        themes = {
            "Night Ops": {
                "bg": "#0a0e14",
                "text": "#00ff99",
                "accent": "#2affc3",
                "secondary": "#ff00aa",
                "terminal_bg": "#000000",
                "terminal_text": "#00ff33",
                "button_bg": "#141a23",
                "button_text": "#00ff88",
                "button_border": "#2affc3",
                "input_bg": "#0f141e",
                "input_text": "#aaffbb",
                "header_bg": "#1f2733",
                "gradient": "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #ff00aa, stop:1 #2affc3)"
            },
            "Desert": {
                "bg": "#2c2620",
                "text": "#ffd700",
                "accent": "#d4af37",
                "secondary": "#8b4513",
                "terminal_bg": "#382d23",
                "terminal_text": "#d4af37",
                "button_bg": "#3c2f1e",
                "button_text": "#ffd700",
                "button_border": "#d4af37",
                "input_bg": "#463524",
                "input_text": "#ffeeb3",
                "header_bg": "#574429",
                "gradient": "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #8b4513, stop:1 #d4af37)"
            },
            "Classic Green": {
                "bg": "#001100",
                "text": "#00ff00",
                "accent": "#33ff33",
                "secondary": "#00cc00",
                "terminal_bg": "#001900",
                "terminal_text": "#00ff00",
                "button_bg": "#002200",
                "button_text": "#00ff00",
                "button_border": "#00ff00",
                "input_bg": "#002900",
                "input_text": "#33ff33",
                "header_bg": "#003300",
                "gradient": "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #006600, stop:1 #00ff00)"
            },
            "Black Ops": {
                "bg": "#0a0a0a",
                "text": "#ff3333",
                "accent": "#ff0000",
                "secondary": "#990000",
                "terminal_bg": "#000000",
                "terminal_text": "#ff3333",
                "button_bg": "#1a1a1a",
                "button_text": "#ff3333",
                "button_border": "#ff0000",
                "input_bg": "#1f1f1f",
                "input_text": "#ff6666",
                "header_bg": "#2a2a2a",
                "gradient": "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #990000, stop:1 #ff0000)"
            },
            "Marcos": {
                "bg": "#1a2634",
                "text": "#f7c873",
                "accent": "#c17d11",
                "secondary": "#3c5a78",
                "terminal_bg": "#0f1721",
                "terminal_text": "#f7c873",
                "button_bg": "#2e3b4e",
                "button_text": "#f7c873",
                "button_border": "#c17d11",
                "input_bg": "#233040",
                "input_text": "#f7c873",
                "header_bg": "#2e3b4e",
                "gradient": "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #3c5a78, stop:1 #c17d11)"
            }
        }
        return themes.get(theme_name, themes["Night Ops"])

    def _apply_theme(self, theme_name):
        theme = self._get_theme_styles(theme_name)
        self.setStyleSheet(f"""        QWidget {{ 
            background-color: {theme['bg']}; 
            color: {theme['text']}; 
            font-family: 'Consolas', monospace;
        }}
            
            QPushButton {{ 
                background-color: {theme['button_bg']}; 
                color: {theme['button_text']}; 
                border: 2px solid {theme['button_border']}; 
                border-radius: 8px; 
                padding: 8px 16px; 
                font-weight: bold; 
                font-size: 14px;
                margin: 2px;
            }}
            
            QPushButton:hover {{ 
                background-color: {theme['button_border']}; 
                color: {theme['bg']};
                padding: 7px 15px;
            }}
            
            QPushButton:pressed {{ 
                background-color: {theme['bg']};
                color: {theme['button_border']};
                padding: 9px 17px;
            }}
            
            QLineEdit, QComboBox, QTextEdit {{ 
                background-color: {theme['input_bg']}; 
                border: 1.5px solid {theme['accent']}; 
                border-radius: 6px; 
                padding: 6px; 
                font-size: 13px; 
                color: {theme['input_text']};
                selection-background-color: {theme['accent']};
                selection-color: {theme['bg']};
            }}
            
            QLineEdit:focus, QComboBox:focus, QTextEdit:focus {{ 
                border-color: {theme['secondary']};
                background-color: {theme['bg']};
            }}
            
            QTabWidget::pane {{ 
                border: 1.5px solid {theme['accent']}; 
                border-radius: 8px; 
                margin-top: 8px; 
                background-color: {theme['bg']};
            }}
            
            QTabBar::tab {{ 
                background: {theme['header_bg']}; 
                color: {theme['text']}; 
                padding: 8px 16px; 
                border-top-left-radius: 8px; 
                border-top-right-radius: 8px; 
                font-size: 13px; 
                font-weight: 600; 
                min-width: 100px; 
                margin-right: 4px;
            }}
            
            QTabBar::tab:selected {{ 
                background: {theme['gradient']};
                color: {theme['bg']}; 
                font-weight: 700;
            }}
            
            QTableWidget {{ 
                background-color: {theme['bg']}; 
                border: 1.5px solid {theme['accent']}; 
                border-radius: 8px; 
                gridline-color: {theme['accent']};
            }}
            
            QHeaderView::section {{ 
                background-color: {theme['header_bg']}; 
                color: {theme['text']}; 
                font-weight: bold; 
                font-size: 13px; 
                border: none; 
                padding: 6px;
            }}
            
            QScrollBar:vertical {{
                border: none;
                background: {theme['button_bg']};
                width: 10px;
                border-radius: 5px;
            }}
            
            QScrollBar::handle:vertical {{
                background: {theme['accent']};
                border-radius: 5px;
            }}
            
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
                height: 0px;
            }}
            
            QLabel#titleLabel {{ 
                font-size: 22px; 
                font-weight: 800; 
                color: {theme['secondary']}; 
                letter-spacing: 2px;
                text-transform: uppercase;
            }}
            
            QLabel#subtitleLabel {{ 
                font-size: 14px; 
                font-weight: 600; 
                color: {theme['accent']}; 
                letter-spacing: 1.5px;
            }}
            
            QFrame#SidebarFrame {{ 
                border-right: 2px solid {theme['header_bg']};
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1, 
                                          stop:0 {theme['bg']}, 
                                          stop:1 {theme['header_bg']});
            }}
            
            /* Terminal specific styles */
            QTextEdit[terminal="true"] {{ 
                background-color: {theme['terminal_bg']}; 
                color: {theme['terminal_text']}; 
                font-family: 'Consolas', monospace; 
                font-size: 14px; 
                border: none;
                border-radius: 0px;
                padding: 10px;
            }}
        """)

        # Update terminal themes
        if hasattr(self, 'terminal_tabs'):
            for i in range(self.terminal_tabs.count()):
                tab = self.terminal_tabs.widget(i)
                for text_edit in tab.findChildren(QTextEdit):
                    if "terminal_output" in str(text_edit.objectName()):
                        text_edit.setStyleSheet(f"""
                            background-color: {theme['terminal_bg']};
                            color: {theme['terminal_text']};
                            font-family: 'Consolas', monospace;
                            font-size: 14px;
                            border: 2px solid {theme['accent']};
                            border-radius: 8px;
                            padding: 10px;
                        """)

    def _switch_terminal_theme(self, theme):
        """Apply the selected theme globally"""
        self._apply_theme(theme)

    def _update_hud(self):
        cpu = psutil.cpu_percent()
        ram = psutil.virtual_memory().percent
        net = psutil.net_io_counters()
        self.cpu_label.setText(f"CPU: {cpu}%")
        self.ram_label.setText(f"RAM: {ram}%")
        self._last_net = net
        # Mission timer
        if not hasattr(self, '_mission_start'):
            self._mission_start = datetime.datetime.now()
        elapsed = datetime.datetime.now() - self._mission_start
        self.mission_timer.setText(f"Mission Time: {str(elapsed).split('.')[0]}")

    def _edit_macros(self):
        from PySide6.QtWidgets import QDialog, QVBoxLayout, QLineEdit, QTextEdit, QPushButton, QLabel, QHBoxLayout
        dlg = QDialog(self)
        dlg.setWindowTitle("Edit Terminal Macros")
        dlg.setMinimumWidth(500)
        vbox = QVBoxLayout(dlg)
        
        info_label = QLabel(
            "Enter macros (one per line, format: <b>Icon Name:command</b>)\n"
            "Icons available: ⚡ 🔍 👥 ⚙️ 🌐 💻 📁 🔒 🔄 ⚠️\n"
            "Example: ⚡ Network Test:ping 8.8.8.8 -n 4"
        )
        info_label.setStyleSheet("color: #00ff99; margin-bottom: 10px;")
        vbox.addWidget(info_label)
        
        macro_edit = QTextEdit()
        macro_edit.setStyleSheet("""
            QTextEdit {
                background-color: #0f141e;
                color: #00ff99;
                border: 1px solid #2affc3;
                border-radius: 5px;
                padding: 10px;
                font-family: 'Consolas', monospace;
            }
        """)
        
        # Get existing macros
        macros = []
        for i in range (self.macro_combo.count()):
            if self.macro_combo.itemText(i) != "-- Quick Macro --":
                macros.append(f"{self.macro_combo.itemText(i)}:{self.macro_combo.itemData(i) or ''}")
        
        macro_edit.setPlainText("\n".join(macros))
        vbox.addWidget(macro_edit)
        
        btn_layout = QHBoxLayout()
        save_btn = QPushButton("💾 Save Changes")
        save_btn.setStyleSheet("""
            QPushButton {
                background-color: #00ff33;
                color: #000000;
                font-weight: bold;
                padding: 8px 20px;
                border: none;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #00cc29;
            }
        """)
        
        cancel_btn = QPushButton("❌ Cancel")
        cancel_btn.setStyleSheet("""
            QPushButton {
                background-color: #ff3333;
                color: #ffffff;
                font-weight: bold;
                padding: 8px 20px;
                border: none;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #cc2929;
            }
        """)
        
        btn_layout.addWidget(save_btn)
        btn_layout.addWidget(cancel_btn)
        vbox.addLayout(btn_layout)
        
        def save():
            self.macro_combo.clear()
            self.macro_combo.addItem("-- Quick Macro --")
            for line in macro_edit.toPlainText().splitlines():
                if ':' in line:
                    name, cmd = line.split(':', 1)
                    self.macro_combo.addItem(name.strip(), cmd.strip())
            dlg.accept()
        
        def cancel():
            dlg.reject()
        
        save_btn.clicked.connect(save)
        cancel_btn.clicked.connect(cancel)
        dlg.exec()

    def _run_terminal_macro(self):
        """Execute the selected macro in the current terminal"""
        if not hasattr(self, 'terminal_tabs') or self.terminal_tabs.count() == 0:
            self._show_warning("Please open a terminal first")
            return
            
        macro = self.macro_combo.currentText()
        cmd = self.macro_combo.currentData()
        
        if macro == "-- Quick Macro --":
            return
            
        idx = self.terminal_tabs.currentIndex()
        tab = self.terminal_tabs.widget(idx)
        terminal_input = tab.findChild(QLineEdit, "terminal_input")
        
        if terminal_input and terminal_input.isEnabled():
            terminal_input.setText(cmd)
            terminal_input.returnPressed.emit()
        else:
            self._show_warning("Please connect to a terminal first")

    def _check_password_strength(self):
        password = self.password_input.text()
        if not password:
            self.pass_strength.setText("Password Strength")
            self.pass_strength.setStyleSheet("")
            return
        score, issues = password_strength(password)
        colors = ["#ff3366", "#ff6633", "#ffcc33", "#66ff33", "#33ff66"]
        labels = ["Very Weak", "Weak", "Medium", "Strong", "Very Strong"]
        clamped_score = min(score, len(labels)-1)
        self.pass_strength.setText(f"{labels[clamped_score]} - {', '.join(issues)}")
        self.pass_strength.setStyleSheet("")

    def _generate_password(self):
        password = random_password(20)
        self.password_input.setText(password)
        self._show_info("Password generated. Reveal it to record it securely before encryption.")

    def _search_vault_files(self):
        query = self.search_input.text().strip()
        if query:
            results = search_files(query)
            self.refresh_vault_files([fname for fname, _ in results])
        else:
            self.refresh_vault_files()

    def _import_vault_metadata(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import Vault Metadata", filter="JSON Files (*.json)")
        if path:
            try:
                import_metadata(path)
                self.refresh_vault_files()
                self._show_info("Vault metadata imported successfully!")
            except Exception as e:
                self._show_warning(f"Import failed: {e}")

    def _export_vault_metadata(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export Vault Metadata", filter="JSON Files (*.json)")
        if path:
            try:
                export_metadata(path)
                self._show_info("Vault metadata exported successfully!")
            except Exception as e:
                self._show_warning(f"Export failed: {e}")

    def _handle_table_click(self, item):
        row = item.row()
        col = item.column()
        filename = self.vault_table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        if col == 3:  # Notes column
            self._edit_file_note(filename)
        elif col == 4:  # Actions column
            self._show_file_actions(filename)
        elif col == 5:  # Versions column
            self._show_file_versions(filename)

    def _edit_file_note(self, filename):
        current_note = str(get_file_note(filename) or "")
        note, ok = QInputDialog.getMultiLineText(self, "Edit Note", f"Note for {filename}:", current_note)
        if ok:
            set_file_note(filename, note)
            self.refresh_vault_files()

    def _show_file_actions(self, filename):
        """Show context menu with file actions"""
        menu = QMenu(self)
        details = get_file_details(filename)
        
        # Basic actions
        menu.addAction("🔓 Decrypt", lambda: self.decrypt_file(filename))
        menu.addAction("📝 Edit Note", lambda: self._edit_file_note(filename))
        menu.addAction("❌ Delete", lambda: self.delete_file(filename))
        
        # Add separator
        menu.addSeparator()
        
        # Add info submenu
        info_menu = menu.addMenu("ℹ️ Details")
        info_menu.addAction(f"Original Name: {details['original_name']}")
        info_menu.addAction(f"Size: {details['size'] / 1024:.1f} KB")
        info_menu.addAction("Added: " + str(details.get("date") or "Unknown"))
        if details.get('compressed'):
            info_menu.addAction("✓ Compressed")
            
        # Show menu
        menu.exec(QCursor.pos())

    def _show_file_versions(self, filename):
        self._show_info("Version history is not available in the current vault implementation.")

    def _format_nmap_style_output(self, scan_result, target=None):
        # scan_result: dict from nmap scan (result['scan'])
        # target: optional, for header
        lines = []
        if not scan_result:
            return "No scan results."
        for host, data in scan_result.items():
            ip = data.get('addresses', {}).get('ipv4', host)
            hostnames = ', '.join([h['name'] for h in data.get('hostnames', []) if h['name']])
            lines.append(f"Nmap scan report for {hostnames if hostnames else ip}")
            if 'mac' in data.get('addresses', {}):
                lines.append(f"MAC Address: {data['addresses']['mac']}")
            state = data.get('status', {}).get('state', 'unknown')
            lines.append(f"Host is {state}")
            # OS detection
            if 'osmatch' in data and data['osmatch']:
                osinfo = data['osmatch'][0]['name']
                lines.append(f"OS: {osinfo}")
            # Uptime
            if 'uptime' in data:
                up = data['uptime']
                lines.append(f"Uptime: {up.get('lastboot', '')} ({up.get('seconds', '')} seconds)")
            # Ports
            port_lines = []
            for proto in ('tcp', 'udp'):
                if proto in data:
                    for port, pdata in sorted(data[proto].items()):
                        state = pdata.get('state', '')
                        service = pdata.get('name', '')
                        product = pdata.get('product', '')
                        version = pdata.get('version', '')
                        extra = f" {product} {version}".strip() if product or version else ''
                        port_lines.append(f"{port:>5}/{proto:<3} {state:<7} {service}{(' ' + extra) if extra else ''}")
            if port_lines:
                lines.append("PORT     STATE   SERVICE   VERSION")
                lines.extend(port_lines)
            else:
                lines.append("No open ports found.")
            # Host scripts
            if 'hostscript' in data:
                for script in data['hostscript']:
                    lines.append(f"Host script: {script['id']} - {script['output']}")
            lines.append("")
        return "\n".join(lines)

    def _format_ping_scan_table(self, result):
        # result: dict with 'scan' key from nmap -sn
        scan = result.get('scan', {})
        if not scan:
            return "No live hosts found."
        # Build table header
        headers = ["IP Address", "Hostname", "MAC Address", "Vendor", "Status"]
        rows = []
        for ip, data in scan.items():
            hostnames = ', '.join([h['name'] for h in data.get('hostnames', []) if h['name']])
            mac = data.get('addresses', {}).get('mac', '')
            vendor = ''
            if mac:
                vendor = data.get('vendor', {}).get(mac, '')
            status = data.get('status', {}).get('state', '')
            rows.append([ip, hostnames or '-', mac or '-', vendor or '-', status or '-'])
        # Format as table
        col_widths = [max(len(str(row[i])) for row in ([headers] + rows)) for i in range(len(headers))]
        fmt = '  '.join([f'{{:<{w}}}' for w in col_widths])
        lines = [fmt.format(*headers)]
        lines.append('-' * (sum(col_widths) + 2 * (len(headers) - 1)))
        for row in rows:
            lines.append(fmt.format(*row))
        return '\n'.join(lines)

    def _format_port_scan_table(self, scan):
        headers = ["IP Address", "Port", "Protocol", "State", "Service", "Product", "Version"]
        rows = []
        for host, data in scan.items():
            ip = data.get('addresses', {}).get('ipv4', host)
            for proto in ('tcp', 'udp'):
                if proto in data:
                    for port, pdata in sorted(data[proto].items()):
                        state = pdata.get('state', '')
                        service = pdata.get('name', '')
                        product = pdata.get('product', '')
                        version = pdata.get('version', '')
                        rows.append([ip, str(port), proto.upper(), state, service, product, version])
        if not rows:
            return "No open ports found."
        col_widths = [max(len(str(row[i])) for row in ([headers] + rows)) for i in range(len(headers))]
        fmt = '  '.join([f'{{:<{w}}}' for w in col_widths])
        lines = [fmt.format(*headers)]
        lines.append('-' * (sum(col_widths) + 2 * (len(headers) - 1)))
        for row in rows:
            lines.append(fmt.format(*row))
        return '\n'.join(lines)

    def _format_os_version_table(self, scan):
        headers = ["IP Address", "OS", "Uptime", "TCP Ports", "UDP Ports"]
        rows = []
        for host, data in scan.items():
            ip = data.get('addresses', {}).get('ipv4', host)
            osinfo = data.get('osmatch', [{}])[0].get('name', '') if data.get('osmatch') else ''
            uptime = data.get('uptime', {}).get('lastboot', '')
            tcp_ports = ','.join(str(p) for p in data.get('tcp', {}).keys()) if 'tcp' in data else ''
            udp_ports = ','.join(str(p) for p in data.get('udp', {}).keys()) if 'udp' in data else ''
            rows.append([ip, osinfo or '-', uptime or '-', tcp_ports or '-', udp_ports or '-'])
        if not rows:
            return "No OS/version info found."
        col_widths = [max(len(str(row[i])) for row in ([headers] + rows)) for i in range(len(headers))]
        fmt = '  '.join([f'{{:<{w}}}' for w in col_widths])
        lines = [fmt.format(*headers)]
        lines.append('-' * (sum(col_widths) + 2 * (len(headers) - 1)))
        for row in rows:
            lines.append(fmt.format(*row))
        return '\n'.join(lines)

    def _run_network_audit(self):
        target = self.target_input.text().strip()
        scan_type = self.scan_type_combo.currentText()
        ports = self.ports_input.text().strip() or None
        args = self.args_input.text().strip() or None
        result = None
        try:
            if not target:
                self.network_output.setPlainText("Enter a target first.")
                return
            audit = NetworkAudit()
            if scan_type == "Ping Scan":
                result = audit.ping_scan(target)
            elif scan_type == "Port Scan (TCP)":
                result = audit.port_scan(target, ports, udp=False)
            elif scan_type == "Port Scan (UDP)":
                result = audit.port_scan(target, ports, udp=True)
            elif scan_type == "Full Connect Scan":
                result = audit.full_connect_scan(target, ports)
            elif scan_type == "FIN Scan":
                result = audit.fin_scan(target, ports)
            elif scan_type == "XMAS Scan":
                result = audit.xmas_scan(target, ports)
            elif scan_type == "NULL Scan":
                result = audit.null_scan(target, ports)
            elif scan_type == "ACK Scan":
                result = audit.ack_scan(target, ports)
            elif scan_type == "Window Scan":
                result = audit.window_scan(target, ports)
            elif scan_type == "Maimon Scan":
                result = audit.maimon_scan(target, ports)
            elif scan_type == "Idle Scan":
                zombie, ok = QInputDialog.getText(self, "Idle Scan", "Enter zombie host:")
                if ok and zombie:
                    result = audit.idle_scan(target, zombie, ports)
                else:
                    self.network_output.setPlainText("Idle scan cancelled: zombie host required.")
                    return
            elif scan_type == "Version Scan":
                result = audit.version_scan(target, ports)
            elif scan_type == "OS Detection":
                result = audit.os_detection(target)
            elif scan_type == "Traceroute":
                result = audit.traceroute(target)
            elif scan_type == "Vuln Scan":
                result = audit.vuln_scan(target, ports)
            elif scan_type == "Brute Scan":
                result = audit.brute_scan(target, ports)
            elif scan_type == "Discovery Scan":
                result = audit.discovery_scan(target)
            elif scan_type == "DoS Scan":
                result = audit.dos_scan(target)
            elif scan_type == "Malware Scan":
                result = audit.malware_scan(target)
            elif scan_type == "Exploit Scan":
                result = audit.exploit_scan(target)
            elif scan_type == "Safe Scan":
                result = audit.safe_scan(target)
            elif scan_type == "Auth Scan":
                result = audit.auth_scan(target)
            elif scan_type == "Broadcast Scan":
                result = audit.broadcast_scan(target)
            elif scan_type == "External Scan":
                result = audit.external_scan(target)
            elif scan_type == "Fuzzer Scan":
                result = audit.fuzzer_scan(target)
            elif scan_type == "Intrusive Scan":
                result = audit.intrusive_scan(target)
            elif scan_type == "Malware All Scan":
                result = audit.malware_scan_all(target)
            elif scan_type == "Custom Scan":
                if not args:
                    self.network_output.setPlainText("Custom scan requires arguments.")
                    return
                result = audit.custom_scan(target, args)
            else:
                self.network_output.setPlainText("Unknown scan type selected.")
                return
            if result is None:
                self.network_output.setPlainText("No result returned.")
            elif 'error' in result:
                self.network_output.setPlainText(f"Error: {result['error']}")
            elif 'scan' in result:
                scan = result['scan']
                if 'live_hosts' in result and not any('tcp' in v or 'udp' in v for v in scan.values()):
                    output = self._format_ping_scan_table(result)
                elif any('tcp' in v or 'udp' in v for v in scan.values()):
                    output = self._format_port_scan_table(scan)
                elif any('osmatch' in v for v in scan.values()):
                    output = self._format_os_version_table(scan)
                else:
                    output = str(result)
                self.network_output.setPlainText(output)
            else:
                self.network_output.setPlainText(str(result))
        except Exception as e:
            self.network_output.setPlainText(f"Exception: {e}")

    def _run_web_audit(self):
        """Run Nikto web vulnerability scan with installation check"""
        # First check if Nikto is installed and accessible
        try:
            import shutil
            nikto_path = shutil.which("nikto")
            if not nikto_path:
                nikto_not_found = """
[ERROR] Nikto not found on your system

To use the Web Audit feature, please install Nikto:

1. Download Nikto from https://github.com/sullo/nikto/archive/master.zip
2. Extract to C:\\nikto
3. Add C:\\nikto\\program to your PATH
4. Ensure Perl is installed (required by Nikto)

For more information, visit: https://github.com/sullo/nikto

Alternatively, you can install via package manager:
- Kali Linux: apt install nikto
- Windows (with Chocolatey): choco install nikto
"""
                self.web_output.setPlainText(nikto_not_found)
                return

            scanner = NiktoScanner(nikto_path)
            target = self.web_target_input.text().strip()
            if not target:
                self.web_output.setPlainText("Please enter a target URL or IP.")
                return

            # Show progress
            self.web_progress.setVisible(True)
            self.web_progress.setRange(0, 0)  # Indeterminate progress
            self.web_output.setPlainText("Initializing Nikto scan...")
            QApplication.processEvents()

            # Get scan parameters
            port = self.web_port_input.text().strip()
            port = int(port) if port.isdigit() else None
            ssl = self.web_ssl_checkbox.isChecked()
            options = self.web_opts_input.text().strip() or None
            fmt = self.web_fmt_combo.currentText()

            try:
                if fmt == "json":
                    result = scanner.scan_json(target, port, ssl, options)
                    if "error" in result:
                        raise Exception(result["error"])
                    if result.get("returncode", 0) not in (0, None):
                        raise RuntimeError(result.get("stderr") or "Scanner returned a nonzero exit status")
                    table = scanner.get_report_table()
                    summary = scanner.get_scan_summary()
                    self.web_output.setPlainText(f"{summary}\n\n{table}")
                else:
                    result = scanner.scan(target, port, ssl, options, format=fmt)
                    if "error" in result:
                        raise Exception(result["error"])
                    if result.get("returncode", 0) not in (0, None):
                        raise RuntimeError(result.get("stderr") or "Scanner returned a nonzero exit status")
                    out = result.get("output", "")
                    summary = scanner.get_scan_summary(out)
                    vulns = scanner.parse_vulns_from_output(out)
                    if vulns:
                        lines = [summary, "\nVulnerabilities:"]
                        for v in vulns:
                            lines.append(f"- {v['desc']}")
                        self.web_output.setPlainText("\n".join(lines))
                    else:
                        self.web_output.setPlainText(f"{summary}\n\n{out}")

            except Exception as e:
                self.web_output.setPlainText(f"[ERROR] Scan failed: {str(e)}\n\nPlease verify:\n1. Target is accessible\n2. You have required permissions\n3. Nikto is properly configured")
                logging.error(f"Nikto scan failed: {e}")
            finally:
                self.web_progress.setVisible(False)
                self.web_progress.setRange(0, 100)
        except Exception as e:
            self.web_output.setPlainText(f"Error: {e}")

    def _list_nikto_plugins(self):
        scanner = NiktoScanner()
        plugins = scanner.list_plugins()
        if not plugins:
            self.web_output.setPlainText("No plugins found or error running Nikto.")
        else:
            self.web_output.setPlainText("Nikto Plugins:\n" + "\n".join(plugins))

    def _list_nikto_tests(self):
        scanner = NiktoScanner()
        tests = scanner.list_tests()
        if not tests:
            self.web_output.setPlainText("No tests found or error running Nikto.")
        else:
            self.web_output.setPlainText("Nikto Tests:\n" + "\n".join(tests))

    def _load_nikto_report(self):
        scanner = NiktoScanner()
        reports = scanner.list_reports()
        if not reports:
            self.web_output.setPlainText("No saved Nikto reports found.")
            return
        path, ok = QInputDialog.getItem(self, "Select Nikto Report", "Report file:", reports, 0, False)
        if ok and path:
            data = scanner.parse_json_report(path)
            if "error" in data:
                self.web_output.setPlainText(f"Error loading report: {data['error']}")
                return
            table = scanner.get_report_table(data)
            summary = scanner.get_scan_summary()
            self.web_output.setPlainText(f"Loaded report: {path}\n\n{summary}\n\n{table}")
