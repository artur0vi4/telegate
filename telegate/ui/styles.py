"""Neon Cyberpunk v1.0 (Tunneljet / NeonLab) — QSS для диалогов и трея TeleGate."""

from __future__ import annotations

STYLESHEET = """
* {
    font-family: "Cascadia Mono", "Consolas", "Courier New", monospace;
    font-size: 10pt;
    color: #E6F7FF;
}
QMainWindow, QDialog {
    background-color: #050510;
}
QWidget {
    background: transparent;
}
QLabel {
    background: transparent;
    border: none;
}
QLabel#dialogTitle {
    color: #7FF6FF;
    font-weight: 700;
    font-size: 15px;
    letter-spacing: 1.6px;
}
QLabel#sectionTitle {
    color: #00F0FF;
    font-weight: 700;
    font-size: 10pt;
}
QLabel#fieldLabel {
    color: #9FB0F0;
}
QLabel#hintLabel {
    color: #8CA0E8;
    font-size: 8.8pt;
}
QLabel#pathLabel {
    color: #6C7DB5;
    font-size: 8.5pt;
}
QFrame#group {
    background-color: #050612;
    border: 1px solid #1A2550;
    border-radius: 0px;
}
QPushButton {
    background-color: #060A1E;
    border: 1px solid #1A2550;
    border-radius: 0px;
    padding: 7px 14px;
    color: #7FF6FF;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #0B1230;
    border-color: #00F0FF;
    color: #C9FBFF;
}
QPushButton:pressed {
    background-color: #04040C;
    border-color: #FF2BD6;
}
QPushButton:focus {
    border-color: #00F0FF;
    outline: none;
}
QPushButton:disabled {
    background-color: #060A1E;
    border-color: #2A3A66;
    color: #6C7DB5;
}
QPushButton#smallButton {
    padding: 5px 10px;
    font-size: 8.5pt;
}
QPushButton#flatButton {
    background: transparent;
    border: none;
    color: #8CA0E8;
    padding: 4px 6px;
    font-weight: 700;
    font-size: 8.5pt;
}
QPushButton#flatButton:hover {
    background: transparent;
    border: none;
    color: #00F0FF;
}
QPushButton#flatButton:pressed {
    background: transparent;
    border: none;
    color: #FF2BD6;
}
QPushButton#flatButton:disabled {
    background: transparent;
    border: none;
    color: #4C5C96;
}
QLineEdit, QComboBox, QSpinBox {
    background-color: #050612;
    border: 1px solid #1A2550;
    border-radius: 0px;
    padding: 6px 9px;
    color: #E6F7FF;
    selection-background-color: #00F0FF;
    selection-color: #070414;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
    border: 1px solid #00F0FF;
}
QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled {
    background-color: #05060F;
    border-color: #131B3A;
    color: #6C7DB5;
}
QComboBox::drop-down {
    border: none;
    width: 26px;
}
QComboBox::down-arrow {
    image: url("__ASSET_DIR__/chevron-down.png");
    width: 10px;
    height: 10px;
    margin-right: 4px;
}
QComboBox QAbstractItemView {
    background-color: #070A1E;
    border: 1px solid #1A2550;
    selection-background-color: #00F0FF;
    selection-color: #070414;
    outline: none;
    padding: 3px;
}
QComboBox QAbstractItemView::item {
    padding: 5px 8px;
    min-height: 22px;
}
QSpinBox {
    padding-right: 22px;
}
QSpinBox::up-button {
    subcontrol-origin: border;
    subcontrol-position: top right;
    width: 20px;
    margin: 3px 3px 0 0;
    border: none;
    background: transparent;
}
QSpinBox::down-button {
    subcontrol-origin: border;
    subcontrol-position: bottom right;
    width: 20px;
    margin: 0 3px 3px 0;
    border: none;
    background: transparent;
}
QSpinBox::up-button:hover, QSpinBox::down-button:hover {
    background-color: #10224A;
}
QSpinBox::up-arrow {
    image: url("__ASSET_DIR__/chevron-up.png");
    width: 9px;
    height: 9px;
}
QSpinBox::down-arrow {
    image: url("__ASSET_DIR__/chevron-down.png");
    width: 9px;
    height: 9px;
}
QCheckBox {
    spacing: 8px;
    color: #E6F7FF;
}
QCheckBox:disabled {
    color: #6C7DB5;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border-radius: 0px;
    border: 1px solid #2A3A6A;
    background-color: #050612;
}
QCheckBox::indicator:hover {
    border-color: #00F0FF;
}
QCheckBox::indicator:checked {
    background-color: #00F0FF;
    border-color: #00F0FF;
    image: url("__ASSET_DIR__/check.png");
}
QCheckBox::indicator:disabled {
    background-color: #05060F;
    border-color: #131B3A;
}
QTabWidget::pane {
    background-color: #070A1E;
    border: 1px solid #1A2550;
    top: -1px;
}
QTabBar {
    background: transparent;
}
QTabBar::tab {
    background-color: transparent;
    border: 1px solid transparent;
    padding: 9px 18px;
    margin-right: 4px;
    color: #8CA0E8;
    font-weight: 600;
}
QTabBar::tab:hover {
    color: #C9FBFF;
    background-color: #0A0D26;
}
QTabBar::tab:selected {
    color: #00F0FF;
    background-color: #070A1E;
    border: 1px solid #1A2550;
    border-bottom: 1px solid #070A1E;
}
QScrollArea {
    background: transparent;
    border: none;
}
QScrollArea > QWidget > QWidget {
    background: transparent;
}
QPlainTextEdit {
    background-color: #04040C;
    border: 1px solid #1A2550;
    border-radius: 0px;
    padding: 10px;
    color: #C9FBFF;
    font-family: "Cascadia Mono", "Consolas", "Courier New", monospace;
    font-size: 9pt;
    selection-background-color: #00F0FF;
    selection-color: #070414;
}
QScrollBar:vertical {
    background: transparent;
    width: 8px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: #1A2550;
    min-height: 28px;
}
QScrollBar::handle:vertical:hover {
    background: #2A4A8A;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: transparent;
}
QMenu {
    background-color: #070A1E;
    border: 1px solid #1A2550;
    padding: 5px;
}
QMenu::item {
    padding: 7px 22px 7px 12px;
    color: #E6F7FF;
}
QMenu::item:selected {
    background-color: #0A1B3A;
    color: #7FF6FF;
}
QMenu::item:disabled {
    color: #6C7DB5;
}
QMenu::separator {
    height: 1px;
    background: #1A2550;
    margin: 4px 6px;
}
QToolTip {
    background-color: #070A1E;
    border: 1px solid #00F0FF;
    color: #E6F7FF;
    padding: 4px 7px;
}
QMessageBox {
    background-color: #070A1E;
}
QMessageBox QLabel {
    color: #E6F7FF;
}
"""
