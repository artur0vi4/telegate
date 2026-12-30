"""Небольшие общие конструкторы виджетов для окон TeleGate."""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QFrame,
    QGridLayout,
    QLabel,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)


def make_label(
    text: str = "",
    object_name: str | None = None,
    *,
    wrap: bool = False,
    selectable: bool = False,
) -> QLabel:
    label = QLabel(text)
    if object_name:
        label.setObjectName(object_name)
    if wrap:
        label.setWordWrap(True)
    if selectable:
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return label


def make_field_label(text: str) -> QLabel:
    label = make_label(text, "fieldLabel")
    label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    return label


def make_hint(text: str) -> QLabel:
    return make_label(text, "hintLabel", wrap=True)


def make_group(title: str) -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName("group")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(14, 12, 14, 14)
    layout.setSpacing(10)
    if title:
        layout.addWidget(make_label(title, "sectionTitle"))
    return frame, layout


def make_grid() -> QGridLayout:
    grid = QGridLayout()
    grid.setContentsMargins(0, 0, 0, 0)
    grid.setHorizontalSpacing(16)
    grid.setVerticalSpacing(9)
    grid.setColumnStretch(1, 1)
    return grid


def add_grid_row(grid: QGridLayout, row: int, label_text: str, widget: QWidget) -> QLabel:
    label = make_field_label(label_text)
    grid.addWidget(label, row, 0, Qt.AlignmentFlag.AlignVCenter)
    grid.addWidget(widget, row, 1)
    return label


def make_spin(
    minimum: int,
    maximum: int,
    value: int,
    *,
    suffix: str = "",
    tooltip: str = "",
    minimum_width: int = 0,
) -> QSpinBox:
    spin = QSpinBox()
    spin.setRange(minimum, maximum)
    spin.setValue(value)
    if suffix:
        spin.setSuffix(suffix)
    if tooltip:
        spin.setToolTip(tooltip)
    if minimum_width:
        spin.setMinimumWidth(minimum_width)
    return spin


def wrap_scroll(content: QWidget) -> QScrollArea:
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QFrame.Shape.NoFrame)
    scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    scroll.setWidget(content)
    return scroll
