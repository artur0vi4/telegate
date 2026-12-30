"""Neon Cyberpunk v1.0 (Tunneljet / NeonLab) — кастомные виджеты TeleGate.

Токены: NeonLab/kit/tokens.json, правила: Tunneljet/docs/DESIGN_SYSTEM.md.
Срезы углов только top-end + bottom-start; фон статичен; глитч — только
на логотипе и крупном статусе; единственная постоянная анимация — курсор.
"""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import QPointF, QRectF, QSize, Qt, QTimer
from PyQt6.QtGui import (
    QColor,
    QFont,
    QFontDatabase,
    QFontMetricsF,
    QLinearGradient,
    QPainter,
    QPen,
    QPixmap,
    QPolygonF,
    QRadialGradient,
)
from PyQt6.QtSvg import QSvgRenderer
from PyQt6.QtWidgets import QLabel, QPushButton, QSizePolicy, QWidget


NEON = {
    "bgTop": "#050510",
    "bgMid": "#070818",
    "bgBottom": "#04040C",
    "panelSolid": "#070A1E",
    "panelInnerTop": "#0A0D26",
    "panelInnerBottom": "#050612",
    "panelBorder": "#1A2550",
    "cyan": "#00F0FF",
    "cyanSoft": "#7FF6FF",
    "cyanText": "#C9FBFF",
    "magenta": "#FF2BD6",
    "violet": "#7B5CFF",
    "text": "#E6F7FF",
    "textDim": "#8CA0E8",
    "textDim2": "#9FB0F0",
    "amber": "#FFC857",
    "danger": "#FF5C7A",
    "dangerSoft": "#FF9AB6",
    "btnText": "#070414",
    "secondaryBg": "#060A1E",
    "disabledText": "#6C7DB5",
}


def qcolor(name_or_hex: str, alpha: float | None = None) -> QColor:
    color = QColor(NEON.get(name_or_hex, name_or_hex))
    if alpha is not None:
        color.setAlphaF(alpha)
    return color


def _first_family(candidates: tuple[str, ...], fallback: str) -> str:
    try:
        available = set(QFontDatabase.families())
    except Exception:
        available = set()
    for candidate in candidates:
        if candidate in available:
            return candidate
    return fallback


_display_family: str | None = None
_mono_family: str | None = None


def display_family() -> str:
    global _display_family
    if _display_family is None:
        _display_family = _first_family(
            ("Arial Black", "Segoe UI Black", "Impact", "Arial", "Segoe UI"),
            "Arial",
        )
    return _display_family


def mono_family() -> str:
    global _mono_family
    if _mono_family is None:
        _mono_family = _first_family(
            ("Cascadia Mono", "Consolas", "Courier New"),
            "Courier New",
        )
    return _mono_family


def make_font(
    family: str,
    pixel_size: int,
    *,
    bold: bool = False,
    black: bool = False,
    spacing: float = 0.0,
) -> QFont:
    font = QFont(family)
    font.setPixelSize(int(pixel_size))
    if black:
        font.setWeight(QFont.Weight.Black)
        font.setBold(True)
    else:
        font.setWeight(QFont.Weight.Bold if bold else QFont.Weight.Normal)
        font.setBold(bold)
    if spacing:
        font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, float(spacing))
    return font


def display_font(pixel_size: int, *, spacing: float = 0.0) -> QFont:
    return make_font(display_family(), pixel_size, black=True, spacing=spacing)


def mono_font(pixel_size: int, *, bold: bool = False, spacing: float = 0.0) -> QFont:
    return make_font(mono_family(), pixel_size, bold=bold, spacing=spacing)


def mono_label(
    text: str = "",
    pixel_size: int = 11,
    color: str = "text",
    *,
    bold: bool = False,
    spacing: float = 0.0,
    wrap: bool = False,
) -> QLabel:
    label = QLabel(text)
    label.setFont(mono_font(pixel_size, bold=bold, spacing=spacing))
    label.setStyleSheet(
        f"color: {NEON.get(color, color)}; background: transparent; border: none;"
    )
    if wrap:
        label.setWordWrap(True)
    return label


def cut_polygon(rect: QRectF, cut: float) -> QPolygonF:
    """Прямоугольник со срезами только top-end и bottom-start."""
    left, top, right, bottom = rect.left(), rect.top(), rect.right(), rect.bottom()
    c = max(0.0, min(float(cut), (right - left) / 2.0, (bottom - top) / 2.0))
    return QPolygonF(
        [
            QPointF(left, top),
            QPointF(right - c, top),
            QPointF(right, top + c),
            QPointF(right, bottom),
            QPointF(left + c, bottom),
            QPointF(left, bottom - c),
        ]
    )


class NeonBackdrop(QWidget):
    """Статичный неоновый фон: градиент, три засветки, перспективная сетка-пол, CRT-строчки."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("neonBackdrop")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(self.rect())
        w, h = rect.width(), rect.height()
        if w <= 0 or h <= 0:
            return

        # Вертикальный градиент фона.
        base = QLinearGradient(0, 0, 0, h)
        base.setColorAt(0.0, qcolor("bgTop"))
        base.setColorAt(0.52, qcolor("bgMid"))
        base.setColorAt(1.0, qcolor("bgBottom"))
        painter.fillRect(rect, base)

        # Радиальные засветки: маджента слева-сверху, циан справа-сверху, фиолетовый снизу.
        def glow(cx: float, cy: float, radius: float, color_name: str, alpha: float) -> None:
            gradient = QRadialGradient(QPointF(cx, cy), max(1.0, radius))
            gradient.setColorAt(0.0, qcolor(color_name, alpha))
            gradient.setColorAt(1.0, qcolor(color_name, 0.0))
            painter.fillRect(rect, gradient)

        glow(w * 0.06, 0.0, w * 0.72, "magenta", 0.20)
        glow(w * 0.96, h * 0.18, w * 0.72, "cyan", 0.16)
        glow(w * 0.50, h * 1.12, max(w, h) * 0.90, "violet", 0.30)

        # Перспективная сетка-пол: горизонт на 70% высоты.
        horizon = h * 0.70
        floor_height = h - horizon
        painter.save()
        painter.setClipRect(QRectF(0, horizon, w, floor_height))

        # 33 циановых вертикали, сходящиеся к точке на горизонте.
        vertical_pen = QPen()
        vgrad = QLinearGradient(0, horizon, 0, h)
        vgrad.setColorAt(0.0, qcolor("cyan", 0.0))
        vgrad.setColorAt(1.0, qcolor("cyan", 0.26))
        vertical_pen.setBrush(vgrad)
        vertical_pen.setWidthF(1.0)
        painter.setPen(vertical_pen)
        vanish_x = w * 0.50
        for idx in range(33):
            t = (idx - 16) / 16.0
            bottom_x = vanish_x + t * w * 0.78
            painter.drawLine(QPointF(vanish_x, horizon), QPointF(bottom_x, h))

        # 12 маджентовых горизонталей, сгущающихся к горизонту.
        for idx in range(12):
            t = (idx + 1) / 12.0
            y = horizon + floor_height * (t ** 1.85)
            alpha = 0.04 + 0.16 * t
            pen = QPen(qcolor("magenta", alpha))
            pen.setWidthF(1.0)
            painter.setPen(pen)
            painter.drawLine(QPointF(0, y), QPointF(w, y))
        painter.restore()

        # Едва заметные статичные CRT-строчки (шаг 4 px, чёрный 13%).
        painter.setPen(Qt.PenStyle.NoPen)
        scan_pen = QColor(0, 0, 0, 33)
        painter.setBrush(scan_pen)
        y = 0
        height = int(h)
        while y < height:
            painter.drawRect(QRectF(0, y, w, 1.0))
            y += 4
        painter.end()


class CutPanel(QWidget):
    """Панель со срезанными углами (top-end + bottom-start) и градиентной рамкой 1 px."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        cut: int = 22,
        inner_top: str = "panelInnerTop",
        inner_bottom: str = "panelInnerBottom",
    ) -> None:
        super().__init__(parent)
        self._cut = int(cut)
        self._inner_top = inner_top
        self._inner_bottom = inner_bottom
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        if w <= 2 or h <= 2:
            return

        outer = QRectF(0.75, 0.75, w - 1.5, h - 1.5)
        border_grad = QLinearGradient(0, 0, w, h)
        border_grad.setColorAt(0.0, qcolor("cyan", 1.0))
        border_grad.setColorAt(0.30, qcolor("cyan", 0.25))
        border_grad.setColorAt(0.64, qcolor("violet", 0.55))
        border_grad.setColorAt(1.0, qcolor("magenta", 1.0))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(border_grad)
        painter.drawPolygon(cut_polygon(outer, self._cut))

        inner_rect = outer.adjusted(1.5, 1.5, -1.5, -1.5)
        inner_cut = max(0.0, self._cut - 0.6)
        fill = QLinearGradient(0, 0, 0, h)
        top = qcolor(self._inner_top, 0.97)
        bottom = qcolor(self._inner_bottom, 0.98)
        fill.setColorAt(0.0, top)
        fill.setColorAt(1.0, bottom)
        painter.setBrush(fill)
        painter.drawPolygon(cut_polygon(inner_rect, inner_cut))
        painter.end()


class PanelHeader(QWidget):
    """Шапка терминальной панели: root@telegate:~# слева, адрес справа."""

    def __init__(self, left_text: str, right_text: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        from PyQt6.QtWidgets import QHBoxLayout

        self._left_text = left_text
        self._right_text = right_text
        self.setFixedHeight(38)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 0, 36, 0)
        layout.setSpacing(8)
        self._left_label = mono_label(left_text, 12, "cyan", bold=True, spacing=1.1)
        self._right_label = mono_label(right_text, 11, "textDim", spacing=0.8)
        layout.addWidget(self._left_label)
        layout.addStretch(1)
        layout.addWidget(self._right_label)

    def set_right_text(self, text: str) -> None:
        self._right_text = text
        self._right_label.setText(text)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        if w <= 2 or h <= 2:
            return
        rect = QRectF(0.5, 0.5, w - 1.0, h - 1.0)
        cut = 20.0
        poly = QPolygonF(
            [
                QPointF(rect.left(), rect.top()),
                QPointF(rect.right() - cut, rect.top()),
                QPointF(rect.right(), rect.top() + cut),
                QPointF(rect.right(), rect.bottom()),
                QPointF(rect.left(), rect.bottom()),
            ]
        )
        gradient = QLinearGradient(0, 0, w, 0)
        gradient.setColorAt(0.0, qcolor("cyan", 0.10))
        gradient.setColorAt(1.0, qcolor("magenta", 0.06))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(gradient)
        painter.drawPolygon(poly)
        line_pen = QPen(qcolor("cyan", 0.22))
        line_pen.setWidthF(1.0)
        painter.setPen(line_pen)
        painter.drawLine(QPointF(0.0, h - 0.5), QPointF(w, h - 0.5))
        painter.end()


class GlitchText(QWidget):
    """Заголовок/статус Display Black с RGB-расслоением (только для логотипа и крупного статуса)."""

    def __init__(
        self,
        text: str,
        color: str = "cyan",
        *,
        pixel_size: int = 36,
        spacing: float = 2.6,
        glitch: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._text = text
        self._color = color
        self._pixel_size = pixel_size
        self._spacing = spacing
        self._glitch = glitch
        self._font = display_font(pixel_size, spacing=spacing)
        self._offset = max(2.0, round(pixel_size * 0.085, 1)) if glitch else 0.0
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def setText(self, text: str) -> None:  # noqa: N802
        if text != self._text:
            self._text = text
            self.updateGeometry()
            self.update()

    def setColor(self, color: str) -> None:
        if color != self._color:
            self._color = color
            self.update()

    def sizeHint(self) -> QSize:  # noqa: N802
        metrics = QFontMetricsF(self._font)
        width = metrics.horizontalAdvance(self._text) + int(self._offset * 2) + 4
        height = metrics.height() + 4
        return QSize(int(width) + 1, int(height) + 1)

    def minimumSizeHint(self) -> QSize:  # noqa: N802
        return self.sizeHint()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        metrics = QFontMetricsF(self._font)
        x = self._offset + 1.0
        baseline = (self.height() + metrics.ascent() - metrics.descent()) / 2.0
        painter.setFont(self._font)
        text = self._text
        main_color = qcolor(self._color)

        if self._glitch:
            offset = self._offset
            # Основное свечение (только на акцентных статусах, не размывает текст).
            if self._color != "text":
                glow = QColor(main_color)
                glow.setAlphaF(0.16)
                painter.setPen(glow)
                for dx, dy in ((1.6, 0), (-1.6, 0), (0, 1.6), (0, -1.6)):
                    painter.drawText(QPointF(x + dx, baseline + dy), text)
            # Глитч-слои: маджента и фиолетовый.
            magenta = qcolor("magenta", 0.55)
            painter.setPen(magenta)
            painter.drawText(QPointF(x + offset, baseline), text)
            violet = qcolor("violet", 0.70)
            painter.setPen(violet)
            painter.drawText(QPointF(x - offset, baseline), text)

        painter.setPen(main_color)
        painter.drawText(QPointF(x, baseline), text)
        painter.end()


class CutButton(QPushButton):
    """CTA-кнопка со срезанными углами: primary (градиент) или secondary (циановая рамка)."""

    def __init__(
        self,
        text: str = "",
        *,
        mode: str = "primary",
        cut: int | None = None,
        button_height: int | None = None,
        font_px: int | None = None,
        spacing: float | None = None,
        min_width: int = 0,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(text, parent)
        self._mode = "secondary" if mode == "secondary" else "primary"
        self._cut = int(cut if cut is not None else (15 if self._mode == "primary" else 13))
        self._height = int(
            button_height if button_height is not None else (60 if self._mode == "primary" else 56)
        )
        self._font_px = int(font_px if font_px is not None else (16 if self._mode == "primary" else 14))
        self._spacing = float(spacing if spacing is not None else (1.8 if self._mode == "primary" else 1.6))
        self._busy = False
        self._spinner_angle = 0

        self.setMinimumHeight(self._height)
        self.setMaximumHeight(self._height)
        if min_width:
            self.setMinimumWidth(int(min_width))
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        self.setStyleSheet("background: transparent; border: none; padding: 0px;")

        self._spinner_timer = QTimer(self)
        self._spinner_timer.setInterval(33)
        self._spinner_timer.timeout.connect(self._advance_spinner)

    def set_busy(self, busy: bool) -> None:
        busy = bool(busy)
        if busy == self._busy:
            return
        self._busy = busy
        if busy:
            self._spinner_timer.start()
        else:
            self._spinner_timer.stop()
            self._spinner_angle = 0
        self.update()

    def _advance_spinner(self) -> None:
        self._spinner_angle = (self._spinner_angle - 24) % 360
        self.update()

    def _text_font(self) -> QFont:
        return display_font(self._font_px, spacing=self._spacing)

    def sizeHint(self) -> QSize:  # noqa: N802
        metrics = QFontMetricsF(self._text_font())
        width = metrics.horizontalAdvance(self.text()) + 72
        return QSize(max(220, int(width)), self._height)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        w, h = float(self.width()), float(self.height())
        rect = QRectF(0.75, 0.75, w - 1.5, h - 1.5)
        polygon = cut_polygon(rect, self._cut)
        enabled = self.isEnabled()
        hovered = self.underMouse() and enabled
        pressed = self.isDown() and enabled

        if self._mode == "primary":
            dim = (not enabled) and (not self._busy)
            if dim:
                colors = ("#5B2466", "#45337A", "#33336E")
            else:
                colors = ("#FF2BD6", "#A347FF", "#6E6BFF")
            gradient = QLinearGradient(rect.left(), 0, rect.right(), 0)
            gradient.setColorAt(0.0, QColor(colors[0]))
            gradient.setColorAt(0.52, QColor(colors[1]))
            gradient.setColorAt(1.0, QColor(colors[2]))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(gradient)
            painter.drawPolygon(polygon)
            if hovered and not dim:
                painter.setBrush(QColor(255, 255, 255, 20))
                painter.drawPolygon(polygon)
            if pressed and not dim:
                painter.setBrush(QColor(0, 0, 0, 42))
                painter.drawPolygon(polygon)
            text_color = qcolor("btnText", 1.0 if not dim else 0.72)
        else:
            if pressed:
                fill = QColor(4, 7, 20, 236)
            elif hovered:
                fill = QColor(12, 20, 54, 224)
            else:
                fill = QColor(6, 10, 30, 212)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(fill)
            painter.drawPolygon(polygon)
            if not enabled:
                border_color = qcolor("cyan", 0.28)
            elif hovered:
                border_color = qcolor("cyanSoft", 1.0)
            else:
                border_color = qcolor("cyan", 1.0)
            border_pen = QPen(border_color)
            border_pen.setWidthF(1.3)
            border_pen.setJoinStyle(Qt.PenJoinStyle.MiterJoin)
            painter.setPen(border_pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPolygon(polygon)
            text_color = qcolor("cyanSoft") if enabled else qcolor("disabledText")

        # Текст (и спиннер при запуске).
        font = self._text_font()
        metrics = QFontMetricsF(font)
        text = self.text()
        text_width = metrics.horizontalAdvance(text)
        center_y = h / 2.0
        baseline = center_y + (metrics.ascent() - metrics.descent()) / 2.0
        painter.setFont(font)
        painter.setPen(text_color)

        if self._busy and self._mode == "primary":
            gap = 9.0
            spinner_d = 15.0
            total = spinner_d + gap + text_width
            start_x = (w - total) / 2.0
            spinner_rect = QRectF(start_x, center_y - spinner_d / 2.0, spinner_d, spinner_d)
            spinner_pen = QPen(qcolor("btnText", 0.95))
            spinner_pen.setWidthF(2.3)
            spinner_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            painter.setPen(spinner_pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawArc(spinner_rect, int(self._spinner_angle * 16), int(270 * 16))
            painter.setPen(text_color)
            painter.drawText(QPointF(start_x + spinner_d + gap, baseline), text)
        else:
            painter.drawText(QPointF((w - text_width) / 2.0, baseline), text)

        if self.hasFocus():
            focus_pen = QPen(qcolor("cyanSoft", 0.75))
            focus_pen.setWidthF(1.0)
            painter.setPen(focus_pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPolygon(cut_polygon(rect.adjusted(3.0, 3.0, -3.0, -3.0), max(2.0, self._cut - 2.5)))
        painter.end()


class TerminalDetailLine(QWidget):
    """Строка `> детали` с мигающим курсором 10×18 (560 мс)."""

    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._text = text
        self._cursor_on = True
        self._font = mono_font(13, bold=False, spacing=0.3)
        self._prefix_font = mono_font(13, bold=True, spacing=0.3)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setMinimumHeight(24)
        self._timer = QTimer(self)
        self._timer.setInterval(560)
        self._timer.timeout.connect(self._blink)
        self._timer.start()

    def _blink(self) -> None:
        self._cursor_on = not self._cursor_on
        self.update()

    def setText(self, text: str) -> None:  # noqa: N802
        if text != self._text:
            self._text = text
            self.update()

    def sizeHint(self) -> QSize:  # noqa: N802
        metrics = QFontMetricsF(self._font)
        return QSize(int(metrics.horizontalAdvance("> " + self._text) + 30), int(metrics.height() + 8))

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        metrics = QFontMetricsF(self._font)
        baseline = (self.height() + metrics.ascent() - metrics.descent()) / 2.0
        prefix = "> "
        painter.setFont(self._prefix_font)
        painter.setPen(qcolor("cyan"))
        painter.drawText(QPointF(0.0, baseline), prefix)
        x = QFontMetricsF(self._prefix_font).horizontalAdvance(prefix)
        painter.setFont(self._font)
        painter.setPen(qcolor("text"))
        painter.drawText(QPointF(x, baseline), self._text)
        x += metrics.horizontalAdvance(self._text) + 8.0
        if self._cursor_on:
            cursor_height = 18.0
            cursor_top = (self.height() - cursor_height) / 2.0
            painter.fillRect(QRectF(x, cursor_top, 10.0, cursor_height), qcolor("cyan"))
        painter.end()


class GradientDivider(QWidget):
    """Градиентный разделитель панели: маджента → циан → прозрачный."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedHeight(2)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        gradient = QLinearGradient(0, 0, float(self.width()), 0)
        gradient.setColorAt(0.0, qcolor("magenta", 0.65))
        gradient.setColorAt(0.55, qcolor("cyan", 0.55))
        gradient.setColorAt(1.0, qcolor("cyan", 0.0))
        painter.fillRect(QRectF(0, 0, self.width(), 1.5), gradient)
        painter.end()


def svg_pixmap(path: str | Path, size: int, *, dpr: float = 2.0) -> QPixmap:
    """Отрисовать SVG в QPixmap с запасом под HiDPI (для QMessageBox/иконок)."""
    renderer = QSvgRenderer(str(path))
    pixels = max(1, int(round(size * dpr)))
    pixmap = QPixmap(pixels, pixels)
    pixmap.fill(Qt.GlobalColor.transparent)
    if renderer.isValid():
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        renderer.render(painter, QRectF(0, 0, pixels, pixels))
        painter.end()
    pixmap.setDevicePixelRatio(dpr)
    return pixmap


class SvgMark(QWidget):
    """Векторный SVG-знак (клеймо автора, иконка) без растровых артефактов."""

    def __init__(self, path: str | Path, size: int = 16, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(int(size), int(size))
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)
        self._renderer = QSvgRenderer(str(path))
        self.setToolTip("")
        if not self._renderer.isValid():
            self.setToolTip(f"SVG не найден: {path}")

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        if self._renderer.isValid():
            self._renderer.render(painter, QRectF(self.rect()))
        painter.end()


class DiamondMark(QWidget):
    """Маленький ромб-индикатор (квадрат, повёрнутый на 45°) цветом cyan."""

    def __init__(self, size: int = 12, color: str = "cyan", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(int(size), int(size))
        self._color = color
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        c = self.width() / 2.0
        r = self.width() * 0.36
        poly = QPolygonF(
            [
                QPointF(c, c - r),
                QPointF(c + r, c),
                QPointF(c, c + r),
                QPointF(c - r, c),
            ]
        )
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(qcolor(self._color))
        painter.drawPolygon(poly)
        painter.end()


__all__ = [
    "NEON",
    "CutButton",
    "CutPanel",
    "DiamondMark",
    "GlitchText",
    "GradientDivider",
    "NeonBackdrop",
    "PanelHeader",
    "SvgMark",
    "TerminalDetailLine",
    "cut_polygon",
    "display_family",
    "display_font",
    "make_font",
    "mono_family",
    "mono_font",
    "mono_label",
    "qcolor",
    "svg_pixmap",
]
