"""Генерация ассетов TeleGate (Neon Cyberpunk v1.0).

Иконка приложения — выбранный вариант G3: наше клеймо-гептагон F1, внутри
оригинальный силуэт бумажного самолётика Telegram, чёрточка и подпись
«MZ 0x7BE» (векторными путями, наклон −6°).

Для маленьких размеров используется отдельный упрощённый SVG
(assets/icon-telegate-small.svg): в .ico кадры 16/24/32 px собираются из него,
а 48/64/128/256 — из полного SVG. Так маленькие иконки остаются чёткими,
а не превращаются в мыло от сжатия большой картинки.

Личное клеймо автора F1 (MZ-7) отдельно лежит в assets/mark-mz7.svg и
используется в футере и окне «О программе» рядом с подписью ARTUR0VI4 // JAMURAI.

Запуск: python tools/make_icon.py
"""

from __future__ import annotations

import io
import os
import struct
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PIL import Image, ImageDraw
from PyQt6.QtCore import QRectF, Qt
from PyQt6.QtGui import QGuiApplication, QImage, QPainter
from PyQt6.QtSvg import QSvgRenderer

FULL_FRAMES = (256, 128, 64, 48)
SMALL_FRAMES = (32, 24, 16)


def render_svg(svg_path: Path, size: int) -> Image.Image:
    QGuiApplication.instance() or QGuiApplication([])
    renderer = QSvgRenderer(str(svg_path))
    if not renderer.isValid():
        raise RuntimeError(f"Не удалось открыть SVG: {svg_path}")
    image = QImage(size, size, QImage.Format.Format_RGBA8888)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    renderer.render(painter, QRectF(0, 0, size, size))
    painter.end()
    ptr = image.constBits()
    ptr.setsize(image.sizeInBytes())
    return Image.frombuffer("RGBA", (size, size), bytes(ptr), "raw", "RGBA", 0, 1).copy()


def write_ico(frames: dict[int, Image.Image], path: Path) -> None:
    """Собрать .ico из готовых PNG-кадров (каждый размер — свой источник)."""
    sizes = sorted(frames.keys(), reverse=True)
    blobs: list[tuple[int, bytes]] = []
    for size in sizes:
        buffer = io.BytesIO()
        img = frames[size]
        if img.size != (size, size):
            img = img.resize((size, size), Image.LANCZOS)
        img.save(buffer, format="PNG", optimize=True)
        blobs.append((size, buffer.getvalue()))

    header = struct.pack("<HHH", 0, 1, len(blobs))
    offset = 6 + 16 * len(blobs)
    directory = bytearray()
    for size, data in blobs:
        directory += struct.pack(
            "<BBBBHHII",
            0 if size >= 256 else size,
            0 if size >= 256 else size,
            0,
            0,
            1,
            32,
            len(data),
            offset,
        )
        offset += len(data)
    with path.open("wb") as fh:
        fh.write(header)
        fh.write(directory)
        for _size, data in blobs:
            fh.write(data)


def draw_small_assets(out_dir: Path) -> None:
    # Стрелка выпадающего списка / спинбокса (Neon textDim #8CA0E8)
    chevron = Image.new("RGBA", (48, 48), (0, 0, 0, 0))
    cd = ImageDraw.Draw(chevron)
    cd.line([(11, 17), (24, 31), (37, 17)], fill=(140, 160, 232, 255), width=5, joint="curve")
    chevron.resize((12, 12), Image.LANCZOS).save(out_dir / "chevron-down.png")
    chevron.transpose(Image.Transpose.FLIP_TOP_BOTTOM).resize((12, 12), Image.LANCZOS).save(
        out_dir / "chevron-up.png"
    )

    # Галочка чекбокса: тёмная на циановом фоне (#00F0FF)
    check = Image.new("RGBA", (48, 48), (0, 0, 0, 0))
    kd = ImageDraw.Draw(check)
    kd.line([(9, 25), (20, 36), (39, 12)], fill=(7, 4, 20, 255), width=6, joint="curve")
    check.resize((12, 12), Image.LANCZOS).save(out_dir / "check.png")


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    assets = root / "assets"
    assets.mkdir(parents=True, exist_ok=True)

    full_svg = assets / "icon-telegate.svg"
    small_svg = assets / "icon-telegate-small.svg"
    for svg_path in (full_svg, small_svg):
        if not svg_path.exists():
            raise SystemExit(f"Нет исходника иконки TeleGate: {svg_path}")

    frames: dict[int, Image.Image] = {}
    for size in FULL_FRAMES:
        frames[size] = render_svg(full_svg, size)
    for size in SMALL_FRAMES:
        frames[size] = render_svg(small_svg, size)

    # Превью и иконка приложения: полная версия для крупных PNG.
    frames[256].save(assets / "icon.png")
    render_svg(full_svg, 512).save(assets / "icon-512.png")
    write_ico(frames, assets / "icon.ico")

    # Отдельные кадры для проверки/упаковки (маленькие — из упрощённого SVG).
    for size in (16, 24, 32, 48):
        frames[size].save(assets / f"icon-{size}.png")

    draw_small_assets(assets)
    print("saved", assets / "icon.ico", assets / "icon.png", assets / "icon-512.png")
    print("ico frames:", sorted(frames.keys(), reverse=True))


if __name__ == "__main__":
    main()
