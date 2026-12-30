"""Генератор вариантов иконки TeleGate (Neon Cyberpunk v1.0) + превью-лист.

Для каждого варианта делает:
  icon_variants/<id>/icon.svg        — полная версия (48–256 px)
  icon_variants/<id>/icon-small.svg  — упрощённая версия для маленьких размеров (16–32 px)
  icon_variants/<id>/icon-256.png    — превью 256 px
  icon_variants/<id>/small-sheet.png — как выглядят 48/32/24/16 px (в увеличении)
И общий лист: icon_variants/preview.png

Запуск: python tools/make_icon_variants.py
"""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PIL import Image, ImageDraw, ImageFont
from PyQt6.QtCore import QRectF, Qt
from PyQt6.QtGui import QGuiApplication, QImage, QPainter
from PyQt6.QtSvg import QSvgRenderer

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "icon_variants"


# ---------------------------------------------------------------------------
# Общие части SVG (фон, самолётик)
# ---------------------------------------------------------------------------

SHARED_DEFS = """
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#0C1030"/>
      <stop offset=".55" stop-color="#070A20"/>
      <stop offset="1" stop-color="#050612"/>
    </linearGradient>
    <radialGradient id="glow1" cx=".22" cy=".16" r=".62">
      <stop offset="0" stop-color="#00F0FF" stop-opacity=".30"/>
      <stop offset="1" stop-color="#00F0FF" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="glow2" cx=".82" cy=".88" r=".62">
      <stop offset="0" stop-color="#FF2BD6" stop-opacity=".26"/>
      <stop offset="1" stop-color="#FF2BD6" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="neon" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#C9FBFF"/>
      <stop offset=".38" stop-color="#00F0FF"/>
      <stop offset=".78" stop-color="#7B5CFF"/>
      <stop offset="1" stop-color="#FF2BD6"/>
    </linearGradient>
    <linearGradient id="plane" x1=".1" y1=".1" x2=".9" y2=".9">
      <stop offset="0" stop-color="#FFFFFF"/>
      <stop offset=".45" stop-color="#C9FBFF"/>
      <stop offset="1" stop-color="#7FF6FF"/>
    </linearGradient>
    <linearGradient id="fold" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#00F0FF"/>
      <stop offset=".6" stop-color="#7B5CFF"/>
      <stop offset="1" stop-color="#FF2BD6"/>
    </linearGradient>
    <clipPath id="clip"><rect width="240" height="240" rx="54"/></clipPath>
  </defs>
"""

GRID = """
    <g fill="none" stroke="#00F0FF" stroke-opacity=".15" stroke-width="1">
      <path d="M120 176 L24 240 M120 176 L72 240 M120 176 L120 240 M120 176 L168 240 M120 176 L216 240"/>
    </g>
    <g fill="none" stroke="#FF2BD6" stroke-opacity=".13" stroke-width="1">
      <path d="M0 190 H240 M0 206 H240 M0 224 H240"/>
    </g>
"""


def plane(cx: float, cy: float, scale: float = 1.0, rotate: float = 0.0, glitch: bool = True) -> str:
    body = (
        f'<g transform="translate({cx} {cy}) rotate({rotate}) scale({scale})">'
        '<path d="M-42 6 L46 -40 L10 40 L4 12 Z" fill="url(#plane)"/>'
        '<path d="M4 12 L10 40 L24 -2 Z" fill="url(#fold)"/>'
        '<path d="M-42 6 L24 -2 L4 12 Z" fill="#7FF6FF" fill-opacity=".7"/>'
        "</g>"
    )
    if not glitch:
        return body
    layers = (
        f'<path d="M-42 6 L46 -40 L10 40 L4 12 Z" fill="#FF2BD6" fill-opacity=".5" '
        f'transform="translate({cx + 2.6} {cy + 1.6}) rotate({rotate}) scale({scale})"/>'
        f'<path d="M-42 6 L46 -40 L10 40 L4 12 Z" fill="#7B5CFF" fill-opacity=".6" '
        f'transform="translate({cx - 2.6} {cy - 1.6}) rotate({rotate}) scale({scale})"/>'
    )
    return layers + body


def doc(body: str, *, grid: bool, background: bool = True) -> str:
    if background:
        content = (
            '<g clip-path="url(#clip)">'
            '<rect width="240" height="240" fill="url(#bg)"/>'
            '<rect width="240" height="240" fill="url(#glow1)"/>'
            '<rect width="240" height="240" fill="url(#glow2)"/>'
            + (GRID if grid else "")
            + body
            + "</g>"
        )
    else:
        # Прозрачный фон: только сам знак, без плитки, засветок, сетки и уголков.
        content = body
    return (
        '<svg viewBox="0 0 240 240" xmlns="http://www.w3.org/2000/svg" width="240" height="240">'
        + SHARED_DEFS
        + content
        + "</svg>\n"
    )


# ---------------------------------------------------------------------------
# Варианты
# ---------------------------------------------------------------------------

def variant_gate() -> tuple[str, str]:
    """A · Ворота и самолётик — неоновая арка-портал, самолётик пролетает сквозь."""
    full = """
    <g fill="none" stroke-linejoin="miter">
      <path d="M56 188 V82 L86 52 H154 L184 82 V188" stroke="url(#neon)" stroke-opacity=".2" stroke-width="20"/>
      <path d="M56 188 V82 L86 52 H154 L184 82 V188" stroke="url(#neon)" stroke-width="10"/>
      <path d="M76 174 V92 L94 74 H146 L164 92 V174" stroke="#00F0FF" stroke-opacity=".32" stroke-width="2.5"/>
    </g>
    <rect x="48" y="182" width="16" height="8" fill="#00F0FF"/>
    <rect x="176" y="182" width="16" height="8" fill="#FF2BD6"/>
    """ + plane(122, 124, 1.0)
    full += """
    <path d="M166 92 C180 74 190 64 206 54" fill="none" stroke="#FF2BD6" stroke-width="3.5"
          stroke-linecap="round" stroke-dasharray="2 10"/>
    <rect x="201" y="44" width="10" height="10" fill="#FF2BD6" transform="rotate(45 206 49)"/>
    <path d="M22 44 V22 H44" fill="none" stroke="#00F0FF" stroke-width="3"/>
    <path d="M218 196 V218 H196" fill="none" stroke="#FF2BD6" stroke-width="3"/>
    """
    small = """
    <path d="M50 194 V78 L80 48 H160 L190 78 V194" fill="none" stroke="url(#neon)" stroke-width="15"/>
    <rect x="42" y="188" width="17" height="9" fill="#00F0FF"/>
    <rect x="181" y="188" width="17" height="9" fill="#FF2BD6"/>
    """ + plane(122, 126, 1.12, glitch=True)
    return full, small


def variant_tunnel() -> tuple[str, str]:
    """B · Алмазный туннель — вложенные неоновые ромбы-порталы, самолётик в центре."""
    full = """
    <polygon points="120,16 224,120 120,224 16,120" fill="none" stroke="url(#neon)" stroke-opacity=".2" stroke-width="22"/>
    <polygon points="120,16 224,120 120,224 16,120" fill="none" stroke="url(#neon)" stroke-width="11"/>
    <polygon points="120,48 192,120 120,192 48,120" fill="none" stroke="#00F0FF" stroke-opacity=".55" stroke-width="5"/>
    <polygon points="120,76 164,120 120,164 76,120" fill="none" stroke="#FF2BD6" stroke-opacity=".7" stroke-width="4"/>
    <path d="M32 150 L60 140 M28 126 L52 121 M40 172 L66 160" stroke="#00F0FF" stroke-width="3.5" stroke-linecap="round" opacity=".8"/>
    """ + plane(120, 120, 0.95)
    small = """
    <polygon points="120,16 224,120 120,224 16,120" fill="none" stroke="url(#neon)" stroke-width="16"/>
    <polygon points="120,52 188,120 120,188 52,120" fill="none" stroke="#00F0FF" stroke-opacity=".6" stroke-width="8"/>
    """ + plane(120, 120, 1.05)
    return full, small


def variant_shield() -> tuple[str, str]:
    """C · Щит-пропуск — неоновый щит-оберег, внутри самолётик."""
    shield = "M120 24 L198 52 V120 C198 168 166 200 120 218 C74 200 42 168 42 120 V52 Z"
    full = f"""
    <path d="{shield}" fill="none" stroke="url(#neon)" stroke-opacity=".2" stroke-width="22" stroke-linejoin="miter"/>
    <path d="{shield}" fill="none" stroke="url(#neon)" stroke-width="11" stroke-linejoin="miter"/>
    <g transform="translate(120 122) scale(.84) translate(-120 -122)">
      <path d="{shield}" fill="none" stroke="#00F0FF" stroke-opacity=".32" stroke-width="3.5" stroke-linejoin="miter"/>
    </g>
    """ + plane(120, 124, 0.96)
    full += """
    <rect x="112" y="36" width="16" height="6" fill="#FF2BD6"/>
    """
    small = f"""
    <path d="{shield}" fill="none" stroke="url(#neon)" stroke-width="16" stroke-linejoin="miter"/>
    """ + plane(120, 126, 1.02)
    return full, small


def variant_bolt() -> tuple[str, str]:
    """D · Неоновый разгон — большой самолётик и молния-след (скорость Telegram)."""
    bolt = "M34 214 L70 152 L92 170 L124 120 L112 180 L88 164 L58 216 Z"
    full = f"""
    <path d="{bolt}" fill="#FF2BD6" fill-opacity=".45" transform="translate(3 2)"/>
    <path d="{bolt}" fill="#7B5CFF" fill-opacity=".55" transform="translate(-3 -2)"/>
    <path d="{bolt}" fill="url(#neon)"/>
    <path d="M62 108 H118 M82 82 H160 M150 190 H196" stroke="#00F0FF" stroke-width="5" stroke-linecap="round" opacity=".55"/>
    """ + plane(140, 104, 1.35, rotate=-8)
    full += """
    <path d="M34 44 V22 H56" fill="none" stroke="#00F0FF" stroke-width="3"/>
    <path d="M206 196 V218 H184" fill="none" stroke="#FF2BD6" stroke-width="3"/>
    """
    small = f"""
    <path d="{bolt}" fill="url(#neon)"/>
    """ + plane(138, 108, 1.5, rotate=-8)
    return full, small


def variant_brackets() -> tuple[str, str]:
    """E · Ворота-скобки — две неоновые створки <> и самолётик между ними."""
    full = """
    <g fill="none" stroke-linejoin="miter" stroke-linecap="butt">
      <path d="M94 56 L46 120 L94 184" stroke="url(#neon)" stroke-opacity=".2" stroke-width="26"/>
      <path d="M146 56 L194 120 L146 184" stroke="url(#neon)" stroke-opacity=".2" stroke-width="26"/>
      <path d="M94 56 L46 120 L94 184" stroke="url(#neon)" stroke-width="13"/>
      <path d="M146 56 L194 120 L146 184" stroke="url(#neon)" stroke-width="13"/>
    </g>
    <rect x="90" y="48" width="8" height="8" fill="#00F0FF" transform="rotate(45 94 52)"/>
    <rect x="142" y="48" width="8" height="8" fill="#FF2BD6" transform="rotate(45 146 52)"/>
    """ + plane(120, 122, 1.08)
    full += """
    <path d="M22 44 V22 H44" fill="none" stroke="#00F0FF" stroke-width="3"/>
    <path d="M218 196 V218 H196" fill="none" stroke="#FF2BD6" stroke-width="3"/>
    """
    small = """
    <g fill="none" stroke-linejoin="miter" stroke-linecap="butt">
      <path d="M98 54 L44 120 L98 186" stroke="url(#neon)" stroke-width="16"/>
      <path d="M142 54 L196 120 L142 186" stroke="url(#neon)" stroke-width="16"/>
    </g>
    """ + plane(120, 122, 1.08)
    return full, small


def variant_signal() -> tuple[str, str]:
    """F · Сигнал — неоновые дуги-волны прокси и самолётик, уходящий вверх."""
    full = """
    <g fill="none" stroke-linecap="round">
      <path d="M58 182 m-136 0 a136 136 0 0 1 136 -136" stroke="url(#neon)" stroke-opacity=".35" stroke-width="9"/>
      <path d="M58 182 m-96 0 a96 96 0 0 1 96 -96" stroke="url(#neon)" stroke-opacity=".6" stroke-width="11"/>
      <path d="M58 182 m-56 0 a56 56 0 0 1 56 -56" stroke="url(#neon)" stroke-width="13"/>
    </g>
    <rect x="47" y="171" width="22" height="22" fill="#00F0FF" transform="rotate(45 58 182)"/>
    """ + plane(146, 106, 1.08, rotate=-8)
    full += """
    <path d="M22 44 V22 H44" fill="none" stroke="#00F0FF" stroke-width="3"/>
    <path d="M218 196 V218 H196" fill="none" stroke="#FF2BD6" stroke-width="3"/>
    """
    small = """
    <g fill="none" stroke-linecap="round">
      <path d="M54 188 m-124 0 a124 124 0 0 1 124 -124" stroke="url(#neon)" stroke-opacity=".6" stroke-width="12"/>
      <path d="M54 188 m-76 0 a76 76 0 0 1 76 -76" stroke="url(#neon)" stroke-width="16"/>
    </g>
    <rect x="45" y="179" width="18" height="18" fill="#00F0FF" transform="rotate(45 54 188)"/>
    """ + plane(148, 104, 1.22, rotate=-8)
    return full, small


VARIANTS = [
    ("A-gate", "A · Ворота и самолётик", "Неоновая арка-портал + самолётик (текущая, уточнённая)", variant_gate),
    ("B-tunnel", "B · Алмазный туннель", "Вложенные ромбы-порталы + самолётик в центре", variant_tunnel),
    ("C-shield", "C · Щит-пропуск", "Неоновый щит-оберег + самолётик внутри", variant_shield),
    ("D-bolt", "D · Неоновый разгон", "Большой самолётик + молния-след скорости", variant_bolt),
    ("E-brackets", "E · Ворота-скобки", "Две створки <> и самолётик между ними", variant_brackets),
    ("F-signal", "F · Сигнал", "Дуги-волны прокси + самолётик, уходящий вверх", variant_signal),
]


# ---------------------------------------------------------------------------
# Рендер
# ---------------------------------------------------------------------------

def render_svg(svg_path: Path, size: int) -> Image.Image:
    QGuiApplication.instance() or QGuiApplication([])
    renderer = QSvgRenderer(str(svg_path))
    if not renderer.isValid():
        raise RuntimeError(f"bad svg: {svg_path}")
    image = QImage(size, size, QImage.Format.Format_RGBA8888)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    renderer.render(painter, QRectF(0, 0, size, size))
    painter.end()
    ptr = image.constBits()
    ptr.setsize(image.sizeInBytes())
    return Image.frombuffer("RGBA", (size, size), bytes(ptr), "raw", "RGBA", 0, 1).copy()


def load_font(name: str, size: int) -> ImageFont.FreeTypeFont:
    for candidate in (name, "consola.ttf", "arial.ttf"):
        try:
            return ImageFont.truetype(str(Path(r"C:\Windows\Fonts") / candidate), size)
        except OSError:
            continue
    return ImageFont.load_default()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    font_title = load_font("consolab.ttf", 26)
    font_mono = load_font("consola.ttf", 17)
    font_small = load_font("consola.ttf", 13)
    font_big = ImageFont.truetype(r"C:\Windows\Fonts\consolab.ttf", 34) if Path(r"C:\Windows\Fonts\consolab.ttf").exists() else font_title

    # Превью-лист 1600 x (3 строки по 430 + заголовок)
    card_w, card_h = 780, 430
    sheet = Image.new("RGBA", (1600, 84 + 3 * card_h + 20), (5, 5, 16, 255))
    draw = ImageDraw.Draw(sheet)
    draw.text((28, 22), "TELEGATE · варианты иконки приложения · Neon Cyberpunk v1.0", font=font_big, fill=(0, 240, 255, 255))
    draw.text((28, 58), "слева — 256 px, справа — реальные 48/32/24/16 px и увеличение 32× и 16× (для маленьких размеров отдельный упрощённый SVG)",
              font=font_mono, fill=(140, 160, 232, 255))

    for idx, (slug, title, desc, builder) in enumerate(VARIANTS):
        full_svg, small_svg = builder()
        vdir = OUT / slug
        vdir.mkdir(parents=True, exist_ok=True)
        full_path = vdir / "icon.svg"
        small_path = vdir / "icon-small.svg"
        full_path.write_text(doc(full_svg, grid=True), encoding="utf-8")
        small_path.write_text(doc(small_svg, grid=False), encoding="utf-8")

        icon256 = render_svg(full_path, 256)
        icon256.save(vdir / "icon-256.png")
        icon512 = render_svg(full_path, 512)
        icon512.save(vdir / "icon-512.png")

        # Маленькие размеры: 48 из полной, 16/24/32 из упрощённой.
        smalls = {}
        for s in (16, 24, 32, 48):
            src = small_path if s <= 32 else full_path
            img = render_svg(src, s)
            smalls[s] = img
            img.save(vdir / f"icon-{s}.png")

        # Отдельная мини-карточка с размерами
        mini = Image.new("RGBA", (780, 150), (7, 10, 30, 255))
        md = ImageDraw.Draw(mini)
        x = 20
        md.text((20, 8), title.split(" · ")[0] + " · 48 / 32 / 24 / 16 (реальные) и 32× / 16× (увеличено)", font=font_small, fill=(140, 160, 232, 255))
        for s in (48, 32, 24, 16):
            mini.alpha_composite(smalls[s], (x, 44))
            md.text((x, 114), str(s), font=font_small, fill=(140, 160, 232, 255))
            x += s + 26
        zoom32 = smalls[32].resize((128, 128), Image.NEAREST)
        zoom16 = smalls[16].resize((128, 128), Image.NEAREST)
        mini.alpha_composite(zoom32, (420, 16))
        mini.alpha_composite(zoom16, (590, 16))
        md.text((420, 122), "32×4", font=font_small, fill=(140, 160, 232, 255))
        md.text((590, 122), "16×8", font=font_small, fill=(140, 160, 232, 255))
        mini.save(vdir / "small-sheet.png")

        # Карточка на общем листе
        col = idx % 2
        row = idx // 2
        cx = 12 + col * (card_w + 8)
        cy = 84 + row * card_h
        draw.rectangle((cx, cy, cx + card_w, cy + card_h - 12), fill=(7, 10, 30, 255), outline=(26, 37, 80, 255), width=2)
        draw.text((cx + 22, cy + 16), title, font=font_title, fill=(0, 240, 255, 255))
        draw.text((cx + 22, cy + 50), desc, font=font_mono, fill=(140, 160, 232, 255))
        sheet.alpha_composite(icon256, (cx + 22, cy + 92))
        draw.text((cx + 22, cy + 356), "256 px · полная версия", font=font_small, fill=(108, 125, 181, 255))
        # маленькие реальные + увеличение
        sx = cx + 316
        draw.text((sx, cy + 92), "48 / 32 / 24 / 16 px", font=font_small, fill=(159, 176, 240, 255))
        x = sx
        for s in (48, 32, 24, 16):
            small_img = smalls[s]
            sheet.alpha_composite(small_img, (x, cy + 122))
            x += s + 16
        draw.text((sx, cy + 188), "16 px × 4", font=font_small, fill=(159, 176, 240, 255))
        sheet.alpha_composite(smalls[16].resize((80, 80), Image.NEAREST), (sx, cy + 210))
        draw.text((sx + 104, cy + 188), "32 px × 2.5", font=font_small, fill=(159, 176, 240, 255))
        sheet.alpha_composite(smalls[32].resize((80, 80), Image.NEAREST), (sx + 104, cy + 210))
        print("variant", slug, "->", vdir)

    sheet.convert("RGB").save(OUT / "preview.png")
    print("preview:", OUT / "preview.png")


if __name__ == "__main__":
    main()
