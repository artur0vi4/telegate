"""Варианты иконки TeleGate: оригинальный самолётик Telegram внутри нашего клейма.

Идея пользователя: взять официальный силуэт бумажного самолётика Telegram
(стандартный path логотипа, viewBox 24×24) и поместить его в наше клеймо —
гептагон F1 (7 углов). Три подачи:
  G1 · Тайл      — сплошной неоновый гептагон с вырезанным самолётиком;
  G2 · Контур    — неоновый гептагон-контур + самолётик внутри (с глитчем);
  G3 · Клеймо F1 — полное F1: гептагон, самолётик, чёрточка, 0x7BE, наклон −6°.
У каждого варианта отдельный упрощённый SVG для маленьких 16/24/32 px.

Запуск: python tools/make_icon_plane_variants.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from PIL import Image, ImageDraw
from tools.make_icon_variants import doc, load_font, render_svg

OUT = ROOT / "icon_variants"

HEPTA = "120,25 198.18,62.65 217.49,147.25 163.39,215.10 76.61,215.10 22.51,147.25 41.82,62.65"

# Официальный силуэт бумажного самолётика Telegram (стандартный path логотипа, viewBox 24×24)
TG_PLANE = (
    "M9.417 15.181l-.397 5.584c.568 0 .814-.244 1.109-.537l2.663-2.545 5.518 4.041"
    "c1.012.564 1.725.267 1.998-.931L23.93 3.821c.321-1.496-.541-2.081-1.557-1.527"
    "L.561 10.338c-1.474.564-1.459 1.46-.261 1.838l5.599 1.745L18.725 5.85"
    "c.618-.412 1.184-.186.717.226L9.417 15.181z"
)

VEC_0X7BE_PATHS = """
        <path fill-rule="evenodd" d="M18 0 H42 L60 18 V82 L42 100 H18 L0 82 V18 Z M24 20 H36 L40 24 V76 L36 80 H24 L20 76 V24 Z"/>
        <g transform="translate(70 0)"><path d="M0 30 H16 L56 100 H40 Z"/><path d="M40 30 H56 L16 100 H0 Z"/></g>
        <g transform="translate(136 0) scale(.83333)"><path d="M0 0 H84 V22 L44 120 H18 L58 22 H0 Z"/></g>
        <g transform="translate(216 0) scale(.83333)"><path fill-rule="evenodd" d="M0 0 H48 L68 20 V46 L56 60 L68 74 V100 L48 120 H0 Z M26 22 H40 L46 28 V44 L40 50 H26 Z M26 70 H40 L46 76 V92 L40 98 H26 Z"/></g>
        <g transform="translate(282.67 0) scale(.83333)"><path d="M0 0 H66 V23 H25 V48 H60 V71 H25 V97 H66 V120 H0 Z"/></g>
"""

VEC_MZ_PATHS = """
        <path d="M0 0 H24 L50 42 L76 0 H100 V120 H76 V46 L50 88 L24 46 V120 H0 Z"/>
        <path d="M0 0 H100 V24 L34 96 H100 V120 H0 V96 L66 24 H0 Z" transform="translate(112 0)"/>
"""

# Подпись внизу клейма: «MZ 0x7BE» (обе надписи векторными путями, без шрифтов).
# MZ: высота глифов 120 ед. × 0.17 = 20.4 px; 0x7BE: эффективная высота заглавных 100 ед.
# (внутри групп scale .83333) × 0.204 = 20.4 px — один визуальный размер шрифта.
CAPTION_MZ_0X7BE = f"""
      <g transform="translate(59.35 160)">
        <g transform="scale(0.17)">{VEC_MZ_PATHS}</g>
      </g>
      <g transform="translate(103.39 160) scale(0.204)">{VEC_0X7BE_PATHS}</g>
"""


def plane_fill(cx: float, cy: float, scale: float, *, glitch: bool, fill: str = "url(#plane)") -> str:
    body = (
        f'<path d="{TG_PLANE}" fill="{fill}" '
        f'transform="translate({cx} {cy}) scale({scale}) translate(-12 -11.5)"/>'
    )
    if not glitch:
        return body
    layers = (
        f'<path d="{TG_PLANE}" fill="#FF2BD6" fill-opacity=".52" '
        f'transform="translate({cx + 3.0} {cy + 1.8}) scale({scale}) translate(-12 -11.5)"/>'
        f'<path d="{TG_PLANE}" fill="#7B5CFF" fill-opacity=".62" '
        f'transform="translate({cx - 3.0} {cy - 1.8}) scale({scale}) translate(-12 -11.5)"/>'
    )
    return layers + body


def variant_g1() -> tuple[str, str]:
    """G1 · Тайл — сплошной неоновый гептагон, самолётик Telegram вырезан внутри."""
    def dark_plane(scale: float, fill: str = "#070A1E") -> str:
        return (
            f'<path d="{TG_PLANE}" fill="{fill}" '
            f'transform="translate(120 123) scale({scale}) translate(-12 -11.5)"/>'
        )

    full = f"""
    <polygon points="{HEPTA}" fill="url(#neon)" stroke="url(#neon)" stroke-opacity=".22" stroke-width="14" stroke-linejoin="miter"/>
    <polygon points="{HEPTA}" fill="url(#neon)"/>
    {dark_plane(5.9)}
    <path d="M22 44 V22 H44" fill="none" stroke="#00F0FF" stroke-width="3"/>
    <path d="M218 196 V218 H196" fill="none" stroke="#FF2BD6" stroke-width="3"/>
    """
    small = f"""
    <polygon points="{HEPTA}" fill="url(#neon)" stroke="url(#neon)" stroke-opacity=".25" stroke-width="14" stroke-linejoin="miter"/>
    <polygon points="{HEPTA}" fill="url(#neon)"/>
    {dark_plane(6.5)}
    """
    return full, small


def variant_g2() -> tuple[str, str]:
    """G2 · Контур — неоновый гептагон-контур, внутри оригинальный самолётик Telegram."""
    full = f"""
    <g fill="none" stroke-linejoin="miter">
      <polygon points="{HEPTA}" stroke="url(#neon)" stroke-opacity=".22" stroke-width="22"/>
      <polygon points="{HEPTA}" stroke="url(#neon)" stroke-width="11"/>
      <polygon points="{HEPTA}" stroke="#00F0FF" stroke-opacity=".35" stroke-width="3"
               transform="translate(120 123) scale(.82) translate(-120 -123)"/>
    </g>
    """ + plane_fill(120, 121, 5.3, glitch=True)
    full += """
    <path d="M22 44 V22 H44" fill="none" stroke="#00F0FF" stroke-width="3"/>
    <path d="M218 196 V218 H196" fill="none" stroke="#FF2BD6" stroke-width="3"/>
    """
    small = f"""
    <polygon points="{HEPTA}" fill="none" stroke="url(#neon)" stroke-opacity=".25" stroke-width="20" stroke-linejoin="miter"/>
    <polygon points="{HEPTA}" fill="none" stroke="url(#neon)" stroke-width="13" stroke-linejoin="miter"/>
    """ + plane_fill(120, 122, 5.9, glitch=False)
    return full, small


def variant_g3() -> tuple[str, str]:
    """G3 · Клеймо F1 — полный агит-тайл: гептагон, самолётик, чёрточка, 0x7BE, наклон −6°."""
    # Прозрачный фон: без плитки, засветок, сетки и угловых меток. Только сам знак,
    # чуть крупнее (scale 1.04), чтобы занимать больше места в иконке.
    full = f"""
    <g transform="translate(120 120) scale(1.04) translate(-120 -120)">
      <polygon points="{HEPTA}" fill="url(#neon)" stroke="url(#neon)" stroke-opacity=".22" stroke-width="14" stroke-linejoin="miter"/>
      <polygon points="{HEPTA}" fill="url(#neon)"/>
      <g transform="rotate(-6 120 125)" fill="#070A1E">
        <g transform="translate(120 100)">
          <g transform="scale(4.15)">
            <g transform="translate(-12 -11.5)">
              <path d="{TG_PLANE}"/>
            </g>
          </g>
        </g>
        <rect x="82" y="148" width="76" height="5.5"/>
        {CAPTION_MZ_0X7BE}
      </g>
    </g>
    """
    small = f"""
    <g transform="translate(120 120) scale(1.04) translate(-120 -120)">
      <polygon points="{HEPTA}" fill="url(#neon)" stroke="url(#neon)" stroke-opacity=".25" stroke-width="14" stroke-linejoin="miter"/>
      <polygon points="{HEPTA}" fill="url(#neon)"/>
      <path d="{TG_PLANE}" fill="#070A1E" transform="translate(120 123) scale(6.2) translate(-12 -11.5)"/>
    </g>
    """
    return full, small


VARIANTS = [
    ("G1-tile", "G1 · Тайл с самолётиком", "Неоновый гептагон (клеймо) + оригинальный самолётик Telegram", variant_g1),
    ("G2-contour", "G2 · Контур с самолётиком", "Неоновый контур гептагона + самолётик Telegram с глитчем", variant_g2),
    ("G3-f1-stamp", "G3 · F1 с подписью MZ 0x7BE", "Гептагон + самолётик Telegram + чёрточка + подпись MZ 0x7BE, наклон −6°", variant_g3),
]


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    font_title = load_font("consolab.ttf", 26)
    font_mono = load_font("consola.ttf", 17)
    font_small = load_font("consola.ttf", 13)
    font_big = load_font("consolab.ttf", 34)

    card_w, card_h = 780, 430
    sheet = Image.new("RGBA", (1600, 84 + 2 * card_h + 20), (5, 5, 16, 255))
    draw = ImageDraw.Draw(sheet)
    draw.text((28, 22), "TELEGATE · самолётик Telegram в нашем клейме (гептагон F1) · Neon Cyberpunk v1.0",
              font=font_big, fill=(0, 240, 255, 255))
    draw.text((28, 58), "слева — 256 px, справа — реальные 48/32/24/16 px и увеличение; для 16/24/32 отдельный упрощённый SVG",
              font=font_mono, fill=(140, 160, 232, 255))

    for idx, (slug, title, desc, builder) in enumerate(VARIANTS):
        full_svg, small_svg = builder()
        vdir = OUT / slug
        vdir.mkdir(parents=True, exist_ok=True)
        full_path = vdir / "icon.svg"
        small_path = vdir / "icon-small.svg"
        transparent = slug == "G3-f1-stamp"
        full_path.write_text(doc(full_svg, grid=not transparent, background=not transparent), encoding="utf-8")
        small_path.write_text(doc(small_svg, grid=False, background=not transparent), encoding="utf-8")

        icon256 = render_svg(full_path, 256)
        icon256.save(vdir / "icon-256.png")
        render_svg(full_path, 512).save(vdir / "icon-512.png")

        smalls = {}
        for s in (16, 24, 32, 48):
            src = small_path if s <= 32 else full_path
            img = render_svg(src, s)
            smalls[s] = img
            img.save(vdir / f"icon-{s}.png")

        mini = Image.new("RGBA", (780, 150), (7, 10, 30, 255))
        md = ImageDraw.Draw(mini)
        md.text((20, 8), f"{slug} · 48 / 32 / 24 / 16 (реальные) · 32×4 / 16×8 (увеличено)",
                font=font_small, fill=(140, 160, 232, 255))
        x = 20
        for s in (48, 32, 24, 16):
            mini.alpha_composite(smalls[s], (x, 44))
            md.text((x, 114), str(s), font=font_small, fill=(140, 160, 232, 255))
            x += s + 26
        mini.alpha_composite(smalls[32].resize((128, 128), Image.NEAREST), (420, 16))
        mini.alpha_composite(smalls[16].resize((128, 128), Image.NEAREST), (590, 16))
        md.text((420, 122), "32×4", font=font_small, fill=(140, 160, 232, 255))
        md.text((590, 122), "16×8", font=font_small, fill=(140, 160, 232, 255))
        mini.save(vdir / "small-sheet.png")

        col = idx % 2
        row = idx // 2
        cx = 12 + col * (card_w + 8)
        cy = 84 + row * card_h
        draw.rectangle((cx, cy, cx + card_w, cy + card_h - 12), fill=(7, 10, 30, 255), outline=(26, 37, 80, 255), width=2)
        draw.text((cx + 22, cy + 16), title, font=font_title, fill=(0, 240, 255, 255))
        draw.text((cx + 22, cy + 50), desc, font=font_mono, fill=(140, 160, 232, 255))
        sheet.alpha_composite(icon256, (cx + 22, cy + 92))
        draw.text((cx + 22, cy + 356), "256 px · полная версия", font=font_small, fill=(108, 125, 181, 255))
        sx = cx + 316
        draw.text((sx, cy + 92), "48 / 32 / 24 / 16 px", font=font_small, fill=(159, 176, 240, 255))
        x = sx
        for s in (48, 32, 24, 16):
            sheet.alpha_composite(smalls[s], (x, cy + 122))
            x += s + 16
        draw.text((sx, cy + 188), "16 px × 5", font=font_small, fill=(159, 176, 240, 255))
        sheet.alpha_composite(smalls[16].resize((80, 80), Image.NEAREST), (sx, cy + 210))
        draw.text((sx + 104, cy + 188), "32 px × 2.5", font=font_small, fill=(159, 176, 240, 255))
        sheet.alpha_composite(smalls[32].resize((80, 80), Image.NEAREST), (sx + 104, cy + 210))
        print("variant", slug, "->", vdir)

    sheet.convert("RGB").save(OUT / "preview-plane.png")
    print("preview:", OUT / "preview-plane.png")


if __name__ == "__main__":
    main()
