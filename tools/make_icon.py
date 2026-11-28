"""生成 DHCP 数据包分析的 logo 和 Windows 图标。

用法（需要 Pillow）：
    python tools/make_icon.py

产物：
    assets/logo.png        1024x1024，用于文档
    assets/logo-256.png    256x256，用于窗口图标和在界面里显示
    assets/dhcp-lens.ico   多尺寸 Windows 图标（16/24/32/48/64/128/256）
"""

from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
S = 1024

BLUE_TOP = (59, 130, 246, 255)
BLUE_BOTTOM = (29, 64, 175, 255)
WHITE = (255, 255, 255, 255)
LENS_FILL = (240, 247, 255, 255)
GREEN = (34, 197, 94, 255)
AMBER = (245, 158, 11, 255)
RED = (239, 68, 68, 255)


def rounded_tile() -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        [40, 40, S - 40, S - 40], radius=210, fill=255
    )

    gradient = Image.new("RGBA", (S, S))
    draw = ImageDraw.Draw(gradient)
    for y in range(S):
        t = y / (S - 1)
        color = tuple(
            int(BLUE_TOP[i] * (1 - t) + BLUE_BOTTOM[i] * t) for i in range(3)
        ) + (255,)
        draw.line([(0, y), (S, y)], fill=color)

    img.paste(gradient, (0, 0), mask)
    return img


def draw_logo() -> Image.Image:
    img = rounded_tile()
    d = ImageDraw.Draw(img)

    # 放大镜手柄（先画，让镜框压住接头）
    d.line([(612, 612), (838, 838)], fill=WHITE, width=104)
    for x, y in [(612, 612), (838, 838)]:
        d.ellipse([x - 52, y - 52, x + 52, y + 52], fill=WHITE)

    # 镜框
    d.ellipse([200, 200, 700, 700], fill=WHITE)
    d.ellipse([258, 258, 642, 642], fill=LENS_FILL)

    # 镜头里 4 个点 = DISCOVER / OFFER / REQUEST / ACK
    for x, color in [(322, GREEN), (400, GREEN), (478, AMBER), (556, RED)]:
        d.ellipse([x - 36, 414, x + 36, 486], fill=color)

    return img


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    logo = draw_logo()

    logo.save(ASSETS / "logo.png")
    logo.resize((256, 256), Image.LANCZOS).save(ASSETS / "logo-256.png")
    logo.save(
        ASSETS / "dhcp-lens.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print("wrote:", ASSETS / "logo.png", ASSETS / "logo-256.png", ASSETS / "dhcp-lens.ico")


if __name__ == "__main__":
    main()
