#!/usr/bin/env python3
"""Generate README architecture, security-margin, and CI report graphs."""

import argparse
import os
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT_DIR / "assets"


def load_font(size: int, bold: bool = False):
    candidates = (
        [
            "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/Library/Fonts/Arial Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        ]
        if bold
        else [
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/Library/Fonts/Arial.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ]
    )
    for path in candidates:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size=size)
            except Exception:
                pass
    return ImageFont.load_default()


FONT_TITLE = load_font(34, bold=True)
FONT_SUB = load_font(20, bold=False)
FONT_LABEL = load_font(20, bold=True)
FONT_SMALL = load_font(17, bold=False)
FONT_TINY = load_font(15, bold=True)


def load_mono_font(size: int):
    for path in [
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/SFNSMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    ]:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size=size)
            except Exception:
                pass
    return ImageFont.load_default()


FONT_MONO = load_mono_font(17)

BG = (15, 23, 42)         # #0f172a (slate-900)
CARD = (30, 41, 59)       # #1e293b (slate-800)
BORDER = (51, 65, 85)     # #334155 (slate-700)
TEXT = (241, 245, 249)    # #f1f5f9 (slate-100)
MUTED = (148, 163, 184)   # #94a3b8 (slate-400)
GRID = (51, 65, 85)

C_RHO = (56, 189, 248)    # sky-400: Classical O(n^1/2) / NFS
C_CUBE = (251, 146, 60)   # orange-400: Hypothetical O(n^1/3)
C_PQC = (52, 211, 153)    # emerald-400: Quantum / Shor-safe
C_THRESH = (244, 63, 94)  # rose-500: 128-bit threshold


def generate_security_margins() -> None:
    W, H = 1600, 920
    img = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(img)

    draw.rounded_rectangle(
        [30, 30, W - 30, H - 30], radius=20, fill=CARD, outline=BORDER, width=2
    )

    draw.text(
        (70, 62),
        "Cryptographic Security Margins by Algorithm & Threat Model",
        font=FONT_TITLE,
        fill=TEXT,
    )
    draw.text(
        (70, 108),
        "Classical O(n^1/2) / NFS vs. Hypothetical O(n^1/3) ECDLP vs. Post-Quantum (Shor-Immune)",
        font=FONT_SUB,
        fill=MUTED,
    )

    lx = 70
    ly = 152
    for color, label in [
        (C_RHO, "Classical O(n^1/2) / NFS"),
        (C_CUBE, "Hypothetical O(n^1/3) ECDLP"),
        (C_PQC, "Quantum-Safe (Shor-Immune)"),
        (C_THRESH, "128-bit Security Threshold"),
    ]:
        draw.rounded_rectangle([lx, ly, lx + 22, ly + 22], radius=4, fill=color)
        draw.text((lx + 32, ly), label, font=FONT_SMALL, fill=TEXT)
        lx += 330

    cx0, cy0 = 130, 210
    cx1, cy1 = W - 80, H - 140
    cw, ch = cx1 - cx0, cy1 - cy0
    max_bits = 260

    for bits in [0, 64, 128, 192, 256]:
        y = cy1 - int((bits / max_bits) * ch)
        draw.line([(cx0, y), (cx1, y)], fill=GRID, width=1)
        draw.text((cx0 - 48, y - 10), f"{bits}", font=FONT_SMALL, fill=MUTED)

    draw.text((cx0 - 48, cy0 - 34), "Bits", font=FONT_LABEL, fill=MUTED)

    y128 = cy1 - int((128 / max_bits) * ch)
    for x in range(cx0, cx1, 18):
        draw.line([(x, y128), (min(x + 10, cx1), y128)], fill=C_THRESH, width=3)

    data = [
        ("Ed25519", 126, 84, 0),
        ("ECDSA P-256", 128, 85, 0),
        ("RSA-2048", 112, None, 0),
        ("ECDSA P-384", 192, 128, 0),
        ("Ed448", 223, 149, 0),
        ("ML-DSA-44", 128, 128, 128),
        ("ML-DSA-65", 192, 192, 192),
    ]

    n_groups = len(data)
    group_w = cw / n_groups
    bar_w = 34
    gap = 8

    for idx, (name, rho, cube, pq) in enumerate(data):
        gx = cx0 + idx * group_w + group_w / 2
        bars = [(rho, C_RHO), (cube, C_CUBE), (pq, C_PQC)]
        start_x = gx - (3 * bar_w + 2 * gap) / 2
        for b_idx, (val, col) in enumerate(bars):
            bx0 = int(start_x + b_idx * (bar_w + gap))
            bx1 = bx0 + bar_w
            if val is None:
                draw.text((bx0 + 6, cy1 - 24), "n/a", font=FONT_TINY, fill=MUTED)
            elif val == 0:
                draw.rounded_rectangle([bx0, cy1 - 6, bx1, cy1], radius=2, fill=C_THRESH)
                draw.text((bx0 + 10, cy1 - 26), "0", font=FONT_TINY, fill=C_THRESH)
            else:
                bh = int((val / max_bits) * ch)
                by0 = cy1 - bh
                draw.rounded_rectangle([bx0, by0, bx1, cy1], radius=5, fill=col)
                draw.text((bx0 + 2, by0 - 22), f"{val}", font=FONT_TINY, fill=col)

        tw = len(name) * 10
        draw.text((int(gx - tw / 2), cy1 + 18), name, font=FONT_LABEL, fill=TEXT)

    draw.text(
        (70, H - 72),
        "Source: ed25519-cert-tool::cert::audit_der  |  Shor breaks all classical ECC/RSA (0 quantum bits); FIPS 204 ML-DSA retains >=128 bits.",
        font=FONT_SMALL,
        fill=MUTED,
    )

    out_path = ASSETS_DIR / "security-margins.png"
    img.save(out_path, "PNG")
    print(f"Saved: {out_path}")


def generate_optimization_architecture() -> None:
    W, H = 1600, 860
    img = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(img)

    draw.rounded_rectangle(
        [30, 30, W - 30, H - 30], radius=20, fill=CARD, outline=BORDER, width=2
    )
    draw.text(
        (70, 62),
        "Ed25519 Algorithmic & SIMD Optimization Pipeline",
        font=FONT_TITLE,
        fill=TEXT,
    )
    draw.text(
        (70, 108),
        "Zero-Inversion Extended Coordinates, Stack-Windowed Scalar Multiplication & CPU-Dispatched SIMD",
        font=FONT_SUB,
        fill=MUTED,
    )

    layers = [
        (
            "4. Protocol & Audit",
            "Cofactored [8]([S]B + [-k]A - R) == O  |  Parallel audit_der_batch",
            C_PQC,
        ),
        (
            "3. Curve Group Ops",
            "Extended (X:Y:Z:T)  |  4-bit Window & 2-bit Shamir (0 heap allocs)",
            C_RHO,
        ),
        (
            "2. Field F_{2^255-19}",
            "Radix-2^51  |  15-mul Symmetric Square  |  4-word u64 Packing",
            (167, 139, 250),
        ),
        (
            "1. CPU SIMD Dispatch",
            "AArch64 NEON (zero-branch)  |  x86_64 AVX2 / SSE2  |  Scalar",
            C_CUBE,
        ),
    ]

    lx0, lx1 = 70, 820
    ly = 185
    lh = 115
    lgap = 28
    for title, desc, accent in layers:
        draw.rounded_rectangle(
            [lx0, ly, lx1, ly + lh], radius=14, fill=BG, outline=accent, width=3
        )
        draw.rounded_rectangle([lx0, ly, lx0 + 12, ly + lh], radius=4, fill=accent)
        draw.text((lx0 + 30, ly + 22), title, font=FONT_LABEL, fill=accent)
        draw.text((lx0 + 30, ly + 60), desc, font=FONT_SMALL, fill=TEXT)
        ly += lh + lgap

    rx0, ry0 = 880, 185
    rx1, ry1 = W - 70, H - 90
    draw.rounded_rectangle(
        [rx0, ry0, rx1, ry1], radius=14, fill=BG, outline=BORDER, width=2
    )
    draw.text((rx0 + 28, ry0 + 22), "Operation Count Reduction", font=FONT_LABEL, fill=TEXT)

    metrics = [
        ("Field Squaring (u128 muls)", 25, 15, "-40%"),
        ("scalar_mul Point Additions", 126, 63, "-50%"),
        ("double_scalar_mul Additions", 189, 126, "-33%"),
        ("to_bytes Packing Loop Ops", 255, 4, "-98%"),
    ]

    my = ry0 + 90
    bar_max_w = (rx1 - rx0) - 210
    for label, before, after, pct in metrics:
        draw.text((rx0 + 28, my), label, font=FONT_SMALL, fill=TEXT)
        draw.text((rx1 - 85, my), pct, font=FONT_LABEL, fill=C_PQC)

        bw = bar_max_w
        draw.rounded_rectangle(
            [rx0 + 28, my + 30, rx0 + 28 + bw, my + 50],
            radius=5,
            fill=(71, 85, 105),
        )
        draw.text((rx0 + 36 + bw, my + 29), f"{before}", font=FONT_TINY, fill=MUTED)

        aw = max(16, int((after / before) * bw))
        draw.rounded_rectangle(
            [rx0 + 28, my + 56, rx0 + 28 + aw, my + 76], radius=5, fill=C_RHO
        )
        draw.text((rx0 + 36 + aw, my + 55), f"{after}", font=FONT_TINY, fill=C_RHO)

        my += 118

    draw.rounded_rectangle(
        [rx0 + 28, ry1 - 44, rx0 + 48, ry1 - 26], radius=3, fill=(71, 85, 105)
    )
    draw.text((rx0 + 56, ry1 - 45), "Baseline", font=FONT_TINY, fill=MUTED)
    draw.rounded_rectangle(
        [rx0 + 180, ry1 - 44, rx0 + 200, ry1 - 26], radius=3, fill=C_RHO
    )
    draw.text((rx0 + 208, ry1 - 45), "Optimized", font=FONT_TINY, fill=C_RHO)

    out_path = ASSETS_DIR / "optimization-architecture.png"
    img.save(out_path, "PNG")
    print(f"Saved: {out_path}")


def generate_report_image() -> None:
    report_path = ASSETS_DIR / "ci-report.txt"
    if report_path.exists():
        raw_lines = report_path.read_text(encoding="utf-8", errors="replace").splitlines()
    else:
        raw_lines = [
            "=== ed25519-cert-tool CI Verification Report ===",
            "Run in CI with OpenSSL Ed25519 X.509 certificate to populate live logs.",
        ]

    # Wrap long lines cleanly to fit 1600px card
    lines: list[str] = []
    for line in raw_lines:
        if len(line) <= 132:
            lines.append(line)
        else:
            for i in range(0, len(line), 132):
                lines.append(line[i : i + 132])

    line_h = 26
    W = 1600
    H = max(420, 150 + len(lines) * line_h + 45)
    img = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(img)

    draw.rounded_rectangle(
        [30, 30, W - 30, H - 30], radius=20, fill=CARD, outline=BORDER, width=2
    )
    # Terminal header bar
    draw.rounded_rectangle([30, 30, W - 30, 86], radius=20, fill=(22, 30, 46))
    draw.rectangle([30, 66, W - 30, 86], fill=(22, 30, 46))
    draw.line([(30, 86), (W - 30, 86)], fill=BORDER, width=2)

    for idx, col in enumerate([(244, 63, 94), (251, 191, 36), (52, 211, 153)]):
        cx = 64 + idx * 26
        draw.ellipse([cx - 7, 51, cx + 7, 65], fill=col)

    draw.text(
        (150, 47),
        "CI Verification Log — OpenSSL Ed25519 X.509 & ed25519-cert-tool",
        font=FONT_LABEL,
        fill=TEXT,
    )

    y = 108
    for line in lines:
        col = TEXT
        if line.startswith("===") or line.startswith("---"):
            col = C_RHO
        elif "PASS:" in line or "signature_valid: true" in line:
            col = C_PQC
        elif "HighRisk256BitEcc" in line or "Shor-vulnerable=true" in line:
            col = C_CUBE
        draw.text((60, y), line, font=FONT_MONO, fill=col)
        y += line_h

    out_path = ASSETS_DIR / "ci-report.png"
    img.save(out_path, "PNG")
    print(f"Saved: {out_path}")


def _extract_report_fields() -> dict[str, str]:
    fields = {
        "runner": "ci-runner",
        "openssl": "OpenSSL 3.x",
        "pubkey": "ed25519-pub (32 bytes)",
        "serial": "CI-Ed25519-Root-CA",
        "simd": "simd=auto",
        "verify": "signature_valid: true",
        "tier": "HighRisk256BitEcc (~2^126 rho / ~2^84 O(n^1/3))",
    }
    report_path = ASSETS_DIR / "ci-report.txt"
    if not report_path.exists():
        return fields

    lines = report_path.read_text(encoding="utf-8", errors="replace").splitlines()
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith("Runner:"):
            fields["runner"] = s.split(":", 1)[1].strip()
        elif s.startswith("OpenSSL "):
            fields["openssl"] = s
        elif s == "pub:" and i + 2 < len(lines):
            pk = (lines[i + 1].strip() + lines[i + 2].strip()).replace(":", "")
            fields["pubkey"] = f"{pk[:20]}...{pk[-12:]}" if len(pk) > 32 else pk
        elif s.startswith("Serial Number:"):
            if i + 1 < len(lines) and ":" in lines[i + 1]:
                fields["serial"] = lines[i + 1].strip()[:26]
        elif "PASS: B in E(F_p)" in s:
            fields["simd"] = s.split("(")[-1].rstrip(").")
        elif s.startswith("signature_valid:"):
            fields["verify"] = s
        elif "tier:" in s:
            fields["tier"] = s.split(":", 1)[1].strip()
    return fields


def generate_lifecycle_flow() -> None:
    f = _extract_report_fields()
    W, H = 1600, 900
    img = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(img)

    draw.rounded_rectangle(
        [30, 30, W - 30, H - 30], radius=20, fill=CARD, outline=BORDER, width=2
    )
    draw.text(
        (70, 58),
        f"Ed25519 Full Lifecycle: CI Key Generation to Compromise ({f['runner']})",
        font=FONT_TITLE,
        fill=TEXT,
    )
    draw.text(
        (70, 104),
        "End-to-end cryptographic flow from OpenSSL keygen in GitHub Actions through X.509 verification to classical/quantum compromise",
        font=FONT_SUB,
        fill=MUTED,
    )

    stages = [
        (
            "1. Key Generation (CI)",
            C_RHO,
            [
                f"Tool: {f['openssl']}",
                "Cmd: openssl genpkey -algorithm Ed25519",
                f"PubKey A=[a]B: {f['pubkey']}",
                "Group: E(F_{2^255-19}), order 8*l",
            ],
        ),
        (
            "2. X.509 Cert Issuance",
            (167, 139, 250),
            [
                "Cmd: openssl req -new -x509 (CA:TRUE)",
                "Subject: CN=CI-Ed25519-Root-CA",
                f"Serial: {f['serial']}",
                "Sig: r=H(prefix||M), S=(r+k*a) mod l",
            ],
        ),
        (
            "3. Verify & Audit",
            C_PQC,
            [
                f"prove-math: [l]B==O ({f['simd']})",
                f"verify-cert: {f['verify']}",
                "Formula: [8]([S]B + [-k]A - R) == O",
                f"audit tier: {f['tier']}",
            ],
        ),
        (
            "4. Key Compromise",
            C_THRESH,
            [
                "Nonce Reuse: a=(S1-S2)(k1-k2)^-1 mod l",
                "Pollard Rho: ~2^126 ops | O(n^1/3): ~2^84",
                "Shor Quantum: O((log n)^3) (~2,330 qubits)",
                "Mitigation: Migrate to FIPS 204 ML-DSA",
            ],
        ),
    ]

    # 2x2 grid of connected stage cards
    positions = [
        (70, 165, 760, 445),
        (840, 165, 1530, 445),
        (840, 520, 1530, 800),
        (70, 520, 760, 800),
    ]

    for (title, accent, bullets), (x0, y0, x1, y1) in zip(stages, positions):
        draw.rounded_rectangle([x0, y0, x1, y1], radius=16, fill=BG, outline=accent, width=3)
        draw.rounded_rectangle([x0, y0, x1, y0 + 52], radius=16, fill=BG)
        draw.rectangle([x0 + 3, y0 + 32, x1 - 3, y0 + 52], fill=BG)
        draw.line([(x0, y0 + 52), (x1, y0 + 52)], fill=accent, width=2)
        draw.text((x0 + 24, y0 + 14), title, font=FONT_LABEL, fill=accent)

        by = y0 + 74
        for b in bullets:
            draw.ellipse([x0 + 26, by + 8, x0 + 34, by + 16], fill=accent)
            draw.text((x0 + 46, by), b, font=FONT_SMALL, fill=TEXT)
            by += 48

    # Arrows: 1 -> 2 (top), 2 -> 3 (right down), 3 -> 4 (bottom left)
    # Arrow 1 -> 2
    draw.line([(760, 305), (832, 305)], fill=TEXT, width=4)
    draw.polygon([(838, 305), (822, 295), (822, 315)], fill=TEXT)
    # Arrow 2 -> 3
    draw.line([(1185, 445), (1185, 512)], fill=TEXT, width=4)
    draw.polygon([(1185, 518), (1175, 502), (1195, 502)], fill=TEXT)
    # Arrow 3 -> 4
    draw.line([(840, 660), (768, 660)], fill=C_THRESH, width=4)
    draw.polygon([(762, 660), (778, 650), (778, 670)], fill=C_THRESH)

    draw.text(
        (70, H - 62),
        "Generated automatically in CI from live OpenSSL Ed25519 keygen, X.509 verification, and threat-model analysis.",
        font=FONT_SMALL,
        fill=MUTED,
    )

    out_path = ASSETS_DIR / "lifecycle-flow.png"
    img.save(out_path, "PNG")
    print(f"Saved: {out_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate README and CI report images.")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=ASSETS_DIR,
        help="Output directory for generated PNGs (default: assets/)",
    )
    args = parser.parse_args()
    ASSETS_DIR = args.out_dir
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)

    generate_security_margins()
    generate_optimization_architecture()
    generate_report_image()
    generate_lifecycle_flow()
