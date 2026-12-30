#!/usr/bin/env python3
"""Heatmap of matrix.csv: one row per client and variant, one column per Android image.

  python3 heatmap.py results/matrix.csv results/heatmap.svg [server_config]

Draws one server config (default: "default"). When a cell was run several times, it shows the label
all runs agreed on, or "unstable" with the counts if they did not.

Standard library only (writes SVG). Each cell is coloured by label and also says it in text, with
the selected group, so the figure does not rely on colour alone.
"""
import csv
import sys
from html import escape

LABELS = {  # label -> (fill, text colour, short text)
    "PQ_PROTECTED": ("#1a7f4b", "#ffffff", "PQ"),
    "PQ_CAPABLE_NOT_USED": ("#e6a23c", "#1f1f1f", "PQ offered, not used"),
    "CLASSICAL_ONLY": ("#c0392b", "#ffffff", "classical"),
    "UNKNOWN": ("#6b6b6b", "#ffffff", "handshake failed"),
    "NO_CLIENT_HELLO": ("#6b6b6b", "#ffffff", "no ClientHello"),
    "NO_CONNECTION": ("#9a9a9a", "#ffffff", "no connection"),
    "UNSTABLE": ("#5b3a8c", "#ffffff", "runs disagree"),
}
GROUP_SHORT = {"X25519MLKEM768": "X25519MLKEM768", "x25519": "X25519", "X25519": "X25519",
               "secp256r1": "P-256", "prime256v1": "P-256", "secp384r1": "P-384"}
IMAGE_ORDER = ["api34", "api35", "api36", "api37", "api38b"]


def main(src, dst, config="default"):
    allrows = [r for r in csv.DictReader(open(src)) if r.get("server_config", "default") == config]
    groups = {}
    for r in allrows:
        groups.setdefault((r["client"], r["variant"], r["image"]), []).append(r)
    rows = []
    for runs in groups.values():
        labels = [r["label"] for r in runs]
        r = dict(runs[0])
        if len(set(labels)) > 1:
            r["label"] = "UNSTABLE"
            r["selected_group_name"] = " · ".join(f"{LABELS.get(l, ('', '', l))[2]} ×{labels.count(l)}" for l in sorted(set(labels)))
        r["n_runs"] = len(runs)
        rows.append(r)
    if not rows:
        print(f"no rows for server config {config}")
        return
    groups_text = allrows[0].get("server_groups", "X25519MLKEM768:X25519")
    images = [k for k in IMAGE_ORDER if any(r["image"] == k for r in rows)]
    images += sorted({r["image"] for r in rows} - set(images))
    image_names = {r["image"]: r["android"] for r in rows}
    keys = []
    for r in rows:
        k = (r["client"], r["variant"])
        if k not in keys:
            keys.append(k)
    keys.sort(key=lambda k: (k[0], k[1] != "default"))
    names = {(r["client"], r["variant"]): r["client_label"] + ("" if r["variant"] == "default" else f" [{r['variant']}]")
             for r in rows}
    cell = {(r["client"], r["variant"], r["image"]): r for r in rows}

    left, top, cw, ch = 260, 90, 185, 46
    width = max(left + cw * len(images) + 20, 1060)
    height = top + ch * len(keys) + 150
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" font-family="Helvetica, Arial, sans-serif">',
           f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
           '<text x="20" y="30" font-size="18" font-weight="bold">Post-quantum key exchange by Android HTTP client</text>',
           f'<text x="20" y="52" font-size="12" fill="#444">TLS mirror on the host (OpenSSL), server groups {escape(groups_text)} '
           f'[{escape(config)}]; cell = label and selected group; n = runs per cell</text>']
    for j, img in enumerate(images):
        x = left + j * cw + cw / 2
        name = image_names.get(img, img)
        svg.append(f'<text x="{x}" y="{top - 22}" font-size="12" text-anchor="middle" font-weight="bold">{escape(name.split(" (")[0])}</text>')
        if " (" in name:
            svg.append(f'<text x="{x}" y="{top - 8}" font-size="11" text-anchor="middle" fill="#444">({escape(name.split(" (")[1])}</text>')
    for i, k in enumerate(keys):
        y = top + i * ch
        svg.append(f'<text x="{left - 10}" y="{y + ch / 2 + 4}" font-size="12" text-anchor="end">{escape(names[k])}</text>')
        for j, img in enumerate(images):
            x = left + j * cw
            r = cell.get((k[0], k[1], img))
            if r is None:
                svg.append(f'<rect x="{x + 2}" y="{y + 2}" width="{cw - 4}" height="{ch - 4}" fill="#f2f2f2"/>')
                svg.append(f'<text x="{x + cw / 2}" y="{y + ch / 2 + 4}" font-size="11" text-anchor="middle" fill="#888">not run</text>')
                continue
            fill, fg, short = LABELS.get(r["label"], ("#cccccc", "#000000", r["label"]))
            group = GROUP_SHORT.get(r["selected_group_name"], r["selected_group_name"])
            title = f'{names[k]} on {image_names.get(img, img)}: {r["label"]}; offered {r["offered_groups"]}; ' \
                    f'key shares {r["key_share_groups"]}; selected {r["selected_group_name"]}; {r["library_version"]}; {r["error"]}'
            svg.append(f'<g><title>{escape(title)}</title>'
                       f'<rect x="{x + 2}" y="{y + 2}" width="{cw - 4}" height="{ch - 4}" rx="3" fill="{fill}"/>'
                       f'<text x="{x + cw / 2}" y="{y + 20}" font-size="12" text-anchor="middle" fill="{fg}" font-weight="bold">{escape(short)}</text>'
                       f'<text x="{x + cw / 2}" y="{y + 35}" font-size="10" text-anchor="middle" fill="{fg}">{escape((group or "-")[:34])}'
                       f'{" (n=" + str(r["n_runs"]) + ")" if r["n_runs"] > 1 else ""}</text></g>')
    ly = top + ch * len(keys) + 30
    for n, (lab, (fill, fg, short)) in enumerate(LABELS.items()):
        lx = 20 + (n % 3) * 340
        yy = ly + (n // 3) * 26
        svg.append(f'<rect x="{lx}" y="{yy}" width="18" height="18" rx="3" fill="{fill}"/>'
                   f'<text x="{lx + 26}" y="{yy + 14}" font-size="12">{escape(lab)} ({escape(short)})</text>')
    svg.append("</svg>")
    with open(dst, "w") as f:
        f.write("\n".join(svg))
    print(f"wrote {dst}")


if __name__ == "__main__":
    a = sys.argv[1:]
    main(a[0] if a else "results/matrix.csv", a[1] if len(a) > 1 else "results/heatmap.svg", a[2] if len(a) > 2 else "default")
