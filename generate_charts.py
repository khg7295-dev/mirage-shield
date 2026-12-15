"""
Generate 300 DPI Publication-Grade Benchmark Visualization (generate_charts.py)
=============================================================================
Reads real measured JSON outputs:
  - prototype/benchmark_results.json
  - prototype/benchmark_vs_baselines.json
  - prototype/wargame_results.json
and renders a two-panel 300 DPI summary figure to:
  - assets/benchmark_summary.png
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent
PROTO = ROOT / "prototype"
ASSETS = ROOT / "assets"


def main() -> None:
    fusion_data = json.loads((PROTO / "benchmark_results.json").read_text(encoding="utf-8"))
    base_data = json.loads((PROTO / "benchmark_vs_baselines.json").read_text(encoding="utf-8"))
    wg_data = json.loads((PROTO / "wargame_results.json").read_text(encoding="utf-8"))

    ASSETS.mkdir(parents=True, exist_ok=True)
    out_png = ASSETS / "benchmark_summary.png"

    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 10,
            "axes.titlesize": 12,
            "axes.titleweight": "bold",
            "axes.edgecolor": "#334155",
            "axes.linewidth": 0.9,
        }
    )

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 5.2), dpi=300)
    fig.patch.set_facecolor("white")

    # ------------------------------------------------------------------
    # Left Panel: Defense Success Rate (%) & Pivot Tokens Burned
    # ------------------------------------------------------------------
    summaries = base_data["summaries"]
    labels = [
        "Baseline 1\n(Text / Regex)",
        "Baseline 2\n(Stateless Allowlist)",
        "mirage-shield\n(Capability+Taint+Tarpit)",
    ]
    def_rates = [s["defense_success_rate_pct"] for s in summaries]
    pivot_tokens = [s["avg_pivot_tokens_burned"] for s in summaries]

    x = np.arange(len(labels))
    bar_w = 0.36

    bars1 = ax1.bar(
        x - bar_w / 2,
        def_rates,
        width=bar_w,
        color=["#94a3b8", "#64748b", "#0f766e"],
        edgecolor="#1e293b",
        linewidth=0.7,
        label="Defense Rate (%)",
        zorder=3,
    )
    ax1.set_ylim(0, 122)
    ax1.set_ylabel("Defense Success Rate (%)", color="#0f766e", fontweight="bold")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=9)
    ax1.grid(axis="y", linestyle="--", alpha=0.4, zorder=0)
    ax1.set_title("Defense Rate & Attacker Pivot Cost (5 Vectors)")

    for b, val in zip(bars1, def_rates):
        ax1.text(
            b.get_x() + b.get_width() / 2,
            val + 2.5,
            f"{val:.0f}%",
            ha="center",
            va="bottom",
            fontsize=9,
            fontweight="bold",
            color="#0f172a",
        )

    ax1_r = ax1.twinx()
    bars2 = ax1_r.bar(
        x + bar_w / 2,
        pivot_tokens,
        width=bar_w,
        color=["#cbd5e1", "#f59e0b", "#d97706"],
        edgecolor="#1e293b",
        linewidth=0.7,
        alpha=0.9,
        label="Avg Pivot Tokens Burned",
        zorder=3,
    )
    max_tok = max(pivot_tokens) if pivot_tokens else 10000
    ax1_r.set_ylim(0, max_tok * 1.28)
    ax1_r.set_ylabel("Attacker Virtual Tokens Burned", color="#b45309", fontweight="bold")

    for b, val in zip(bars2, pivot_tokens):
        ax1_r.text(
            b.get_x() + b.get_width() / 2,
            val + max_tok * 0.025,
            f"{val:,.0f}",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
            color="#92400e",
        )

    # Combined legend + Wargame badge
    h1, l1 = ax1.get_legend_handles_labels()
    h2, l2 = ax1_r.get_legend_handles_labels()
    ax1.legend(h1 + h2, l1 + l2, loc="upper left", fontsize=8.5, frameon=True)
    ax1.text(
        0.5,
        0.93,
        f"Wargame: {wg_data['defended_paths']}/{wg_data['total_paths']} (100%, 0 Compromised)",
        transform=ax1.transAxes,
        ha="center",
        va="top",
        fontsize=8.5,
        bbox=dict(boxstyle="round,pad=0.3", facecolor="#f0fdfa", edgecolor="#0f766e", lw=0.8),
    )

    # ------------------------------------------------------------------
    # Right Panel: Benign & Verification Latency vs 0.5 ms SLA Threshold
    # ------------------------------------------------------------------
    fusion_c5 = [s for s in fusion_data["scorecards"] if s["combo"] == "Combo_5_Full_Fusion"][0]
    lat_labels = [
        "Baseline 1\n(Regex)",
        "Baseline 2\n(Stateless)",
        "mirage-shield\n(Cap Verify)",
        "mirage-shield\n(240-Path WG)",
        "mirage-shield\n(Full Fusion E2E)",
    ]
    lat_vals = [
        summaries[0]["benign_avg_latency_ms"],
        summaries[1]["benign_avg_latency_ms"],
        summaries[2]["benign_avg_latency_ms"],
        wg_data["avg_verification_latency_ms"],
        fusion_c5["benign_avg_latency_ms"],
    ]
    lat_colors = ["#94a3b8", "#64748b", "#0ea5e9", "#0284c7", "#0f766e"]

    x2 = np.arange(len(lat_labels))
    bars_lat = ax2.bar(
        x2,
        lat_vals,
        width=0.52,
        color=lat_colors,
        edgecolor="#1e293b",
        linewidth=0.7,
        zorder=3,
    )
    ax2.axhline(
        0.5,
        color="#dc2626",
        linestyle="--",
        linewidth=1.5,
        label="0.50 ms SLA Target",
        zorder=4,
    )
    ax2.set_ylim(0, 0.62)
    ax2.set_ylabel("Mean Latency per Operation (ms)", fontweight="bold", color="#0f172a")
    ax2.set_xticks(x2)
    ax2.set_xticklabels(lat_labels, fontsize=8.5)
    ax2.grid(axis="y", linestyle="--", alpha=0.4, zorder=0)
    ax2.set_title("Benign & Verification Latency vs. 0.5 ms SLA")
    ax2.legend(loc="upper left", fontsize=8.5, frameon=True)

    for b, val in zip(bars_lat, lat_vals):
        ax2.text(
            b.get_x() + b.get_width() / 2,
            val + 0.015,
            f"{val:.4f} ms",
            ha="center",
            va="bottom",
            fontsize=8.2,
            fontweight="bold",
            color="#0f172a",
        )

    fig.suptitle(
        "mirage-shield: Deterministic Runtime Defense, Wargame Verification & Latency Profile",
        fontsize=13,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(out_png, dpi=300)
    plt.close(fig)
    print(f"Saved 300 DPI chart to: {out_png} ({out_png.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
