"""Create report/presentation figures from evaluation/reports/*.json (real results only)."""
import json

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import FancyBboxPatch

from config import settings as S

R = S.REPORT_DIR
mr = json.load(open(R / "model_report.json")); dr = json.load(open(R / "dataset_report.json"))
NAVY, ACC = "#0b1628", "#1d6fa5"
plt.rcParams.update({"font.size": 11, "axes.spines.top": False, "axes.spines.right": False})


def class_dist():
    fig, ax = plt.subplots(1, 2, figsize=(10, 4))
    fc = dr["final_class_counts"]
    ax[0].bar(fc.keys(), fc.values(), color=["#2e8b57", "#c0392b"]); ax[0].set_title("Class distribution (cleaned, n=%s)" % f"{dr['final_rows']:,}")
    sc = dr["split_class_counts"]; x = np.arange(3); w = .38
    ax[1].bar(x - w / 2, [sc[s]["legitimate"] for s in sc], w, label="legitimate", color="#2e8b57")
    ax[1].bar(x + w / 2, [sc[s]["phishing"] for s in sc], w, label="phishing/spam", color="#c0392b")
    ax[1].set_xticks(x, list(sc)); ax[1].set_title("Stratified train / validation / test"); ax[1].legend()
    fig.tight_layout(); fig.savefig(R / "fig_class_distribution.png", dpi=160); plt.close(fig)


def comparison():
    names = list(mr["models"]); metrics = ["precision", "recall", "f1", "roc_auc"]
    fig, ax = plt.subplots(figsize=(9, 4.2)); w = .2
    for i, m in enumerate(metrics):
        vals = [mr["models"][n]["test"][m] for n in names]
        b = ax.bar(np.arange(len(names)) + i * w, vals, w, label=m.upper().replace("_", "-"))
        for r, v in zip(b, vals): ax.text(r.get_x() + w / 2, v + .002, f"{v:.3f}", ha="center", fontsize=7.5)
    ax.set_xticks(np.arange(len(names)) + 1.5 * w, names); ax.set_ylim(.9, 1.01); ax.set_title("Test-set comparison (phishing class)"); ax.legend(ncol=4, loc="lower right")
    fig.tight_layout(); fig.savefig(R / "fig_model_comparison.png", dpi=160); plt.close(fig)


def confusion():
    fig, axs = plt.subplots(1, 3, figsize=(12, 3.8))
    for ax, n in zip(axs, mr["models"]):
        cm = np.array(mr["models"][n]["test"]["confusion_matrix"]); ax.imshow(cm, cmap="Blues")
        for (i, j), v in np.ndenumerate(cm): ax.text(j, i, f"{v:,}", ha="center", va="center", color="white" if v > cm.max() / 2 else "black")
        ax.set_xticks([0, 1], ["Pred legit", "Pred phish"]); ax.set_yticks([0, 1], ["True legit", "True phish"]); ax.set_title(n, fontsize=10)
    fig.tight_layout(); fig.savefig(R / "fig_confusion_matrices.png", dpi=160); plt.close(fig)


def roc():
    fig, ax = plt.subplots(figsize=(5.5, 4.5))
    for n, r in mr["models"].items(): ax.plot(r["test"]["roc_fpr"], r["test"]["roc_tpr"], label=f"{n} (AUC {r['test']['roc_auc']:.4f})")
    ax.plot([0, 1], [0, 1], "--", color="grey"); ax.set_xlabel("False positive rate"); ax.set_ylabel("True positive rate"); ax.set_title("ROC curves (test set)"); ax.legend(fontsize=8)
    fig.tight_layout(); fig.savefig(R / "fig_roc.png", dpi=160); plt.close(fig)


def architecture():
    fig, ax = plt.subplots(figsize=(12, 5.2)); ax.axis("off"); ax.set_xlim(0, 12); ax.set_ylim(0, 5.2)
    def box(x, y, w, h, t, c="#dbeafe"):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.05", fc=c, ec="#1e3a5f")); ax.text(x + w / 2, y + h / 2, t, ha="center", va="center", fontsize=9)
    def arr(x1, y1, x2, y2): ax.annotate("", (x2, y2), (x1, y1), arrowprops=dict(arrowstyle="->", color="#1e3a5f"))
    box(.2, 2.1, 1.6, 1, "Email input\n(sender, subject,\nbody)", "#e5e7eb"); box(2.2, 2.1, 1.6, 1, "Parser\n(sender, URLs,\nanchors)")
    box(4.4, 3.7, 2.6, 1.1, "ML pipeline\nclean → TF-IDF + numeric\nfeatures → Logistic Regr.", "#d1fae5"); box(4.4, 0.4, 2.6, 2.7, "Rule engine\nSender analyser\nKeyword / intent analyser\nURL analyser (offline)\nRisk scorer (0-100)", "#fef3c7")
    box(7.6, 2.1, 2.0, 1, "Decision policy\n(transparent,\nno averaging)", "#fde2e2"); box(10, 2.1, 1.8, 1, "Verdict +\nexplanation +\naction", "#e5e7eb")
    arr(1.8, 2.6, 2.2, 2.6); arr(3.8, 2.8, 4.4, 4.2); arr(3.8, 2.4, 4.4, 1.8); arr(7, 4.2, 7.6, 2.9); arr(7, 1.8, 7.6, 2.4); arr(9.6, 2.6, 10, 2.6)
    ax.text(6, .05, "Optional (offline-independent): AI comparison module (API or manual CSV) used only for the ten-email academic comparison", ha="center", fontsize=8, style="italic")
    fig.tight_layout(); fig.savefig(R / "fig_architecture.png", dpi=160); plt.close(fig)


if __name__ == "__main__":
    for f in (class_dist, comparison, confusion, roc, architecture): f()
    print("figures written to", R)
