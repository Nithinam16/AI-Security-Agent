"""
Generate NSL-KDD EDA notebook: eda_nsl_kdd.ipynb
Run: python generate_eda_notebook.py
"""
import json, sys

# ── helpers ──────────────────────────────────────────────────────────────────
def md(src):
    return {"cell_type": "markdown", "metadata": {}, "source": src}

def code(src, tags=None):
    meta = {"tags": tags} if tags else {}
    return {
        "cell_type": "code",
        "execution_count": None,
        "metadata": meta,
        "outputs": [],
        "source": src,
    }

# ── NSL-KDD column names (41 features + label + difficulty_level) ─────────────
NSL_COLS = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes",
    "land","wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate","dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate","dst_host_serror_rate","dst_host_srv_serror_rate",
    "dst_host_rerror_rate","dst_host_srv_rerror_rate","label","difficulty_level",
]

ATTACK_MAP = """\
ATTACK_MAP = {
    'normal': 'Normal',
    # DoS
    'back':'DoS','land':'DoS','neptune':'DoS','pod':'DoS','smurf':'DoS',
    'teardrop':'DoS','apache2':'DoS','udpstorm':'DoS','processtable':'DoS','mailbomb':'DoS',
    # Probe
    'ipsweep':'Probe','nmap':'Probe','portsweep':'Probe','satan':'Probe',
    'mscan':'Probe','saint':'Probe',
    # R2L
    'ftp_write':'R2L','guess_passwd':'R2L','imap':'R2L','multihop':'R2L',
    'phf':'R2L','spy':'R2L','warezclient':'R2L','warezmaster':'R2L',
    'sendmail':'R2L','named':'R2L','snmpgetattack':'R2L','snmpguess':'R2L',
    'worm':'R2L','xlock':'R2L','xsnoop':'R2L','httptunnel':'R2L',
    # U2R
    'buffer_overflow':'U2R','loadmodule':'U2R','perl':'U2R','rootkit':'U2R',
    'ps':'U2R','sqlattack':'U2R','xterm':'U2R',
}
"""

# ── CELLS ─────────────────────────────────────────────────────────────────────
cells = []

# ── Title ─────────────────────────────────────────────────────────────────────
cells.append(md(
    "# NSL-KDD Intrusion Detection System — EDA\n"
    "> **AI-Powered IDS Project · Phase 1 (Week 3)**  \n"
    "> Notebook covers: data loading, class distribution, correlation analysis, "
    "data quality checks, and statistical summary.\n\n"
    "---"
))

# ── SECTION 1: Setup & imports ────────────────────────────────────────────────
cells.append(md("## 1 · Setup & Imports"))
cells.append(code(
    "import pandas as pd\n"
    "import numpy as np\n"
    "import matplotlib.pyplot as plt\n"
    "import seaborn as sns\n"
    "import warnings\n"
    "warnings.filterwarnings('ignore')\n\n"
    "pd.set_option('display.max_columns', 50)\n"
    "pd.set_option('display.float_format', '{:.4f}'.format)\n"
    "sns.set_theme(style='whitegrid', palette='muted', font_scale=1.1)\n"
    "plt.rcParams['figure.dpi'] = 120\n\n"
    "print('Libraries loaded ✓')"
))

# ── SECTION 2: Data Loading ───────────────────────────────────────────────────
cells.append(md(
    "## 2 · Data Loading\n\n"
    "NSL-KDD has **41 features + label + difficulty_level** (43 columns total).  \n"
    "Download from: https://www.unb.ca/cic/datasets/nsl.html  \n"
    "Expected files: `KDDTrain+.txt` / `KDDTest+.txt` (tab or comma separated, no header)."
))
cells.append(code(
    "NSL_COLS = " + repr(NSL_COLS) + "\n\n"
    "# ── Load datasets ──────────────────────────────────────────────────────\n"
    "TRAIN_PATH = 'KDDTrain+.txt'   # change path if needed\n"
    "TEST_PATH  = 'KDDTest+.txt'\n\n"
    "train = pd.read_csv(TRAIN_PATH, header=None, names=NSL_COLS)\n"
    "test  = pd.read_csv(TEST_PATH,  header=None, names=NSL_COLS)\n\n"
    "print(f'Train shape: {train.shape}')\n"
    "print(f'Test  shape: {test.shape}')\n"
    "train.head(3)"
))

# ── SECTION 3: Attack class mapping ──────────────────────────────────────────
cells.append(md(
    "## 3 · Class Distribution & Imbalance\n\n"
    "NSL-KDD labels are specific attack names (e.g. `neptune`, `smurf`).  \n"
    "Map them to the 5 canonical categories: **Normal, DoS, Probe, R2L, U2R**."
))
cells.append(code(
    ATTACK_MAP + "\n"
    "train['attack_cat'] = train['label'].str.strip('.').map(ATTACK_MAP).fillna('Other')\n"
    "test['attack_cat']  = test['label'].str.strip('.').map(ATTACK_MAP).fillna('Other')\n\n"
    "# Verify no unmapped labels\n"
    "unmapped = train[train['attack_cat'] == 'Other']['label'].unique()\n"
    "if len(unmapped):\n"
    "    print(f'⚠️  Unmapped labels in train: {unmapped}')\n"
    "else:\n"
    "    print('All labels mapped ✓')\n\n"
    "train['attack_cat'].value_counts()"
))

cells.append(code(
    "# ── Bar chart: class counts ───────────────────────────────────────────\n"
    "ORDER = ['Normal', 'DoS', 'Probe', 'R2L', 'U2R']\n"
    "COLORS = ['#2ecc71', '#e74c3c', '#f39c12', '#9b59b6', '#3498db']\n\n"
    "fig, axes = plt.subplots(1, 2, figsize=(14, 5))\n\n"
    "# Count plot\n"
    "counts = train['attack_cat'].value_counts().reindex(ORDER)\n"
    "axes[0].bar(ORDER, counts.values, color=COLORS, edgecolor='white', linewidth=0.8)\n"
    "axes[0].set_title('Class Distribution — Count', fontweight='bold')\n"
    "axes[0].set_ylabel('Sample Count')\n"
    "for i, v in enumerate(counts.values):\n"
    "    axes[0].text(i, v + 200, f'{v:,}', ha='center', fontsize=9)\n\n"
    "# Percentage plot\n"
    "pcts = (counts / counts.sum() * 100).round(2)\n"
    "axes[1].bar(ORDER, pcts.values, color=COLORS, edgecolor='white', linewidth=0.8)\n"
    "axes[1].set_title('Class Distribution — Percentage (%)', fontweight='bold')\n"
    "axes[1].set_ylabel('Percentage')\n"
    "for i, v in enumerate(pcts.values):\n"
    "    axes[1].text(i, v + 0.3, f'{v:.1f}%', ha='center', fontsize=9)\n\n"
    "plt.tight_layout()\n"
    "plt.savefig('class_distribution.png', bbox_inches='tight')\n"
    "plt.show()\n\n"
    "print('\\n📊 Class distribution (%):')\n"
    "print(pcts.to_string())\n"
))

cells.append(md(
    "### ⚠️ Class Imbalance Analysis\n\n"
    "R2L and U2R are typically **<2% combined** of training data — "
    "severe minority classes. This causes standard accuracy metrics to be "
    "misleading. **Per-class F1-score is the correct evaluation metric.**\n\n"
    "Mitigation in Phase 2: SMOTE oversampling on train set only."
))
cells.append(code(
    "# Imbalance ratio: largest class vs smallest\n"
    "imb_ratio = counts.max() / counts.min()\n"
    "print(f'Imbalance ratio (max/min class): {imb_ratio:.1f}x')\n"
    "print()\n"
    "for cat in ORDER:\n"
    "    n = counts[cat]\n"
    "    p = pcts[cat]\n"
    "    flag = ' ⚠️  MINORITY' if p < 2.0 else ''\n"
    "    print(f'  {cat:<8}: {n:>7,} samples ({p:5.2f}%){flag}')"
))

# ── SECTION 4: Correlation heatmap ───────────────────────────────────────────
cells.append(md(
    "## 4 · Correlation Heatmap\n\n"
    "Compute Pearson correlation on numeric features.  \n"
    "Drop categorical columns (`protocol_type`, `service`, `flag`, `label`) before computing."
))
cells.append(code(
    "CAT_COLS = ['protocol_type', 'service', 'flag', 'label', 'attack_cat']\n"
    "num_train = train.drop(columns=CAT_COLS + ['difficulty_level'], errors='ignore')\n\n"
    "corr = num_train.corr()\n\n"
    "fig, ax = plt.subplots(figsize=(20, 16))\n"
    "mask = np.triu(np.ones_like(corr, dtype=bool))\n"
    "sns.heatmap(\n"
    "    corr, mask=mask, cmap='RdYlGn', center=0,\n"
    "    annot=False, fmt='.2f', linewidths=0.3,\n"
    "    vmin=-1, vmax=1, ax=ax\n"
    ")\n"
    "ax.set_title('Pearson Correlation Heatmap — Numeric Features', fontsize=14, fontweight='bold', pad=15)\n"
    "plt.tight_layout()\n"
    "plt.savefig('correlation_heatmap.png', bbox_inches='tight')\n"
    "plt.show()\n"
    "print('Heatmap saved ✓')"
))

# ── SECTION 5: Top correlated features with target ────────────────────────────
cells.append(md(
    "## 5 · Top 10 Features Correlated with Target Label\n\n"
    "Encode `attack_cat` as binary (Normal=0, Attack=1) for correlation analysis."
))
cells.append(code(
    "num_train2 = num_train.copy()\n"
    "num_train2['target'] = (train['attack_cat'] != 'Normal').astype(int)\n\n"
    "target_corr = num_train2.corr()['target'].drop('target').abs().sort_values(ascending=False)\n\n"
    "top10 = target_corr.head(10)\n\n"
    "fig, ax = plt.subplots(figsize=(10, 5))\n"
    "bars = ax.barh(top10.index[::-1], top10.values[::-1],\n"
    "               color=sns.color_palette('Blues_r', len(top10)))\n"
    "ax.set_xlabel('|Pearson Correlation| with target')\n"
    "ax.set_title('Top 10 Features Correlated with Attack Label', fontweight='bold')\n"
    "for bar, val in zip(bars, top10.values[::-1]):\n"
    "    ax.text(bar.get_width() + 0.005, bar.get_y() + bar.get_height()/2,\n"
    "            f'{val:.3f}', va='center', fontsize=9)\n"
    "plt.tight_layout()\n"
    "plt.savefig('top10_features.png', bbox_inches='tight')\n"
    "plt.show()\n\n"
    "print('Top 10 features by |correlation| with target:')\n"
    "print(top10.to_string())"
))

# ── SECTION 6: Data quality ───────────────────────────────────────────────────
cells.append(md(
    "## 6 · Data Quality Checks\n\n"
    "Check for: **missing values**, **duplicate rows**, and **outliers (IQR method)**."
))
cells.append(code(
    "print('=' * 55)\n"
    "print('MISSING VALUES')\n"
    "print('=' * 55)\n"
    "missing = train.isnull().sum()\n"
    "if missing.sum() == 0:\n"
    "    print('✅  No missing values found in training set.')\n"
    "else:\n"
    "    print('⚠️  Missing values detected:')\n"
    "    print(missing[missing > 0])\n\n"
    "print()\n"
    "print('=' * 55)\n"
    "print('DUPLICATE ROWS')\n"
    "print('=' * 55)\n"
    "n_dup = train.duplicated().sum()\n"
    "pct_dup = n_dup / len(train) * 100\n"
    "if n_dup > 0:\n"
    "    print(f'⚠️  {n_dup:,} duplicate rows found ({pct_dup:.2f}% of train set).')\n"
    "    print('   Recommendation: drop duplicates before training.')\n"
    "else:\n"
    "    print('✅  No duplicate rows found.')"
))
cells.append(code(
    "print('=' * 55)\n"
    "print('OUTLIER DETECTION (IQR method)')\n"
    "print('=' * 55)\n\n"
    "outlier_report = []\n"
    "for col in num_train.columns:\n"
    "    Q1 = num_train[col].quantile(0.25)\n"
    "    Q3 = num_train[col].quantile(0.75)\n"
    "    IQR = Q3 - Q1\n"
    "    if IQR == 0:\n"
    "        continue  # constant feature, skip\n"
    "    lo, hi = Q1 - 1.5 * IQR, Q3 + 1.5 * IQR\n"
    "    n_out = ((num_train[col] < lo) | (num_train[col] > hi)).sum()\n"
    "    if n_out > 0:\n"
    "        pct = n_out / len(num_train) * 100\n"
    "        outlier_report.append({'feature': col, 'outliers': n_out, 'pct': pct, 'Q1': Q1, 'Q3': Q3, 'IQR': IQR})\n\n"
    "orf = pd.DataFrame(outlier_report).sort_values('outliers', ascending=False)\n"
    "print(f'Features with outliers: {len(orf)} / {len(num_train.columns)}')\n"
    "print()\n"
    "if len(orf) > 0:\n"
    "    print(orf.head(15).to_string(index=False))\n"
    "    print()\n"
    "    flagged = orf[orf['pct'] > 10]\n"
    "    if len(flagged):\n"
    "        print(f'⚠️  {len(flagged)} features have >10% outlier rows — consider log-transform or clipping.')\n"
    "    else:\n"
    "        print('✅  No features with >10% outlier rows.')"
))

# ── SECTION 7: Statistical summary ───────────────────────────────────────────
cells.append(md(
    "## 7 · Statistical Summary\n\n"
    "Mean, std, min, max per numeric feature. Useful for spotting scale differences "
    "and confirming StandardScaler is needed in Phase 2."
))
cells.append(code(
    "stats = num_train.describe().T[['mean', 'std', 'min', 'max']].round(4)\n"
    "stats['range'] = stats['max'] - stats['min']\n"
    "stats['cv'] = (stats['std'] / stats['mean'].replace(0, np.nan)).round(4)  # coefficient of variation\n\n"
    "print(f'Shape: {stats.shape}  (features × stats)')\n"
    "print()\n"
    "print(stats.to_string())"
))
cells.append(code(
    "# Features with near-zero variance (low information)\n"
    "low_var = stats[stats['std'] < 0.001]\n"
    "if len(low_var):\n"
    "    print(f'⚠️  {len(low_var)} near-zero variance features (candidates for removal):')\n"
    "    print(low_var.index.tolist())\n"
    "else:\n"
    "    print('✅  No near-zero variance features.')\n\n"
    "# Features with very large range (need scaling)\n"
    "large_range = stats[stats['range'] > 1000].sort_values('range', ascending=False)\n"
    "print(f'\\n⚠️  {len(large_range)} features with range > 1000 (require StandardScaler):')\n"
    "print(large_range[['min','max','range']].to_string())"
))

# ── SECTION 8: Summary & next steps ─────────────────────────────────────────
cells.append(md(
    "## 8 · Data Quality Summary & Phase 2 Recommendations\n\n"
    "| Check | Result |\n"
    "| --- | --- |\n"
    "| Missing values | Run cell above to confirm |\n"
    "| Duplicate rows | Run cell above to confirm |\n"
    "| Class imbalance | R2L + U2R severely underrepresented → **SMOTE in Phase 2** |\n"
    "| Feature scaling | Many large-range numeric features → **StandardScaler in Phase 2** |\n"
    "| Categorical cols | `protocol_type`, `service`, `flag` → **encode in Phase 2** |\n"
    "| Outliers | IQR method — review >10% outlier features → **clip or log-transform** |\n\n"
    "### Next: Phase 2 — Feature Engineering & Preprocessing Pipeline\n"
    "- Encode categoricals\n"
    "- StandardScaler (fit on train only)\n"
    "- SMOTE on train set only\n"
    "- 70/15/15 stratified split\n"
    "- SelectKBest → top 20 features\n"
    "- Save `preprocessor.pkl`"
))

cells.append(code(
    "# Save artifacts list\n"
    "artifacts = ['class_distribution.png', 'correlation_heatmap.png', 'top10_features.png']\n"
    "print('Artifacts generated:')\n"
    "for a in artifacts:\n"
    "    print(f'  ✓ {a}')\n"
    "print('\\nPhase 1 EDA complete ✅')"
))

# ── ASSEMBLE notebook ─────────────────────────────────────────────────────────
notebook = {
    "nbformat": 4,
    "nbformat_minor": 5,
    "metadata": {
        "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
        "language_info": {"name": "python", "version": "3.10.0"},
    },
    "cells": cells,
}

OUT = "notebooks/eda_nsl_kdd.ipynb"
with open(OUT, "w") as f:
    json.dump(notebook, f, indent=1)

print(f"✅  Notebook written → {OUT}  ({len(cells)} cells)")
