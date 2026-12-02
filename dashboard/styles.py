"""Dark-navy cybersecurity theme (injected as CSS)."""
CSS = """
<style>
:root{--bg:#0b1628;--card:#12223d;--card2:#172b4d;--text:#e6edf7;--muted:#9fb0c8;--accent:#38bdf8;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;}
.stApp{background:var(--bg);color:var(--text);}
[data-testid="stSidebar"]{background:#09111f;border-right:1px solid #1d2f50;}
h1,h2,h3,h4{color:var(--text);letter-spacing:.2px;}
.pg-card{background:var(--card);border:1px solid #1f3560;border-radius:12px;padding:16px 18px;margin-bottom:12px;}
.pg-metric{font-size:2rem;font-weight:700;color:var(--accent);line-height:1.1;}
.pg-label{color:var(--muted);font-size:.85rem;text-transform:uppercase;letter-spacing:.08em;}
.pg-badge{display:inline-block;padding:4px 12px;border-radius:999px;font-weight:700;font-size:.9rem;}
.pg-ok{background:#12351f;color:#4ade80;border:1px solid #166534;}
.pg-warn{background:#3b2a07;color:#fbbf24;border:1px solid #92400e;}
.pg-bad{background:#3b0f0f;color:#f87171;border:1px solid #991b1b;}
.pg-info{background:#0c2a44;color:#7dd3fc;border:1px solid #0369a1;}
.pg-muted{color:var(--muted);font-size:.9rem;}
div[data-testid="stDataFrame"]{border:1px solid #1f3560;border-radius:8px;}
</style>
"""
