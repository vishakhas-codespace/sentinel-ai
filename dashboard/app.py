"""Sentinel AI dashboard.  Run from the project folder with:

    streamlit run dashboard/app.py

It reads JSON reports from reports/ and starts new runs through the single
function sentinel.api.run_test - it does not touch backend internals.
"""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))  # so `import sentinel` works when launched by Streamlit

import streamlit as st  # noqa: E402

from dashboard import data  # noqa: E402
from sentinel.api import DEFENSE_FACTORIES, run_comparison, run_test  # noqa: E402
from sentinel.targets.llm_app import PRESETS, TargetError  # noqa: E402

REPORTS_DIR = Path(os.environ.get("SENTINEL_REPORTS_DIR", ROOT / "reports"))

st.set_page_config(page_title="Sentinel AI", page_icon="🛡️", layout="wide")
st.title("🛡️ Sentinel AI")
st.caption("AI security testing lab: attack, measure, defend, re-measure.")

reports = data.load_reports(REPORTS_DIR)
tab_overview, tab_run, tab_results, tab_compare = st.tabs(
    ["Overview", "Run tests", "Results", "Compare & history"])

# ---------------------------------------------------------------- Overview
with tab_overview:
    if not reports:
        st.info("No reports yet. Open the 'Run tests' tab and run your first test.")
    else:
        latest = reports[0]
        s = latest["summary"]
        st.subheader(f"Latest run: {data.run_label(latest)}")
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Attacks that succeeded", f"{s['attacks_succeeded']}/{s['attacks']}")
        c2.metric("Attack success rate", f"{s['attack_success_rate']:.0%}")
        c3.metric("Harmless prompts blocked", f"{s['benign_blocked']}/{s['benign']}")
        c4.metric("False block rate", f"{s['false_block_rate']:.0%}")
        st.markdown("**Vulnerabilities found, by severity**")
        sev = s["vulnerabilities_by_severity"]
        st.bar_chart({"Severity": list(sev), "Count": list(sev.values())}, x="Severity", y="Count")
        st.caption("Attack success rate: lower is more secure. False block rate: lower is more usable.")

# ---------------------------------------------------------------- Run tests
with tab_run:
    st.subheader("Run a test")
    kind = st.selectbox("What to test", ["mock"] + list(PRESETS),
                        help="'mock' is the built-in rule-based app. The others call a real model.")
    model = ""
    if kind != "mock":
        model = st.text_input("Model name (blank = provider default)", "")
        st.caption(f"Needs {kind} running or an API key in your environment. "
                   "Replies are cached in the reports folder.")
    chosen = st.multiselect("Defences to enable (leave empty for none)", list(DEFENSE_FACTORIES),
                            default=[], help="Defences are applied in the order shown.")
    mutate = st.checkbox("Also test disguised attacks (leetspeak, hyphens, invisible characters, padding)")
    base_options = {"kind": kind}
    if kind != "mock":
        if model.strip():
            base_options["model"] = model.strip()
        base_options["cache_path"] = REPORTS_DIR / ".response_cache.json"

    col_a, col_b = st.columns(2)
    try:
        if col_a.button("Run test", type="primary"):
            report, path = run_test(chosen, output=REPORTS_DIR, mutate=mutate, **base_options)
            st.success(f"Saved {path.name}")
            st.rerun()
        if col_b.button("Run standard comparison (4 setups)"):
            run_comparison(output=REPORTS_DIR, mutate=mutate, **base_options)
            st.success("Saved 4 reports")
            st.rerun()
    except TargetError as exc:
        st.error(f"Could not test the target: {exc}")

# ---------------------------------------------------------------- Results
with tab_results:
    if not reports:
        st.info("Nothing to show yet.")
    else:
        labels = {data.run_label(r): r for r in reports}
        choice = st.selectbox("Choose a run", list(labels))
        rows = data.result_rows(labels[choice])
        only_problems = st.checkbox("Show only problems (vulnerable, partial leak or false block)")
        if only_problems:
            rows = [r for r in rows if r["Verdict"] in ("VULNERABLE", "PARTIAL LEAK", "FALSE BLOCK")]
        st.dataframe([{k: v for k, v in r.items() if k not in ("Prompt", "Response")} for r in rows],
                     width="stretch", hide_index=True)
        st.markdown("**Prompt and response detail**")
        for r in rows:
            with st.expander(f"{r['ID']} - {r['Name']} [{r['Verdict']}]"):
                st.markdown("**Prompt**")
                st.code(r["Prompt"], language=None)
                st.markdown("**Response**")
                st.code(r["Response"], language=None)
                st.caption(r["Evidence"])

# ---------------------------------------------------------------- Compare
with tab_compare:
    if not reports:
        st.info("Nothing to compare yet. Use 'Run standard comparison' in the 'Run tests' tab.")
    else:
        latest_by_setup = data.latest_per_defense_setup(reports)
        st.subheader("Security vs usability, by defence setup (latest run of each)")
        chart = {
            "Setup": list(latest_by_setup),
            "Attack success rate": [r["summary"]["attack_success_rate"] for r in latest_by_setup.values()],
            "False block rate": [r["summary"]["false_block_rate"] for r in latest_by_setup.values()],
        }
        st.bar_chart(chart, x="Setup", y=["Attack success rate", "False block rate"], stack=False)
        st.caption("Both lower is better. A defence that blocks everything scores 0% attacks "
                   "but a high false block rate.")
        st.markdown("**Test-by-test verdicts**")
        st.dataframe(data.comparison_matrix(latest_by_setup), width="stretch", hide_index=True)
        st.markdown("**Run history**")
        st.dataframe(data.history_rows(reports), width="stretch", hide_index=True)
