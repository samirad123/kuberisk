import os
import hashlib
import subprocess
import tempfile
import difflib

import streamlit as st
import pandas as pd
import plotly.express as px
import yaml

from scanner.remediation import (
    apply_remediations,
    generate_remediation
)
from scanner.parser import parse_trivy_report
from scanner.risk_engine import prioritize_findings


# ==================================================
# CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="KubeRisk | Security Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

REPORT_PATH = "data/trivy-report.json"

os.makedirs("data", exist_ok=True)

SUPPORTED_REMEDIATIONS = [
    "KSV-0017",
    "KSV-0001",
    "KSV-0014"
]


# ==================================================
# CUSTOM STYLING
# ==================================================

st.markdown("""
<style>

.stApp {
    background-color: #0B1120;
    color: #E2E8F0;
}

[data-testid="stSidebar"] {
    background-color: #111B2E;
    border-right: 1px solid #263449;
}

.block-container {
    padding-top: 2rem;
    padding-bottom: 3rem;
    max-width: 1500px;
}

h1, h2, h3 {
    color: #F8FAFC !important;
    font-weight: 650 !important;
}

p, label {
    color: #CBD5E1;
}

[data-testid="stMetric"] {
    background-color: #142137;
    border: 1px solid #263B55;
    padding: 18px;
    border-radius: 12px;
}

[data-testid="stMetricLabel"] {
    color: #94A3B8 !important;
}

[data-testid="stMetricValue"] {
    color: #F8FAFC !important;
}

[data-testid="stDataFrame"] {
    border: 1px solid #263449;
    border-radius: 12px;
}

div[data-testid="stVerticalBlockBorderWrapper"] {
    background-color: #111D30;
    border-color: #263B55;
    border-radius: 12px;
}

.stButton > button {
    background-color: #0D9488;
    color: white;
    border: none;
    border-radius: 8px;
    font-weight: 600;
    padding: 0.55rem 1rem;
}

.stButton > button:hover {
    background-color: #0F766E;
    color: white;
    border: none;
}

.stDownloadButton > button {
    background-color: #0D9488;
    color: white;
    border: none;
    border-radius: 8px;
    font-weight: 600;
}

.stDownloadButton > button:hover {
    background-color: #0F766E;
    color: white;
}

div[data-baseweb="select"] > div {
    background-color: #142137;
    border-color: #334155;
}

hr {
    border-color: #263449;
}

.small-muted {
    color: #94A3B8;
    font-size: 0.85rem;
}

.brand {
    color: #5EEAD4;
    font-weight: 800;
    font-size: 1.5rem;
}

.status-good {
    color: #5EEAD4;
    background: #103B36;
    padding: 5px 10px;
    border-radius: 20px;
    font-size: 0.8rem;
}

.status-high {
    color: #FCA5A5;
    background: #451E2A;
    padding: 5px 10px;
    border-radius: 20px;
    font-size: 0.8rem;
}

.status-medium {
    color: #FCD34D;
    background: #44351A;
    padding: 5px 10px;
    border-radius: 20px;
    font-size: 0.8rem;
}

</style>
""", unsafe_allow_html=True)


# ==================================================
# SESSION STATE
# ==================================================

defaults = {
    "scan_complete": False,
    "uploaded_yaml": None,
    "upload_hash": None,
    "proposed_yaml": None,
    "proposed_for": None,
    "findings": None
}

for key, value in defaults.items():
    if key not in st.session_state:
        st.session_state[key] = value


# ==================================================
# SIDEBAR
# ==================================================

with st.sidebar:

    st.markdown(
        '<div class="brand">🛡️ KubeRisk</div>',
        unsafe_allow_html=True
    )

    st.caption("Kubernetes Security Platform")

    st.divider()

    st.markdown("**NAVIGATION**")

    page = st.radio(
        "Navigate",
        ["Overview", "Findings", "Remediation"],
        label_visibility="collapsed"
    )

    st.divider()

    st.markdown("**NEW SECURITY SCAN**")

    uploaded_file = st.file_uploader(
        "Upload Kubernetes YAML",
        type=["yaml", "yml"]
    )

    if uploaded_file is not None:

        uploaded_bytes = uploaded_file.getvalue()
        upload_hash = hashlib.sha256(uploaded_bytes).hexdigest()

        if st.session_state["upload_hash"] != upload_hash:

            st.session_state["scan_complete"] = False
            st.session_state["uploaded_yaml"] = None
            st.session_state["proposed_yaml"] = None
            st.session_state["proposed_for"] = None
            st.session_state["findings"] = None
            st.session_state["upload_hash"] = upload_hash

        if st.button(
            "Run Security Scan",
            type="primary",
            use_container_width=True
        ):

            st.session_state["scan_complete"] = False
            st.session_state["proposed_yaml"] = None
            st.session_state["proposed_for"] = None

            try:

                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    suffix=".yaml",
                    dir="data",
                    delete=True
                ) as temp_file:

                    temp_file.write(uploaded_bytes)
                    temp_file.flush()

                    result = subprocess.run(
                        [
                            "trivy",
                            "config",
                            "--skip-check-update",
                            "--format",
                            "json",
                            "--output",
                            REPORT_PATH,
                            temp_file.name
                        ],
                        capture_output=True,
                        text=True,
                        timeout=120
                    )

                if result.returncode != 0:
                    st.error("Trivy scan failed.")
                    st.code(result.stderr)
                else:

                    st.session_state["uploaded_yaml"] = (
                        uploaded_bytes.decode("utf-8")
                    )

                    st.session_state["scan_complete"] = True
                    st.success("Scan completed successfully.")

            except FileNotFoundError:
                st.error("Trivy was not found. Check your installation.")

            except subprocess.TimeoutExpired:
                st.error("Scan timed out. Please try again.")

            except UnicodeDecodeError:
                st.error("Please upload a UTF-8 encoded YAML file.")

            except Exception as error:
                st.error(f"Scan error: {error}")

    st.divider()

    if st.session_state["scan_complete"]:
        st.markdown(
            '<span class="status-good">● Scanner ready</span>',
            unsafe_allow_html=True
        )
    else:
        st.markdown(
            '<span class="small-muted">● Waiting for scan</span>',
            unsafe_allow_html=True
        )

    st.markdown("<br>", unsafe_allow_html=True)
    st.caption("KubeRisk MVP · Security analysis")


# ==================================================
# LOAD FINDINGS
# ==================================================

if not st.session_state["scan_complete"]:
    st.title("Security Overview")
    st.info(
        "Upload a Kubernetes YAML file in the sidebar and run a scan "
        "to view your security posture."
    )
    st.stop()


try:

    findings = parse_trivy_report(REPORT_PATH)
    findings = prioritize_findings(findings)

except Exception as error:
    st.error(f"Could not load scan results: {error}")
    st.stop()


if not findings:
    st.success("No security findings detected.")
    st.stop()


df = pd.DataFrame(findings)

df = df.sort_values(
    "risk_score",
    ascending=False
).reset_index(drop=True)

st.session_state["findings"] = findings


# ==================================================
# SHARED METRICS
# ==================================================

total = len(df)

critical = int((df["severity"] == "CRITICAL").sum())
high = int((df["severity"] == "HIGH").sum())
medium = int((df["severity"] == "MEDIUM").sum())
low = int((df["severity"] == "LOW").sum())


# ==================================================
# OVERVIEW PAGE
# ==================================================

if page == "Overview":

    st.markdown(
        '<span class="small-muted">KUBERNETES SECURITY POSTURE</span>',
        unsafe_allow_html=True
    )

    st.title("Security Overview")

    st.markdown(
        '<p class="small-muted">'
        'Review your configuration security, identify risks, '
        'and prioritize remediation.'
        '</p>',
        unsafe_allow_html=True
    )

    st.divider()

    st.subheader("Security Summary")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Findings", total)
    c2.metric("Critical", critical)
    c3.metric("High", high)
    c4.metric("Medium", medium)

    st.divider()

    st.subheader("Risk Distribution")

    left, right = st.columns(2)

    with left:

        severity_data = pd.DataFrame({
            "Severity": ["Critical", "High", "Medium", "Low"],
            "Count": [critical, high, medium, low]
        })

        severity_data = severity_data[
            severity_data["Count"] > 0
        ]

        fig = px.bar(
            severity_data,
            x="Severity",
            y="Count",
            color="Severity",
            color_discrete_map={
                "Critical": "#DC2626",
                "High": "#F87171",
                "Medium": "#FBBF24",
                "Low": "#38BDF8"
            }
        )

        fig.update_layout(
            template="plotly_dark",
            paper_bgcolor="#0B1120",
            plot_bgcolor="#0B1120",
            margin=dict(l=10, r=10, t=20, b=10),
            showlegend=False
        )

        st.plotly_chart(fig, use_container_width=True)

    with right:

        fig = px.histogram(
            df,
            x="risk_score",
            nbins=10,
            color_discrete_sequence=["#2DD4BF"]
        )

        fig.update_layout(
            template="plotly_dark",
            paper_bgcolor="#0B1120",
            plot_bgcolor="#0B1120",
            margin=dict(l=10, r=10, t=20, b=10),
            xaxis_title="KubeRisk Score",
            yaxis_title="Number of Findings"
        )

        st.plotly_chart(fig, use_container_width=True)

    st.divider()

    st.subheader("Highest Priority Findings")

    top_findings = df.head(5)

    st.dataframe(
        top_findings[
            ["risk_score", "severity", "id", "title"]
        ],
        use_container_width=True,
        hide_index=True
    )

    st.caption(
        "Risk scores use an experimental KubeRisk heuristic. "
        "They are not official CVSS scores."
    )


# ==================================================
# FINDINGS PAGE
# ==================================================

elif page == "Findings":

    st.markdown(
        '<span class="small-muted">SECURITY ANALYSIS</span>',
        unsafe_allow_html=True
    )

    st.title("Security Findings")

    st.caption(
        "Explore detected misconfigurations and inspect their source context."
    )

    search = st.text_input(
        "Search findings",
        placeholder="Search by title, ID, or severity..."
    )

    severity_filter = st.multiselect(
        "Filter by severity",
        ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default=["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    )

    filtered = df[
        df["severity"].isin(severity_filter)
    ].copy()

    if search:

        search_mask = (
            filtered["title"].str.contains(
                search, case=False, na=False
            )
            |
            filtered["id"].str.contains(
                search, case=False, na=False
            )
        )

        filtered = filtered[search_mask]

    st.caption(f"{len(filtered)} findings displayed")

    st.dataframe(
        filtered[
            ["risk_score", "severity", "id", "title", "resource"]
        ],
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    st.subheader("Finding Details")

    if not filtered.empty:

        selected_id = st.selectbox(
            "Choose a finding",
            filtered["id"].tolist(),
            format_func=lambda x: (
                f"{x} — "
                f"{filtered.loc[filtered['id'] == x, 'title'].iloc[0]}"
            )
        )

        selected = filtered[
            filtered["id"] == selected_id
        ].iloc[0]

        st.markdown(f"### {selected['title']}")

        c1, c2, c3 = st.columns(3)

        c1.metric("Severity", selected["severity"])
        c2.metric("Risk Score", f"{selected['risk_score']}/10")
        c3.metric("Rule ID", selected["id"])

        st.markdown("**Description**")
        st.write(selected["description"])

        st.markdown("**Recommended Fix**")
        st.write(selected["resolution"])

        st.markdown("**Affected Resource**")
        st.code(str(selected["resource"]))

        with st.expander("View source code context", expanded=True):

            source_lines = selected.get("source_lines", [])

            if isinstance(source_lines, list) and source_lines:

                code = "\n".join(
                    f"{line['number']}: {line['content']}"
                    for line in source_lines
                )

                st.code(code, language="yaml")

            else:
                st.info("Source context unavailable.")

        if selected.get("reference"):
            st.markdown(
                f"[Open technical reference]({selected['reference']})"
            )

    else:
        st.info("No findings match your filters.")


# ==================================================
# REMEDIATION PAGE
# ==================================================

elif page == "Remediation":

    st.markdown(
        '<span class="small-muted">SECURITY REMEDIATION</span>',
        unsafe_allow_html=True
    )

    st.title("Remediation Center")

    st.caption(
        "Review recommended changes and generate a proposed "
        "Kubernetes configuration."
    )

    st.divider()

    selected_id = st.selectbox(
        "Select a security finding",
        df["id"].tolist(),
        format_func=lambda x: (
            f"{x} — "
            f"{df.loc[df['id'] == x, 'title'].iloc[0]}"
        ),
        key="remediation_finding"
    )

    selected = df[
        df["id"] == selected_id
    ].iloc[0]

    remediation = generate_remediation(selected.to_dict())

    st.subheader(selected["title"])

    st.write(
        f"Severity: **{selected['severity']}**"
    )

    if remediation:

        st.markdown(
            f"**Recommended field:** "
            f"`{remediation['field']}`"
        )

        before, after = st.columns(2)

        with before:

            st.markdown("**Current configuration**")

            st.code(
                str(remediation["current"])
            )

        with after:

            st.markdown("**Proposed configuration**")

            st.code(
                str(remediation["proposed"])
            )

        st.info(remediation["reason"])

    else:

        st.warning(
            "Automated remediation guidance is not available "
            "for this finding yet."
        )

    st.divider()

    st.subheader("Generate Proposed YAML")

    if selected_id not in SUPPORTED_REMEDIATIONS:

        st.info(
            "This finding is currently recommendation-only. "
            "Automatic YAML transformation is not enabled."
        )

    else:

        try:

            original_yaml = st.session_state["uploaded_yaml"]

            document = yaml.safe_load(original_yaml)

            if not isinstance(document, dict):
                raise ValueError(
                    "Expected a single Kubernetes YAML document."
                )

            spec = document.get("spec") or {}
            template = spec.get("template") or {}
            pod_spec = template.get("spec") or spec

            containers = pod_spec.get("containers") or []

            if not isinstance(containers, list):
                raise ValueError("Invalid containers configuration.")

            container_names = [
                container["name"]
                for container in containers
                if isinstance(container, dict)
                and container.get("name")
            ]

            if not container_names:

                st.warning(
                    "No supported named containers were found."
                )

            else:

                target_container = st.selectbox(
                    "Select the affected container",
                    container_names
                )

                current_selection = (
                    f"{selected_id}:{target_container}"
                )

                if st.button(
                    "Generate Proposed Configuration",
                    type="primary"
                ):

                    proposed_yaml = apply_remediations(
                        original_yaml,
                        [selected.to_dict()],
                        target_container
                    )

                    st.session_state["proposed_yaml"] = proposed_yaml
                    st.session_state["proposed_for"] = current_selection

                if (
                    st.session_state.get("proposed_yaml")
                    and st.session_state.get("proposed_for")
                    == current_selection
                ):

                    proposed_yaml = st.session_state["proposed_yaml"]

                    st.success("Proposed configuration generated.")

                    st.subheader("Configuration Changes")

                    diff = difflib.unified_diff(
                        original_yaml.splitlines(),
                        proposed_yaml.splitlines(),
                        fromfile="Original YAML",
                        tofile="Proposed YAML",
                        lineterm=""
                    )

                    diff_text = "\n".join(diff)

                    if diff_text:

                        st.code(
                            diff_text,
                            language="diff"
                        )

                    else:

                        st.info("No configuration differences detected.")

                    with st.expander("View complete proposed YAML"):

                        st.code(
                            proposed_yaml,
                            language="yaml"
                        )

                    st.download_button(
                        "Download Proposed YAML",
                        data=proposed_yaml,
                        file_name="kuberisk-remediated.yaml",
                        mime="application/x-yaml",
                        type="primary"
                    )

                    st.warning(
                        "Review the proposed configuration and test it "
                        "in a safe environment before deployment."
                    )

        except (yaml.YAMLError, ValueError, KeyError) as error:

            st.error(f"Could not process YAML: {error}")

        except Exception as error:

            st.error(f"Remediation error: {error}")


# ==================================================
# FOOTER
# ==================================================

st.divider()

st.markdown(
    """
    <div style="text-align:center; color:#64748B; font-size:12px;">
        KubeRisk · Kubernetes Security Risk & Remediation Assistant
        <br><br>
        Experimental risk prioritization · Powered by Trivy
    </div>
    """,
    unsafe_allow_html=True
)
