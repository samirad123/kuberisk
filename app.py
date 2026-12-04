import os
import hashlib
import subprocess
import tempfile
import difflib
import httpx

import streamlit as st
import pandas as pd
import plotly.express as px
import yaml

from scanner.remediation import (
    apply_remediations,
    generate_remediation
)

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



os.makedirs("data", exist_ok=True)

# ==================================================
# KUBERISK API CONNECTION
# ==================================================

API_BASE_URL = os.getenv(
    "KUBERISK_API_URL",
    "http://127.0.0.1:8000"
).rstrip("/")


def get_github_repositories():
    """Retrieve repositories accessible to the KubeRisk GitHub App."""

    try:
        response = httpx.get(
            f"{API_BASE_URL}/github/repositories",
            timeout=30.0
        )
        response.raise_for_status()

        return response.json().get("repositories", [])

    except httpx.HTTPError as error:
        st.error(f"Could not connect to GitHub integration: {error}")
        return []


def run_github_scan(repository, branch=None):
    """Trigger a GitHub repository security scan."""

    try:
        response = httpx.post(
            f"{API_BASE_URL}/scan/github",
            json={
                "repository_full_name": repository,
                "branch": branch
            },
            timeout=300.0
        )

        response.raise_for_status()
        return response.json()

    except httpx.HTTPStatusError as error:
        try:
            detail = error.response.json().get("detail", str(error))
        except ValueError:
            detail = str(error)

        st.error(f"GitHub scan failed: {detail}")
        return None

    except httpx.HTTPError as error:
        st.error(f"Could not communicate with KubeRisk API: {error}")
        return None


def get_scan_history():
    """Retrieve previously completed scans."""

    try:
        response = httpx.get(
            f"{API_BASE_URL}/scans",
            timeout=30.0
        )
        response.raise_for_status()

        return response.json()

    except httpx.HTTPError as error:
        st.error(f"Could not retrieve scan history: {error}")
        return []
def get_scan_details(scan_id):
    """Retrieve details and findings for a specific scan."""

    try:
        response = httpx.get(
            f"{API_BASE_URL}/scans/{scan_id}",
            timeout=30.0
        )
        response.raise_for_status()
        return response.json()

    except httpx.HTTPError as error:
        st.error(f"Could not retrieve scan details: {error}")
        return None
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
    [
        "Overview",
        "GitHub Repositories",
        "Findings",
        "Scan History",
        "Remediation"
    ],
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
                yaml_text = uploaded_bytes.decode("utf-8")

                with st.spinner("Scanning Kubernetes configuration..."):
                    response = httpx.post(
                        f"{API_BASE_URL}/scan",
                        files={
                            "file": (
                                uploaded_file.name,
                                uploaded_bytes,
                                "application/x-yaml"
                            )
                        },
                        timeout=180.0
                    )

                response.raise_for_status()
                scan_result = response.json()

                st.session_state["uploaded_yaml"] = yaml_text
                st.session_state["scan_result"] = scan_result
                st.session_state["findings"] = scan_result.get("findings", [])
                st.session_state["scan_complete"] = True

                st.success("Scan completed successfully.")

            except UnicodeDecodeError:
                st.error("Please upload a UTF-8 encoded YAML file.")

            except httpx.HTTPStatusError as error:
                try:
                    detail = error.response.json().get(
                        "detail", str(error)
                    )
                except ValueError:
                    detail = str(error)

                st.error(f"Scan failed: {detail}")

            except httpx.HTTPError as error:
                st.error(f"Could not connect to KubeRisk API: {error}")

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
# GITHUB REPOSITORIES PAGE
# ==================================================

if page == "GitHub Repositories":

    st.markdown(
        '<span class="small-muted">GITHUB SECURITY SCANNING</span>',
        unsafe_allow_html=True
    )

    st.title("GitHub Repositories")

    st.caption(
        "Scan Kubernetes configuration files directly from "
        "repositories connected to your GitHub App."
    )

    st.divider()

    st.subheader("Connected Repositories")

    if st.button("Refresh Repositories"):
        st.session_state["github_repositories"] = None

    if (
        "github_repositories" not in st.session_state
        or st.session_state["github_repositories"] is None
    ):
        with st.spinner("Retrieving GitHub repositories..."):
            st.session_state["github_repositories"] = (
                get_github_repositories()
            )

    repositories = st.session_state["github_repositories"]

    if not repositories:
        st.warning(
            "No repositories found. Check your GitHub App installation."
        )
        st.stop()

    repository_options = {
        repo["full_name"]: repo
        for repo in repositories
    }

    selected_repository = st.selectbox(
        "Select a repository",
        list(repository_options.keys())
    )

    selected_repo = repository_options[selected_repository]

    st.markdown(
        f"**Visibility:** "
        f"{'Private' if selected_repo['private'] else 'Public'}"
    )

    st.markdown(
        f"**Default branch:** `{selected_repo['default_branch']}`"
    )

    branch = st.text_input(
        "Branch",
        value=selected_repo["default_branch"],
        help="Enter the branch you want KubeRisk to scan."
    )

    st.divider()

    if st.button(
        "Run Repository Security Scan",
        type="primary",
        use_container_width=True
    ):

        if not branch.strip():
            st.error("Please enter a branch name.")

        else:
            with st.spinner(
                "Scanning repository configuration files with Trivy..."
            ):
                result = run_github_scan(
                    selected_repository,
                    branch.strip()
                )

            if result:

                st.session_state["github_scan_result"] = result

                st.success("Repository scan completed.")

    result = st.session_state.get("github_scan_result")

    if result:

        st.divider()
        st.subheader("Latest Scan Results")

        st.caption(
            f"Repository: {selected_repository}"
        )

        st.metric(
            "Total Findings",
            result.get("total_findings", 0)
        )

        severity = result.get("severity_summary", {})

        if severity:
            st.markdown("### Severity Breakdown")

            columns = st.columns(4)

            for column, level in zip(
                columns,
                ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            ):
                column.metric(
                    level,
                    severity.get(level, 0)
                )

        st.markdown("### Scan Information")

        st.write(
            f"**Scan ID:** {result.get('scan_id', 'N/A')}"
        )

        st.write(
            f"**Status:** {result.get('status', 'N/A')}"
        )

        st.write(
            f"**Files scanned:** "
            f"{result.get('total_files_scanned', 0)}"
        )

        findings = result.get("findings", [])

        if findings:
            st.markdown("### Detected Findings")

            findings_df = pd.DataFrame(findings)

            display_columns = [
                column
                for column in [
                    "risk_score",
                    "severity",
                    "id",
                    "title",
                    "source_file",
                    "resource"
                ]
                if column in findings_df.columns
            ]

            st.dataframe(
                findings_df[display_columns],
                use_container_width=True,
                hide_index=True
            )

        errors = result.get("scan_errors", [])

        if errors:
            with st.expander("View scan warnings and errors"):
                st.json(errors)

    st.stop()
# ==================================================
# SCAN HISTORY PAGE
# ==================================================

if page == "Scan History":

    st.markdown(
        '<span class="small-muted">SECURITY SCAN RECORDS</span>',
        unsafe_allow_html=True
    )

    st.title("Scan History")

    st.caption(
        "Review previous Kubernetes YAML and GitHub repository scans."
    )

    st.divider()

    if st.button("Refresh Scan History"):
        st.session_state["scan_history"] = None

    if (
        "scan_history" not in st.session_state
        or st.session_state["scan_history"] is None
    ):
        with st.spinner("Loading scan history..."):
            st.session_state["scan_history"] = get_scan_history()

    history = st.session_state["scan_history"]

    if not history:
        st.info("No previous scans found.")
        st.stop()

    history_df = pd.DataFrame(history)

    st.subheader("Previous Scans")

    display_columns = [
        "scan_id",
        "filename",
        "kind",
        "name",
        "status",
        "total_findings",
        "created_at"
    ]

    st.dataframe(
        history_df[display_columns],
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    st.subheader("Inspect a Previous Scan")

    scan_ids = [item["scan_id"] for item in history]

    selected_scan_id = st.selectbox(
        "Select a scan",
        scan_ids,
        format_func=lambda scan_id: next(
            (
                f"#{item['scan_id']} — {item['name']} "
                f"({item['total_findings']} findings)"
                for item in history
                if item["scan_id"] == scan_id
            ),
            f"Scan #{scan_id}"
        )
    )

    if st.button("View Scan Details", type="primary"):

        with st.spinner("Retrieving scan details..."):
            details = get_scan_details(selected_scan_id)

        if details:
            st.session_state["selected_history_scan"] = details

    details = st.session_state.get("selected_history_scan")

    if details and details.get("scan_id") == selected_scan_id:

        st.divider()
        st.subheader("Scan Details")

        st.write(f"**Scan ID:** {details['scan_id']}")
        st.write(f"**Name:** {details.get('name')}")
        st.write(f"**Type:** {details.get('kind')}")
        st.write(f"**Status:** {details.get('status')}")

        findings = details.get("findings", [])

        st.metric("Total Findings", len(findings))

        if findings:

            findings_df = pd.DataFrame(findings)

            st.subheader("Findings")

            st.dataframe(
                findings_df,
                use_container_width=True,
                hide_index=True
            )

        else:
            st.success("No findings were recorded for this scan.")

    st.stop()
# ==================================================
# LOAD FINDINGS
# ==================================================

# ==================================================
# LOAD FINDINGS
# ==================================================

findings = []
active_scan_source = None
active_scan_name = None
active_scan_id = None

# PRIORITY 1: Use the latest locally uploaded YAML scan
if st.session_state["scan_complete"]:

    findings = st.session_state.get("findings") or []

    scan_result = st.session_state.get("scan_result") or {}

    active_scan_source = "Uploaded YAML"
    active_scan_name = scan_result.get("filename", "Local YAML Scan")
    active_scan_id = scan_result.get("scan_id")

# PRIORITY 2: Load the latest saved scan from the database
else:

    history = get_scan_history()

    if not history:
        st.title("Security Overview")
        st.info(
            "No previous scans found. Upload a Kubernetes YAML file "
            "or scan a GitHub repository to get started."
        )
        st.stop()

    latest_scan = history[0]

    details = get_scan_details(latest_scan["scan_id"])

    if not details:
        st.error("Could not retrieve the latest scan.")
        st.stop()

    findings = details.get("findings", [])

    active_scan_source = details.get("kind", "Saved Scan")
    active_scan_name = details.get("name", "Unknown")
    active_scan_id = details.get("scan_id")

# Create the findings DataFrame
if findings:

    df = pd.DataFrame(findings)

    if "risk_score" not in df.columns:
        df["risk_score"] = 0

    if "severity" not in df.columns:
        df["severity"] = "UNKNOWN"

    df = df.sort_values(
        "risk_score",
        ascending=False
    ).reset_index(drop=True)

else:

    df = pd.DataFrame(
        columns=[
            "risk_score",
            "severity",
            "id",
            "title",
            "description",
            "resolution",
            "resource"
        ]
    )

st.session_state["findings"] = findings

# Display the active scan context
if page in ["Overview", "Findings", "Remediation"]:

    st.caption(
        f"Active scan: {active_scan_name} "
        f"· Source: {active_scan_source}"
        + (
            f" · Scan ID: {active_scan_id}"
            if active_scan_id is not None
            else ""
        )
    )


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
        "Explore detected misconfigurations, identify affected files, "
        "and inspect recommended security fixes."
    )

    st.divider()

    if df.empty:
        st.success("No security findings detected.")
        st.stop()

    # Search
    search = st.text_input(
        "Search findings",
        placeholder="Search by title, ID, severity, or file path..."
    )

    # Severity filter
    available_severities = [
        level
        for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
        if level in df["severity"].values
    ]

    severity_filter = st.multiselect(
        "Filter by severity",
        available_severities,
        default=available_severities
    )

    filtered = df[
        df["severity"].isin(severity_filter)
    ].copy()

    # Search across multiple fields
    if search:
        searchable_columns = [
            column
            for column in [
                "title",
                "id",
                "severity",
                "resource",
                "source_file",
                "description"
            ]
            if column in filtered.columns
        ]

        search_mask = pd.Series(
            False,
            index=filtered.index
        )

        for column in searchable_columns:
            search_mask |= (
                filtered[column]
                .fillna("")
                .astype(str)
                .str.contains(
                    search,
                    case=False,
                    na=False,
                    regex=False
                )
            )

        filtered = filtered[search_mask]

    # Sort by risk
    filtered = filtered.sort_values(
        "risk_score",
        ascending=False
    ).reset_index(drop=True)

    st.caption(
        f"{len(filtered)} findings displayed "
        f"out of {len(df)} total findings."
    )

    # Findings table
    display_columns = [
        column
        for column in [
            "risk_score",
            "severity",
            "id",
            "title",
            "resource",
            "source_file"
        ]
        if column in filtered.columns
    ]

    st.dataframe(
        filtered[display_columns],
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    # Individual finding selection
    st.subheader("Finding Details")

    if not filtered.empty:

        finding_options = list(range(len(filtered)))

        selected_index = st.selectbox(
            "Choose a finding",
            finding_options,
            format_func=lambda i: (
                f"{filtered.iloc[i].get('id', 'Unknown')} — "
                f"{filtered.iloc[i].get('title', 'Untitled')} "
                f"({filtered.iloc[i].get('resource', 'Unknown resource')})"
            )
        )

        selected = filtered.iloc[selected_index]

        st.markdown(f"### {selected.get('title', 'Untitled')}")

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Severity",
            selected.get("severity", "UNKNOWN")
        )

        c2.metric(
            "Risk Score",
            f"{selected.get('risk_score', 0)}/10"
        )

        c3.metric(
            "Rule ID",
            selected.get("id", "N/A")
        )

        st.divider()

        st.markdown("**Description**")
        st.write(selected.get("description", "Not available."))

        st.markdown("**Recommended Fix**")
        st.write(selected.get("resolution", "Not available."))

        st.markdown("**Affected Resource / File**")
        st.code(str(selected.get("resource", "Not available.")))

        if selected.get("source_file"):
            st.markdown("**Source File**")
            st.code(str(selected["source_file"]))

        with st.expander("View source code context", expanded=False):

            source_lines = selected.get("source_lines", [])

            if isinstance(source_lines, list) and source_lines:

                code = "\n".join(
                    f"{line['number']}: {line['content']}"
                    for line in source_lines
                )

                st.code(code, language="yaml")

            else:
                st.info(
                    "Source code context is not available "
                    "for this saved scan."
                )

        if selected.get("reference"):
            st.markdown(
                f"[Open technical reference]({selected['reference']})"
            )

    else:
        st.info("No findings match your filters.")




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

        original_yaml = st.session_state.get("uploaded_yaml")

        if original_yaml is None:
            st.info(
                "The original YAML file is not available for this scan. "
                "Upload the affected Kubernetes YAML file to generate "
                "a proposed configuration."
            )
            st.stop()

        try:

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
