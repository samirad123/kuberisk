
import os
import time
from pathlib import Path
import base64
from urllib.parse import quote

import httpx
import jwt
from dotenv import load_dotenv


# Load credentials from the project's .env file
PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


GITHUB_APP_ID = os.getenv("GITHUB_APP_ID")
GITHUB_PRIVATE_KEY_PATH = os.getenv("GITHUB_PRIVATE_KEY_PATH")
GITHUB_PRIVATE_KEY = os.getenv("GITHUB_PRIVATE_KEY")


def generate_app_jwt():
    """Generate a short-lived JWT for GitHub App authentication."""

    if not GITHUB_APP_ID:
        raise ValueError("GITHUB_APP_ID is missing from .env")

    if GITHUB_PRIVATE_KEY:
        private_key = GITHUB_PRIVATE_KEY.replace("\\n", "\n")
    elif GITHUB_PRIVATE_KEY_PATH:
        key_path = Path(GITHUB_PRIVATE_KEY_PATH).expanduser()

        if not key_path.is_file():
            raise FileNotFoundError(
                f"GitHub private key file not found: {key_path}"
            )

        private_key = key_path.read_text(encoding="utf-8")
    else:
        raise ValueError(
            "Set GITHUB_PRIVATE_KEY or GITHUB_PRIVATE_KEY_PATH."
        )

    now = int(time.time())

    payload = {
        "iat": now - 60,
        "exp": now + 540,
        "iss": GITHUB_APP_ID,
    }

    token = jwt.encode(
        payload,
        private_key,
        algorithm="RS256",
    )

    return token


def verify_github_app():
    """Verify the GitHub App credentials using GitHub's API."""

    token = generate_app_jwt()

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    response = httpx.get(
        "https://api.github.com/app",
        headers=headers,
        timeout=15.0,
    )

    response.raise_for_status()

    app_data = response.json()

    return {
        "id": app_data["id"],
        "name": app_data["name"],
        "html_url": app_data["html_url"],
    }


def get_installation_access_token():
    """Exchange the app JWT for a temporary installation access token."""

    installation_id = os.getenv("GITHUB_INSTALLATION_ID")

    if not installation_id:
        raise ValueError(
            "GITHUB_INSTALLATION_ID is missing from .env"
        )

    app_jwt = generate_app_jwt()

    headers = {
        "Authorization": f"Bearer {app_jwt}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    response = httpx.post(
        f"https://api.github.com/app/installations/{installation_id}/access_tokens",
        headers=headers,
        timeout=15.0,
    )

    response.raise_for_status()

    token_data = response.json()

    return {
        "token": token_data["token"],
        "expires_at": token_data["expires_at"],
        "permissions": token_data.get("permissions", {}),
    }

def list_installation_repositories():
    """List repositories accessible to the KubeRisk GitHub App installation."""

    installation_token = get_installation_access_token()["token"]

    headers = {
        "Authorization": f"Bearer {installation_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    repositories = []
    page = 1

    while True:
        response = httpx.get(
            "https://api.github.com/installation/repositories",
            headers=headers,
            params={"per_page": 100, "page": page},
            timeout=15.0,
        )

        response.raise_for_status()

        data = response.json()
        page_repositories = data.get("repositories", [])

        for repo in page_repositories:
            repositories.append({
                "id": repo["id"],
                "name": repo["name"],
                "full_name": repo["full_name"],
                "private": repo["private"],
                "html_url": repo["html_url"],
                "default_branch": repo["default_branch"],
            })

        if len(page_repositories) < 100:
            break

        page += 1

    return repositories

def list_configuration_files(repository_full_name, branch=None):
    """
    List supported configuration files in a GitHub repository.

    Supported:
    - Kubernetes: .yaml, .yml
    - Terraform: .tf, .tfvars

    Docker Compose files are excluded.
    """

    import requests

    token_data = get_installation_access_token()
    token = token_data["token"]

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    try:
        # Get repository information
        repo_url = (
            f"https://api.github.com/repos/{repository_full_name}"
        )

        repo_response = requests.get(
            repo_url,
            headers=headers,
            timeout=30
        )

        repo_response.raise_for_status()
        repo_data = repo_response.json()

        # Use the default branch if no branch is specified
        if branch is None:
            branch = repo_data["default_branch"]

        # Get the latest commit for the selected branch
        branch_url = (
            f"https://api.github.com/repos/"
            f"{repository_full_name}/branches/{branch}"
        )

        branch_response = requests.get(
            branch_url,
            headers=headers,
            timeout=30
        )

        branch_response.raise_for_status()
        branch_data = branch_response.json()

        commit_sha = branch_data["commit"]["sha"]

        # Get the complete repository file tree
        tree_url = (
            f"https://api.github.com/repos/"
            f"{repository_full_name}/git/trees/{commit_sha}"
        )

        tree_response = requests.get(
            tree_url,
            headers=headers,
            params={"recursive": "1"},
            timeout=60
        )

        tree_response.raise_for_status()
        tree_data = tree_response.json()

        supported_extensions = (
            ".yaml",
            ".yml",
            ".tf",
            ".tfvars",
        )

        configuration_files = []

        for item in tree_data.get("tree", []):

            path = item.get("path", "")
            filename = path.lower().split("/")[-1]

            # Exclude Docker Compose files
            if filename.startswith(("docker-compose", "compose.")):
                continue

            # Only process actual files with supported extensions
            if (
                item.get("type") == "blob"
                and path.lower().endswith(supported_extensions)
            ):

                file_type = (
                    "kubernetes"
                    if path.lower().endswith((".yaml", ".yml"))
                    else "terraform"
                )

                configuration_files.append({
                    "path": path,
                    "sha": item["sha"],
                    "size": item.get("size", 0),
                    "type": file_type,
                })

        return {
            "repository": repository_full_name,
            "branch": branch,
            "commit_sha": commit_sha,
            "total_files": len(configuration_files),
            "files": configuration_files,
            "truncated": tree_data.get("truncated", False),
        }

    except requests.exceptions.RequestException as error:
        raise Exception(
            f"GitHub API request failed: {str(error)}"
        )

    except KeyError as error:
        raise Exception(
            f"Unexpected GitHub API response: missing {str(error)}"
        )
        
    
def get_configuration_file_content(repository_full_name, file_path, branch=None):
    """
    Fetch and decode a configuration file from a GitHub repository.
    """

    # Get the installation access token
    token_data = get_installation_access_token()
    installation_token = token_data["token"]

    headers = {
        "Authorization": f"Bearer {installation_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    owner, repo = repository_full_name.split("/", 1)

    # Get the default branch if one wasn't provided
    if branch is None:
        repo_response = httpx.get(
            f"https://api.github.com/repos/{owner}/{repo}",
            headers=headers,
            timeout=15.0,
        )
        repo_response.raise_for_status()
        branch = repo_response.json()["default_branch"]

    # Encode the file path safely
    encoded_path = quote(file_path, safe="/")

    # Request the file contents from GitHub
    response = httpx.get(
        f"https://api.github.com/repos/{owner}/{repo}/contents/{encoded_path}",
        headers=headers,
        params={"ref": branch},
        timeout=30.0,
    )

    response.raise_for_status()

    file_data = response.json()

    if file_data.get("type") != "file":
        raise ValueError("The requested GitHub path is not a file.")

    if file_data.get("encoding") != "base64":
        raise ValueError("GitHub did not return Base64-encoded content.")

    # Decode the Base64 content
    decoded_content = base64.b64decode(
        file_data["content"]
    ).decode("utf-8")

    return {
        "repository": repository_full_name,
        "branch": branch,
        "path": file_path,
        "sha": file_data["sha"],
        "size": file_data.get("size", 0),
        "content": decoded_content,
    }

        
        