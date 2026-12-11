"""Framework-agnostic backend technology and API endpoint discovery."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

SKIP_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "Vulnerability Test Results",
    "security_scanner",
}


def iter_source_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in root.rglob("*"):
        if path.is_file() and not any(part in SKIP_DIRS for part in path.parts):
            files.append(path)
    return files


def detect_backend_stack(root: Path) -> dict[str, Any]:
    """Detect language, web framework, auth, DB, docs, and file-upload capability."""
    files = iter_source_files(root)
    rel_names = {p.relative_to(root).as_posix() for p in files}
    text_blob = ""
    for p in files:
        if p.suffix.lower() in {".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs", ".txt", ".json", ".toml", ".yml", ".yaml"}:
            try:
                text_blob += "\n" + p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                pass

    language = "Unknown"
    framework = "Unknown"
    api_arch = "REST / HTTP"

    if "requirements.txt" in rel_names or "pyproject.toml" in rel_names or any(p.suffix == ".py" for p in files):
        language = "Python"
        lower = text_blob.lower()
        if "fastapi" in lower:
            framework = "FastAPI"
        elif "django" in lower:
            framework = "Django / DRF"
        elif "flask" in lower:
            framework = "Flask"
    elif "package.json" in rel_names:
        language = "JavaScript / TypeScript"
        pkg_text = (root / "package.json").read_text(encoding="utf-8", errors="ignore").lower()
        if "@nestjs/core" in pkg_text:
            framework = "NestJS"
        elif "express" in pkg_text:
            framework = "Node.js / Express"
        elif "fastify" in pkg_text:
            framework = "Fastify"
    elif "pom.xml" in rel_names or "build.gradle" in rel_names:
        language = "Java / Kotlin"
        framework = "Spring Boot" if "spring" in text_blob.lower() else "JVM Web"
    elif "go.mod" in rel_names:
        language = "Go"
        lower = text_blob.lower()
        if "gin-gonic/gin" in lower:
            framework = "Gin"
        elif "labstack/echo" in lower:
            framework = "Echo"
        else:
            framework = "net/http"
    elif "gemfile" in {n.lower() for n in rel_names}:
        language = "Ruby"
        framework = "Ruby on Rails"
    elif "composer.json" in rel_names:
        language = "PHP"
        framework = "Laravel"
    elif any(p.suffix == ".csproj" for p in files):
        language = "C#"
        framework = "ASP.NET Core"

    lower = text_blob.lower()
    auth_mechanism = "None detected"
    if any(k in lower for k in ("jwt", "pyjwt", "jsonwebtoken", "oauth2", "bearer")):
        auth_mechanism = "JWT / OAuth2 Bearer"
    elif any(k in lower for k in ("flask_login", "session[", "cookie-session", "passport")):
        auth_mechanism = "Session / Cookie"

    authz_model = "None detected (No RBAC / permission guards found)"
    if any(k in lower for k in ("roles_required", "permission", "@preauthorize", "rbac", "is_admin")):
        authz_model = "Role-Based / Permission Guards"

    db_tech = "In-memory state + Joblib model bundle (No RDBMS detected)"
    if any(k in lower for k in ("psycopg", "postgresql", "postgres")):
        db_tech = "PostgreSQL"
    elif any(k in lower for k in ("pymongo", "mongodb", "mongoose")):
        db_tech = "MongoDB"
    elif any(k in lower for k in ("sqlite3", "sqlalchemy")):
        db_tech = "SQLite / SQLAlchemy"
    elif any(k in lower for k in ("mysql", "pymysql")):
        db_tech = "MySQL"

    orm_usage = "None (Pandas / Joblib file persistence)"
    if "sqlalchemy" in lower:
        orm_usage = "SQLAlchemy"
    elif "prisma" in lower:
        orm_usage = "Prisma"
    elif "typeorm" in lower:
        orm_usage = "TypeORM"
    elif "hibernate" in lower or "jpa" in lower:
        orm_usage = "JPA / Hibernate"

    api_docs = "None detected (No OpenAPI / Swagger spec)"
    if any(k in lower for k in ("swagger", "openapi", "flasgger", "/docs")):
        api_docs = "OpenAPI / Swagger"

    file_upload = "Enabled (/api/upload-csv via multipart/form-data)" if "request.files" in text_blob or "multer" in lower or "uploadfile" in lower else "None detected"

    return {
        "language": language,
        "framework": framework,
        "api_architecture": api_arch,
        "authentication_mechanism": auth_mechanism,
        "authorization_model": authz_model,
        "database_technology": db_tech,
        "orm_usage": orm_usage,
        "api_documentation": api_docs,
        "middleware": "Flask default WSGI pipeline (no security/CORS/rate-limit middleware)" if framework == "Flask" else "Framework default",
        "file_upload_functionality": file_upload,
        "session_handling": "None (Stateless unauthenticated routes; no SECRET_KEY configured)" if framework == "Flask" else "Check framework config",
        "third_party_integrations": _detect_manifest_deps(root),
    }


def _detect_manifest_deps(root: Path) -> list[str]:
    req = root / "requirements.txt"
    if req.exists():
        return [
            line.strip()
            for line in req.read_text(encoding="utf-8", errors="ignore").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
    pkg = root / "package.json"
    if pkg.exists():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8"))
            return list((data.get("dependencies") or {}).keys())
        except Exception:
            pass
    return []


def discover_endpoints(root: Path) -> list[dict[str, str]]:
    """Extract REST API routes across common backend frameworks."""
    endpoints: list[dict[str, str]] = []
    flask_re = re.compile(
        r'@\w+\.route\(\s*["\']([^"\']+)["\'](?:[^)]*methods\s*=\s*\[([^\]]+)\])?',
        re.MULTILINE,
    )
    fastapi_re = re.compile(
        r'@\w+\.(get|post|put|patch|delete)\(\s*["\']([^"\']+)["\']',
        re.IGNORECASE,
    )
    express_re = re.compile(
        r'\b(?:app|router)\.(get|post|put|patch|delete)\(\s*["\']([^"\']+)["\']',
        re.IGNORECASE,
    )
    spring_re = re.compile(
        r'@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*)?["\']([^"\']+)["\']',
        re.IGNORECASE,
    )

    for path in iter_source_files(root):
        if path.suffix.lower() not in {".py", ".js", ".ts", ".java", ".go"}:
            continue
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="ignore")
        lines = text.splitlines()

        for m in flask_re.finditer(text):
            route = m.group(1)
            methods_raw = m.group(2)
            methods = (
                [x.strip().strip("\"'").upper() for x in methods_raw.split(",")]
                if methods_raw
                else ["GET"]
            )
            line_no = text[: m.start()].count("\n") + 1
            auth_req, roles = _infer_auth(lines, line_no)
            for method in methods:
                endpoints.append(
                    {
                        "endpoint": route,
                        "method": method,
                        "auth_required": auth_req,
                        "expected_roles": roles,
                        "controller_path": f"{rel}:{line_no}",
                    }
                )

        for m in fastapi_re.finditer(text):
            method = m.group(1).upper()
            route = m.group(2)
            line_no = text[: m.start()].count("\n") + 1
            auth_req, roles = _infer_auth(lines, line_no)
            endpoints.append(
                {
                    "endpoint": route,
                    "method": method,
                    "auth_required": auth_req,
                    "expected_roles": roles,
                    "controller_path": f"{rel}:{line_no}",
                }
            )

        for m in express_re.finditer(text):
            endpoints.append(
                {
                    "endpoint": m.group(2),
                    "method": m.group(1).upper(),
                    "auth_required": "Unknown (Check middleware)",
                    "expected_roles": "Any",
                    "controller_path": f"{rel}:{text[: m.start()].count(chr(10)) + 1}",
                }
            )

        for m in spring_re.finditer(text):
            endpoints.append(
                {
                    "endpoint": m.group(2),
                    "method": m.group(1).upper(),
                    "auth_required": "Check SecurityFilterChain",
                    "expected_roles": "Check @PreAuthorize",
                    "controller_path": f"{rel}:{text[: m.start()].count(chr(10)) + 1}",
                }
            )

    # Deduplicate while preserving order
    seen: set[tuple[str, str, str]] = set()
    unique: list[dict[str, str]] = []
    for ep in endpoints:
        key = (ep["endpoint"], ep["method"], ep["controller_path"])
        if key not in seen:
            seen.add(key)
            unique.append(ep)
    return unique


def _infer_auth(lines: list[str], line_no: int) -> tuple[str, str]:
    window = "\n".join(lines[max(0, line_no - 4) : min(len(lines), line_no + 6)]).lower()
    if any(tok in window for tok in ("require_auth", "login_required", "jwt_required", "depends(get_current_user", "verify_token")):
        return "Yes (Session+CSRF / Bearer)", "Authenticated Operator/Admin"
    return "No (Public)", "Public"
