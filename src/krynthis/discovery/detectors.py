
"""Detect languages, frameworks, manifests without executing anything."""
from pathlib import Path
from ..safety.exclusions import is_excluded
from ..engine.models import SystemProfile

LANGUAGE_EXTENSIONS = {
    ".py": "python",
    ".js": "javascript", ".ts": "typescript", ".jsx": "javascript", ".tsx": "typescript",
    ".java": "java", ".cs": "csharp", ".go": "go", ".php": "php",
}

MANIFESTS = {
    "requirements.txt": "python", "pyproject.toml": "python",
    "Pipfile": "python", "poetry.lock": "python",
    "package.json": "javascript", "package-lock.json": "javascript",
    "yarn.lock": "javascript", "pnpm-lock.yaml": "javascript",
    "pom.xml": "java", "build.gradle": "java", "gradle.lockfile": "java",
    "packages.lock.json": "csharp",
}

FRAMEWORK_HINTS = {
    "fastapi": "FastAPI", "flask": "Flask", "django": "Django",
    "express": "Express", "react": "React", "next": "Next.js",
    "spring": "Spring", "aspnetcore": "ASP.NET Core",
}


def discover(root: Path, skip: list[str]) -> SystemProfile:
    profile = SystemProfile()
    languages, manifests = set(), set()
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = str(path.relative_to(root))
        if is_excluded(path, root):
            skip.append(rel)
            continue
        ext = path.suffix.lower()
        if ext in LANGUAGE_EXTENSIONS:
            languages.add(LANGUAGE_EXTENSIONS[ext])
        if path.name in MANIFESTS:
            manifests.add(rel)
            languages.add(MANIFESTS[path.name])
        if path.name == "requirements.txt":
            try:
                text = path.read_text(errors="ignore").lower()
                for hint, fw in FRAMEWORK_HINTS.items():
                    if hint in text:
                        profile.frameworks.append(fw)
            except OSError:
                pass
        profile.file_count += 1
    profile.languages = sorted(languages)
    profile.manifests = sorted(manifests)
    return profile
