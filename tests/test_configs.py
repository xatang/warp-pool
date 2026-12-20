"""Syntax, manifest, and configuration validation tests."""
import ast
import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]*=.*$")


class TestProjectValidation(unittest.TestCase):
    def test_python_files_parse_cleanly(self) -> None:
        py_files = [
            ROOT / "warp_pool.py",
            ROOT / "scripts" / "pack.py",
            *sorted((ROOT / "tests").glob("*.py")),
        ]
        for path in py_files:
            with self.subTest(file=path.name):
                ast.parse(path.read_text(encoding="utf-8"), filename=str(path))

    def test_pyproject_manifest(self) -> None:
        pyproject = ROOT / "pyproject.toml"
        self.assertTrue(pyproject.is_file(), "pyproject.toml must exist")
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        project = data.get("project", {})
        self.assertEqual(project.get("name"), "warp-pool")
        version = project.get("version", "")
        self.assertRegex(version, SEMVER_RE, f"Invalid version in pyproject.toml: {version!r}")

    def test_env_example_format(self) -> None:
        env_file = ROOT / ".env.example"
        self.assertTrue(env_file.is_file())
        keys = set()
        for lineno, raw in enumerate(env_file.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            self.assertRegex(line, ENV_LINE_RE, f".env.example:{lineno} invalid line: {raw!r}")
            key = line.split("=", 1)[0]
            self.assertNotIn(key, keys, f"Duplicate key {key} in .env.example")
            keys.add(key)
        for required in ("WARP_TUNNELS", "ENGINE", "ENDPOINTS", "PROBE_INTERVAL", "FAIL_THRESHOLD"):
            self.assertIn(required, keys)

    def test_dockerfile_basics(self) -> None:
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("COPY warp_pool.py /app/warp_pool.py", dockerfile)
        self.assertIn("ENTRYPOINT", dockerfile)
        self.assertIn('CMD ["run"]', dockerfile)

    def test_docker_compose_basics(self) -> None:
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("warp-pool:", compose)
        self.assertIn("network_mode: host", compose)
        self.assertIn("NET_ADMIN", compose)
        self.assertIn("./data:/data", compose)


if __name__ == "__main__":
    unittest.main()
