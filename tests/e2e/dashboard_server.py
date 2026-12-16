"""Serve the browser smoke test's local workspace and scan history."""

import os
import tempfile
from pathlib import Path
from typing import Any

import uvicorn

from python_hunter.application.api.security import hash_password
from python_hunter.application.services.security_app_service import SecurityApplicationService
from python_hunter.infrastructure.config.settings import Settings
from python_hunter.infrastructure.storage.scan_store import ScanResultStore


class BrowserTestService(SecurityApplicationService):
    """Create a deterministic failed job through the real API worker."""

    def execute_scan(
        self,
        target_path: str,
        profile: str = "strict",
        scan_id: str | None = None,
        actor: str = "cli",
    ) -> dict[str, Any]:
        if Path(target_path).name == "failed":
            raise RuntimeError("Intentional browser fixture failure.")
        return super().execute_scan(target_path, profile, scan_id, actor)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="pyh-browser-") as runtime:
        root = Path(runtime)
        workspace = root / "workspace"
        for target in ("clean", "findings", "failed"):
            (workspace / target).mkdir(parents=True)
        (workspace / "clean" / "app.py").write_text("print('hello')\n", encoding="utf-8")
        (workspace / "findings" / "requirements.txt").write_text("flask>=2.0.0\n", encoding="utf-8")

        # Keep the app module's default instance away from the developer's scan history.
        data_dir = root / "history"
        os.environ["PYH_DATA_DIR"] = str(data_dir)
        from python_hunter.application.api.app import create_app

        settings = Settings.load_from_env({
            "PYH_ENV": "test",
            "PYH_SECRET_KEY": "browser-test-signing-key",
            "PYH_API_USERNAME": "analyst",
            "PYH_API_PASSWORD_HASH": hash_password("dashboard-smoke-password"),
            "PYH_API_WORKSPACE_ROOT": str(workspace),
        })
        service = BrowserTestService(store=ScanResultStore(data_dir))
        uvicorn.run(create_app(settings, service), host="127.0.0.1", port=8012)


if __name__ == "__main__":
    main()
