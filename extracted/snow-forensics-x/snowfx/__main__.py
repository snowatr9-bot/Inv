"""Run the server:  python -m snowfx --data ./snowfx-data --port 8000"""
import argparse

import uvicorn

from .api.app import create_app


def main() -> None:
    ap = argparse.ArgumentParser(prog="snowfx", description="SNOW IMAGE FORENSICS X server")
    ap.add_argument("--data", default="./snowfx-data", help="data directory (evidence, DB, exports)")
    ap.add_argument("--host", default="127.0.0.1", help="bind address (use 0.0.0.0 only behind TLS/proxy)")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--workers", type=int, default=2, help="concurrent analysis workers")
    ap.add_argument("--max-upload-mb", type=int, default=512)
    a = ap.parse_args()
    uvicorn.run(create_app(a.data, a.workers, a.max_upload_mb * 1024 * 1024), host=a.host, port=a.port, log_level="info")


if __name__ == "__main__":
    main()
