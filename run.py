"""Simple launcher for SentinelGuard.

Usage:
    python run.py
"""
import os
import socket
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def _port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


def main() -> None:
    os.chdir(ROOT)
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))

    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8000"))

    if _port_in_use(host, port):
        print(f"SentinelGuard appears to already be running at http://{host}:{port}/")
        print("Stop the existing process on port", port, "if you want to restart it.")
        return

    import uvicorn

    print("=" * 56)
    print("  SentinelGuard - Banking Fraud Intelligence Platform")
    print(f"  App URL : http://{host}:{port}/")
    print("  Security: Admin routes blocked (HTTP 403)")
    print("  Reset PW: OTP & Reset Link console logs appear below")
    print("            when SMTP is not configured in .env")
    print("=" * 56)

    uvicorn.run(
        "backend.main:app",
        host=host,
        port=port,
        reload=True,
    )


if __name__ == "__main__":
    main()
