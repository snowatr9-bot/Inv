import os
import sys

sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(__file__),
        "extracted",
        "snow-forensics-x"
    )
)

from snowfx.__main__ import main

sys.argv = [
    "snowfx",
    "--data", "./snowfx-data",
    "--host", "0.0.0.0",
    "--port", os.environ.get("PORT", "8000"),
    "--workers", "1",
    "--max-upload-mb", "20"
]

main()
