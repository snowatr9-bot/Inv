"""Core data models shared by every forensic engine.

Design rules (from the project charter):
  * No universal "authenticity score" exists anywhere in this model.
  * Every Finding carries methodology, limitations and reproducibility data.
  * "NO_ANOMALY" never means "authentic"; the model enforces a standing caveat.
"""
from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Status(str, Enum):
    ANOMALY = "Anomaly Detected"
    NO_ANOMALY = "No Anomaly Detected"
    INCONCLUSIVE = "Inconclusive"
    FAILED = "Analysis Failed"
    UNSUPPORTED = "Unsupported Input"


class ExecStatus(str, Enum):
    COMPLETED = "completed"
    FAILED = "failed"
    UNSUPPORTED = "unsupported"
    CANCELLED = "cancelled"


NO_ANOMALY_CAVEAT = (
    "'No Anomaly Detected' means this detector did not flag the image under the "
    "stated parameters. It is NOT evidence that the image is original or unaltered."
)


class Region(BaseModel):
    """Axis-aligned region in original image pixel coordinates (x, y = top-left)."""
    x: int
    y: int
    w: int
    h: int
    label: str = ""


class Artifact(BaseModel):
    """A visual output produced by an engine from real measurements."""
    name: str
    path: str                      # relative to the analysis output directory
    sha256: str
    kind: str = "image/png"
    legend: str                    # what the colours / axes mean
    scale: str = ""                # numeric scale of the visualization
    parameters: dict[str, Any] = Field(default_factory=dict)
    explanation: str = ""


class Finding(BaseModel):
    finding_id: str
    evidence_sha256: str
    engine: str
    engine_version: str
    status: Status
    observation: str               # what was measured (fact)
    interpretation: str = ""       # what it may mean (clearly separated, hedged)
    measurements: dict[str, Any] = Field(default_factory=dict)
    regions: list[Region] = Field(default_factory=list)
    artifacts: list[str] = Field(default_factory=list)   # Artifact names
    methodology: str
    limitations: list[str] = Field(default_factory=list)
    reproducibility: dict[str, Any] = Field(default_factory=dict)
    caveat: str = ""

    def model_post_init(self, __ctx: Any) -> None:
        if self.status == Status.NO_ANOMALY and not self.caveat:
            self.caveat = NO_ANOMALY_CAVEAT


class EngineResult(BaseModel):
    engine: str
    version: str
    exec_status: ExecStatus
    parameters: dict[str, Any] = Field(default_factory=dict)
    input_requirements: str = ""
    started_utc: str = ""
    finished_utc: str = ""
    processing_seconds: float = 0.0
    peak_memory_mb: float | None = None
    raw_measurements: dict[str, Any] = Field(default_factory=dict)
    artifacts: list[Artifact] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    reproducibility: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    evidence_sha256: str = ""
    output_sha256: str = ""        # hash of canonical JSON of measurements+findings
