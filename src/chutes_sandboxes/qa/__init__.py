"""Non-agentic QA evals for hosted ``qa`` runs: packs, converters and graders.

The hosted sets (``qa/sources.json``): Humanity's Last Exam (text-only; full and Diamond), GPQA
Diamond, HealthBench Professional and GraphWalks. Item text and answer keys are never stored in
this package or repository: packs are built from each dataset's pinned files, which you download
yourself under the dataset's own terms (``python -m chutes_sandboxes.qa pack``).
"""

from __future__ import annotations

CONVERTER_VERSION = 1
