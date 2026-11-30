"""Colour tokens. sentrix.tcss mirrors these values; Python code that styles
Rich text (table cells, strength bar) reads them from here."""

from sentrix.report import Severity

BG = "#0d0f12"
SURFACE = "#14171c"
LINE = "#262b33"
TEXT = "#d6dae0"
MUTED = "#7d8590"
ACCENT = "#4fd1c5"
RED = "#f25f5c"
ORANGE = "#f2a65a"
YELLOW = "#e9d36c"
GREEN = "#7bc47f"

SEVERITY = {
    Severity.CRITICAL: f"bold {RED}",
    Severity.HIGH: RED,
    Severity.MEDIUM: ORANGE,
    Severity.LOW: YELLOW,
    Severity.INFO: MUTED,
}

SCORE = {0: RED, 1: RED, 2: ORANGE, 3: GREEN, 4: ACCENT}
