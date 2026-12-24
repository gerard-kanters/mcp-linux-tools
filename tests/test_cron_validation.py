"""Unit tests voor cron schedule validatie."""

import re


def _validate_schedule(s: str) -> bool:
    """Replica van cron_tools validatie (zonder croniter)."""
    valid = bool(re.match(r"^\S+\s+\S+\s+\S+\s+\S+\s+\S+$", s.strip()))
    return valid


class TestCronScheduleValidation:
    def test_valid_five_field(self):
        assert _validate_schedule("0 3 * * *") is True
        assert _validate_schedule("*/5 * * * *") is True
        assert _validate_schedule("0 0 1 * *") is True

    def test_invalid_too_few_fields(self):
        assert _validate_schedule("0 3 * *") is False
        assert _validate_schedule("0 3") is False

    def test_invalid_empty(self):
        assert _validate_schedule("") is False
        assert _validate_schedule("   ") is False

    def test_invalid_six_fields(self):
        assert _validate_schedule("0 3 * * * *") is False
