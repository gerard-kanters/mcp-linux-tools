"""Valideert dat tool-responses voldoen aan ToolResponse schema."""

from core.models import ToolResponse
from core.response import err, ok
from tests.test_response import _mock_cfg


class TestToolResponseSchemaValidation:
    """Responses moeten parsebaar zijn als ToolResponse."""

    def test_ok_response_valid(self):
        cfg = _mock_cfg()
        r = ok("data", cfg)
        parsed = ToolResponse.model_validate(r)
        assert parsed.success is True
        assert parsed.data == "data"
        assert parsed.error is None

    def test_err_response_valid(self):
        cfg = _mock_cfg()
        r = err("INVALID_INPUT", "message", hint="hint", cfg=cfg)
        parsed = ToolResponse.model_validate(r)
        assert parsed.success is False
        assert parsed.data is None
        assert parsed.error is not None
        assert parsed.error.code == "INVALID_INPUT"
        assert parsed.error.message == "message"
        assert parsed.error.hint == "hint"
