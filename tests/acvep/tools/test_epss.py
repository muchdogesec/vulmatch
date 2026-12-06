from datetime import date
from unittest.mock import patch

from acvep.tools.epss import EPSSManager


def test_datenow():
    with patch("acvep.tools.epss.requests.get") as get:
        get.return_value.json.return_value = {"data": [{"date": "2026-12-04"}]}
        assert EPSSManager.datenow() == date(2026, 12, 4)
