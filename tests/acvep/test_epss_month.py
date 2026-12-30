import datetime
import struct

import pytest
from rest_framework.response import Response

from acvep.models import EPSSMonth, EPSSScore
from vulmatch.server.views import EPSSView


@pytest.mark.django_db
def test_month_history_in_detail_and_bundle():
    cve = "CVE-2024-1234"
    EPSSMonth.objects.create(
        cve=cve,
        month=datetime.date(2024, 2, 1),
        payload=struct.pack(">Bdd", 1, 0.0, 0.12345678912345)
        + struct.pack(">Bdd", 29, 0.2, 0.7),
    )
    EPSSMonth.objects.create(
        cve=cve,
        month=datetime.date(2024, 3, 1),
        payload=struct.pack(">Bdd", 2, 0.3, 0.8),
    )
    for day in ("2024-02-29", "2024-03-03"):
        EPSSScore.objects.create(
            id=f"{cve}+{day}", cve=cve, date=day, score=0.4, percentile=0.9
        )
    for key in ("objects", "bundle"):
        report = {
            "type": "report",
            "labels": ["epss"],
            "external_references": [{"external_id": cve}],
        }
        response = Response({key: [report]})
        EPSSView.add_epss_entries_from_pgdb(response, key)
        assert report["x_epss"] == [
            {"date": "2024-03-03", "epss": 0.4, "percentile": 0.9},
            {"date": "2024-03-02", "epss": 0.3, "percentile": 0.8},
            {"date": "2024-02-29", "epss": 0.2, "percentile": 0.7},
            {"date": "2024-02-01", "epss": 0.0, "percentile": 0.12345678912345},
        ]
    assert EPSSMonth.history("CVE-2024-9876") == []
    assert EPSSScore.objects.get(cve=cve, date="2024-02-29").score == 0.4
