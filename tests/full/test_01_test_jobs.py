import time
from functools import cache
from unittest.mock import patch

from arango_cve_processor.managers.cve_kev import CISAKevManager
from arango_cve_processor.tools import utils as processor_utils
import pytest
from acvep.models import EPSSScore
from datetime import date


@pytest.fixture(scope="module", autouse=True)
def default_object_snapshot():
    # Every enrichment job imports the same identity and markings. Fetch each
    # URL once for this run, keeping the real download and parsing checks.
    with patch.object(processor_utils, "load_file_from_url", cache(processor_utils.load_file_from_url)):
        yield


@pytest.fixture
def historical_kev_catalogue(monkeypatch):
    # The statistics fixtures cover reports added through 2025. Both feeds
    # continue to add reports for the 2024 CVEs imported in this module.
    get_matches = CISAKevManager.get_cve_for_kevs

    def historical_matches(manager, kev_map):
        return [
            match for match in get_matches(manager, kev_map)
            if manager.get_dates(match)[0][:10] <= "2025-12-31"
        ]

    # VulnCheck inherits this method and supplies its own date format.
    monkeypatch.setattr(CISAKevManager, "get_cve_for_kevs", historical_matches)


@pytest.mark.parametrize(
    ["path", "payload"],
    [
        pytest.param(
            "cve",
            dict(
                last_modified_earliest="2024-12-31", last_modified_latest="2024-12-31"
            ),
            id="import cves 1",
        ),
        pytest.param(
            "cve",
            dict(
                last_modified_earliest="2024-12-27", last_modified_latest="2024-12-28"
            ),
            id="import cves 2",
        ),
        pytest.param(
            "cve",
            dict(
                last_modified_earliest="2024-01-12", last_modified_latest="2024-01-12"
            ),
            id="import cves 3",
        ),
        pytest.param("arango-cve-processor/cve-cwe", dict()),
        pytest.param("arango-cve-processor/cve-capec", dict(created_min="2024-12-31")),
        pytest.param("arango-cve-processor/cve-attack", dict(created_min="2024-12-31")),
        pytest.param("arango-cve-processor/cve-kev", dict()),
        pytest.param(
            "arango-cve-processor/cve-vulncheck-kev",
            dict(created_min="2024-01-12", modified_min="2024-12-31"),
            id='cve-vulncheck-kev'
        ),
    ],
)
def test_task(db, client, path, payload, historical_kev_catalogue):
    new_task_resp = client.post(
        f"/api/v1/{path}/", data=payload, content_type="application/json"
    )

    assert new_task_resp.status_code == 201, new_task_resp.content
    task_data = new_task_resp.json()
    job_id = task_data["id"]
    job_resp = client.get(f"/api/v1/jobs/{job_id}/")
    assert job_resp.status_code == 200
    assert job_resp.data["state"] == "completed"


def test_cve_epss(db, client, subtests):
    
    new_task_resp = client.post(
        f"/api/v1/arango-cve-processor/cve-epss/",
        data=dict(start_date="2025-09-01", end_date="2025-09-03"),
        content_type="application/json",
    )

    assert new_task_resp.status_code == 201, new_task_resp.content
    task_data = new_task_resp.json()
    job_id = task_data["id"]
    job_resp = client.get(f"/api/v1/jobs/{job_id}/")
    assert job_resp.status_code == 200
    assert job_resp.data["state"] == "completed"
    assert EPSSScore.objects.filter(cve="CVE-2023-7028").count() == 3
    assert EPSSScore.objects.get(cve="CVE-2023-7028", date=date(2025, 9, 3)).score == 0.93845

    with subtests.test("Extend date range"):
        new_task_resp = client.post(
            f"/api/v1/arango-cve-processor/cve-epss/",
            data=dict(start_date="2025-09-04", end_date="2025-09-06"),
            content_type="application/json",
        )
        assert EPSSScore.objects.filter(cve="CVE-2023-7028").count() == 6
        assert EPSSScore.objects.get(cve="CVE-2023-7028", date=date(2025, 9, 6)).score == 0.93864


def test_nothing__sleeps(db):
    # wait for above tasks objects to sync to ArangoSearch view
    time.sleep(15)
    