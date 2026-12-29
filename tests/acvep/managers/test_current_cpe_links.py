import time
from uuid import uuid4

import pytest
from arango_cve_processor.tools.cpe import generate_grouping_id
from django.conf import settings
from rest_framework.exceptions import NotFound

from acvep.managers.cpe_match import VulmatchCpeMatchUpdateManager
from vulmatch.server.arango_helpers import VulmatchDBHelper
from vulmatch.worker.tasks import VulmatchArangoDBService

V = "nvd_cve_vertex_collection"
E = "nvd_cve_edge_collection"


@pytest.fixture
def graph():
    service = VulmatchArangoDBService(
        db=settings.ARANGODB_DATABASE,
        vertex_collections=[V],
        edge_collections=[E],
        username=settings.ARANGODB_USERNAME,
        password=settings.ARANGODB_PASSWORD,
        host_url=settings.ARANGODB_HOST_URL,
    )
    ids = []

    def insert(collection, **doc):
        doc.setdefault("_record_md5_hash", uuid4().hex)
        saved = service.db.collection(collection).insert(doc)
        ids.append((collection, saved["_key"]))
        return saved["_id"]

    try:
        yield service, insert
    finally:
        for collection, key in reversed(ids):
            service.db.collection(collection).delete(key)


def test_replay_and_match_update_use_same_current_group_when_modified_ties(graph):
    service, insert = graph
    group = generate_grouping_id(str(uuid4()))
    data = dict(id=group, type="grouping", modified="2026-10-01T00:00:00Z")
    current = insert(V, **data, _is_latest=True)
    old = insert(V, **data, _is_latest=False)
    source = f"indicator--{uuid4()}"
    source_key = insert(V, type="indicator", id=source, _is_latest=True)
    manager = VulmatchCpeMatchUpdateManager(service, updated_after="2026-10-01")
    assert manager.get_edge_ids([group, source]) == {group: current, source: source_key}

    rel = dict(
        type="relationship",
        relationship_type="x-cpes-vulnerable",
        id=f"relationship--{uuid4()}",
        source_ref=source,
        target_ref=group,
    )
    try:
        with service.transactional(exclusive=[E, V]):
            service.insert_relationships_chunked(
                [rel], {source: source_key, group: old}, E
            )
        stored = service.db.collection(E).get(rel["_key"])
        assert stored["_to"] == current
        assert stored["_from"] == source_key
    finally:
        if "_key" in rel:
            service.db.collection(E).delete(rel["_key"], ignore_missing=True)


@pytest.mark.parametrize("vulnerable", [True, False])
def test_current_membership_resolves_links_to_old_group_versions(graph, vulnerable):
    service, insert = graph
    mid = str(uuid4()).upper()
    group = generate_grouping_id(mid)
    old, new = [f"software--{uuid4()}" for _ in range(2)]
    for sw in [old, new]:
        insert(V, type="software", id=sw, cpe=sw, _is_latest=True)
    previous = insert(
        V,
        type="grouping",
        id=group,
        modified="2026-01-01T00:00:00Z",
        object_refs=[old],
        _is_latest=False,
    )
    insert(
        V,
        type="grouping",
        id=group,
        modified="2026-05-01T00:00:00Z",
        object_refs=[new],
        _is_latest=True,
    )
    cve = f"CVE-test-{uuid4()}"
    x_cpes = {"vulnerable": [], "not_vulnerable": []}
    x_cpes["vulnerable" if vulnerable else "not_vulnerable"].append(
        {"matchCriteriaId": mid}
    )
    source = f"indicator--{uuid4()}"
    key = insert(
        V, id=source, name=cve, type="indicator", x_cpes=x_cpes, _is_latest=True
    )
    for current in [True, False]:
        insert(
            E,
            id=f"relationship--{uuid4()}",
            type="relationship",
            relationship_type=(
                "x-cpes-vulnerable" if vulnerable else "x-cpes-not-vulnerable"
            ),
            target_ref=group,
            source_ref=source if current else f"indicator--{uuid4()}",
            _from=key,
            _to=previous,
            _is_latest=current,
        )

    helper = VulmatchDBHelper(V, None)

    def reverse(software):
        return (
            helper.cpes_to_vulnerability([], [software])
            if vulnerable
            else helper.cpes_to_vulnerability([software], [])
        )

    # Arango inverted indexes refresh asynchronously.
    expected = {source.replace("indicator", "vulnerability")}
    for _ in range(50):
        if reverse(new) == expected:
            break
        time.sleep(0.1)
    assert reverse(new) == expected
    assert reverse(old) == set()
    assert helper.cpes_to_vulnerability([new], [new]) == set()
    assert helper.cves_to_softwares(
        [cve] if vulnerable else [], [] if vulnerable else [cve]
    ) == (new,)
    assert set(helper.get_groupings_for_indicator({"x_cpes": x_cpes}, True, True)) == {
        group,
        new,
    }

    def bundle_ids(response):
        return {doc["id"] for doc in response.data["objects"]}

    # Group retrieval and bundle views use separate indexes. Each can
    # refresh later than the reverse-lookup indexes.
    for _ in range(50):
        try:
            if len(helper.retrieve_grouping(mid, get_all=True)) == 2 and {
                source,
                new,
                group,
            } <= bundle_ids(helper.get_cpe_bundle(new)):
                break
        except NotFound:
            pass
        time.sleep(0.1)
    assert {source, new, group} <= bundle_ids(helper.get_cpe_bundle(new))
    assert source not in bundle_ids(helper.get_cpe_bundle(old))
    assert {source, new, group} <= bundle_ids(helper.get_grouping_bundle(mid))
    assert old not in bundle_ids(helper.get_grouping_bundle(mid))
    helper.query["version"] = "2026-01-01T00:00:00Z"
    assert old in bundle_ids(helper.get_grouping_bundle(mid))
    assert new not in bundle_ids(helper.get_grouping_bundle(mid))
