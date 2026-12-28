from vulmatch.worker.utils import add_vulmatch_extras


def test_only_provisional_software_enters_retry_queue():
    provisional = {"type": "software", "x_nvd_match_only": True}
    add_vulmatch_extras(provisional)
    assert provisional["_arango_cve_processor_note"] == "cpematch-pending"
    for obj in ({"type": "grouping", "x_nvd_match_only": True},
                {"type": "software", "x_nvd_match_only": False},
                {"type": "software", "name": "Official title"}):
        add_vulmatch_extras(obj)
        assert "_arango_cve_processor_note" not in obj
