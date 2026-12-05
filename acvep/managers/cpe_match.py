from arango_cve_processor.managers.cpe_match import CpeMatchUpdateManager


class VulmatchCpeMatchUpdateManager(CpeMatchUpdateManager, relationship_note="cpematch"):
    # One STIX ID can match many historical versions in Vulmatch.
    UPLOAD_CHUNK_SIZE = 500
