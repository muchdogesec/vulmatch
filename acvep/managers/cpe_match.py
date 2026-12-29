from arango_cve_processor.managers.cpe_match import CpeMatchUpdateManager
from stix2arango.utils import chunked


def current_grouping_keys(arango, grouping_ids, collection):
    """Resolve STIX IDs after version annotation, including modified-time ties."""
    result = {}
    for batch in chunked(sorted(set(grouping_ids)), 500):
        rows = arango.execute_raw_query(
            """
            FOR doc IN @@collection OPTIONS {indexHint: "s2a_search", forceIndexHint: true}
            FILTER doc.id IN @ids AND doc._is_latest == TRUE
            RETURN [doc.id, doc._id]
            """,
            bind_vars={"@collection": collection, "ids": batch},
        )
        for stix_id, key in rows:
            if stix_id in result:
                raise ValueError(f"Multiple current versions for {stix_id}")
            result[stix_id] = key
    return result


class VulmatchCpeMatchUpdateManager(CpeMatchUpdateManager, relationship_note="cpematch"):
    # One STIX ID can match many historical versions in Vulmatch.
    UPLOAD_CHUNK_SIZE = 500

    def get_edge_ids(self, object_ids, collection=None):
        collection = collection or self.collection
        ids = set(object_ids)
        groups = {key for key in ids if key.startswith("grouping--")}
        other = ids - groups
        result = super().get_edge_ids(other, collection) if other else {}
        result.update(current_grouping_keys(self.arango, groups, collection))
        return result
