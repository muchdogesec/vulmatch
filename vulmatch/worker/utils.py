def add_vulmatch_extras(obj):
    # Share the processor's indexed retry queue. A dictionary update need
    # not modify either the CVE or the CPE match that identified the software.
    if obj["type"] == "software" and obj.get("x_nvd_match_only") is True:
        obj["_arango_cve_processor_note"] = "cpematch-pending"
    if obj['type'] != 'vulnerability':
        return
    extras: dict = obj.setdefault('_vulmatch', {})
    for ref in obj.get('external_references', []):
        source_name = ref['source_name']
        match source_name:
            case 'vulnStatus':
                extras['vulnStatus'] = ref['description']
            case 'cwe':
                extras.setdefault('weaknesses', []).append(ref['external_id'])
    return
