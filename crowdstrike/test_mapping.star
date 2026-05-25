# Throwaway functional test for the CrowdStrike → Zafran mapping functions.
# Inlines the mapping code (the runner doesn't support cross-script loads) and
# feeds it realistic sample payloads taken from the official CrowdStrike API
# docs. No HTTP calls happen.
#
# Run:
#   ./starlark-runner-mac -script test_mapping.star -output /tmp/cs_test.json

load("zafran", "zafran")
load("log", "log")


# ---- Inlined mapping (copy of crowdstrike.star) -----------------------------

def parse_host_to_instance(raw_host, pb):
    device_id = raw_host.get("device_id", "")
    if not device_id:
        return None

    hostname = raw_host.get("hostname", "")

    identifiers = [
        pb.InstanceIdentifier(
            key=pb.IdentifierType.CROWDSTRIKE_AID,
            value=device_id,
        ),
    ]

    ip_addresses = _collect_unique([
        raw_host.get("local_ip", ""),
        raw_host.get("external_ip", ""),
    ])
    mac_addresses = _collect_unique([raw_host.get("mac_address", "")])

    key_value_tags = []
    _add_tag(key_value_tags, pb, "platform", raw_host.get("platform_name", ""))
    _add_tag(key_value_tags, pb, "product_type", raw_host.get("product_type_desc", ""))
    _add_tag(key_value_tags, pb, "machine_domain", raw_host.get("machine_domain", ""))
    _add_tag(key_value_tags, pb, "site_name", raw_host.get("site_name", ""))
    _add_tag(key_value_tags, pb, "agent_version", raw_host.get("agent_version", ""))
    _add_tag(key_value_tags, pb, "kernel_version", raw_host.get("kernel_version", ""))
    _add_tag(key_value_tags, pb, "system_manufacturer", raw_host.get("system_manufacturer", ""))
    _add_tag(key_value_tags, pb, "system_product_name", raw_host.get("system_product_name", ""))
    _add_tag(key_value_tags, pb, "bios_manufacturer", raw_host.get("bios_manufacturer", ""))
    _add_tag(key_value_tags, pb, "bios_version", raw_host.get("bios_version", ""))
    _add_tag(key_value_tags, pb, "status", raw_host.get("status", ""))
    _add_tag(key_value_tags, pb, "first_seen", raw_host.get("first_seen", ""))
    _add_tag(key_value_tags, pb, "last_seen", raw_host.get("last_seen", ""))
    _add_tag(key_value_tags, pb, "cid", raw_host.get("cid", ""))

    labels = []
    for raw_tag in (raw_host.get("tags", []) or []):
        if raw_tag:
            labels.append(pb.InstanceLabel(label=raw_tag))

    return pb.InstanceData(
        instance_id=device_id,
        name=hostname if hostname else device_id,
        hostname=hostname,
        operating_system=_format_os(raw_host),
        asset_information=pb.AssetInstanceInformation(
            ip_addresses=ip_addresses,
            mac_addresses=mac_addresses,
        ),
        identifiers=identifiers,
        labels=labels,
        key_value_tags=key_value_tags,
        instance_type=pb.InstanceType.INSTANCE_TYPE_MACHINE,
    )


def _format_os(raw_host):
    platform = raw_host.get("platform_name", "")
    version = raw_host.get("os_version", "")
    build = raw_host.get("os_build", "")
    parts = []
    if version:
        parts.append(version)
        if platform and not version.startswith(platform):
            parts.insert(0, platform)
    elif platform:
        parts.append(platform)
    if build:
        parts.append("(build " + build + ")")
    return " ".join(parts)


def parse_vuln_to_finding(raw_vuln, pb):
    cve_obj = raw_vuln.get("cve", {}) or {}
    cve_id = cve_obj.get("id", "") or raw_vuln.get("vulnerability_id", "")
    if not cve_id:
        return None

    refs = cve_obj.get("references", []) or []
    references_url = refs[0] if refs else ""

    status = raw_vuln.get("status", "")
    in_runtime_flag = status == "open" or status == "reopen"

    return pb.Vulnerability(
        instance_id=raw_vuln.get("aid", ""),
        cve=cve_id,
        in_runtime=in_runtime_flag,
        component=_build_component(raw_vuln, pb),
        remediation=_build_remediation(raw_vuln, pb),
        CVSS=_build_cvss_list(cve_obj, pb),
        cwe_ids=_parse_cwes(cve_obj.get("cwes", []) or []),
        description=cve_obj.get("description", "") or cve_obj.get("original_description", ""),
        scanner_id=raw_vuln.get("id", ""),
        scanner_name="CrowdStrike Falcon Spotlight",
        references_url=references_url,
        severity=cve_obj.get("severity", ""),
    )


def _build_component(raw_vuln, pb):
    apps = raw_vuln.get("apps", []) or []
    if apps:
        app = apps[0]
    else:
        app = raw_vuln.get("app", {}) or {}
    return pb.Component(
        type=pb.ComponentType.APPLICATION,
        product=app.get("product_name_normalized", ""),
        vendor=app.get("vendor_normalized", ""),
        version=app.get("product_name_version", ""),
        display_name=app.get("product_name_normalized", ""),
    )


def _build_remediation(raw_vuln, pb):
    rem = raw_vuln.get("remediation", {}) or {}
    entities = rem.get("entities", []) or []
    if entities:
        chosen = entities[0]
        for e in entities:
            if e.get("recommendation_type", "") == "recommended":
                chosen = e
                break
        suggestion_parts = []
        if chosen.get("title", ""):
            suggestion_parts.append(chosen.get("title", ""))
        if chosen.get("action", ""):
            suggestion_parts.append(chosen.get("action", ""))
        suggestion = ". ".join(suggestion_parts)
        link = chosen.get("link", "") or chosen.get("vendor_url", "")
        source = "CrowdStrike Falcon Spotlight"
        if link:
            source = source + ": " + link
        return pb.Remediation(
            suggestion=suggestion,
            source=source,
            fixed_in_version=chosen.get("reference", ""),
        )
    ids = rem.get("ids", []) or []
    if ids:
        return pb.Remediation(
            suggestion="Apply CrowdStrike remediation ID: " + ", ".join(ids),
            source="CrowdStrike Falcon Spotlight",
        )
    return None


def _build_cvss_list(cve_obj, pb):
    score = cve_obj.get("base_score")
    vector = cve_obj.get("vector", "")
    if not score and not vector:
        return []
    if score:
        return [pb.CVSS(
            version="3.1",
            vector=vector,
            base_score=float(score),
            source="CrowdStrike Falcon Spotlight",
            type="primary",
        )]
    return [pb.CVSS(
        version="3.1",
        vector=vector,
        source="CrowdStrike Falcon Spotlight",
        type="primary",
    )]


def _collect_unique(values):
    out = []
    seen = {}
    for v in values:
        if v and v not in seen:
            seen[v] = True
            out.append(v)
    return out


def _add_tag(tags, pb, key, value):
    if value:
        tags.append(pb.InstanceTagKeyValue(key=key, value=str(value)))


def _parse_cwes(cwes_list):
    out = []
    for s in cwes_list:
        if not s:
            continue
        n = s[4:] if s.startswith("CWE-") else s
        if n.isdigit():
            out.append(int(n))
    return out


# ---- Sample payloads --------------------------------------------------------

SAMPLE_HOST = {
    "device_id": "abcd1234wxyz56",
    "cid": "0123456789ABCDEFGHIJKLMNOPQRSTUV",
    "agent_version": "3.5.5606.0",
    "bios_manufacturer": "Phoenix Technologies LTD",
    "bios_version": "6.00",
    "external_ip": "24.16.20.181",
    "mac_address": "00-50-56-8c-17-81",
    "hostname": "example_host",
    "first_seen": "2017-07-19T02:08:24Z",
    "last_seen": "2017-09-25T23:45:55Z",
    "local_ip": "192.0.2.100",
    "machine_domain": "example.com",
    "os_version": "Windows 7",
    "os_build": "19H1323",
    "platform_name": "Windows",
    "product_type_desc": "Workstation",
    "site_name": "Default-First-Site-Name",
    "status": "normal",
    "system_manufacturer": "VMware, Inc.",
    "system_product_name": "VMware Virtual Platform",
    "kernel_version": "6.1.7601.17592",
    "tags": ["SensorGroupingTags/production", "SensorGroupingTags/web-tier"],
}

SAMPLE_VULN = {
    "id": "280f4d789bcexxxxxxxxx9abcc3811914f",
    "aid": "abcd1234wxyz56",
    "vulnerability_id": "CVE-2025-26633",
    "status": "open",
    "apps": [
        {
            "vendor_normalized": "Microsoft",
            "product_name_version": "Windows Server 2012 R2",
            "product_name_normalized": "Windows Server 2012 R2",
            "sub_status": "open",
        },
    ],
    "cve": {
        "id": "CVE-2025-26633",
        "base_score": 7,
        "severity": "HIGH",
        "cwes": ["CWE-1023", "CWE-787"],
        "description": "Critical MSC EvilTwin vulnerability.",
        "vector": "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "references": [
            "https://msrc.microsoft.com/update-guide/en-us/vulnerability/CVE-2025-26633",
        ],
    },
    "remediation": {
        "ids": ["ec48482667043f9e9578742143ed29bf"],
        "entities": [
            {
                "id": "ec48482667043f9e9578742143ed29bf",
                "reference": "KB5053887",
                "title": "Update Microsoft Windows Server 2012 R2 9600",
                "action": "Install patch for Microsoft Windows Server 2012 R2 9600 (Server): Monthly Rollup KB5053887",
                "link": "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5053887",
                "recommendation_type": "minimum",
            },
            {
                "id": "91b4ee1abe763150a74150dfddf93840",
                "reference": "KB5061018",
                "title": "Update Microsoft Windows Server 2012 R2",
                "action": "Install patch for Microsoft Windows Server 2012 R2 9600 (Server): Monthly Rollup KB5061018",
                "link": "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5061018",
                "recommendation_type": "recommended",
            },
        ],
    },
}


def main(**kwargs):
    pb = zafran.proto_file

    instance = parse_host_to_instance(SAMPLE_HOST, pb)
    if not instance:
        log.error("parse_host_to_instance returned None")
        return None
    zafran.collect_instance(instance)
    log.info("Mapped instance OK: name=%s, os=%s" % (instance.name, instance.operating_system))

    vuln = parse_vuln_to_finding(SAMPLE_VULN, pb)
    if not vuln:
        log.error("parse_vuln_to_finding returned None")
        return None
    zafran.collect_vulnerability(vuln)
    log.info("Mapped vulnerability OK: cve=%s, instance=%s, severity=%s, in_runtime=%s" % (
        vuln.cve, vuln.instance_id, vuln.severity, vuln.in_runtime,
    ))

    zafran.flush()
    return None
