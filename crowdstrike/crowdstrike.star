# CrowdStrike Falcon -> Zafran integration
#
# Pulls assets (hosts) and vulnerabilities (Spotlight) from CrowdStrike Falcon
# and maps them onto the Zafran InstanceData / Vulnerability proto models.
#
# Endpoints used:
#   - POST /oauth2/token                           (OAuth2 client_credentials)
#   - GET  /devices/combined/devices/v1            (hosts: IDs + details in one shot,
#                                                    continuous offset-token paging)
#   - GET  /spotlight/combined/vulnerabilities/v1  (vulns + embedded host_info, cve,
#                                                    remediation facets, after-token paging)
#
# Pagination strategy:
#   - Hosts use the `next` offset token returned in meta.pagination.next.
#   - Vulnerabilities use the `after` token in meta.pagination.after. CrowdStrike
#     expires after-tokens after 120s of inactivity, so we keep requests
#     back-to-back.
#
# Flush strategy:
#   We do a SINGLE zafran.flush() at the end of main() so that vulnerabilities
#   are sent in the same flush as the instances they reference (otherwise
#   Zafran's ingestion would drop the orphans). For very large tenants (>100k
#   hosts or >1M vulns per flush) split the run by FQL filter (e.g. by AID
#   prefix or by created_timestamp window) using the optional `hosts_filter` /
#   `vulns_filter` parameters.

load("http", "http")
load("json", "json")
load("log", "log")
load("zafran", "zafran")

# CrowdStrike caps: combined/devices/v1 -> 10000, spotlight/combined/vulnerabilities/v1 -> 5000.
DEFAULT_HOSTS_PAGE_SIZE = 1000
DEFAULT_VULNS_PAGE_SIZE = 1000

# The Spotlight combined endpoint REQUIRES at least one FQL filter. This default
# matches every record (no CVE has a created_timestamp before the year 2000).
DEFAULT_VULNS_FILTER = "created_timestamp:>'2000-01-01'"

# Hard upper bound on pages to protect against pagination loops.
MAX_PAGES = 10000


def main(**kwargs):
    """
    CrowdStrike Falcon integration entry point.

    Required parameters:
      - api_url:    CrowdStrike API base URL for the cloud (e.g.
                    https://api.crowdstrike.com, https://api.us-2.crowdstrike.com,
                    https://api.eu-1.crowdstrike.com, https://api.laggar.gcw.crowdstrike.com).
      - api_key:    CrowdStrike API client ID.
      - api_secret: CrowdStrike API client secret.

    Optional parameters:
      - hosts_filter:    FQL filter for /devices/combined/devices/v1.
                         Empty (default) means "no filter" - all hosts.
                         Example: "platform_name:'Windows'+last_seen:>='2024-01-01'".
                         (Remember to URL-encode `+` as `%2B` if used.)
      - vulns_filter:    FQL filter for /spotlight/combined/vulnerabilities/v1.
                         Defaults to a wildcard. Example: "status:'open'+cve.severity:['HIGH','CRITICAL']".
      - hosts_page_size: Items per host page (1-10000, default 1000).
      - vulns_page_size: Items per vulnerability page (1-5000, default 1000).
    """
    api_url = kwargs.get("api_url", "https://api.crowdstrike.com").rstrip("/")
    client_id = kwargs.get("api_key", "")
    client_secret = kwargs.get("api_secret", "")

    if not client_id or not client_secret:
        log.error("api_key (client ID) and api_secret (client secret) are required")
        return None

    hosts_filter = kwargs.get("hosts_filter", "")
    vulns_filter = kwargs.get("vulns_filter", DEFAULT_VULNS_FILTER)
    hosts_page_size = int(kwargs.get("hosts_page_size", str(DEFAULT_HOSTS_PAGE_SIZE)))
    vulns_page_size = int(kwargs.get("vulns_page_size", str(DEFAULT_VULNS_PAGE_SIZE)))

    pb = zafran.proto_file

    log.info("CrowdStrike integration: authenticating at " + api_url)
    bearer_token = get_bearer_token(api_url, client_id, client_secret)
    if not bearer_token:
        return None
    log.info("OAuth2 token acquired")

    log.info("Phase 1/2: fetching hosts")
    instance_count = fetch_and_collect_hosts(api_url, bearer_token, hosts_page_size, hosts_filter, pb)
    if instance_count == None:
        return None
    log.info("Collected %d instances" % instance_count)

    log.info("Phase 2/2: fetching vulnerabilities")
    vuln_count = fetch_and_collect_vulnerabilities(api_url, bearer_token, vulns_page_size, vulns_filter, pb)
    if vuln_count == None:
        return None
    log.info("Collected %d vulnerabilities" % vuln_count)

    zafran.flush()
    log.info("Integration completed successfully")
    return None


# -----------------------------------------------------------------------------
# Authentication: POST /oauth2/token
# -----------------------------------------------------------------------------

def get_bearer_token(api_url, client_id, client_secret):
    """
    Exchange CrowdStrike API client credentials for an OAuth2 bearer token.
    Tokens are valid for 30 minutes.
    """
    token_url = api_url + "/oauth2/token"
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }
    body = "client_id=%s&client_secret=%s" % (client_id, client_secret)

    response = http.post(token_url, headers=headers, body=body)
    status = response["status_code"]
    if status != 200 and status != 201:
        log.error("OAuth2 token request failed: HTTP %d" % status)
        log.error("Body (truncated): %s" % response["body"][:500])
        return None

    data = json.decode(response["body"])
    token = data.get("access_token", "")
    if not token:
        log.error("OAuth2 response did not contain access_token")
        return None
    return token


# -----------------------------------------------------------------------------
# Hosts: GET /devices/combined/devices/v1
# -----------------------------------------------------------------------------

def fetch_and_collect_hosts(api_url, bearer_token, page_size, hosts_filter, pb):
    """
    Page through GET /devices/combined/devices/v1 and collect each host as an
    InstanceData. Returns the total number of instances collected, or None on
    HTTP error.
    """
    headers = _auth_headers(bearer_token)
    base_url = api_url + "/devices/combined/devices/v1"
    offset = ""
    total = 0

    for page_num in range(1, MAX_PAGES + 1):
        url = base_url + "?limit=" + str(page_size)
        if hosts_filter:
            url += "&filter=" + hosts_filter
        if offset:
            url += "&offset=" + _url_encode(offset)

        log.info("Fetching hosts page %d" % page_num)
        response = http.get(url, headers=headers)
        if response["status_code"] != 200:
            log.error("Hosts page %d failed: HTTP %d" % (page_num, response["status_code"]))
            log.error("Body (truncated): %s" % response["body"][:500])
            return None

        data = json.decode(response["body"])
        resources = data.get("resources", []) or []
        if not resources:
            break

        for raw_host in resources:
            instance = parse_host_to_instance(raw_host, pb)
            if instance:
                zafran.collect_instance(instance)
                total += 1

        pagination = (data.get("meta", {}) or {}).get("pagination", {}) or {}
        next_offset = pagination.get("next", "")
        if not next_offset or next_offset == offset:
            break
        offset = next_offset

    return total


# -----------------------------------------------------------------------------
# Vulnerabilities: GET /spotlight/combined/vulnerabilities/v1
# -----------------------------------------------------------------------------

def fetch_and_collect_vulnerabilities(api_url, bearer_token, page_size, vulns_filter, pb):
    """
    Page through GET /spotlight/combined/vulnerabilities/v1 and collect each
    record as a Vulnerability. Returns the total number collected or None on
    HTTP error.
    """
    headers = _auth_headers(bearer_token)
    base_url = api_url + "/spotlight/combined/vulnerabilities/v1"
    facets = "facet=host_info&facet=cve&facet=remediation"
    after = ""
    total = 0

    for page_num in range(1, MAX_PAGES + 1):
        url = base_url + "?filter=" + vulns_filter + "&" + facets + "&limit=" + str(page_size)
        if after:
            url += "&after=" + _url_encode(after)

        log.info("Fetching vulnerabilities page %d" % page_num)
        response = http.get(url, headers=headers)
        if response["status_code"] != 200:
            log.error("Vulnerabilities page %d failed: HTTP %d" % (page_num, response["status_code"]))
            log.error("Body (truncated): %s" % response["body"][:500])
            return None

        data = json.decode(response["body"])
        resources = data.get("resources", []) or []
        if not resources:
            break

        for raw_vuln in resources:
            vuln = parse_vuln_to_finding(raw_vuln, pb)
            if vuln:
                zafran.collect_vulnerability(vuln)
                total += 1

        pagination = (data.get("meta", {}) or {}).get("pagination", {}) or {}
        next_after = pagination.get("after", "")
        if not next_after or next_after == after:
            break
        after = next_after

    return total


# -----------------------------------------------------------------------------
# Mapping: CrowdStrike host -> InstanceData
# -----------------------------------------------------------------------------

def parse_host_to_instance(raw_host, pb):
    """
    Map a CrowdStrike host record into an InstanceData proto.

    Field mapping highlights:
      device_id          -> instance_id, identifiers[CROWDSTRIKE_AID]
      hostname           -> name, hostname
      platform_name +    -> operating_system
        os_version +
        os_build
      local_ip,          -> asset_information.ip_addresses
        external_ip
      mac_address        -> asset_information.mac_addresses
      tags[]             -> labels[]
      misc metadata      -> key_value_tags[]
    """
    device_id = raw_host.get("device_id", "")
    if not device_id:
        log.warn("Host record without device_id, skipping")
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
    """
    Combine platform_name + os_version + os_build into a single readable
    operating_system string. CrowdStrike's os_version usually already includes
    the platform (e.g. "Windows 10"), so we avoid duplication.
    """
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


# -----------------------------------------------------------------------------
# Mapping: CrowdStrike Spotlight vulnerability -> Vulnerability
# -----------------------------------------------------------------------------

def parse_vuln_to_finding(raw_vuln, pb):
    """
    Map a Spotlight vulnerability record into a Vulnerability proto.

    Field mapping highlights:
      aid                          -> instance_id        (links to InstanceData)
      cve.id (or vulnerability_id) -> cve
      id                           -> scanner_id
      cve.description              -> description
      cve.severity                 -> severity
      cve.base_score + cve.vector  -> CVSS[0]
      cve.cwes                     -> cwe_ids (parsed: "CWE-787" -> 787)
      cve.references[0]            -> references_url
      apps[0]                      -> component (vendor / product / version)
      remediation.entities[*]      -> remediation (prefer "recommended")
    """
    cve_obj = raw_vuln.get("cve", {}) or {}
    cve_id = cve_obj.get("id", "") or raw_vuln.get("vulnerability_id", "")
    if not cve_id:
        log.warn("Vulnerability record without CVE id, skipping")
        return None

    refs = cve_obj.get("references", []) or []
    references_url = refs[0] if refs else ""

    # in_runtime is true only for vulns the Falcon sensor currently sees on a
    # live host. Spotlight statuses `closed` (patched) and `expired` (host
    # offline 45+ days) no longer satisfy that, so we derive the flag from
    # status rather than hard-coding True.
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
    """
    Use the first entry in `apps` (vulnerable product list). Falls back to the
    deprecated top-level `app` object if `apps` is empty.
    """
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
    """
    Prefer the entity flagged `recommendation_type=recommended`. Fall back to
    the first entity. Last resort: just expose the remediation IDs.
    """
    rem = raw_vuln.get("remediation", {}) or {}
    entities = rem.get("entities", []) or []

    if entities:
        chosen = entities[0]
        for e in entities:
            if e.get("recommendation_type", "") == "recommended":
                chosen = e
                break

        suggestion_parts = []
        title = chosen.get("title", "")
        action = chosen.get("action", "")
        if title:
            suggestion_parts.append(title)
        if action:
            suggestion_parts.append(action)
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


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------

def _auth_headers(bearer_token):
    return {
        "Authorization": "Bearer " + bearer_token,
        "Accept": "application/json",
    }


# RFC 3986 "unreserved" set. Everything else gets percent-encoded.
_URL_UNRESERVED = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"


def _url_encode(s):
    """
    Percent-encode a string for safe inclusion in a URL query value.
    Important for CrowdStrike pagination tokens: the `after` token is base64
    and routinely contains `+`, `/` and `=`, which would otherwise be
    misinterpreted by the server (e.g. `+` decodes to space).
    """
    if not s:
        return ""
    out = ""
    for i in range(len(s)):
        c = s[i]
        if c in _URL_UNRESERVED:
            out += c
        else:
            out += "%%%02X" % ord(c)
    return out


def _collect_unique(values):
    """Return a list with empty values stripped and duplicates removed (order preserved)."""
    out = []
    seen = {}
    for v in values:
        if v and v not in seen:
            seen[v] = True
            out.append(v)
    return out


def _add_tag(tags, pb, key, value):
    """Append a key/value tag if value is non-empty. Zafran rejects empty values."""
    if value:
        tags.append(pb.InstanceTagKeyValue(key=key, value=str(value)))


def _parse_cwes(cwes_list):
    """Convert strings like 'CWE-787' to int64. Drops invalid/empty entries."""
    out = []
    for s in cwes_list:
        if not s:
            continue
        n = s[4:] if s.startswith("CWE-") else s
        if n.isdigit():
            out.append(int(n))
    return out
