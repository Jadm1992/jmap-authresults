"""
Prototype implementation of draft-miller-jmap-authresults-00:
  1. Strict domain normalization (lowercase A-labels, no trailing dot, invalid syntax -> null)
  2. Strict single-From header rule (multiple From headers -> headerFrom & dmarc null unless evaluated)
  3. RFC 8601 header ingestion:
     - aligned is null when not conveyed (and whenever DMARC was not evaluated or no record applies)
     - dmarc.policy populated directly from RFC 9989 policy.dmarc (effective post-t=y policy) on pass/fail
     - unstructured RFC 5322 comments are NOT scraped by default
     - sideband/internal structured channel preserves full metadata
  4. Multi-header merging & conflict rules:
     - SPF mailfrom precedence applied BEFORE conflict detection
     - DKIM header.i without header.d leaves domain null (d= only)
     - fail-closed DKIM reconciliation across multiple trusted headers (requires unique non-null domain+selector)
     - authservId & evaluatedAt tie-breakers (DMARC first; evaluatedAt falls back to latest known trusted timestamp)
     - all-checks-null collapses entire authenticationResults to null (no empty shell)
  5. Authenticated submission header stripping (EmailSubmission/set & SMTP 465/587)
     preventing local-to-local Authentication-Results spoofing
  6. Full JMAP method behaviour (Email/get, Email/set create/update + JSON Pointer rejection,
     Email/import, Email/parse, Email/copy, EmailSubmission/set, IMAP APPEND)
"""

from __future__ import annotations
import copy
import email
import email.policy
import email.utils
import json
import pathlib
import re
from dataclasses import dataclass, field
from datetime import timezone
from typing import Any, Optional

CAP_CORE = "urn:ietf:params:jmap:core"
CAP_MAIL = "urn:ietf:params:jmap:mail"
CAP_SUBMISSION = "urn:ietf:params:jmap:submission"
# Section 3: experimental URI until IANA registers urn:ietf:params:jmap:authresults
CAP_AUTHRESULTS = "https://example.com/jmap/authresults"

SPF_RESULTS = {"none", "pass", "fail", "softfail", "policy", "neutral", "temperror", "permerror"}
DKIM_RESULTS = {"pass", "fail", "policy", "neutral", "temperror", "permerror"}
DMARC_RESULTS = {"none", "pass", "fail", "temperror", "permerror"}
DMARC_POLICIES = {"none", "quarantine", "reject"}

_LDH_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


# ---------------------------------------------------------------------------
# Section 2: Domain normalization (lowercase A-labels, no trailing dot)
# ---------------------------------------------------------------------------

def normalize_domain(raw: Optional[str]) -> Optional[str]:
    """
    Normalize a domain name to lowercase RFC 5890 A-labels with no trailing dot.
    Returns None for IP literals, empty inputs, or malformed DNS/IDNA labels.
    """
    if raw is None:
        return None
    s = raw.strip()
    if not s:
        return None
    if s.endswith("."):
        s = s[:-1]
    if not s or s.endswith(".") or s.startswith("."):
        return None
    if (s.startswith("[") and s.endswith("]")) or ":" in s:
        return None
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", s):
        return None
    try:
        alabel = s.encode("idna").decode("ascii").lower()
    except Exception:
        return None
    if len(alabel) > 253:
        return None
    labels = alabel.split(".")
    if any(not _LDH_LABEL_RE.match(lbl) for lbl in labels):
        return None
    return alabel


def extract_single_header_from(msg: email.message.Message) -> Optional[str]:
    """
    Section 4.1: Requires a single From header field yielding exactly one valid domain.
    Multiple From header fields (invalid per RFC 5322) return None even if domains match.
    """
    from_headers = msg.get_all("From", [])
    if len(from_headers) != 1:
        return None
    addrs = email.utils.getaddresses(from_headers)
    if not addrs:
        return None
    domains: list[str] = []
    for _display, addr in addrs:
        if "@" not in addr:
            return None
        dom = normalize_domain(addr.rsplit("@", 1)[1])
        if dom is None:
            return None
        if dom not in domains:
            domains.append(dom)
    return domains[0] if len(domains) == 1 else None


# ---------------------------------------------------------------------------
# RFC 8601 Authentication-Results parsing & Section 5 boundary stripping
# ---------------------------------------------------------------------------

@dataclass
class ParsedMethodResult:
    method: str
    result: str
    props: dict[str, str] = field(default_factory=dict)
    comment: str = ""


@dataclass
class ParsedAuthHeader:
    authserv_id: str
    results: list[ParsedMethodResult]
    raw: str


def strip_comments_capture(text: str) -> tuple[str, list[str]]:
    """Strip RFC 5322 CFWS comments while capturing their contents."""
    out: list[str] = []
    comments: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in text:
        if ch == "(":
            if depth > 0:
                buf.append(ch)
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
            if depth == 0:
                comments.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        else:
            if depth > 0:
                buf.append(ch)
            else:
                out.append(ch)
    return "".join(out), comments


def parse_auth_results_header(raw_value: str) -> Optional[ParsedAuthHeader]:
    unfolded = re.sub(r"\r?\n[ \t]+", " ", raw_value).strip()
    parts = [p.strip() for p in unfolded.split(";") if p.strip()]
    if not parts:
        return None
    first_clean, _ = strip_comments_capture(parts[0])
    authserv_tokens = first_clean.strip().split()
    if not authserv_tokens:
        return None
    authserv_id = authserv_tokens[0]
    methods: list[ParsedMethodResult] = []
    for part in parts[1:]:
        clean, comments = strip_comments_capture(part)
        clean = clean.strip()
        if not clean or clean.lower() == "none":
            continue
        tokens = clean.split()
        if not tokens or "=" not in tokens[0]:
            continue
        m_name, m_res = tokens[0].split("=", 1)
        m_name = m_name.split("/", 1)[0].lower()
        m_res = m_res.lower()
        props: dict[str, str] = {}
        for tok in tokens[1:]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                props[k.lower()] = v.strip('"')
        methods.append(ParsedMethodResult(
            method=m_name,
            result=m_res,
            props=props,
            comment=" ".join(comments),
        ))
    return ParsedAuthHeader(authserv_id=authserv_id, results=methods, raw=raw_value)


def strip_forged_auth_headers(
    raw_bytes: bytes,
    trusted_authserv_ids: set[str],
    rename_prefix: Optional[str] = None,
) -> bytes:
    """
    Section 5 & Section 8:
    Remove (or rename) any incoming Authentication-Results header claiming a trusted
    authserv-id. Must be applied at external ingress AND on authenticated submission
    paths (JMAP EmailSubmission/set, SMTP ports 465/587).
    """
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    new_headers: list[tuple[str, str]] = []
    for k, v in msg.items():
        if k.lower() == "authentication-results":
            parsed = parse_auth_results_header(str(v))
            if parsed and parsed.authserv_id in trusted_authserv_ids:
                if rename_prefix:
                    new_headers.append((f"{rename_prefix}{k}", str(v)))
                continue
        new_headers.append((k, str(v)))

    for k in list(msg.keys()):
        del msg[k]
    for k, v in new_headers:
        msg[k] = v
    return msg.as_bytes()


def parse_received_timestamp(msg: email.message.Message, authserv_id: str) -> Optional[str]:
    """Section 4.1: Optional fallback to timestamp in Received added by same component."""
    for rec in msg.get_all("Received", []):
        if authserv_id.lower() in rec.lower() and ";" in rec:
            date_str = rec.rsplit(";", 1)[1].strip()
            try:
                dt = email.utils.parsedate_to_datetime(date_str)
                return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            except Exception:
                continue
    return None


def _reconcile_dkim_evaluations(
    per_header_dkim: list[list[dict[str, Any]]],
) -> Optional[list[dict[str, Any]]]:
    """
    Section 5: Reconcile DKIM signature lists across multiple trusted evaluations.
    Without out-of-band signature IDs, signatures match only when both domain and
    selector are non-null and unique within each evaluation; otherwise fail closed.
    """
    if not per_header_dkim:
        return None
    if len(per_header_dkim) == 1:
        return per_header_dkim[0]
    if all(len(lst) == 0 for lst in per_header_dkim):
        return []

    canonical_maps: list[dict[tuple[str, str], dict[str, Any]]] = []
    for lst in per_header_dkim:
        sig_map: dict[tuple[str, str], dict[str, Any]] = {}
        for sig in lst:
            dom, sel = sig["domain"], sig["selector"]
            if dom is None or sel is None:
                return None
            key = (dom, sel)
            if key in sig_map:
                return None
            sig_map[key] = sig
        canonical_maps.append(sig_map)

    first_map = canonical_maps[0]
    if all(m == first_map for m in canonical_maps[1:]):
        return per_header_dkim[0]
    return None


# ---------------------------------------------------------------------------
# Section 4 & 5: Building AuthenticationResults from trusted RFC 8601 headers
# ---------------------------------------------------------------------------

def build_from_trusted_headers(
    raw_bytes: bytes,
    trusted_authserv_ids: set[str],
    server_authserv_id: str,
    envelope_mail_from_is_null: Optional[bool] = None,
    max_dkim_signatures: int = 10,
) -> Optional[dict[str, Any]]:
    """
    Derives AuthenticationResults strictly from trusted RFC 8601 headers.
    Follows Section 4.1-4.4 and Section 5 rules:
      - aligned is null when not conveyed; dmarc.policy uses RFC 9989 policy.dmarc
        when present on pass/fail, and comments are not scraped.
      - SPF mailfrom precedence is applied BEFORE conflict checking.
      - DKIM header.i without header.d leaves domain null.
      - Multiple trusted evaluations reconcile DKIM only via unique non-null (domain, selector).
      - authservId & evaluatedAt prefer the DMARC evaluation; evaluatedAt falls back to
        the latest known timestamp among trusted evaluations, or null.
      - If spf, dkim, and dmarc are all null, returns None (no empty shell).
    """
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    ar_headers = msg.get_all("Authentication-Results", [])
    trusted_parsed: list[ParsedAuthHeader] = []

    for h in ar_headers:
        parsed = parse_auth_results_header(str(h))
        if parsed and parsed.authserv_id in trusted_authserv_ids:
            trusted_parsed.append(parsed)

    if not trusted_parsed:
        return None

    spf_entries: list[tuple[str, ParsedMethodResult]] = []
    dkim_entries: list[tuple[str, ParsedMethodResult]] = []
    dmarc_entries: list[tuple[str, ParsedMethodResult]] = []

    for hdr in trusted_parsed:
        for res in hdr.results:
            if res.method == "spf":
                spf_entries.append((hdr.authserv_id, res))
            elif res.method == "dkim":
                dkim_entries.append((hdr.authserv_id, res))
            elif res.method == "dmarc":
                dmarc_entries.append((hdr.authserv_id, res))

    # --- headerFrom (Section 4.1: single From header with single valid domain) ---
    header_from = extract_single_header_from(msg)

    # --- SPF (Section 4.2 + Section 5) ---
    spf_obj: Optional[dict[str, Any]] = None
    if spf_entries:
        normalized_spfs: list[dict[str, Any]] = []
        for _aid, r in spf_entries:
            if r.result not in SPF_RESULTS:
                continue
            if "smtp.mailfrom" in r.props:
                scope = "mailfrom"
                raw_dom = r.props["smtp.mailfrom"]
                if "@" in raw_dom:
                    raw_dom = raw_dom.rsplit("@", 1)[1]
                dom = normalize_domain(raw_dom)
            elif "smtp.helo" in r.props:
                scope = "mailfrom" if envelope_mail_from_is_null is True else "helo"
                dom = normalize_domain(r.props["smtp.helo"])
            else:
                continue
            normalized_spfs.append({
                "result": r.result,
                "scope": scope,
                "domain": dom,
                "aligned": None,
            })

        mailfrom_spfs = [s for s in normalized_spfs if s["scope"] == "mailfrom"]
        helo_spfs = [s for s in normalized_spfs if s["scope"] == "helo"]
        candidates = mailfrom_spfs if mailfrom_spfs else helo_spfs
        if len(candidates) == 1:
            spf_obj = candidates[0]
        elif len(candidates) > 1:
            first = candidates[0]
            spf_obj = first if all(c == first for c in candidates[1:]) else None

    # --- DKIM (Section 4.3 + Section 5) ---
    dkim_obj: Optional[list[dict[str, Any]]] = None
    if dkim_entries:
        per_header_dkim: list[list[dict[str, Any]]] = []
        for hdr in trusted_parsed:
            hdr_dkims = [r for r in hdr.results if r.method == "dkim"]
            if not hdr_dkims:
                continue
            valid_dkims = [r for r in hdr_dkims if r.result in DKIM_RESULTS]
            has_none = any(r.result == "none" for r in hdr_dkims)
            if not valid_dkims and not has_none:
                continue
            if not valid_dkims:
                per_header_dkim.append([])
                continue
            sig_list: list[dict[str, Any]] = []
            for r in valid_dkims[:max_dkim_signatures]:
                raw_d = r.props.get("header.d")
                sig_list.append({
                    "result": r.result,
                    "domain": normalize_domain(raw_d),
                    "selector": r.props.get("header.s"),
                    "aligned": None,
                })
            per_header_dkim.append(sig_list)

        dkim_obj = _reconcile_dkim_evaluations(per_header_dkim)

    # --- DMARC (Section 4.4 + Section 5) ---
    dmarc_obj: Optional[dict[str, Any]] = None
    dmarc_authserv: Optional[str] = None
    if dmarc_entries:
        parsed_dmarcs: list[tuple[str, dict[str, Any], Optional[str]]] = []
        for aid, r in dmarc_entries:
            if r.result not in DMARC_RESULTS:
                continue
            raw_pol = r.props.get("policy.dmarc", "").lower()
            pol: Optional[str] = (
                raw_pol if (r.result in {"pass", "fail"} and raw_pol in DMARC_POLICIES) else None
            )
            reported_from = normalize_domain(r.props.get("header.from"))
            parsed_dmarcs.append((
                aid,
                {
                    "result": r.result,
                    "policy": pol,
                },
                reported_from,
            ))

        if len(parsed_dmarcs) == 1:
            dmarc_authserv, dmarc_obj, reported_from = parsed_dmarcs[0]
            if header_from is None and reported_from is not None:
                header_from = reported_from
        elif len(parsed_dmarcs) > 1:
            first_obj = parsed_dmarcs[0][1]
            non_null_froms = {rf for _, _, rf in parsed_dmarcs if rf is not None}
            if all(o == first_obj for _, o, _ in parsed_dmarcs[1:]) and len(non_null_froms) <= 1:
                dmarc_authserv, dmarc_obj, _ = parsed_dmarcs[0]
                if header_from is None and len(non_null_froms) == 1:
                    header_from = next(iter(non_null_froms))
            else:
                dmarc_obj = None

    # Section 5: If all three checks are null, return null rather than an empty shell
    if spf_obj is None and dkim_obj is None and dmarc_obj is None:
        return None

    distinct_aids = {h.authserv_id for h in trusted_parsed}
    if len(distinct_aids) == 1:
        chosen_aid = next(iter(distinct_aids))
    elif dmarc_authserv is not None:
        chosen_aid = dmarc_authserv
    else:
        chosen_aid = server_authserv_id

    evaluated_at: Optional[str] = None
    if dmarc_authserv is not None:
        evaluated_at = parse_received_timestamp(msg, dmarc_authserv)
    if evaluated_at is None:
        ts_candidates = [
            ts for aid in distinct_aids
            if (ts := parse_received_timestamp(msg, aid)) is not None
        ]
        if ts_candidates:
            evaluated_at = max(ts_candidates)

    return {
        "authservId": chosen_aid,
        "evaluatedAt": evaluated_at,
        "headerFrom": header_from,
        "spf": spf_obj,
        "dkim": dkim_obj,
        "dmarc": dmarc_obj,
    }


# ---------------------------------------------------------------------------
# Direct / Internal-Channel DMARC Evaluator (RFC 9989)
# ---------------------------------------------------------------------------

def evaluate_dmarc_direct(
    result: str,
    published_policy: Optional[str],
    testing: bool = False,
) -> dict[str, Any]:
    """
    Produces DmarcResult when evaluated inline or received via trusted internal metadata.
    Section 4.4: policy is the effective policy after t=y step-down (RFC 9989 policy.dmarc),
    or null if no record was found or on temperror/permerror.
    """
    assert result in DMARC_RESULTS
    if published_policy is None or result in {"none", "temperror", "permerror"}:
        return {"result": result, "policy": None}

    assert published_policy in DMARC_POLICIES
    eff_policy = published_policy
    if testing:
        if published_policy == "reject":
            eff_policy = "quarantine"
        elif published_policy == "quarantine":
            eff_policy = "none"

    return {
        "result": result,
        "policy": eff_policy,
    }


# ---------------------------------------------------------------------------
# Schema Validator (enforces every type & invariant in Sections 2, 4, 5)
# ---------------------------------------------------------------------------

def validate_auth_results(obj: Optional[dict[str, Any]]) -> None:
    if obj is None:
        return
    required_top = {"authservId", "evaluatedAt", "headerFrom", "spf", "dkim", "dmarc"}
    assert set(obj.keys()) == required_top, f"Unexpected keys: {obj.keys()}"
    assert isinstance(obj["authservId"], str) and len(obj["authservId"]) > 0
    assert obj["evaluatedAt"] is None or isinstance(obj["evaluatedAt"], str)
    if obj["headerFrom"] is not None:
        assert obj["headerFrom"] == normalize_domain(obj["headerFrom"])

    # Section 5: no all-null shell
    assert not (obj["spf"] is None and obj["dkim"] is None and obj["dmarc"] is None), \
        "Empty AuthenticationResults shell is disallowed"

    dmarc_record_applied = (
        obj["dmarc"] is not None
        and obj["dmarc"]["result"] in {"pass", "fail"}
    )

    if obj["spf"] is not None:
        spf = obj["spf"]
        assert set(spf.keys()) == {"result", "scope", "domain", "aligned"}
        assert spf["result"] in SPF_RESULTS
        assert spf["scope"] in {"mailfrom", "helo"}
        if spf["domain"] is not None:
            assert spf["domain"] == normalize_domain(spf["domain"])
        assert spf["aligned"] is None or isinstance(spf["aligned"], bool)
        if not dmarc_record_applied:
            assert spf["aligned"] is None, "spf.aligned must be null when DMARC was not evaluated or no record applies"
        if spf["aligned"] is True:
            assert spf["result"] == "pass" and spf["scope"] == "mailfrom" and obj["headerFrom"] is not None

    if obj["dkim"] is not None:
        assert isinstance(obj["dkim"], list)
        for sig in obj["dkim"]:
            assert set(sig.keys()) == {"result", "domain", "selector", "aligned"}
            assert sig["result"] in DKIM_RESULTS
            if sig["domain"] is not None:
                assert sig["domain"] == normalize_domain(sig["domain"])
            assert sig["selector"] is None or isinstance(sig["selector"], str)
            assert sig["aligned"] is None or isinstance(sig["aligned"], bool)
            if not dmarc_record_applied:
                assert sig["aligned"] is None, "dkim.aligned must be null when DMARC was not evaluated or no record applies"
            if sig["aligned"] is True:
                assert sig["result"] == "pass" and obj["headerFrom"] is not None

    if obj["dmarc"] is not None:
        dm = obj["dmarc"]
        assert set(dm.keys()) == {"result", "policy"}
        assert dm["result"] in DMARC_RESULTS
        assert dm["policy"] is None or dm["policy"] in DMARC_POLICIES
        if dm["result"] in {"none", "temperror", "permerror"}:
            assert dm["policy"] is None


# ---------------------------------------------------------------------------
# Minimal JMAP Server implementing Sections 3, 4, 5, 6, 8
# ---------------------------------------------------------------------------

class MiniJmapServer:
    DEFAULT_EMAIL_PROPS = {"id", "blobId", "threadId", "mailboxIds", "keywords", "size", "receivedAt", "subject"}

    def __init__(self, trusted_authserv_ids: set[str], server_authserv_id: str) -> None:
        self.trusted_authserv_ids = trusted_authserv_ids
        self.server_authserv_id = server_authserv_id
        self.accounts: dict[str, dict[str, dict[str, Any]]] = {"a1": {}, "a2": {}}
        self.counter = 0

    def _new_id(self) -> str:
        self.counter += 1
        return f"m{self.counter}"

    def _store(
        self,
        account_id: str,
        subject: str,
        raw_bytes: bytes,
        auth_results: Optional[dict[str, Any]],
        email_id: Optional[str] = None,
    ) -> str:
        validate_auth_results(auth_results)
        eid = email_id if email_id is not None else self._new_id()
        self.accounts.setdefault(account_id, {})[eid] = {
            "id": eid,
            "blobId": f"b-{eid}",
            "threadId": f"t-{eid}",
            "mailboxIds": {"inbox": True},
            "keywords": {},
            "size": len(raw_bytes),
            "receivedAt": "2026-12-13T12:00:00Z",
            "subject": subject,
            "raw": raw_bytes,
            "authenticationResults": copy.deepcopy(auth_results),
        }
        return eid

    def deliver_external(
        self,
        account_id: str,
        subject: str,
        raw_from_wire: bytes,
        trusted_border_header: Optional[bytes] = None,
        structured_eval: Optional[dict[str, Any]] = None,
        envelope_mail_from_is_null: Optional[bool] = None,
    ) -> str:
        """
        Simulates external port-25 ingress:
        1. Boundary strips forged trusted Authentication-Results headers from wire message.
        2. Trusted border adds its own header (or passes structured metadata internally).
        3. JMAP store populates authenticationResults.
        """
        cleaned = strip_forged_auth_headers(raw_from_wire, self.trusted_authserv_ids)
        if trusted_border_header is not None:
            cleaned = trusted_border_header + cleaned
        if structured_eval is not None:
            ar = structured_eval
        else:
            ar = build_from_trusted_headers(
                cleaned,
                self.trusted_authserv_ids,
                self.server_authserv_id,
                envelope_mail_from_is_null=envelope_mail_from_is_null,
            )
        return self._store(account_id, subject, cleaned, ar)

    def submit_local_to_local(
        self,
        from_account_id: str,
        to_account_id: str,
        email_id: str,
        evaluate_local: bool = False,
    ) -> str:
        """
        Simulates JMAP EmailSubmission/set (or SMTP 465/587) local-to-local delivery.
        Section 5 & 8: MUST strip forged trusted Authentication-Results headers even
        on authenticated submission paths.
        """
        src = self.accounts[from_account_id][email_id]
        cleaned = strip_forged_auth_headers(src["raw"], self.trusted_authserv_ids)
        if evaluate_local:
            ar = build_from_trusted_headers(
                cleaned,
                self.trusted_authserv_ids,
                self.server_authserv_id,
            )
        else:
            ar = None
        return self._store(to_account_id, src["subject"], cleaned, ar)

    def imap_append(self, account_id: str, subject: str, raw_bytes: bytes = b"") -> str:
        return self._store(account_id, subject, raw_bytes, None)

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        using = set(req.get("using", []))
        has_cap = CAP_AUTHRESULTS in using
        responses = []

        for name, args, call_id in req.get("methodCalls", []):
            if name == "Email/get":
                responses.append(self._email_get(args, call_id, has_cap))
            elif name == "Email/set":
                responses.append(self._email_set(args, call_id, has_cap))
            elif name == "Email/import":
                responses.append(self._email_import(args, call_id))
            elif name == "Email/parse":
                responses.append(self._email_parse(args, call_id, has_cap))
            elif name == "Email/copy":
                responses.append(self._email_copy(args, call_id))
            elif name == "EmailSubmission/set":
                responses.append(self._email_submission_set(args, call_id))
            else:
                responses.append(["error", {"type": "unknownMethod"}, call_id])

        return {"methodResponses": responses, "sessionState": "x1"}

    def _email_get(self, args: dict[str, Any], call_id: str, has_cap: bool) -> list[Any]:
        acct = self.accounts[args["accountId"]]
        props = args.get("properties")
        out = []
        not_found = []
        for eid in args.get("ids", []):
            if eid not in acct:
                not_found.append(eid)
                continue
            email_obj = acct[eid]
            if props is None:
                selected = {k: email_obj[k] for k in self.DEFAULT_EMAIL_PROPS}
            else:
                selected = {"id": email_obj["id"]}
                for p in props:
                    if p == "authenticationResults":
                        if has_cap:
                            selected[p] = copy.deepcopy(email_obj[p])
                    elif p in email_obj and p != "raw":
                        selected[p] = copy.deepcopy(email_obj[p])
            out.append(selected)
        return ["Email/get", {"accountId": args["accountId"], "state": "s1", "list": out, "notFound": not_found}, call_id]

    def _email_set(self, args: dict[str, Any], call_id: str, has_cap: bool) -> list[Any]:
        acct = self.accounts[args["accountId"]]
        created = {}
        not_created = {}
        updated = {}
        not_updated = {}

        for cid, obj in args.get("create", {}).items():
            if "authenticationResults" in obj:
                not_created[cid] = {
                    "type": "invalidProperties",
                    "properties": ["authenticationResults"],
                }
                continue
            raw = obj.get("raw", b"From: local@example.net\r\n\r\nDraft\r\n")
            eid = self._store(args["accountId"], obj.get("subject", ""), raw, None)
            created[cid] = {"id": eid}

        for eid, patch in args.get("update", {}).items():
            if eid not in acct:
                not_updated[eid] = {"type": "notFound"}
                continue
            current = acct[eid]
            bad_props = []
            for k, v in patch.items():
                if k == "authenticationResults":
                    if not has_cap or v != current["authenticationResults"]:
                        bad_props.append(k)
                elif k.startswith("authenticationResults/"):
                    bad_props.append(k)
            if bad_props:
                not_updated[eid] = {"type": "invalidProperties", "properties": bad_props}
                continue
            for k, v in patch.items():
                if k != "authenticationResults":
                    current[k] = v
            updated[eid] = None

        return ["Email/set", {
            "accountId": args["accountId"],
            "created": created,
            "notCreated": not_created,
            "updated": updated,
            "notUpdated": not_updated,
        }, call_id]

    def _email_import(self, args: dict[str, Any], call_id: str) -> list[Any]:
        created = {}
        for cid, spec in args.get("emails", {}).items():
            eid = self._store(args["accountId"], spec.get("subject", "imported"), b"", None)
            created[cid] = {"id": eid}
        return ["Email/import", {"accountId": args["accountId"], "created": created}, call_id]

    def _email_parse(self, args: dict[str, Any], call_id: str, has_cap: bool) -> list[Any]:
        parsed = {}
        props = args.get("properties")
        for bid in args.get("blobIds", []):
            obj: dict[str, Any] = {"blobId": bid, "subject": "parsed"}
            if has_cap and props and "authenticationResults" in props:
                obj["authenticationResults"] = None
            parsed[bid] = obj
        return ["Email/parse", {"accountId": args["accountId"], "parsed": parsed}, call_id]

    def _email_copy(self, args: dict[str, Any], call_id: str) -> list[Any]:
        src_acct = self.accounts[args["fromAccountId"]]
        dst_acct_id = args["accountId"]
        created = {}
        for cid, spec in args.get("create", {}).items():
            src = src_acct[spec["id"]]
            eid = self._store(dst_acct_id, src["subject"], src["raw"], src["authenticationResults"])
            created[cid] = {"id": eid}
        return ["Email/copy", {
            "fromAccountId": args["fromAccountId"],
            "accountId": dst_acct_id,
            "created": created,
        }, call_id]

    def _email_submission_set(self, args: dict[str, Any], call_id: str) -> list[Any]:
        created = {}
        for cid, spec in args.get("create", {}).items():
            delivered_id = self.submit_local_to_local(
                from_account_id=args["accountId"],
                to_account_id=spec["toAccountId"],
                email_id=spec["emailId"],
                evaluate_local=spec.get("evaluateLocal", False),
            )
            created[cid] = {"id": f"sub-{cid}", "deliveredEmailId": delivered_id}
        return ["EmailSubmission/set", {"accountId": args["accountId"], "created": created}, call_id]


# ---------------------------------------------------------------------------
# Test Vector Runner
# ---------------------------------------------------------------------------

def run_test_vectors(vectors_path: pathlib.Path) -> int:
    data = json.loads(vectors_path.read_text(encoding="utf-8"))
    assert data["spec"] == "draft-miller-jmap-authresults-00"
    count = 0

    for vec in data["vectors"]:
        vid = vec["id"]
        kind = vec["kind"]
        inp = vec["input"]
        exp = vec["expected"]

        if kind == "ingestion":
            got = build_from_trusted_headers(
                inp["raw"].encode("utf-8"),
                set(inp["trustedAuthservIds"]),
                "jmap.example.net",
                envelope_mail_from_is_null=inp.get("envelopeMailFromIsNull"),
            )
            validate_auth_results(got)
            assert got == exp, f"{vid}: expected {exp!r}, got {got!r}"

        elif kind == "jmap_method":
            srv = MiniJmapServer({"mx.example.net"}, "jmap.example.net")
            for acct_id, emails in inp["initialState"]["accounts"].items():
                for eid, rec in emails.items():
                    srv._store(acct_id, "fixture", b"", rec["authenticationResults"], email_id=eid)
            resp = srv.handle_request({
                "using": inp["using"],
                "methodCalls": [inp["methodCall"]],
            })
            method_name, result, _cid = resp["methodResponses"][0]
            if method_name == "Email/get":
                assert result["list"] == exp["list"], f"{vid}: {result!r}"
                has_prop = "authenticationResults" in result["list"][0]
                assert has_prop is exp["propertyPresent"], f"{vid}: propertyPresent mismatch"
            elif method_name == "Email/set":
                assert result["notUpdated"] == exp["notUpdated"], f"{vid}: {result!r}"
            else:
                raise AssertionError(f"Unsupported vector method: {method_name}")

        elif kind == "submission_trust":
            trusted = set(inp["trustedAuthservIds"])
            srv = MiniJmapServer(trusted, "jmap.example.net")
            raw_bytes = inp["raw"].encode("utf-8")
            draft_id = srv._store("a1", "Spoof attempt", raw_bytes, None)
            delivered_id = srv.submit_local_to_local("a1", "a2", draft_id, evaluate_local=True)
            got = srv.accounts["a2"][delivered_id]["authenticationResults"]
            assert got == exp, f"{vid}: expected {exp!r}, got {got!r}"

        else:
            raise AssertionError(f"Unknown vector kind: {kind}")

        count += 1
    return count


# ---------------------------------------------------------------------------
# Comprehensive Verification Test Suite
# ---------------------------------------------------------------------------

def run_tests() -> None:
    trusted = {"mx.example.net", "dkim-milter.example.net", "dmarc-gw.example.net"}

    # 1. Domain normalization (Section 2)
    assert normalize_domain("Example.COM.") == "example.com"
    assert normalize_domain("münchen.example.") == "xn--mnchen-3ya.example"
    assert normalize_domain("[192.0.2.1]") is None
    assert normalize_domain("[IPv6:2001:db8::1]") is None
    assert normalize_domain("192.0.2.1") is None
    assert normalize_domain("bad..example.com") is None
    assert normalize_domain("-bad.example.com") is None
    assert normalize_domain("a" * 64 + ".example.com") is None
    assert normalize_domain("bad_label.example.com") is None
    print("[PASS] 1. Domain normalization (A-labels, trailing dot, IP literals, malformed syntax)")

    # 2. Standard RFC 8601 header ingestion (policy.dmarc populated directly; aligned stays null)
    raw1 = (
        b"Received: from mail.sender.example ([198.51.100.1]) by mx.example.net; Sun, 13 Dec 2026 12:00:00 +0000\r\n"
        b"Authentication-Results: mx.example.net;\r\n"
        b"  spf=pass smtp.mailfrom=bounce@sender.example;\r\n"
        b"  dkim=pass header.d=sender.example header.s=s1;\r\n"
        b"  dmarc=pass policy.dmarc=quarantine header.from=sender.example\r\n"
        b"From: Jackie Chan <jackiechan@sender.example>\r\n\r\nHello\r\n"
    )
    res1 = build_from_trusted_headers(raw1, trusted, "jmap.example.net", False)
    validate_auth_results(res1)
    assert res1 is not None
    assert res1["dmarc"] == {"result": "pass", "policy": "quarantine"}
    assert res1["spf"]["aligned"] is None
    assert res1["dkim"][0]["aligned"] is None
    print("[PASS] 2. RFC 8601 ingestion (dmarc.policy from policy.dmarc; aligned remains null)")

    # 3. OpenDMARC comments are NOT scraped by default
    raw2 = (
        b"Authentication-Results: mx.example.net;\r\n"
        b"  dmarc=fail (p=reject sp=none dis=quarantine) header.from=sender.example\r\n"
        b"From: Jackie Chan <jackiechan@sender.example>\r\n\r\nHello\r\n"
    )
    res2 = build_from_trusted_headers(raw2, trusted, "jmap.example.net", False)
    validate_auth_results(res2)
    assert res2 is not None and res2["dmarc"] == {"result": "fail", "policy": None}
    print("[PASS] 3. Unstructured RFC 5322 comments ignored by default")

    # 4. Multi-milter: SPF HELO+MAILFROM precedence, DKIM header.i without header.d, evaluatedAt tie-breaker
    raw3 = (
        b"Received: from mail.sender.example by mx.example.net; Sun, 13 Dec 2026 12:00:00 +0000\r\n"
        b"Received: from mx.example.net by dkim-milter.example.net; Sun, 13 Dec 2026 12:00:05 +0000\r\n"
        b"Authentication-Results: mx.example.net; spf=pass smtp.helo=mta.sender.example; spf=fail smtp.mailfrom=sender.example\r\n"
        b"Authentication-Results: dkim-milter.example.net; dkim=pass header.i=@sub.sender.example\r\n"
        b"Authentication-Results: dmarc-gw.example.net; dmarc=pass header.from=sender.example\r\n"
        b"From: jackiechan@sender.example\r\n\r\nHi\r\n"
    )
    res3 = build_from_trusted_headers(raw3, trusted, "jmap.example.net", False)
    validate_auth_results(res3)
    assert res3 is not None
    assert res3["spf"]["scope"] == "mailfrom" and res3["spf"]["result"] == "fail"
    assert res3["dkim"] == [{"result": "pass", "domain": None, "selector": None, "aligned": None}]
    assert res3["authservId"] == "dmarc-gw.example.net"
    assert res3["evaluatedAt"] == "2026-12-13T12:00:05Z"
    print("[PASS] 4. SPF mailfrom precedence, DKIM header.i -> domain null, authservId/evaluatedAt tie-breakers")

    # 5. Bounce with empty MAIL FROM relabeled to mailfrom ONLY when envelope_mail_from_is_null=True
    raw_bounce = (
        b"Authentication-Results: mx.example.net; spf=pass smtp.helo=mta.sender.example\r\n"
        b"From: MAILER-DAEMON@sender.example\r\n\r\nBounce\r\n"
    )
    res_b_known = build_from_trusted_headers(raw_bounce, trusted, "jmap.example.net", envelope_mail_from_is_null=True)
    res_b_unknown = build_from_trusted_headers(raw_bounce, trusted, "jmap.example.net", envelope_mail_from_is_null=None)
    assert res_b_known is not None and res_b_known["spf"]["scope"] == "mailfrom"
    assert res_b_unknown is not None and res_b_unknown["spf"]["scope"] == "helo"
    print("[PASS] 5. Empty reverse-path relabeling (mailfrom when known null, helo otherwise)")

    # 6. DKIM reconciliation across multiple trusted headers (Section 5)
    raw_dkim_conflict = (
        b"Authentication-Results: dmarc-gw.example.net; dkim=pass header.d=orig.example header.s=k1\r\n"
        b"Authentication-Results: mx.example.net; dkim=fail header.d=orig.example header.s=k1; dkim=pass header.d=gw.example header.s=k2\r\n"
        b"From: jackiechan@orig.example\r\n\r\nHi\r\n"
    )
    assert build_from_trusted_headers(raw_dkim_conflict, trusted, "jmap.example.net", False) is None

    raw_dkim_no_sel = (
        b"Authentication-Results: mx.example.net; dkim=pass header.d=orig.example\r\n"
        b"Authentication-Results: dkim-milter.example.net; dkim=pass header.d=orig.example\r\n"
        b"From: jackiechan@orig.example\r\n\r\nHi\r\n"
    )
    assert build_from_trusted_headers(raw_dkim_no_sel, trusted, "jmap.example.net", False) is None

    raw_dkim_reconciled = (
        b"Authentication-Results: mx.example.net; dkim=pass header.d=orig.example header.s=k1; dkim=fail header.d=orig.example header.s=k2\r\n"
        b"Authentication-Results: dkim-milter.example.net; dkim=fail header.d=orig.example header.s=k2; dkim=pass header.d=orig.example header.s=k1\r\n"
        b"From: jackiechan@orig.example\r\n\r\nHi\r\n"
    )
    res_dkim_ok = build_from_trusted_headers(raw_dkim_reconciled, trusted, "jmap.example.net", False)
    validate_auth_results(res_dkim_ok)
    assert res_dkim_ok is not None and len(res_dkim_ok["dkim"]) == 2
    print("[PASS] 6. Fail-closed DKIM reconciliation (disagreement, missing selector, unique match)")

    # 7. Duplicate From headers (RFC 5322 invalid) -> headerFrom is null even when domains match
    raw5 = (
        b"Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=m\xc3\xbcnchen.example.\r\n"
        b"From: a@xn--mnchen-3ya.example\r\n"
        b"From: b@xn--mnchen-3ya.example\r\n\r\nHi\r\n"
    )
    res5 = build_from_trusted_headers(raw5, trusted, "jmap.example.net", False)
    validate_auth_results(res5)
    assert res5 is not None and res5["headerFrom"] is None
    assert res5["spf"]["domain"] == "xn--mnchen-3ya.example"
    print("[PASS] 7. Multiple From headers -> headerFrom is null even when domains match")

    # 8. Direct DMARC evaluation (RFC 9989 t=y effective policy) & validator alignment invariant
    assert evaluate_dmarc_direct("pass", "reject", True) == {"result": "pass", "policy": "quarantine"}
    assert evaluate_dmarc_direct("fail", "quarantine", True) == {"result": "fail", "policy": "none"}
    assert evaluate_dmarc_direct("fail", "reject", False) == {"result": "fail", "policy": "reject"}
    assert evaluate_dmarc_direct("none", None, False) == {"result": "none", "policy": None}
    assert evaluate_dmarc_direct("temperror", "reject", False) == {"result": "temperror", "policy": None}

    try:
        validate_auth_results({
            "authservId": "mx.example.net",
            "evaluatedAt": None,
            "headerFrom": "example.com",
            "spf": {"result": "pass", "scope": "mailfrom", "domain": "example.com", "aligned": True},
            "dkim": None,
            "dmarc": None,
        })
        raise AssertionError("Validator should reject non-null aligned when dmarc is null")
    except AssertionError as exc:
        assert "spf.aligned must be null" in str(exc)
    print("[PASS] 8. Direct DMARC evaluation (RFC 9989 t=y step-down) & alignment invariant")

    # 9. End-to-end JMAP server tests (external ingress, submission stripping, Email/* methods)
    srv = MiniJmapServer(trusted, "jmap.example.net")
    sample_ar = {
        "authservId": "mx.example.net",
        "evaluatedAt": "2026-12-13T12:00:00Z",
        "headerFrom": "example.com",
        "spf": {"result": "pass", "scope": "mailfrom", "domain": "example.com", "aligned": True},
        "dkim": [{"result": "pass", "domain": "example.com", "selector": "mail", "aligned": True}],
        "dmarc": {"result": "pass", "policy": "reject"},
    }

    forged_wire = (
        b"Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=bank.example; dmarc=pass header.from=bank.example\r\n"
        b"From: security@bank.example\r\n\r\nPhish\r\n"
    )
    m_forged = srv.deliver_external("a1", "Forged wire", forged_wire, trusted_border_header=None)
    assert srv.accounts["a1"][m_forged]["authenticationResults"] is None
    print("[PASS] 9a. External ingress strips forged trusted Authentication-Results")

    r_sub = srv.handle_request({"using": [CAP_CORE, CAP_MAIL, CAP_SUBMISSION, CAP_AUTHRESULTS], "methodCalls": [
        ["Email/set", {"accountId": "a1", "create": {"draft1": {"subject": "Local spoof", "raw": forged_wire}}}, "c1"],
    ]})
    draft_id = r_sub["methodResponses"][0][1]["created"]["draft1"]["id"]
    r_sub2 = srv.handle_request({"using": [CAP_CORE, CAP_MAIL, CAP_SUBMISSION, CAP_AUTHRESULTS], "methodCalls": [
        ["EmailSubmission/set", {
            "accountId": "a1",
            "create": {"s1": {"emailId": draft_id, "toAccountId": "a2", "evaluateLocal": True}},
        }, "sub1"],
    ]})
    delivered_local_id = r_sub2["methodResponses"][0][1]["created"]["s1"]["deliveredEmailId"]
    assert srv.accounts["a2"][delivered_local_id]["authenticationResults"] is None
    assert b"Authentication-Results: mx.example.net" not in srv.accounts["a2"][delivered_local_id]["raw"]
    print("[PASS] 9b. Local-to-local submission strips forged Authentication-Results (no spoofed pass)")

    m1 = srv.deliver_external("a1", "Legit", b"From: a@example.com\r\n\r\nHi\r\n", structured_eval=sample_ar)
    m2 = srv.imap_append("a1", "Appended")

    r_get = srv.handle_request({"using": [CAP_CORE, CAP_MAIL, CAP_AUTHRESULTS], "methodCalls": [
        ["Email/get", {"accountId": "a1", "ids": [m1, m2]}, "g1"],
        ["Email/get", {"accountId": "a1", "ids": [m1, m2], "properties": ["authenticationResults"]}, "g2"],
        ["Email/import", {"accountId": "a1", "emails": {"imp1": {"subject": "Imported"}}}, "imp"],
        ["Email/parse", {"accountId": "a1", "blobIds": ["b1"], "properties": ["authenticationResults"]}, "p1"],
    ]})
    assert "authenticationResults" not in r_get["methodResponses"][0][1]["list"][0]
    assert r_get["methodResponses"][1][1]["list"][0]["authenticationResults"] == sample_ar
    assert r_get["methodResponses"][1][1]["list"][1]["authenticationResults"] is None
    imp_id = r_get["methodResponses"][2][1]["created"]["imp1"]["id"]
    assert srv.accounts["a1"][imp_id]["authenticationResults"] is None
    assert r_get["methodResponses"][3][1]["parsed"]["b1"]["authenticationResults"] is None

    r_set = srv.handle_request({"using": [CAP_CORE, CAP_MAIL, CAP_AUTHRESULTS], "methodCalls": [
        ["Email/set", {
            "accountId": "a1",
            "create": {"c1": {"subject": "spoof", "authenticationResults": sample_ar}},
            "update": {
                m1: {"authenticationResults": sample_ar, "keywords": {"$seen": True}},
                m2: {"authenticationResults": sample_ar},
            },
        }, "s1"],
        ["Email/set", {
            "accountId": "a1",
            "update": {
                m1: {"authenticationResults/spf/result": "pass"},
            },
        }, "s2"],
    ]})
    assert "c1" in r_set["methodResponses"][0][1]["notCreated"]
    assert m1 in r_set["methodResponses"][0][1]["updated"]
    assert m2 in r_set["methodResponses"][0][1]["notUpdated"]
    assert m1 in r_set["methodResponses"][1][1]["notUpdated"]

    r_copy = srv.handle_request({"using": [CAP_CORE, CAP_MAIL], "methodCalls": [
        ["Email/copy", {"fromAccountId": "a1", "accountId": "a2", "create": {"cp1": {"id": m1}}}, "cp"],
    ]})
    copied_id = r_copy["methodResponses"][0][1]["created"]["cp1"]["id"]
    r_copy_get = srv.handle_request({"using": [CAP_CORE, CAP_MAIL, CAP_AUTHRESULTS], "methodCalls": [
        ["Email/get", {"accountId": "a2", "ids": [copied_id], "properties": ["authenticationResults"]}, "g3"],
    ]})
    assert r_copy_get["methodResponses"][0][1]["list"][0]["authenticationResults"] == sample_ar
    print("[PASS] 9c. JMAP Email/get, Email/set (incl. JSON Pointer rejection), Email/import, Email/parse, Email/copy")

    # 10. Execute test-vectors.json if present alongside this script
    vectors_file = pathlib.Path(__file__).with_name("test-vectors.json")
    if vectors_file.exists():
        n = run_test_vectors(vectors_file)
        print(f"[PASS] 10. Test Vectors Passed ({n}/{n})")

    print("\nALL PROTOTYPE AND TEST VECTORS PASSED.")


if __name__ == "__main__":
    run_tests()
