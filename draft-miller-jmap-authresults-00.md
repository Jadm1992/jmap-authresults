---
title: JMAP Authentication Results for Email
abbrev: JMAP Auth Results
docname: draft-miller-jmap-authresults-00
category: std
ipr: trust200902
area: ART
workgroup: JMAP
submissiontype: IETF
stand_alone: yes
pi: [toc, sortrefs, symrefs]

author:
  - ins: A. Miller
    name: Alex Miller
    email: alexanderjulianmiller@gmail.com

normative:
  RFC2119:
  RFC5890:
  RFC6376:
  RFC7208:
  RFC8174:
  RFC8601:
  RFC8620:
  RFC8621:
  RFC9989:

informative:
  RFC5322:
  RFC7960:
  RFC8617:
--- abstract

This document extends JMAP for Mail (RFC 8621) with a server-set Email property that exposes the SPF, DKIM, and DMARC results available from the receiving service's own evaluation or explicitly trusted components. It gives clients a common structured representation without requiring each client to parse Authentication-Results fields and apply provider-specific trust configuration.

--- middle

# Introduction

A JMAP client can retrieve message header fields, including `Authentication-Results` ({{RFC8601}}), through {{RFC8621}}. The presence of an `Authentication-Results` field does not establish that its assertions are trustworthy. RFC 8601 requires consumers to assess the trust relationship between the producer of the field and the consumer; it also recommends that MUAs and downstream filters interpret the field only when explicitly configured to trust the relevant `authserv-id` ({{RFC8601}}, Sections 1.2, 1.6, and 4.1).

Consequently, a client that wants to use these results must do more than parse the field syntax: it must also apply a trust decision appropriate to the receiving service. JMAP currently defines no Email property representing the receiving service's own trusted authentication assessment. This extension defines such a property, allowing the JMAP server to expose results from its own evaluation or explicitly trusted components in a common, typed representation. Clients still rely on the JMAP service for the accuracy of that assessment; the property does not make the results independently verifiable.

This follows the JMAP Email data model's existing use of simplified properties to spare clients from repeating message-processing work where a common server-provided representation is useful ({{RFC8621}}, Section 4.1). The original message headers remain available to clients that need them. The property is optional and is returned only when requested, preserving existing client behavior.

Reputation, spam classification, phishing scores, and user interface treatment are out of scope.

## Scope and charter alignment

This document defines only the client-server JMAP data model and method behavior for exposing email authentication results already evaluated by the receiving mail system. It does not modify or redefine SPF, DKIM, DMARC, ARC, RFC 8601 header syntax, SMTP, or server-to-server transport behavior. Any discussion of trust provenance on ingress and submission paths in Sections 5 and 8 states preconditions required for a JMAP server to safely populate the `authenticationResults` property, not new MTA or SMTP protocol requirements.

# Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 ({{RFC2119}}) ({{RFC8174}}) when, and only when, they appear in all capitals, as shown here.

Type notation follows {{RFC8620}}. Domain names in `headerFrom`, `spf.domain`, and `dkim.domain` MUST be lowercase A-labels ({{RFC5890}}) with no trailing dot. If a raw domain value cannot be converted to a valid lowercase A-label, the corresponding property MUST be `null`. This rule does not apply to `authservId`, which follows {{RFC8601}}.

# Capability

The capability `urn:ietf:params:jmap:authresults` indicates support for this extension. Its value is an empty object, both in the Session `capabilities` property and in an account's `accountCapabilities`.

Until this URI is registered, implementations MUST NOT advertise it. They use a URI under a domain they control, such as `https://example.com/jmap/authresults`.

# The authenticationResults property

When the capability is in `using`, the Email object gains one property:

- **authenticationResults**: `AuthenticationResults|null` (immutable; server-set)

It is not a default property. `Email/get` returns it only when `properties` names it. Omitting `properties`, or passing `null`, does not include it ({{RFC8621}}, Section 4.2). Requesting this property does not require the server to perform or repeat authentication checks; it exposes results already available to the receiving service.

## AuthenticationResults

| Property      | Type          | Meaning                                            |
| :------------ | :------------ | :------------------------------------------------- |
| `authservId`  | `String`      | Identifier of the evaluating service ({{RFC8601}}) |
| `evaluatedAt` | `UTCDate|null` | When the evaluation was performed; `null` if unknown |
| `headerFrom` | `String|null` | Author Domain used for DMARC and alignment |
| `spf` | `SpfResult|null` | `null` if SPF was not evaluated |
| `dkim` | `DkimResult[]|null` | One entry per evaluated signature; empty if the message was unsigned; `null` if DKIM was not evaluated |
| `dmarc` | `DmarcResult|null` | `null` if DMARC was not evaluated |

`headerFrom` and `dmarc` describe a single Author Domain. When the message has a single `From` header field yielding exactly one valid domain, `headerFrom` is set to that domain even if `dmarc` is `null`. If the message does not have a single `From` header field yielding exactly one valid domain, the server reports the one domain whose result and policy it applied (setting `headerFrom` to that domain), or leaves both `null` if it applied none ({{RFC9989}}, Section 5.3.1); the property does not represent per-domain results.

An `Authentication-Results` field carries no timestamp. A server that takes results from one MAY use the time in the `Received` field added by the same component.

## SpfResult

| Property  | Type     | Meaning                                                                                                           |
| :-------- | :------- | :---------------------------------------------------------------------------------------------------------------- |
| `result`  | `String` | `none`, `pass`, `fail`, `softfail`, `policy`, `neutral`, `temperror`, or `permerror` ({{RFC8601}}, Section 2.7.2) |
| `scope`   | `String` | `mailfrom` or `helo`                                                                                              |
| `domain` | `String|null` | Domain that was checked; `null` if there is none, as with an IP address literal |
| `aligned` | `Boolean|null` | `null` if alignment was not evaluated (including when DMARC was not evaluated or no DMARC record applies); `true` only if `result` is `pass`, `scope` is `mailfrom`, and the domain is aligned with `headerFrom` under the applicable DMARC alignment mode ({{RFC9989}}) |

`spf` reports the `MAIL FROM` check whenever one was performed. Scope `helo` appears only when the `MAIL FROM` identity was not checked. If an `Authentication-Results` SPF entry omits both `smtp.mailfrom` and `smtp.helo` and the scope cannot be determined out of band, `spf` is `null`. When trusted header fields contain both `smtp.helo` and `smtp.mailfrom` SPF results, selecting the `mailfrom` result is not a conflict under Section 5; conflict detection applies only when two trusted evaluations disagree for the same scope.

If the reverse-path is null, the `MAIL FROM` identity is `postmaster` at the `HELO` domain ({{RFC7208}}, Section 2.4). That check is reported with scope `mailfrom`, even if a border component labelled it `smtp.helo`. A server relabels it only when it knows the reverse-path was null.

## DkimResult

| Property   | Type     | Meaning                                                                                     |
| :--------- | :------- | :------------------------------------------------------------------------------------------ |
| `result`   | `String` | `pass`, `fail`, `policy`, `neutral`, `temperror`, or `permerror` ({{RFC6376}}, {{RFC8601}}) |
| `domain` | `String|null` | The `d=` value of the signature |
| `selector` | `String|null` | The `s=` value of the signature |
| `aligned` | `Boolean|null` | `null` if alignment was not evaluated (including when DMARC was not evaluated or no DMARC record applies); `true` only if `result` is `pass` and `domain` is aligned with `headerFrom` under the applicable DMARC alignment mode ({{RFC9989}}) |

An unsigned message gives an empty `dkim` array, so there is no `none` result. If an `Authentication-Results` header reports `header.i` without `header.d`, `domain` is `null`. A server MAY limit how many signatures it evaluates and reports.

## DmarcResult

| Property | Type | Meaning |
| :------- | :--- | :------ |
| `result` | `String` | `none`, `pass`, `fail`, `temperror`, or `permerror` ({{RFC9989}}) |
| `policy` | `String|null` | Effective DMARC policy applied or to be applied after policy options such as `t=y` have been processed (`policy.dmarc` in {{RFC9989}}): `none`, `quarantine`, or `reject`; `null` if no record was found, on `temperror` or `permerror`, or if unknown |

`policy` corresponds to the `policy.dmarc` property in {{RFC9989}}, allowing servers deriving results from `Authentication-Results` fields to populate it directly. Aggregate-reporting fields such as test-mode flags, local dispositions, and policy override reasons are omitted; extensions that need them can define them separately.

Clients MUST ignore unrecognized properties in these objects and MUST NOT treat an unrecognized result value as `pass`. An extension that adds properties, for example for ARC or DKIM2, does so under its own capability.

# Source of results

The server MUST populate the property only from its own evaluation, or from that of a component it is explicitly configured to trust, such as a border server or an outsourced mail gateway. All other header fields MUST NOT influence the value.

A server MAY receive full evaluation metadata from a trusted component over an internal channel (preserving all fields). When a server instead derives results from `Authentication-Results` header fields, any member not reliably conveyed by those fields (such as `aligned`, or `policy` when `policy.dmarc` is absent) MUST be `null` rather than guessed. Servers SHOULD NOT parse unstructured {{RFC5322}} comments inside `Authentication-Results` fields unless explicitly configured for a known trusted emitter.

If the property is derived from `Authentication-Results` fields, the server MUST ensure that a field supplied or modified by an untrusted sender or authenticated submitting user is not treated as having been generated by a trusted authentication service. A matching `authserv-id` alone is not sufficient to establish the field's provenance. The server MUST apply this requirement to every path by which a message can enter the account, including external delivery and authenticated submission. This document does not prescribe the mechanism used to enforce this requirement and does not require modification or removal of the original message headers.

The server combines trusted fields that cover different methods. If two trusted evaluations disagree about the same check (`spf` for the same scope, or `dmarc`), that member is `null`. For `dkim`, two evaluations refer to the same signature only when they share an out-of-band signature identifier or when both `domain` and `selector` are non-null and unique within each evaluation; if two trusted evaluations disagree on a matched signature or report signature sets that cannot be unambiguously reconciled (for example, because selectors are omitted or multiple signatures share a `domain` and `selector`), `dkim` is `null`. If trusted evaluations carry different identifiers or timestamps, `authservId` is taken from the DMARC evaluation (or else the server's own), and `evaluatedAt` is taken from the DMARC evaluation if known (or else the latest known timestamp among the trusted evaluations, or `null` if none is known).

If conflicts or missing data leave `spf`, `dkim`, and `dmarc` all `null`, the entire `authenticationResults` property MUST be `null`. The value is also `null` when the server has no trusted evaluation, including for messages stored before the server supported this extension.

# Method behaviour

| Operation                           | Behaviour                                                                                                                                                                                                 |
| :---------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Delivery (including local-to-local) | Set if the message was evaluated; otherwise `null`                                                                                                                                                        |
| `Email/set` create                  | `null`; a client-supplied value is rejected with `invalidProperties`                                                                                                                                      |
| `Email/set` update                  | A value that differs from the current one, or any JSON Pointer patch targeting a sub-property (e.g., `authenticationResults/spf/result`), is rejected with `invalidProperties` ({{RFC8620}}, Section 5.3) |
| `Email/import`, IMAP `APPEND`       | `null`                                                                                                                                                                                                    |
| `Email/parse`                       | `null`                                                                                                                                                                                                    |
| `Email/copy`                        | The source value is preserved, whether or not the request lists the capability                                                                                                                            |

Because the property is immutable, a later re-evaluation does not change it.

# Example

Request:

~~~ json
{
  "using": [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
    "urn:ietf:params:jmap:authresults"
  ],
  "methodCalls": [
    [
      "Email/get",
      {
        "accountId": "a1",
        "ids": ["m1", "m2"],
        "properties": ["authenticationResults"]
      },
      "0"
    ]
  ]
}
~~~

Response (`m1` was evaluated; `m2` was imported):

~~~ json
{
  "methodResponses": [
    [
      "Email/get",
      {
        "accountId": "a1",
        "state": "s42",
        "list": [
          {
            "id": "m1",
            "authenticationResults": {
              "authservId": "mx.example.net",
              "evaluatedAt": "2026-12-13T12:00:00Z",
              "headerFrom": "example.com",
              "spf": {
                "result": "pass",
                "scope": "mailfrom",
                "domain": "example.com",
                "aligned": true
              },
              "dkim": [
                {
                  "result": "pass",
                  "domain": "example.com",
                  "selector": "mail",
                  "aligned": true
                }
              ],
              "dmarc": {
                "result": "pass",
                "policy": "reject"
              }
            }
          },
          { "id": "m2", "authenticationResults": null }
        ],
        "notFound": []
      },
      "0"
    ]
  ],
  "sessionState": "x1"
}
~~~

# Security considerations

A `pass` is not a safety verdict. It ties a message to a domain, which may be a lookalike or an attacker's own, and says nothing about the display name. Clients SHOULD NOT present a message as safe or verified on the strength of a `pass` alone.

A failure is not proof of forgery. Forwarding and mailing lists can break SPF and DKIM ({{RFC7960}}).

The server is trusted. Results are not signed, so a client cannot verify them independently. A compromised server can report anything.

Results age. Keys and policies change. The values describe the time given in `evaluatedAt`.

Trust provenance matters on every ingress and submission path. A JMAP server MUST NOT populate this property from a sender-supplied or authenticated-user-supplied `Authentication-Results` field merely because its `authserv-id` matches a configured identifier. If the server cannot establish that the field originated from its own evaluation or an explicitly trusted component, the field MUST NOT influence the property. The server may enforce this requirement by removing or renaming fields, by retaining trusted evaluation metadata separately, or by another mechanism consistent with its mail architecture.

Clients cannot supply results. `Email/set`, `Email/import`, and IMAP `APPEND` yield `null`, so that nobody holding a user's credentials can manufacture a `pass`.

# Privacy considerations

The property can reveal an envelope or `HELO` domain that appears nowhere in the stored header. `authservId` can expose an internal host name, so operators SHOULD use a public identifier. The property MUST be visible only to users who are permitted to read the Email.

# IANA considerations

IANA is requested to add this entry to the JMAP Capabilities registry:

Capability Name:
: `urn:ietf:params:jmap:authresults`

Intended Use:
: common

Change Controller:
: IETF

Security and Privacy Considerations:
: This document, {{security-considerations}} and {{privacy-considerations}}

Specification document:
: This document

# Open issues
{: removeInRFC="true"}

- Should ARC results ({{RFC8617}}) be included?
- How should DKIM2 results be added when that work is stable?
- Is filtering on these results in `Email/query` worth its implementation cost?
