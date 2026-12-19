---
title: Content Negotiation as a Transition Signal for JSON Web Key Set (JWKS) Endpoints
abbrev: JWKS Accept Signal
category: std

docname: draft-campbell-accept-jwks-latest
submissiontype: IETF
number:
date:
consensus: true
v: 3
# area: AREA
# workgroup: WG Working Group
keyword:
  - JWK
  - JWKS
  - OAuth
  - OpenID Connect
  - OIDC
  - PQC
  - ML-DSA
  - AKP
  - Content Negotiation
  - Accept Header
  - PQ
  - PQT

venue:
#  group: WG
#  type: Working Group
#  mail: WG@example.com
#  arch: https://example.com/WG
  github: "bc-pi/acceptance"
  latest: "https://bc-pi.github.io/acceptance/draft-campbell-accept-jwks.html"

author:
  - ins: B. Campbell
    name: Brian Campbell
    org: Ping Identity
    email: bcampbell@pingidentity.com
  - ins: F. Skokan
    name: Filip Skokan
    org: Auth0
    email: panva.ip@gmail.com
  - ins: A. Barlow
    name: Andy Barlow
    org: Auth0
    email: andy.barlow@auth0.com
  - ins: A. Parecki
    name: Aaron Parecki
    org: Okta
    email: aaron@parecki.com

normative:
  RFC7515:
  RFC7516:
  RFC7517:
  RFC7518:
  RFC8414:
  RFC9110:
  RFC9111:

informative:
  RFC8725:
  RFC9964:
  I-D.ietf-jose-pq-composite-sigs:
  I-D.laxsharma-jose-jwk-set-processing:
  I-D.demedeiros-oidc-crypto-agility:
  OpenID.Core:
    title: "OpenID Connect Core 1.0 incorporating errata set 2"
    target: https://openid.net/specs/openid-connect-core-1_0.html
    author:
      - ins: N. Sakimura
      - ins: J. Bradley
      - ins: M. Jones
      - ins: B. de Medeiros
      - ins: C. Mortimore
    date: 2023-12-15
  OpenID.Discovery:
    title: "OpenID Connect Discovery 1.0 incorporating errata set 2"
    target: https://openid.net/specs/openid-connect-discovery-1_0.html
    author:
      - ins: N. Sakimura
      - ins: J. Bradley
      - ins: M. Jones
      - ins: E. Jay
    date: 2023-12-15
  FAPI.2.0:
    title: "FAPI 2.0 Security Profile"
    target: https://openid.net/specs/fapi-security-profile-2_0-final.html
    author:
      - ins: D. Fett
      - ins: D. Tonge
      - ins: J. Heenan
    date: 2025-02-22

...

--- abstract

The transition toward Post-Quantum Cryptography (PQC) in JSON Object
Signing and Encryption (JOSE), such as the introduction of the
Algorithm Key Pair (`AKP`) key type for ML-DSA, has exposed widespread
brittleness in deployed JSON Web Key Set (JWKS) consumers. Rather than
ignoring unfamiliar keys, a significant number of deployed libraries
and applications fail to parse or accept an entire JWK Set when any
single key within it uses an unrecognized key type, curve, or
algorithm. Consequently, Authorization Servers and OpenID Providers
cannot simply publish new PQC keys on their `jwks_uri` endpoints
alongside existing classical keys without the risk of breaking existing clients
that lack robust JWK Set processing.

This document describes a pragmatic, minimally invasive interim
mechanism using the HTTP `Accept` request header field (with the
`application/jwk-set+json` media type, or potentially a newly defined
media type) as a temporal capability signal when retrieving a JWK Set.
This signal allows servers to selectively include newer key types in
`jwks_uri` responses only for clients that indicate modern, fault-tolerant
JWK Set processing, enabling incremental PQC key rollout in parallel with
broader ecosystem repairs. This document also updates RFC7517 with stricter rules
for ignoring unusable keys within a JWK Set. Operational
guidance for multi-key publication, key rotation, and key selection are also provided.

--- note_Note_to_Readers

This draft is intended to stimulate discussion in the OAuth and JOSE
communities around practical, low-friction deployment paths for PQC
keys on `jwks_uri` endpoints without introducing permanent protocol
bloat. Feedback on empirical `Accept` header behavior observed at large
Authorization Servers and OpenID Providers is particularly welcome.


--- middle

# Introduction {#intro}

In OAuth 2.0 Authorization Server Metadata {{RFC8414}}
and OpenID Connect Discovery {{OpenID.Discovery}}, an
Authorization Server (AS) or OpenID Provider (OP) publishes its public
keys as a JSON Web Key (JWK) Set {{RFC7517}} at a URL advertised via
the `jwks_uri` metadata parameter. By design, a JWK Set is a collection
of keys: it routinely holds multiple keys simultaneously to support
graceful key rollover, multiple cryptographic uses (signing and
encryption), and multiple algorithms concurrently.

Implicit in that design is the expectation that a consumer retrieving a
JWK Set will examine the keys in the set to find one suitable for the
specific cryptographic operation at hand, such as verifying a JSON Web
Signature (JWS) {{RFC7515}}, and ignore keys in the set that are not
understood or unneeded. {{Section 5 of RFC7517}} explicitly recommends
that JWKS consumers ignore JWKs within a JWK Set that use "kty"
(key type) values that are not understood, that are missing
required members, or for which values are out of the supported
ranges.

Unfortunately, real-world implementation practice has frequently fallen
short of that expectation. Early testing and evaluation of
ML-DSA for JOSE {{RFC9964}}, which introduces the new `AKP` (Algorithm
Key Pair) `"kty"` value, revealed that some widely deployed JOSE and
OpenID Connect client libraries will reject an entire JWK Set, if *any* key in the
`"keys"` array contains an unknown `"kty"`, `"crv"`, or `"alg"` value.
When an AS or OP adds a single `AKP` key to its `jwks_uri` document,
such clients immediately fail completely, even when every token issued
to those clients continues to be signed with more widely used classical
algorithm like `RS256` or `ES256`.

Fixing those libraries and getting updated versions deployed across the
ecosystem is necessary work, and efforts to do so are underway. However,
software upgrade cycles across can be long and unpredictable.
Without an interim mitigation, an AS/OP is
effectively stymied by its most brittle client: it cannot publish
PQC verification keys on its standard `jwks_uri` for *capable* clients
until virtually *all* brittle legacy clients have been patched.

## Avoiding Invasive "Crypto Agility" Extensions

In response to this deployment obstacle, several proposals have emerged
that introduce new protocol parameters or endpoints.
While well-intentioned, these approaches carry the
substantial drawback of introducing permanent new protocol surface area
to work around what is
fundamentally a transient issue in JWK Set processing.

## The HTTP Accept Header as a Temporal Signal

HTTP content negotiation via the `Accept` request header field
{{Section 12.5.1 of RFC9110}} offers a way to signal robust JWK
Set processing directly on `jwks_uri` requests without altering OAuth
message flows or plumbing a new endpoint (such as an alternate keys URI)
through discovery metadata, client registration schemas, configuration
stores, administrative user interfaces, and runtime code across every
context where `jwks_uri` is already used.

One potentially natural candidate for that signal is the
`application/jwk-set+json` media type defined by
{{Section 8.5.1 of RFC7517}}, since legacy HTTP clients and older JOSE
libraries typically send `Accept: */*`, `Accept: application/json`, or
no `Accept` header field at all. However, surveys of deployed open-source
implementations show that relying on `application/jwk-set+json` alone is
not sufficiently free of ambiguity at scale:

* Several widely used JOSE libraries that crash on unknown key types do
  not perform HTTP fetching themselves, meaning an outer application or
  framework can send `Accept: application/jwk-set+json` before handing
  the response to a brittle parser.
* Some frameworks that send `Accept: application/jwk-set+json` delegate
  parsing to underlying JOSE libraries whose older versions fail on
  unknown key types, or defer exceptions until application code iterates
  over keys and invokes key-material extraction functionality without
  resilient error handling at the individual key level.
* Many libraries that have added initial PQC support do not yet include
  `application/jwk-set+json` in the `Accept` header anyway,
  meaning an existing header yields limited immediate coverage in
  exchange for non-zero outage risk.

To provide an unambiguous, zero-false-positive signal, this document
defines a new media type, `application/jwks+json`, whose representation
is syntactically identical to a {{RFC7517}} JWK Set JSON object but
whose use in content negotiation carries explicit processing semantics:
a consumer advertising `application/jwks+json` in `Accept` positively
asserts that its entire JWK Set handling pipeline—from JSON parsing
through native key instantiation and application-level key selection—conforms
to the fault-tolerant processing and selection rules defined herein.

Equipped with this signal, a `jwks_uri` producer can safely return its complete
JWK Set (including `AKP` or other post-quantum, composite signing, or hybrid
encryption keys) when `Accept` explicitly includes
`application/jwks+json`, while serving a filtered, classical-only JWK
Set to legacy requests. Capable peers can thus adopt PQC keys
incrementally on existing `jwks_uri` endpoints in parallel with broader
ecosystem library upgrades. This mechanism is strictly focused on safe
JWK Set delivery and is orthogonal to how peers determine which
cryptographic algorithms to use in particular protocol interactions.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses terms from {{RFC7515}}, {{RFC7516}}, {{RFC7517}},
{{RFC8414}}, {{OpenID.Core}}, and {{RFC9110}}. **JWK Set Producer**
("producer") refers to any HTTP endpoint serving a JWK Set (including an
AS/OP `jwks_uri` or a client's `jwks_uri`). **JWK Set Consumer**
("consumer") refers to any entity fetching and processing that JWK Set
(including a client, Relying Party, Resource Server, or an AS/OP
fetching a client's `jwks_uri`).


# Security Considerations {#security}

TODO Security


# IANA Considerations {#iana}

This document has no IANA actions.


--- back

# Acknowledgments
{:numbered="false"}

TODO acknowledge.
