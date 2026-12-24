---
title: Content Negotiation as a Transition Signal for HTTPS JSON Web Key Set (JWKS) Endpoints
abbrev: CNTS for HTTPS JWKS URIS
category: info

docname: draft-campbell-accept-jwks-latest
submissiontype: IETF
consensus: true
v: 3
area: SEC
workgroup: OAUTH or maybe JOSE?
keyword:
  - JWK
  - JWKS
  - jwks_uri
  - OAuth
  - OpenID Connect
  - OIDC
  - PQC
  - ML-DSA
  - JOSE
  - JWS
  - JWT
  - JWE
  - AKP
  - Content Negotiation
  - Accept Header
  - PQ
  - PQT
  - PQ/T
  - CRQC
  - post-quantum

venue:
#  group: tbd but maybe "OAuth" or "JOSE"
#  type: Working Group
#  mail: tbd but maybe "jose@ietf.org" or "oauth@ieft.org"
#  arch: tbd but maybe "https://mailarchive.ietf.org/arch/browse/jose/" or "https://mailarchive.ietf.org/arch/browse/oauth/"
  github: "bc-pi/acceptance"
  latest: "https://bc-pi.github.io/acceptance/draft-campbell-accept-jwks.html"

author:
  -
    name: Brian Campbell
    org: Ping Identity
    email: bcampbell@pingidentity.com
  -
    name: Filip Skokan
    org: Okta
    email: panva.ip@gmail.com
  -
    name: Andy Barlow
    org: Auth0
    email: andy.barlow@okta.com
  -
    name: Aaron Parecki
    org: Okta
    email: aaron@parecki.com

normative:
  RFC6838:
  RFC7515:
  RFC7516:
  RFC7517:
  RFC7518:
  RFC8259:
  RFC8414:
  RFC9110:
  RFC9111:

informative:
  RFC7638:
  RFC8701:
  RFC8725:
  RFC9964:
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
  IANA.MediaTypes:
    title: "Media Types"
    target: https://www.iana.org/assignments/media-types/media-types.xhtml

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
mechanism using the HTTP `Accept` request header field with
a newly defined `application/jwks+json` media type as a temporal,
but also reasonable long-term, capability signal when retrieving a JWK Set.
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

# Signaling Resilient Processing

## The `application/jwks+json` Media Type

The `application/jwks+json` media type identifies a UTF-8 encoded JSON
document conforming to the JWK Set data structure defined in
{{Section 5 of RFC7517}}, coupled with the resilient consumer processing
and key selection semantics specified in {{resilient-processing}} and
{{keys}}.

## Consumer Behavior {#consumer-behavior}

A consumer whose entire JWK Set processing path (including any
downstream JOSE library and caller key-iteration logic) conforms to
{{resilient-processing}} and {{keys}} includes
`application/jwks+json` as its preferred media type in the HTTP `Accept`
header field {{Section 12.5.1 of RFC9110}} when fetching any `jwks_uri`.
To ensure interoperability with existing servers that only recognize
`application/jwk-set+json` or `application/json`, consumers can also
include those media types at lower quality values:

~~~http
GET /jwks HTTP/1.1
Host: example.af
Accept: application/jwks+json, application/jwk-set+json;q=0.9,
  application/json;q=0.8
~~~

A consumer MUST NOT include `application/jwks+json` in an `Accept`
header field unless its full processing pipeline complies with
{{resilient-processing}}. In particular, generic HTTP fetching layers
MUST NOT advertise `application/jwks+json` on behalf of an unknown or
unverified JWK Set parser.

Consumers MUST accept a valid JWK Set in a successful (`200 OK`)
response regardless of whether the `Content-Type` header field is
`application/jwks+json`, `application/jwk-set+json`, or
`application/json` (with or without parameters such as `charset`,
which shouldn't be present but sometimes are).

## Producer Filtering and Caching Behavior {#caching}

During a cryptographic transition, a producer (whether an AS/OP or a
client hosting a `jwks_uri`) MAY inspect the `Accept` header field to
selectively include newer key types in its `jwks_uri` response as such:

* **Explicit `application/jwks+json` present (with `q > 0`):** The
  producer returns the complete JWK Set, including newer signing and
  encryption key types (e.g., `"kty": "AKP"`), and SHOULD set the
  response `Content-Type` header field to `application/jwks+json`.
* **Explicit `application/jwks+json` absent:** When `Accept` is omitted
  or contains only wildcards (`*/*`, `application/*`),
  `application/json`, or `application/jwk-set+json` without explicitly
  naming `application/jwks+json`, the producer MAY omit newer key types
  known to break legacy parsers and return a compatibility-conservative JWK Set
  containing only widely supported classical key types (such as `"RSA"` and
  `"EC"`), using `Content-Type: application/json` or
  `Content-Type: application/jwk-set+json`. Note that while `*/*` matches
  any media type in standard HTTP negotiation, a wildcard provides no
  capability signal here; only an explicit `application/jwks+json` media
  range indicates a resilient consumer.

Because `Accept`-based filtering is an interim operational bridge,
producers with sufficient confidence in their consumer population
can, at their discretion, return all active keys unconditionally
regardless of the presence of, or value conveyed in, the `Accept` header field.

Any producer that varies its `jwks_uri` response based on `Accept` MUST
include `Vary: Accept` in all responses from that endpoint
{{Section 12.5.5 of RFC9110}}{{Section 4.1 of RFC9111}} so that shared
HTTP caches and content delivery networks (CDNs) do not serve unfiltered
sets containing `AKP` keys to brittle legacy consumers or
classical-only sets to upgraded consumers.

# Resilient JWK Set Processing {#resilient-processing}

Consumers MUST evaluate the usability of keys in a JWK Set on an
individual, per-key basis rather than failing the entire set on an
unrecognized or unusable entry:

1. **Set-Level Errors:** A consumer MUST treat a response as an invalid
   JWK Set as a whole only if the HTTP response does not indicate
   success, the payload is not valid JSON, the root value is not a JSON
   object, or `"keys"` is absent or not a JSON array. Unknown top-level
   members MUST be ignored {{Section 5 of RFC7517}}.
2. **Unrecognized Key Types or Sub-Parameters:** A consumer MUST
   ignore any individual JWK containing an unrecognized or
   unsupported `"kty"` (e.g., `"AKP"`), `"crv"`, `"alg"` (mandatory and
   key-defining on `"AKP"` per {{RFC9964}}), or `"use"`,
   and continue processing the remaining elements of `"keys"`.
3. **Malformed or Invalid Individual Keys:** If an individual JWK lacks
   members required for its key type, has unexpected JSON member types
   or invalid base64url values, or fails cryptographic public-key
   validation, the consumer MUST discard or skip only that JWK while
   keeping all other valid keys in the set available for use.
4. **End-to-End Fault Isolation:** Libraries and applications that map
   JWKs into strongly typed native key objects (such as Java's
   `java.security.PublicKey`, WebCrypto's `CryptoKey`, or OpenSSL's `EVP_PKEY`) MUST
   NOT allow conversion failures on an unselected or unsupported key to
   propagate as unhandled exceptions during set parsing or key lookup.
   Implementations MUST either defer native key instantiation until a
   candidate JWK has been matched by metadata or catch and skip per-key
   instantiation errors internally.

# Key Publication, Rotation, and Selection {#keys}

Smooth algorithm migration for both signing (JWS) and encryption (JWE)
across server and client `jwks_uri` endpoints relies on consistent key
management practices adapted from Section 10 of {{OpenID.Core}} and
Section 5.4 of {{FAPI.2.0}}.

## Multi-Key Publication and Rollover

When publishing a JWK Set at an AS/OP or client `jwks_uri`:

* Every JWK in a multi-key or rotatable set should carry a unique,
  non-reused `"kid"`, and JWS/JWE headers referencing those keys include `"kid"`
  header parameter. A base64url-encoded (possibly truncated) SHA-256 thumbprint of
  the JWK per {{RFC7638}} is a straightforward way to generate unique `"kid"` values.
* Every JWK in the set should use the `"use"` member (`"sig"` or `"enc"` as appropriate).
* Public `jwks_uri` endpoints never contain private or symmetric key material.

**Signing Key Rotation (JWS):** Per Section 10.1.1 of {{OpenID.Core}},
for signing, such an AS/OP rotating token-signing
keys or a client rotating `private_key_jwt` or request-signing keys,
the signer (1) pre-publishes the new public key at its `jwks_uri` (gated
on `Accept: application/jwks+json` if needed) for at least its advertised
HTTP cache lifetime, (2) activates signing with the new key while
keeping the retiring public key in the JWK Set, and (3) removes the
retired public key only after all artifacts signed with it have expired.

**Encryption Key Rotation (JWE):** Per Section 10.2.1 of {{OpenID.Core}},
for encryption, such as a client publishing keys for encrypted
ID Tokens or an AS/OP publishing keys for
encrypted Request Objects, the recipient (1) generates the new key pair
and publishes the new public `"enc"` key at its `jwks_uri`, (2) removes
the retiring public key from the JWK Set, while (3) retaining the private key
internally for a reasonable grace period, coordinated with the cache duration,
to facilitate a smooth transition between keys by allowing the encrypting party
some time to naturally obtain the new keys.

**Cache Refresh on Unknown `"kid"`:** Consumers should cache JWK Sets per
HTTP caching headers {{RFC9111}} or a reasonable default interval (e.g., an hour)
if no cache directive headers are present. On encountering an unknown `"kid"` in
an inbound JWS (or when refreshing encryption keys), a consumer
re-fetches the `jwks_uri` content (sending `Accept` per {{consumer-behavior}}),
subject to per-URI rate limiting or cooldown intervals to prevent
forced re-fetch denial-of-service attacks.

## Key Selection and Duplicate `"kid"` Handling

* **Local Policy First:** Before key lookup, a JWS verifier MUST confirm
  that the JWS Protected Header `"alg"` is permitted by its local
  security policy {{Section 3.1 of RFC8725}}; a JWE sender MUST choose
  an encryption algorithm permitted by local policy and peer metadata.
  The presence of a key in `jwks_uri` does not by itself authorizes an algorithm.
* **Multi-Attribute Matching:** For JWS verification, a usable JWK
  matches only if: (1) `"kid"` matches when present in the JWS header;
  (2) `"use"` (if present) is `"sig"`; (3) `"kty"` and `"crv"` (if present) are compatible with the
  JWS `"alg"`; and (4) JWK `"alg"` (if present) equals the JWS `"alg"`.
  For JWE encryption, the sender selects a usable JWK from the
  recipient's `jwks_uri` whose `"use"` (if present) is `"enc"` and whose `"kty"`,
  `"crv"` (if present), and `"alg"` (if present) are compatible with the chosen JWE `"alg"`.
* **Duplicate `"kid"` Resilience:** Following
  Section 5.4.3 of {{FAPI.2.0}}, consumers MUST NOT reject a JWK Set
  containing duplicate `"kid"` values and MUST NOT fail simply because
  the first `"kid"` match has an incompatible `"kty"`, `"crv"`, `"alg"`,
  or `"use"`. Consumers MUST filter all matching `"kid"` entries by the
  compatibility criteria above. For JWS verification, remaining
  candidates (up to a reasonable bound) can be tried until one verifies.

# Security Considerations {#security}

* **Mixed Classical and PQC Key Sets:** Publishing classical and PQC
  signing or encryption keys in the same JWK Set does not introduce
  downgrade vulnerabilities when verifiers and JWE senders enforce local
  algorithm policy {{RFC8725}}. A peer requiring PQC rejects classical
  `"alg"` values outright regardless of what other keys appear in `jwks_uri`.
* **Non-Security Nature of `Accept`:** Content negotiation via
  `application/jwks+json` is an operational availability hint transported
  over TLS to a `jwks_uri` {{RFC8414}}{{OpenID.Discovery}}, not a security boundary or
  cryptographic negotiation mechanism.
* **Grease Testing:** Producers MAY optionally include synthetic JWK entry
  with an unknown/unregistered `"kty"` or `"alg"` value (somewhat analogous to TLS
  GREASE {{RFC8701}}) in `application/jwks+json` responses to continuously verify that
  consumers advertising `application/jwks+json` genuinely ignore unfamiliar key types.
* **Cache Isolation and DoS Controls:** Producers filtering on `Accept`
  MUST emit `Vary: Accept` ({{caching}}) to prevent cross-population
  cache poisoning. Consumers MUST rate-limit cache-miss re-fetches and
  bound candidate key verification attempts and JWK Set payload sizes,
  noting that PQC keys can be substantially larger than classical ones.

# IANA Considerations {#iana}

## Media Type Registration

IANA is requested to register the `application/jwks+json` media type in
the "Media Types" registry {{IANA.MediaTypes}} per {{RFC6838}} as follows:

Type name:
: application

Subtype name:
: jwks+json

Required parameters:
: n/a

Optional parameters:
: n/a

Encoding considerations:
: binary (`application/jwks+json` values are UTF-8 encoded JSON text,
matching the encoding considerations of `application/json` in
{{RFC8259}})

Security considerations:
: See the Security Considerations section of RFC XX_this_XX and Section 9 of
{{RFC7517}}.

Interoperability considerations:
: Represents a JSON Web Key Set {{RFC7517}} whose consumers and
producers adhere to the resilient per-key processing and selection
rules of RFC XX_this_XX.

Published specification:
: RFC XX_this_XX

Applications that use this media type:
: OAuth 2.0 and 2.1, OpenID Connect, SD-JWT VC, and other applications using JSON Object
Signing and Encryption (JOSE) that retrieve or publish JSON Web Key
Sets over HTTP.

Fragment identifier considerations:
: Same as `application/json` {{RFC8259}}.

Additional information:
: Magic number(s): n/a
: File extension(s): jwks, json
: Macintosh file type code(s): TEXT

Person & email address to contact for further information:
: TBD jose@ietf.org or oauth@ietf.org or iesg@ietf.org

Intended usage:
: COMMON

Restrictions on usage:
: none

Author:
: See the Authors' Addresses section of RFC XX_this_XX.

Change controller:
: IETF



--- back

# Acknowledgments
{:numbered="false"}

This document builds on discussions, library testing, conformance work,
and analysis across the IETF JOSE and OAuth Working Groups and the
OpenID Foundation regarding post-quantum transition readiness and JWT and JWK
Set interoperability. The authors would like to thank
Akila Amarasinghe,
Sahil Arora,
Dirk Balfanz,
John Bradley,
Ralph Bragg,
Deb Cooley,
Joe DeCock,
Andrii Deinega,
Breno de Medeiros,
Pam Dingle,
James Elliott,
Dick Hardt,
Joseph Heenan,
Ethan Heilman,
Gail Hodges,
Michael B. Jones,
Egor Khaklin,
Jamshid Khosravian,
Frederik Krogsdal Jacobsen,
Jean-François ("Jeff") Lombardo,
Neil Madden,
Dan Moore,
Christopher Patton,
Karthik Rampalli,
Yaroslav Rosomakho,
Nat Sakimura,
Phil Schmieder,
Laxmikant Sharma,
Hirsch Singhal,
Orie Steele,
Tejaswi Suresh,
Scott "not Tomlinson" Tomilson,
Nick Watson,
Bas Westerbaan,
Brent Zundel,
and likely others
for their related work, insights, inspiration, provocation, and feedback.

# Document History
{:numbered="false"}

-01


-00 (of draft-campbell-accept-jwks)

* Initial draft, including `application/jwks+json` media type definition with
  resilient JWK Set processing rules and signaling via HTTP `Accept` request header.
