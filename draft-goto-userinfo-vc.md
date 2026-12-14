%%%
title = "User Info Verifiable Credentials"
abbrev = "User Info VC"
ipr = "trust200902"
area = "Security"
workgroup = "TBD"
keyword = ["identity", "federation", "verifiable credentials", "sd-jwt", "privacy"]

[seriesInfo]
status = "standard"
name = "Internet-Draft"
value = "draft-goto-userinfo-vc-latest"
stream = "IETF"

date = 2026-12-14T00:00:00Z

[[author]]
initials = "S."
surname = "Goto"
fullname = "Sam Goto"
organization = "Google"
  [author.address]
  email = "goto@google.com"

%%%

<reference anchor="EVP" target="https://datatracker.ietf.org/doc/draft-hardt-email-verification/">
  <front>
    <title>Email Verification Protocol</title>
    <author initials="D." surname="Hardt" fullname="Dick Hardt">
      <organization>Hellō</organization>
    </author>
    <author initials="S." surname="Goto" fullname="Sam Goto">
      <organization>Google</organization>
    </author>
    <date year="2026"/>
  </front>
  <seriesInfo name="Internet-Draft" value="draft-hardt-email-verification-latest"/>
</reference>

<reference anchor="HVP" target="https://samuelgoto.github.io/handle-verification/draft-goto-handle-verification.html">
  <front>
    <title>Handle Verification Protocol</title>
    <author initials="S." surname="Goto" fullname="Sam Goto">
      <organization>Google</organization>
    </author>
    <date year="2026"/>
  </front>
  <seriesInfo name="Internet-Draft" value="draft-goto-handle-verification-latest"/>
</reference>

<reference anchor="DELEGATION" target="https://w3c-fedid.github.io/delegation/">
  <front>
    <title>Delegation-oriented FedCM</title>
    <author>
      <organization>W3C Federated Identity Community Group</organization>
    </author>
    <date year="2026"/>
  </front>
</reference>

<reference anchor="FEDCM" target="https://w3c-fedid.github.io/FedCM/">
  <front>
    <title>Federated Credential Management API</title>
    <author>
      <organization>W3C Federated Identity Working Group</organization>
    </author>
    <date year="2026"/>
  </front>
</reference>

<reference anchor="OIDC" target="https://openid.net/specs/openid-connect-core-1_0.html">
  <front>
    <title>OpenID Connect Core 1.0</title>
    <author initials="N." surname="Sakimura" fullname="Nat Sakimura"/>
    <author initials="J." surname="Bradley" fullname="John Bradley"/>
    <author initials="M." surname="Jones" fullname="Michael B. Jones"/>
    <author initials="B." surname="de Medeiros" fullname="Breno de Medeiros"/>
    <author initials="C." surname="Mortimore" fullname="Chuck Mortimore"/>
    <date year="2014"/>
  </front>
</reference>

.# Abstract

This document defines User Info Verifiable Credentials (User Info VCs): a token that an identity provider, acting as an *issuer*, issues to a browser about one of the user's accounts, with the user's profile claims, such as their name, as selective disclosures, and bound to a key that the browser generates. The browser, acting as a *holder*, discloses only the claims that a website (the *verifier*) asked for and that the user agreed to share, and binds them to the verifier, without the issuer learning who the verifier is. This document also defines the issuer metadata and the issuance request, which other token types, such as the Handle Verification Token of the Handle Verification Protocol, reuse.

.# Discussion Venues

*Note: This section is to be removed before publishing as an RFC.*

Source for this draft and an issue tracker can be found at [https://github.com/w3c-fedid/delegation](https://github.com/w3c-fedid/delegation).

{mainmatter}

# Introduction

In federated sign-in, an identity provider issues an assertion about the user, such as an OpenID Connect ID Token ([@?OIDC]), for a specific website (the relying party). The request for that assertion tells the identity provider which website the user is signing in to. This lets the identity provider track the user across websites (the *IdP Tracking Problem*).

User Info VCs split the identity provider in two, following the issuer-holder-verifier model of verifiable credentials:

- The identity provider becomes an *issuer*. Instead of an assertion for a specific website, it issues a User Info VC: a Selective Disclosure JWT (SD-JWT, [@!RFC9901]) about one of the user's accounts, bound to a key that the browser generates. The request for it doesn't say which website it is for.
- The browser becomes the *holder*. It discloses only the claims that the website asked for and that the user agreed to share, binds the result to the website and to a challenge from it (an SD-JWT+KB), and throws the key away.
- The website becomes the *verifier*. It checks the issuer's signature, the disclosures, and the key binding.

## Relationship to EVP

The Email Verification Protocol ([@!EVP]) introduced this three-party model for verifying email addresses. User Info VCs use the same mechanics: the request is signed with HTTP Message Signatures ([@!RFC9421]) using a key that the browser generates and carries in the `Signature-Key` header, the token's `cnf` claim is that key, and the presentation is the token followed by a Key Binding JWT. The differences are the body of the request, which identifies an account rather than an email address, and the token, whose claims are profile claims, selectively disclosable, whose authority is the issuer itself, rather than an email address whose authority is the email domain.

## Relationship to Other Token Types

The issuer metadata ((#issuer-metadata)) and the issuance request ((#issuance-request)) don't depend on the kind of token being issued: the request names a *token type*, and the issuer returns a token of that type. This document defines one token type, the User Info VC ((#userinfo-vc)), and how other documents define others ((#token-types)). For example, the Handle Verification Protocol ([@?HVP]) defines the Handle Verification Token, which vouches for a handle such as `@alice.example`, and whose authority is whoever the handle names.

## Relationship to the Browser API

This document defines the HTTP-level interactions between the browser, the issuer, and the verifier, and the formats of the tokens. How a website requests a token, how the browser finds the issuer and its accounts, and how the browser asks for the user's permission and returns the presentation to the website, are defined by a browser API. The W3C Delegation API ([@?DELEGATION]), an extension of FedCM ([@?FEDCM]), is one such API.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses the following terms:

Issuer:
: A service that issues tokens about the accounts of its users, typically the identity provider. An issuer is identified by an issuer identifier ((#issuer-identifier)).

Holder:
: The browser, which obtains a token from the issuer and presents it to a verifier.

Verifier:
: The party, typically a website, to which the browser presents a token, and which verifies it. It corresponds to the relying party of federated sign-in protocols.

Token type:
: A kind of token that an issuer can issue with the issuance request, identified by the `typ` of its JWT header, such as `userinfo+jwt`. See (#token-types).

Account identifier:
: The value that identifies, in the issuance request, which of the user's accounts the token is about. Each token type defines what it is.

Holder key:
: A key pair that the browser generates for a single issuance request, whose public key the token is bound to.

User Info VC:
: A token of type `userinfo+jwt`, defined in (#userinfo-vc).

# Protocol Flow {#protocol-flow}

```
Step                       Verifier     Browser              Issuer
                               |            |                    |
4.1 Session Binding            |--- nonce -\>|                    |
                               |            |                    |
4.2 Account Selection          |     [user selects an account]   |
                               |            |                    |
4.3 Issuance Request           |            |-- POST issuance --\>|
                               |            | (type, account id) |
                               |            |                    |
4.4 Issuance                   |            |\<------ token ------|
                               |            |                    |
4.5 Disclosure and KB Creation | [verify token, select           |
                               |  disclosures, create KB-JWT]    |
                               |            |                    |
4.6 Presentation               |\<-SD-JWT+KB-|                    |
                               |            |                    |
4.7 Verification       [verify SD-JWT+KB]   |                    |
```

## Session Binding {#session-binding}

As in [@!EVP]: the verifier generates a cryptographically random nonce with at least 128 bits of entropy and binds it to a session it has with the browser. How the verifier provides the nonce to the browser, and which claims it asks for, are defined by the browser API.

## Account Selection {#account-selection}

The browser finds the issuer, its metadata ((#issuer-metadata)), and the user's accounts at the issuer, and the user selects one. How is defined by the browser API: for example, [@?DELEGATION] uses the issuer's FedCM accounts endpoint ([@?FEDCM]).

## Issuance Request {#flow-issuance-request}

The browser generates a holder key, and sends an issuance request ((#issuance-request)) for the token type it wants and the selected account.

## Issuance {#flow-issuance}

The issuer checks that the browser's cookies represent a signed-in user who has the account, and returns a token of the requested type, bound to the holder key.

## Disclosure and KB Creation {#flow-kb}

The browser verifies the token ((#token-verification)), keeps only the disclosures that the verifier asked for and that the user agreed to share, and creates a Key Binding JWT ((#kb)). Then it discards the private holder key.

## Presentation {#flow-presentation}

The browser provides the SD-JWT+KB to the verifier. This mechanism is defined by the browser API.

## Verification {#flow-verification}

The verifier verifies the SD-JWT+KB ((#verification)).

# Issuers {#issuers}

## Issuer Identifier {#issuer-identifier}

An issuer identifier is an HTTPS origin: the string `https://` followed by a host, with no port, path, or trailing slash, for example `https://issuer.example`. This is the same form as the issuer identifier of [@!EVP] and [@?HVP]. It is the `iss` claim of the tokens that the issuer issues, and comparisons are byte-for-byte.

## Issuer Metadata {#issuer-metadata}

An issuer serves its metadata at `$ISSUER/.well-known/web-identity`, where `$ISSUER` is its issuer identifier: the well-known file of FedCM ([@?FEDCM]), read from the issuer's origin. A browser API MAY also read the same members from another document that it associates with the issuer, such as a FedCM config file. URLs in the metadata are resolved against the URL of the document that contains them.

The metadata is a JSON object with the following members:

- `issuer` (REQUIRED in `$ISSUER/.well-known/web-identity`): The issuer identifier. It MUST be identical to the issuer identifier that the document was fetched under, and a party that fetches the document MUST reject it if it is not (as in Section 3.3 of [@!RFC8414]).
- `vc_issuance_endpoint` (REQUIRED): The URL of the issuer's issuance endpoint ((#issuance-request)). It MUST be an `https` URL that is same site with the issuer identifier, so that the issuance request carries the cookies of the issuer's site.
- `jwks_uri` (REQUIRED): The URL of the issuer's JSON Web Key Set ([@!RFC7517]), used to verify its tokens.
- `formats` (OPTIONAL): The token types ((#token-types)) that the issuer issues, in its order of preference. If absent, it is `["userinfo+jwt"]`.
- `signing_alg_values_supported` (OPTIONAL): As defined by [@!EVP].

The document can have other members, such as those of FedCM, which this document ignores.

Example:

```json
{
  "issuer": "https://issuer.example",
  "accounts_endpoint": "/accounts",
  "login_url": "/login",
  "vc_issuance_endpoint": "/issue",
  "jwks_uri": "/jwks.json",
  "formats": ["userinfo+jwt"],
  "signing_alg_values_supported": ["ES256", "Ed25519"]
}
```

> Open Issue: How the browser and the issuer negotiate the algorithm of the holder key, and of the token.

> Open Issue: Whether to rename `vc_issuance_endpoint` to `issuance_endpoint`, the name used by [@!EVP].

# Issuance Request {#issuance-request}

The issuance request is the token request of [@!EVP], including its use of HTTP Message Signatures ([@!RFC9421]) and the `hwk` key scheme, with the following differences:

- The browser sends it to the issuer's `vc_issuance_endpoint` ((#issuer-metadata)).
- The `Sec-Fetch-Dest` header has the value `webidentity`.
- The request includes the issuer's cookies, has an `Origin` header with the value `null`, and has no `Referer` header, so that it doesn't reveal the verifier.
- The request body is a JSON object with the following members, and nothing else:
  - `format` (REQUIRED): The token type ((#token-types)) of the requested token, such as `userinfo+jwt`.
  - `account_id` (REQUIRED): The account identifier of the account that the token is about. Each token type defines what it is: for a User Info VC, it is the account's identifier at the issuer, for example the `id` of a FedCM account ([@?FEDCM]).

Example:

```http
POST /issue HTTP/1.1
Host: issuer.example
Origin: null
Cookie: session=...
Content-Type: application/json
Sec-Fetch-Dest: webidentity
Content-Digest: sha-256=:...:
Signature-Input: sig=("@method" "@authority" "@path" \
    "content-digest" "signature-key");created=1792620000
Signature: sig=:MEQCIHd8Y8qYKm5e3dV8y....:
Signature-Key: sig=hwk;kty="EC";crv="P-256";x="...";y="..."; \
    alg="ES256"

{"format":"userinfo+jwt","account_id":"1234"}
```

Note that nothing in the request identifies the verifier: no `client_id`, no nonce, no requested claims, and no `Origin` or `Referer`.

On receipt of an issuance request, the issuer:

1. Verifies the request headers, the HTTP Message Signature, and the `Content-Digest`, as in the request verification of [@!EVP], with `webidentity` in place of `email-verification` as the expected `Sec-Fetch-Dest`.
2. Verifies that `format` is one of its `formats` ((#issuer-metadata)), and that `account_id` is a valid account identifier for that token type. If not, it returns an `invalid_request` error.
3. Checks that the cookies represent a signed-in user who has the account that `account_id` identifies. If not, it returns an `authentication_required` error.
4. Creates a token of the requested type, whose `cnf` claim contains the public key of the `Signature-Key` header, including its `alg` member, and returns it as the value of `token` in an `application/json` response:

```json
{"token":"eyJ0eXAiOiJ1c2VyaW5mbytqd3QiLCJhbGciOiJFUzI1NiJ9...~"}
```

The issuer returns the error responses of [@!EVP] (`invalid_request`, `invalid_signature`, `authentication_required`, and server errors), with the `account_id` member in place of the `email` member.

> Open Issue: [@!EVP] returns the token in an `issuance_token` member. This document uses `token`, the member of FedCM's identity assertion response, so that a browser API built on FedCM can reuse its response handling, including the `continue_on` member, with which the issuer can show its own UI first. The two should align.

# Token Types {#token-types}

A token type is a kind of token that an issuer can issue with the issuance request. Each token type is identified by the `typ` header of its JWT, which is also the value of `format` in the issuance request and in the issuer metadata. Every token of every type:

- is an SD-JWT ([@!RFC9901]) in the compact form `<Issuer-signed JWT>~<Disclosure 1>~...~<Disclosure N>~`, or `<Issuer-signed JWT>~` if it has no disclosures, as the EVT of [@!EVP];
- has a header with `typ`, its token type; `kid`, the identifier of the signing key in the issuer's JSON Web Key Set; and `alg`, with the requirements of the `alg` of the EVT in [@!EVP]: a fully-specified algorithm, and not `none`, a MAC algorithm, or the polymorphic `EdDSA`;
- has `iss`, the issuer identifier, `iat`, and `cnf` claims, and MAY have an `exp` claim; and
- doesn't have `aud` or `nonce` claims, which the holder adds in the Key Binding JWT ((#kb)).

A document that defines a token type defines:

- its `typ`, and its media type registration;
- its account identifier: what the browser sends as `account_id` in the issuance request ((#issuance-request));
- the claims of its Issuer-signed JWT, in addition to the ones above, and which ones are in the clear and which are selectively disclosable; and
- its *authority check*: the steps that the holder and the verifier perform, in addition to verifying the issuer's signature, to check that the issuer is an authority for the claims. For example, the Handle Verification Token of [@?HVP] resolves the handle in its `handle` claim and checks that it names the token's `iss`. The authority check can be empty, if the issuer is the authority for the claims, as for the User Info VC.

# User Info VC {#userinfo-vc}

A User Info VC is a token ((#token-types)) whose:

- `typ` is `userinfo+jwt`;
- account identifier is the account's identifier at the issuer, which the browser API obtains from the issuer, for example the `id` of a FedCM account ([@?FEDCM]); and
- authority check is empty: the issuer is the authority for its own claims.

Each of the user's claims is a selectively disclosable top-level claim, rather than a claim in the clear. Claims are named and have the values of the standard claims of OpenID Connect ([@?OIDC]), such as `name`, `given_name`, `family_name`, `email`, `email_verified`, and `picture`, and of the members of a FedCM account ([@?FEDCM]), such as `name`, `email`, `tel`, `username`, and `picture`. A browser API can then disclose a claim if its name is one of the fields that the verifier requested, without mapping between taxonomies.

The Issuer-signed JWT SHOULD NOT have claims about the user in the clear. In particular, a stable identifier of the user in the clear, such as `sub`, would let verifiers correlate the user across sites (see (#privacy)).

Example header and payload of the Issuer-signed JWT:

```json
{"typ": "userinfo+jwt", "alg": "ES256", "kid": "2026-01"}
```

```json
{
  "iss": "https://issuer.example",
  "iat": 1792620000,
  "exp": 1792623600,
  "cnf": {
    "jwk": {"kty": "EC", "crv": "P-256", "x": "...", "y": "...",
            "alg": "ES256"}
  },
  "_sd": ["6phoD5MBMETkuf5BYia7JD01dubqJSwGuz-o_9M206E", "..."],
  "_sd_alg": "sha-256"
}
```

And its disclosures, before base64url encoding:

```json
["6403945e2c0a34a4", "name", "Alice Doe"]
["f3e080eb88b5f735", "email", "alice@example.com"]
["d2b06c1b8a5c7a3e", "picture", "https://issuer.example/alice.jpg"]
```

Because the authority for the claims of a User Info VC is the issuer, its signature only vouches for what the issuer claims: a verifier that receives a User Info VC learns what `iss` says about the user, and decides what to do with it. In particular, an email address in a User Info VC is vouched for by the issuer, whereas the email address in an EVT ([@!EVP]) is vouched for by the issuer that the email domain delegates to.

> Open Issue: How nested claims and array elements are disclosed, and how the set of claim names is extended.

# Token Verification {#token-verification}

The holder verifies a token after it receives it, and the verifier verifies it as part of the presentation ((#verification)):

1. Parse the Issuer-signed JWT into its header, payload, and signature.
2. Verify that `typ` is the expected token type: for the holder, the token type it requested.
3. Validate `alg` and `kid`, and extract `iss`, `iat`, and `cnf`.
4. Fetch the issuer's metadata ((#issuer-metadata)) for `iss`, and its public keys from its `jwks_uri`, and verify the signature of the Issuer-signed JWT with the key identified by `kid`.
5. Verify that `iat` is within an acceptable time window, and that `exp`, if present, hasn't passed.
6. Verify that the digest of each disclosure is in the `_sd` claim.
7. Perform the authority check of the token type.

The holder additionally verifies that `cnf.jwk` matches the public key it generated, and that the token is about the account it requested, as defined by the token type. If verification fails, the holder doesn't present the token.

# Disclosure and Key Binding (SD-JWT+KB) {#kb}

The holder removes the disclosures of the claims that the verifier didn't ask for, or that the user didn't agree to share. Then it creates a Key Binding JWT as in [@!EVP]: a JWT whose header `typ` is `kb+jwt` and whose `alg` is the algorithm of the holder key, whose payload has `aud`, the verifier's origin, `nonce`, the verifier's nonce, `iat`, the current time, and `sd_hash`, the hash of the token with the selected disclosures, and which is signed with the private holder key. The presentation is:

```
<Issuer-signed JWT>~<Disclosure 1>~...~<Disclosure M>~<KB-JWT>
```

With no disclosures, the presentation is `<Issuer-signed JWT>~<KB-JWT>`, which is the form of the EVT+KB of [@!EVP]. The holder discards the private holder key after creating the Key Binding JWT.

# SD-JWT+KB Verification {#verification}

The verifier receives the SD-JWT+KB, and verifies it by:

1. Verifying the KB-JWT as in [@!EVP]: its `alg` matches the `alg` of the token's `cnf.jwk`, its `aud` is the verifier's origin, its `nonce` is the session's nonce, its `iat` is recent, and its `sd_hash` is the hash of the presentation without the KB-JWT.
2. Verifying the token as described in (#token-verification), with the token types that the verifier accepts.
3. Verifying the KB-JWT's signature with the public key in the token's `cnf.jwk`.

If all verification steps pass, the verifier has learned the disclosed claims, as vouched for by the authority that the token type defines: for a User Info VC, the issuer.

# Privacy Considerations {#privacy}

## Blinding the Issuer

The issuance request doesn't identify the verifier: it has no `client_id`, nonce, requested claims, `Origin`, or `Referer`. The holder key is new for each request, so it can't be used to link requests together, or to the verifier that receives the presentation. The issuer learns that the user requested a token for one of their accounts, and when, but not for which verifier.

## Timing and Collusion

An issuer and a verifier that collude can correlate sign-ins by time. If the verifier shows the token to the issuer, the issuer can recognize it, for example by its signature or its salts. This document doesn't protect against a verifier that colludes with the issuer.

## Correlation by Verifiers

A verifier learns the issuer, the disclosed claims, and any claims in the clear. A stable identifier in the clear, such as `sub`, would let verifiers correlate the user across sites. This is why a User Info VC has its claims about the user as selective disclosures, and why the holder only discloses what the verifier asked for and the user agreed to share.

> Open Issue: How a verifier can get a stable, but pairwise, identifier for the user, if the issuer doesn't know who the verifier is.

# Security Considerations

## Replay

The Key Binding JWT binds the presentation to the verifier's origin (`aud`) and nonce. A verifier that receives a presentation meant for another verifier can't use it there, as long as verifiers check `aud`, `nonce`, and `iat`.

## Holder Key

Only the holder ever has the private holder key, and only for the duration of a sign-in. An attacker that steals a token from the issuer's response can't present it, because it can't sign the Key Binding JWT. The issuance request is signed with the holder key, so the issuer knows that whoever sent it holds the key that the token is bound to.

## Token Confusion

Tokens of different types are distinguished by `typ`. A token is only accepted as the type whose `typ` it has, so that, for example, a User Info VC whose `email` claim is vouched for by its issuer isn't accepted as an EVT ([@!EVP]), whose `email` claim is vouched for by the email domain.

## Issuer Trust

The authority for the claims of a User Info VC is the issuer: the verifier MUST verify the issuer's signature, and decides for itself what to do with the claims of a given issuer.

# IANA Considerations

## Media Types

This document registers the `application/userinfo+jwt` media type, for the User Info VC ((#userinfo-vc)), in the "Media Types" registry, in the manner described in [@!RFC6838].

> Open Issue: Complete the media type registration template.

# Design Rationale

## Why a Generic Issuance Request?

The issuance request only says which token type and which account the browser wants. The same request serves the User Info VC, the Handle Verification Token of [@?HVP], and other token types, so that an issuer implements one endpoint, and a browser API one fetch, for all of them. What differs between token types is what the token vouches for, and how the holder and the verifier check that the issuer is an authority for it.

## Why SD-JWT?

SD-JWT ([@!RFC9901]) adds selective disclosure and key binding to JWTs, which verifiers that accept OpenID Connect ID Tokens already know how to verify. The User Info VC is, essentially, an ID Token without an audience or a nonce, whose claims are selectively disclosable.

# Implementation Status

*Note: This section is to be removed before publishing as an RFC.*

Chrome has a prototype of the Delegation API ([@?DELEGATION]) behind a flag.

# Document History

*Note: This section is to be removed before publishing as an RFC.*

- -00: Initial version, split from the Delegation API ([@?DELEGATION]).

{backmatter}

# Acknowledgments

Thanks to the Federated Identity Community Group for their feedback.
