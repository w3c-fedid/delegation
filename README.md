# Delegation-oriented FedCM

This is a [Proposal](https://fedidcg.github.io/charter#proposals) of the [Federated Identity Community Group](https://fedidcg.github.io/) to tackle the IdP Tracking problem in Social login.

# Stage

This is a [Stage 1](https://github.com/w3c-fedid/Administration/blob/main/proposals-CG-WG.md#stage-1) proposal.

# Champions

* @samuelgoto

# Participate
- https://github.com/w3c-fedid/delegation/issues

# Background and motivation

> This is a copy/paste from this [intent-to-prototype](https://groups.google.com/a/chromium.org/g/blink-dev/c/rwu9wFl0mF4/m/MWYK64jgBQAJ?e=48417069).

[Early on](https://github.com/w3c-fedid/FedCM/blob/main/meetings/2020/The%20Web%20Platform%2C%20Privacy%20and%20Federation%20-%20TPAC.pdf), we outlined a few important problems we wanted to address in federation: first and foremost [The Classification Problem](https://github.com/samuelgoto/WebID?tab=readme-ov-file#the-classification-problem) (the fact that browsers couldn’t tell the difference between federation and tracking), and then [The RP Tracking Problem](https://github.com/w3c-fedid/FedCM/blob/main/explorations/proposal.md#the-end-state) (the release of global identifiers, such as emails) and [The IdP Tracking problem](https://github.com/w3c-fedid/FedCM/blob/main/explorations/proposal.md#the-end-state) (the bundling of presentation with issuance).

It wasn’t clear where we should start, so we looked at three different variations that had different trade-offs. We called them the [Mediation-oriented](https://github.com/w3c-fedid/FedCM/blob/main/explorations/proposal.md#the-mediated-oriented-api) model, the [Permission-oriented](https://github.com/w3c-fedid/FedCM/blob/main/explorations/proposal.md#the-permission-oriented-api) model and the [Delegation-oriented](https://github.com/w3c-fedid/FedCM/blob/main/explorations/proposal.md#the-delegation-oriented-api) model. 

We learned quickly that it was key to start from the first two variations, because they were the most backwards compatible. So, the [Mediation-oriented](https://github.com/w3c-fedid/FedCM/blob/main/explorations/proposal.md#the-mediated-oriented-api) model and the [Permission-oriented](https://github.com/w3c-fedid/FedCM/blob/main/explorations/proposal.md#the-permission-oriented-api) model materialized - after many iterations - as FedCM’s mediated account chooser and the Storage Access API (by itself, or even [in conjunction with](https://github.com/explainers-by-googlers/storage-access-for-fedcm) FedCM). A series of [heuristics](https://github.com/amaliev/3pcd-exemption-heuristics/blob/main/explainer.md) were also put in place, which covers a lot of ground too, again optimizing for backwards compatibility with the Web.

The [Mediation-oriented API](https://github.com/w3c-fedid/FedCM/blob/main/explorations/proposal.md#the-mediated-oriented-api), notably, was a great starting point because it (a) solved [The Classification Problem](https://github.com/samuelgoto/WebID?tab=readme-ov-file#the-classification-problem), (b) allowed solving the [The RP Tracking Problem](https://github.com/w3c-fedid/FedCM/blob/main/explorations/proposal.md#the-end-state) (with directed identifiers) and, importantly, (c) didn’t require any user experience or behavioral change (as opposed to the [Permission-oriented](https://github.com/w3c-fedid/FedCM/blob/main/explorations/proposal.md#the-permission-oriented-api) variation), allowing it to be deployed at large scales.

So, while the first two variations optimized for backwards compatibility (and, between them, a trade-off between performance, extensibility and ergonomics), they had an inherent privacy design weakness: [The IdP Tracking problem](https://github.com/w3c-fedid/FedCM/blob/main/explorations/proposal.md#the-end-state).

That brings us to the [Delegation-oriented](https://github.com/w3c-fedid/FedCM/blob/main/explorations/proposal.md#the-delegation-oriented-api) model, which has great privacy properties in keeping IdPs blind, but requires us to redeploy a much larger part of the ecosystem: tens of thousands of relying parties.

We are not sure yet whether the delegation-oriented model is actually within reach at this point, but a few stars aligned recently. For one, the introduction of the [issuer-holder-verifier](https://www.w3.org/TR/vc-data-model-2.0/#ecosystem-overview) architecture, together with the deployment of new token types like [SD-JWT+KB](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-selective-disclosure-jwt), made the unbundling of issuance from presentation a lot more accessible. Zero knowledge proofs have also advanced much since we started, giving us some hope that we could solve both the RP Tracking Problem and the IdP Tracking Problem at the same time.

Asides from the new externalities introduced, the development of the Mediation-oriented variation allowed us to stand on top of a much higher foundation compared to where we started from. The last 2-3 years of production experience of FedCM across thousands of websites and millions of users required us to design a series of features and extensions (e.g. [handling logged-out users](https://github.com/w3c-fedid/active-mode), [switching accounts](https://github.com/w3c-fedid/active-mode), [extensibility](https://github.com/w3c-fedid/custom-requests), [handling multiple idps at a time](https://github.com/w3c-fedid/multi-idp), [a registration mechanism](https://github.com/w3c-fedid/idp-registration), [the pull and push model](https://github.com/fedidcg/LightweightFedCM), and [a](https://github.com/w3c-fedid/FedCM/issues/553) [series](https://github.com/w3c-fedid/FedCM/issues/552) [of](https://github.com/w3c-fedid/FedCM/pull/498) [control](https://github.com/w3c-fedid/FedCM/pull/523) [knobs](https://github.com/w3c-fedid/FedCM/issues/352)) that we can build the delegation-oriented variation from.

This is still early and ambiguous, so it is very possible it won’t go anywhere. Nonetheless, it is probably the closest that we have ever been, and close enough that it feels worth taking a shot.  [The explainer linked above](https://github.com/w3c-fedid/delegation/issues/1) has some notes of the overall idea that we’d like to start from.

# Proposal

Here is an end to end demo to give a sense of what this could look like. Instructions on how to use this [here](https://github.com/w3c-fedid/delegation/issues/1).

https://github.com/user-attachments/assets/5de77f33-66fa-4d36-9e60-793aeebe7b85

Architecturally, here is more or less what we are proposing.  We'll break down this diagram into the following sections:

* The Verifier API
* Formats
* The Issuer API
* The Browser as a holder

This explainer (and the [spec](https://w3c-fedid.github.io/delegation/)) covers the browser API. The token and the HTTP requests to the issuer are defined in [User Info Verifiable Credentials](https://w3c-fedid.github.io/delegation/draft-goto-userinfo-vc.html), an Internet-Draft that lives in this repo too, in the same way that the [Email Verification API](https://github.com/WICG/email-verification) leaves those details to the [Email Verification Protocol](https://github.com/dickhardt/email-verification).

```mermaid
sequenceDiagram
    participant website
    participant browser
    participant issuer
    website->>browser: Give me a signed "sub" and "name", given "nonce"
    browser<<->>issuer: Vanilla FedCM, creates an account chooser
    browser->>browser: User selects account, choosing to Sign-in
    browser->>browser: Generate ephemeral key pair
    browser->>issuer: Issue me a userinfo token for this account, signed with the key
    issuer->>browser: Here
    browser->>browser: Verify the token
    browser->>browser: Selectively disclose "sub" and "name"
    browser->>browser: Bind "aud" and "nonce" with private key
    browser->>browser: Throw away private key
    browser->>website: Here is a SD-JWT-KB
    website->>website: Checks issuer's signature
    website->>website: Checks "aud" and "nonce"
    website->>website: Accepts "sub" and "name"
```

## The Verifier API

In the three party model, the Identity Provider unbundles issuance from presentation, and delegates the latter to the browser. When it chooses to break itself into two parts, we’ll call the first an Issuer (rather than an Identity Provider) that delegates presentation to the second, a Holder (the browser), a now three party model (verifier-holder-issuer) rather than the two party model (rp-idp).

The three party model is compelling because it solves the [IdP Tracking Problem](https://github.com/w3c-fedid/FedCM/blob/main/explorations/proposal.md#the-end-state): the ability to login to websites without telling the Identity Provider.

The way this is constructed is by having the browser operate as a holder. The holder has to accept presentation requests from verifiers, accept provisioning requests from issuers and ask users permission for presentation.

To do so, it has to support a specific token format (e.g. SD-JWTs, MDocs and BBS) as well as an ontology (e.g. [OIDC’s standard claims](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims), [HTML5’s autocomplete](https://html.spec.whatwg.org/multipage/form-control-infrastructure.html#attr-fe-autocomplete-name) as well as [FedCM’s profiles](https://w3c-fedid.github.io/FedCM/#dictdef-identityprovideraccount)), so that it knows how to compute the selective disclosure as well as how to ask the user’s for their permission. 

For the sake of simplicity, let me start by anchoring on [SD-JWTs](https://www.ietf.org/archive/id/draft-ietf-oauth-selective-disclosure-jwt-14.html) and OIDC’s [standard claims](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims), because that’s what’s most comparable to OIDC’s Id Tokens (which uses [JWT’s](https://en.wikipedia.org/wiki/JSON_Web_Token) \+ [standard claims](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims), making the only delta the introduction of SD \- selective disclosures \- and KB to JWTs). 

The verifier asks for an `SD-JWT+KB` (rather than a traditional `idtoken` JWT) by picking the `configURL` of an issuer whose config file has a `vc_issuance_endpoint` (see below how the issuer opts-in), and by passing a `nonce` that the browser binds the token to:

```javascript
const {token} = await navigator.credentials.get({
  identity: {
     mode: "active",
     providers: [{
       fields: ["name", "picture"], // selectively disclosed
       nonce: "5678",
       configURL: "https://issuer.example/config.json",
     }]
  }
});
```

The `nonce` is per provider, and is never sent to the issuer: only the browser reads it, to bind the token to the verifier.

What the token vouches for is its **format** (see [Formats](#formats) below). The verifier doesn't need to say which format it wants: the browser uses the format that the issuer lists in its config file (or the first one, if it lists more than one). An issuer that issues more than one format can publish one config file per format (e.g. `userinfo.json` and `handle.json`), so that the verifier chooses the format by choosing the `configURL`.

When the issuer's config file has a `vc_issuance_endpoint`, the verifier gets what's called an `SD-JWT+KB`: the token that the issuer issued, with only the disclosures that the user agreed to share, followed by a key binding JWT that binds it to the verifier:

```
<Issuer-signed JWT>~<Disclosure 1>~<Disclosure 2>~<KB-JWT>
```

For a `userinfo+jwt`, the Issuer-signed JWT is like an ID Token without an `aud`, a `nonce` or the user's claims. Instead, it has the browser's public key (`cnf`), and digests of the claims (`_sd`):

```javascript
// Header
{ "typ": "userinfo+jwt", "alg": "ES256", "kid": "2026-01" }

// Payload
{
  "iss": "https://issuer.example",
  "iat": 1792620000,
  "exp": 1792623600,
  // The browser's public key, which the issuer delegates "aud" and "nonce" to
  "cnf": { "jwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." } },
  // Digests of the claims, which the browser chooses which ones to disclose
  "_sd": ["6phoD5MBMETkuf5BYia7JD01dubqJSwGuz-o_9M206E", "..."],
  "_sd_alg": "sha-256"
}
```

The disclosures are the claims that the user agreed to share, each with a salt:

```javascript
["6403945e2c0a34a4", "name", "Alice Doe"]
["f3e080eb88b5f735", "picture", "https://issuer.example/alice.jpg"]
```

And the key binding JWT, signed with the browser's private key, binds them to the verifier, so that they can't be replayed elsewhere:

```javascript
{ "aud": "https://verifier.example", "nonce": "5678", "iat": 1792620000, "sd_hash": "..." }
```

The verifier checks the issuer's signature, the disclosures, and the key binding, as described in [User Info Verifiable Credentials](https://w3c-fedid.github.io/delegation/draft-goto-userinfo-vc.html).

## Formats

A token's **format** says what kind of token it is. The issuer lists the formats that it issues with `formats`, and a format's value is the JWT `typ` of its tokens.

[User Info Verifiable Credentials](https://w3c-fedid.github.io/delegation/draft-goto-userinfo-vc.html) defines `userinfo+jwt`, whose claims (e.g. `name`, `picture`, `email`) are selectively disclosable, and whose authority is the issuer itself: the issuer's signature only vouches for what the issuer claims, so the verifier learns what `iss` says about the user, and decides what to do with it.

The browser supports other formats through this API too, which other documents define:

| Format | Vouches for | Defined by | Identifier member | Issuer discovery | Authority |
| :---- | :---- | :---- | :---- | :---- | :---- |
| `userinfo+jwt` | profile claims (e.g. a name) | [User Info VC](https://w3c-fedid.github.io/delegation/draft-goto-userinfo-vc.html) | | | the issuer itself |
| `evt+jwt` | an email address | [EVP](https://github.com/dickhardt/email-verification) | `email` | DNS (`_email-verification`) | the email domain, via DNS |
| `hvt+jwt` | a handle, e.g. `@alice.example` | [HVP](https://samuelgoto.github.io/handle-verification/draft-goto-handle-verification.html) | `handle` | handle resolution | whoever the handle names, via resolution |
| `uvt+jwt` | a URL, e.g. `https://alice.example` | [URL handles](https://samuelgoto.github.io/handle-verification/draft-goto-url-handle-verification.html) | `handle` | URL resolution | whoever the URL names, via resolution |

For each format, the browser knows:

* **the identifier member**: for the formats that vouch for an identifier, the account member that has it (e.g. `"email": "alice@example.com"` or `"handle": "@alice.example"`). The browser only offers the accounts that have it, and shows it in the account chooser, so that the user knows what the verifier will learn. It isn't what identifies the account in the issuance request: that's the account's `id` (except for `evt+jwt`, whose EVP token request sends the email address);
* **how to discover the issuer** of an identifier that the user types, if the format can: for example, by looking up the email domain's DNS record, or by resolving the handle. Other APIs can use this to find the issuer of a typed identifier; and
* **how to check the authority** of the issuer, after issuance: for `userinfo+jwt`, the issuer is the authority for its own claims, but for the others, the browser (and the verifier) resolve the identifier, and check that it names the token's `iss`. That's what lets a verifier accept, for example, a verified handle from an issuer it has never heard of.

Username handles (e.g. `@alice@social.example`, `usvt+jwt`) are deferred for now.

Formats are separate from `fields`. A format decides what kind of token the verifier gets, and `fields` decides which selectively disclosable claims the browser discloses in it.

## The Issuer API

In order to hand to the verifier what it needs, the browser coordinates with a cooperative issuer (as it normally would for baseline FedCM).

As baseline FedCM, the browser carries on as it normally would, all the way into the disclosure UI, but before the browser hits the `id_assertion_endpoint`.

The `id_assertion_endpoint` reveals to the IdP who the RP is (e.g. through the CORS Origin request), so that's a non-starter to use it as is. Instead, the issuer lists a `vc_issuance_endpoint` in its config file, together with the formats that it issues and where its public keys are, as defined in [User Info Verifiable Credentials](https://w3c-fedid.github.io/delegation/draft-goto-userinfo-vc.html):

```javascript
// IdP's Config File
{
  // usual endpoints
  "accounts_endpoint":  "...",
  "login_url":  "...",

  // used instead of the id_assertion_endpoint
  "vc_issuance_endpoint":  "...",
  // the formats that this issuer issues, in order of preference
  "formats": ["userinfo+jwt"],
  // where verifiers find the issuer's public keys
  "jwks_uri": "...",
}
```

The accounts endpoint is the same as in vanilla FedCM, except that, for formats like `evt+jwt` and `hvt+jwt`, each account carries the identifier that the format vouches for (e.g. `"handle": "@alice.example"`).

When the user picks an account, the browser generates a new key pair, and sends the `vc_issuance_endpoint` the issuance request of [User Info Verifiable Credentials](https://w3c-fedid.github.io/delegation/draft-goto-userinfo-vc.html): a JSON body with the `format` and the `account_id`, which is the account's `id` (as the accounts endpoint returns it, or as the IdP pushes it with the Login Status API), whatever the format, signed with the key pair as in the Email Verification Protocol, and with the user's cookies:

```
POST /issue HTTP/1.1
Host: issuer.example
Origin: null
Content-Type: application/json
Sec-Fetch-Dest: webidentity
Cookie: [3333 bytes were stripped]
Content-Digest: sha-256=:...:
Signature-Input: sig=("@method" "@authority" "@path" "content-digest" "signature-key");created=1792620000
Signature: sig=:MEQCIHd8Y8qYKm5e3dV8y...:
Signature-Key: sig=hwk;kty="EC";crv="P-256";x="...";y="...";alg="ES256"

{"format": "userinfo+jwt", "account_id": "1234"}
```

You'll note that nowhere in this request (headers or body) does the browser tell the issuer who the verifier is. Notably, `fields` isn't sent either: the issuer returns every claim it can as a selective disclosure, and the browser chooses which ones to disclose.

The issuer returns `{"issuance_token": "..."}`, as in the Email Verification Protocol (or uses the Continuation API with `continue_on`, or returns an `error`).

## The Browser as a Holder

When the browser gets the token, it verifies it as described in [User Info Verifiable Credentials](https://w3c-fedid.github.io/delegation/draft-goto-userinfo-vc.html) (that it's of the format it asked for, bound to its key, and signed by the issuer), and runs the format's authority check (e.g. resolving the handle of an `hvt+jwt`), so that it never gives the verifier a token that the verifier would reject. The browser doesn't resolve identifiers before showing the account chooser, which would add latency: it resolves the identifier of the account that the user picks, after issuance.

Then, it goes over the [Fields](https://github.com/w3c-fedid/custom-requests/issues/4) that were requested and only releases the disclosures that were (a) requested by the verifier and (b) acknowledged by the user, binds them to the verifier's origin and nonce with the key binding JWT, and throws away the key pair.

The website, in possession of this token, can cryptographically get a signed assertion from the IdP, while keeping the IdP blind to this entire transaction.

Ta-da.

### The Push Model

As far as the browser is concerned, I think we could make this work equally well with the push model. I think it is awkward for IdPs who are going to have to keep the content fresh (and increase the expiration times of the credentials), but it would be equivalent to the “classic three party model”.

Here is what this could look like:

```javascript
// Stores it in the browser
await navigator.credentials.create({
  identity: {
    // uses the vc_issuance_endpoint defined in config.json to
    // issue a token ahead of a presentation request.
    configURL:"https://issuer.example/config.json",
  }
});
```

When RPs ask for the SD-JWT+KB, the browser can use the tokens that were issued ahead of time if they  aren’t expired (and fetch a new one if they are).

## Relationship with related APIs

### Passive mode, Lightweight and Multi-IdP

The intent here is that this proposal would seemingly  integrate with other parts of FedCM, most importantly the [Continuation API](https://github.com/w3c-fedid/custom-requests), [Passive Mode](https://github.com/w3c-fedid/active-mode) and the [Multi-IDP API](https://github.com/w3c-fedid/multi-idp).  

For example, if the Issuer wanted to get permission from the user dynamically with their own words (e.g. confirming trust in the holder) using HTML/CSS/JS they could use the [Continuation API](https://github.com/w3c-fedid/custom-requests/issues/1) before IdentityProvider.resolve() with a token.

Here is how I think all of these things come together cohesively:

At the issuer:

```javascript
// At https://issuer.com

// Tells the browser that the user is logged-in, and uses the lightweight mode to cache the accounts endpoint
// See more information at: https://github.com/fedidcg/LightweightFedCM?tab=readme-ov-file#passive-mode-or-active-mode-without-fallback
navigator.login.setStatus("logged-in", {
  accounts: [{
    name: "Sam",
    email: "goto@google.com",
    picture: "https://accounts.google.com/profile/goto/profile.jpg",
  }]
});

// Issues a User Info VC to the browser's holder
// More information at: https://github.com/fedidcg/LightweightFedCM/issues/56#issuecomment-2542120956
navigator.credentials.create({
  identity: {
    configUrl: "https://issuer.com/config.json",
  }
});
```

At the verifier:

```html
<html>
<script>
// More information at: https://github.com/w3c-fedid/FedCM/issues/694
const {token} = await navigator.credentials.get({
  identity: {
     mediation: "conditional",
     providers: [{
       configURL: "https://issuer.com/config.json",
       fields: ["email"], // I just need the user's email address
       nonce: "5678",
     }]
  }
});

// Got an email address from the autofill!
// Creating a user account
const account = await fetch("/create-account.php", token);

// Gets a free passkey with a conditional create
// More information at: https://github.com/w3c-fedid/FedCM/issues/671
await navigator.credentials.create({
  publicKey: {
    user: account,
    mediation: "conditional",
  }
});

</script>

Welcome to my website!

Enter your email to create an account!
<form action="/create-account.php">
  <!-- User can either enter email manually or get a verified one through FedCM -->
  <input type="email" autocomplete="email fedcm">
  <input type="submit">
</form>

</html>
```

# HOWTO

Can I play with this? Yes, instructions [here](https://github.com/w3c-fedid/delegation/issues/1).

# Open Questions

This problem has a lot of design choices that we are still trying to understand. Here are a few open questions (questions about the token and the requests, such as error codes and algorithm negotiation, are tracked in [User Info Verifiable Credentials](https://w3c-fedid.github.io/delegation/draft-goto-userinfo-vc.html)):

## Should the verifier be able to choose a format?

For now, the verifier chooses the format by choosing the `configURL`, and issuers that issue more than one format can publish one config file per format. Should the verifier also be able to choose among several formats that one config file lists, e.g. with a `format` parameter?

## Should we use ZKPs?

I think the answer is likely "yes", but the more interesting question is "which" and "how". BBS+ comes to mind as a first thought, but we haven't explored this space enough to understand how to use it. We would appreciate guidance here.

## Should we support mDocs?

I think the answer is also likely "yes". Besides zero knowledge proofs, we also have an intuition that we should support both SD-JWTs and mDocs. We started with SD-JWTs because there was better support in our codebase, but I think both could work equally well. If you know about any of these, we would love guidance if we are using them correctly too.

## Should we extend the Digital Credentials API?

First, I think it is useful to acknowledge that this use case (Social login) could (and should) be helped by the Digital Credentials API *too*: we should encourage issuing User Info VCs to third party wallets and use them when available.

However, I think if we relied only on that we'd either (a) have a much harder ecosystem activation / bootstrapping structure, (b) have to give up on the privacy properties of the three party model or (c) re-invent FedCM.

By that I mean: in (a) if we keep the current DC structure, it will have to presuppose that User Info VCs were issued to third party wallets ahead of time with enough penetration before this verifiers can call this reliably making it harder to bootstrap the ecosystem, in (b) if we keep the current DC structure, because the DC API connects with wallets, issuers will have to be bundled with holders in the same app - if you assume that (a) is a non-starter, which defeats the privacy properties that we are looking for or in (c) if we change the current DC structure, we'd have to re-invent the FedCM endpoints in it. 

For a bit more context, architecturally, Chrome implements the Digital Credentials API as a "dumb pipe" to third party wallets where the browser plays the role of redirecting the request to third party wallets, without introspecting - by design - the request: originally, an alternative to custom schemes like `mdoc://` and `openid4vp://`. This has a lot of design advantages, because it allow an entire industry (e.g. OpenID4VP and various formats like mDocs and VCs) to innovate without asking for the browser's permission. FedCM, on the other hand, has the  browser a lot more involved with a tighter (and hopefully allowing for a better) integration (e.g. understanding and using every single bit of the request) at the cost of ossification.

Specifically, FedCM already knows (a) [whether the user is logged in](https://w3c-fedid.github.io/login-status/) to a website or not and (b) [how to login the user to a websites](https://w3c-fedid.github.io/FedCM/#show-an-idp-login-dialog) when the user is logged-out as well as (c) gather [a list of accounts](https://w3c-fedid.github.io/FedCM/#fetch-accounts) without revealing who the RP is. Digital Credentials simply routes requests to wallets, so, so far, the intuition is that we'd have to re-invent these FedCM (e.g. the algorithms above) inside of Digital Credentials if we wanted to extend it. 

From an ecosystem activation energy perspective, there are a lot of benefits of having the neutral user-agent act as a holder: issuers can register with it with a lot less friction than they would register with a third-party wallet. This isn't applicable to a lot of cases  (e.g. government-issued credentials, issuers have one-off deals with wallets enforced by regulation), but we think is likely true for social login.

So, so far, the intuition so far is that, while FedCM and the DC API operate in a similar design space, the former is a high-level API for Social login and the other is an extensible low-level API across more use cases (e.g. birth certificates, drivers licenses, passports, etc), so, co-existing much like high-level APIs (e.g. `<p>`) and low-level APIs (e.g. `<canvas>`) co-exist in various parts of the Web Platform.

We are still learning from our prototype, so we'll keep an open mind about this architectural choice as we learn more about how they relate to one another.
