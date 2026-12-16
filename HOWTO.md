# HOWTO: try the Delegation API with handles (HVP) in Chrome

This guide shows how to build an **issuer** (an identity provider that vouches for a user's handle, such as `@alice.example`) and a **verifier** (a website that signs users in with their handle) that use the Delegation API in Chrome. The browser gets a handle verification token (`hvt+jwt`) from the issuer, binds it to the verifier, and hands it to the verifier, **without telling the issuer which website the user is signing in to**.

It covers two setups:

1. **[Delegation with a `configURL`](#part-1-delegation-with-a-configurl)**: the verifier names the issuer.
2. **[Delegation with the IdP Registration API](#part-2-delegation-with-the-idp-registration-api)**: the verifier accepts any issuer of a federation, such as the AT Protocol, without knowing it in advance.

The specs are:

* [Delegation API](https://w3c-fedid.github.io/delegation/).
* [User Info Verifiable Credentials](https://w3c-fedid.github.io/delegation/draft-goto-userinfo-vc.html): the issuance request and token format.
* [Handle Verification Protocol (HVP)](https://samuelgoto.github.io/handle-verification/draft-goto-handle-verification.html): the `hvt+jwt` format, handle resolution and verification.
* [IdP Registration API](https://w3c-fedid.github.io/idp-registration/).

> [!WARNING]
> This is an experimental implementation, behind flags, and some of it doesn't match the specs yet. Each place where it differs is marked with `⚠️` and links to the Chromium issue that tracks the fix. **The API will change when those issues are fixed.** They all block the umbrella issue [crbug.com/597444005](https://issues.chromium.org/issues/597444005). If you already followed an earlier version of this guide, see the [changelog](#changelog) for what to change.

## Setting up Chrome

1. Install [Chrome Canary](https://www.google.com/chrome/canary/). You need a build from December 16, 2026 or later, which has the `hvt+jwt` support, and from December 17, 2026 (`main@{#1775202}`) or later for [part 2](#part-2-delegation-with-the-idp-registration-api).
2. Open `chrome://flags` and enable:
   * `#fedcm-delegation`, for both parts.
   * `#fedcm-idp-registration` and `#fedcm-lightweight-mode`, for [part 2](#part-2-delegation-with-the-idp-registration-api) only.
3. Restart Chrome.

That's all. FedCM, multiple IdPs, button mode and the Continuation API have shipped, so they no longer need flags.

## How it works

```mermaid
sequenceDiagram
  participant V as Verifier (rp.example)
  participant B as Browser
  participant I as Issuer (issuer.example)
  V->>B: navigator.credentials.get({identity: {providers: [{configURL, nonce}]}})
  B->>I: GET config, well-known file, accounts endpoint (with cookies)
  B->>B: The user picks an account
  B->>B: Generates a holder key pair
  B->>I: POST vc_issuance_endpoint {format, account_id}, signed with the holder key (Origin: null)
  I->>B: {"issuance_token": "<HVT>~"}, bound to the holder key
  B->>B: Adds a Key Binding JWT for the verifier's origin and nonce
  B->>V: token = "<HVT>~<KB-JWT>"
  V->>V: Verifies the KB-JWT and the HVT, and resolves the handle
```

The issuance request has no `client_id`, nonce, `Referer` or real `Origin`, so the issuer doesn't learn who the verifier is.

## Part 1: Delegation with a `configURL`

### The issuer

The issuer is a FedCM identity provider with a few extra pieces: a `vc_issuance_endpoint` instead of an identity assertion endpoint, a `formats` list, and a `jwks_uri`. The examples below use `https://issuer.example`.

#### 1. The well-known file

Serve `https://issuer.example/.well-known/web-identity` (on the eTLD+1 of your config URL), and declare your `accounts_endpoint` and `login_url` in it. They must be the same as in your config file. That way, you don't need to list your config URLs in `provider_urls`:

```json
{
  "accounts_endpoint": "/accounts",
  "login_url": "/login"
}
```

#### 2. The config file

```jsonc
// https://issuer.example/fedcm.json
{
  "accounts_endpoint": "/accounts",
  "login_url": "/login",

  // Delegation: where the browser gets tokens, and what kind of tokens.
  "vc_issuance_endpoint": "/issue",
  "formats": ["hvt+jwt"],
  // Where verifiers find your public keys.
  "jwks_uri": "/jwks.json",

  // ⚠️ Not needed by the spec for a delegated config, but Chrome still
  // requires it: https://issues.chromium.org/issues/597503222
  "id_assertion_endpoint": "/unused",

  // ⚠️ TODO: issuers will also have to declare here the signing algorithms
  // they support, for example
  //   "signing_alg_values_supported": ["ES256", "Ed25519"],
  // so that the browser (for the holder key) and the verifier can negotiate
  // them with the issuer. The exact member is still being specified, and
  // Chrome doesn't read it yet: https://issues.chromium.org/issues/597450944

  "branding": {"name": "Issuer Example"}

  // Don't add a "client_metadata_endpoint". ⚠️ Chrome still fetches it for a
  // delegated config, with the verifier's client ID:
  // https://issues.chromium.org/issues/597450354
}
```

#### 3. The accounts endpoint

This is the same as in FedCM: the browser sends your cookies (so they need `SameSite=None; Secure`) and `Sec-Fetch-Dest: webidentity`.

```jsonc
// GET https://issuer.example/accounts
{
  "accounts": [{
    "id": "1234",                  // What the browser sends back as account_id.
    "name": "Alice",
    "handle": "@alice.example",    // ⚠️ Not read by Chrome yet: https://issues.chromium.org/issues/597451588
    "username": "@alice.example",  // ⚠️ So that the account chooser shows the handle, until
                                   // https://issues.chromium.org/issues/597450908 is fixed.
    "picture": "https://issuer.example/alice.jpg"
  }]
}
```

#### 4. The JWKS

```jsonc
// GET https://issuer.example/jwks.json
{
  "keys": [{"kty": "EC", "crv": "P-256", "x": "...", "y": "...", "kid": "2026-12", "alg": "ES256"}]
}
```

#### 5. The issuance endpoint

When the user picks an account, the browser generates a new holder key pair, and sends a JSON request signed with it with [HTTP Message Signatures (RFC 9421)](https://www.rfc-editor.org/rfc/rfc9421), as in the [Email Verification Protocol](https://github.com/dickhardt/email-verification):

```http
POST /issue HTTP/1.1
Host: issuer.example
Origin: null
Cookie: session=...
Sec-Fetch-Dest: webidentity
Content-Type: application/json
Content-Digest: sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:
Signature-Input: sig=("@method" "@authority" "@path" "content-digest" "signature-key");created=1792620000
Signature: sig=:MEQCIHd8Y8qYKm5e3dV8y...:
Signature-Key: sig=hwk;kty="EC";crv="P-256";x="...";y="...";alg="ES256"

{"format":"hvt+jwt","account_id":"1234"}
```

The issuer:

1. Checks `Sec-Fetch-Dest: webidentity`, the `Content-Digest`, and the signature, with the public key in `Signature-Key`.
2. Checks that the cookies belong to a signed-in user who has the account `account_id`, which is its `id`.
3. Returns an HVT: a JWT with `typ: "hvt+jwt"`, whose `cnf.jwk` is the key from `Signature-Key`, followed by `~` and by the account's profile claims, such as its name, email and picture, as [SD-JWT](https://www.rfc-editor.org/rfc/rfc9901) disclosures (see "Profile Claims" in [HVP](https://samuelgoto.github.io/handle-verification/draft-goto-handle-verification.html)). The browser only gives the verifier the ones that it asked for, and that the user agreed to share.

Here's a sketch in Node.js, using [`jose`](https://github.com/panva/jose) to sign the HVT and WebCrypto to verify the request:

```js
import express from "express";
import { SignJWT, importJWK, base64url } from "jose";
import { createHash, randomBytes, webcrypto } from "node:crypto";

const ISSUER = "https://issuer.example";
const signingKey = await importJWK(PRIVATE_JWK, "ES256");  // The private half of jwks.json.

app.post("/issue", express.raw({ type: "application/json" }), async (req, res) => {
  if (req.get("Sec-Fetch-Dest") !== "webidentity") return res.status(400).end();

  // 1. Verify the request's signature.
  const holderKey = await verifyMessageSignature(req);  // See below.
  if (!holderKey) {
    // ⚠️ The spec says to return the errors of EVP, e.g.
    // {"error": "invalid_signature"}, but Chrome still expects FedCM's
    // {"error": {"code": ...}}: https://issues.chromium.org/issues/597450623
    return res.status(400).json({ error: { code: "invalid_request" } });
  }

  // 2. Find the signed-in user's account.
  const { format, account_id } = JSON.parse(req.body);
  const account = getSignedInAccount(req, account_id);  // From your session cookie.
  if (format !== "hvt+jwt" || !account) {
    return res.status(401).json({ error: { code: "authentication_required" } });
  }

  // 3. The profile claims, as selective disclosures: [salt, name, value].
  // ⚠️ Chrome fails if the HVT doesn't have every field that the verifier
  // requests (by default, name, email and picture), whereas the spec only
  // discloses the ones it has: https://issues.chromium.org/issues/597450748
  const disclosures = [["name", account.name], ["email", account.email], ["picture", account.picture]]
    .filter(([, value]) => value !== undefined)
    .map(([name, value]) => base64url.encode(
      JSON.stringify([base64url.encode(randomBytes(16)), name, value])));
  const digest = (d) => base64url.encode(createHash("sha256").update(d).digest());

  // 4. Issue an HVT bound to the holder key.
  const hvt = await new SignJWT({
    handle: account.handle,  // Normalized, without the "@": "alice.example".
    sub: account.did,        // The DID the handle resolves to.
    cnf: { jwk: holderKey },
    _sd: disclosures.map(digest),
    _sd_alg: "sha-256",
  })
    .setProtectedHeader({ alg: "ES256", kid: "2026-12", typ: "hvt+jwt" })
    .setIssuer(ISSUER)
    .setIssuedAt()
    .sign(signingKey);

  // "<HVT>~<disclosure>~...~<disclosure>~"
  res.json({ issuance_token: [hvt, ...disclosures].map((part) => part + "~").join("") });
});
```

And this is a sketch of the signature verification. A library for [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) and [RFC 8941](https://www.rfc-editor.org/rfc/rfc8941) structured fields will do this more robustly.

```js
async function verifyMessageSignature(req) {
  // Content-Digest: sha-256=:<base64>:
  const digest = createHash("sha256").update(req.body).digest("base64");
  if (req.get("Content-Digest") !== `sha-256=:${digest}:`) return null;

  // Signature-Key: sig=hwk;kty="EC";crv="P-256";x="...";y="...";alg="ES256"
  const signatureKey = req.get("Signature-Key");
  const jwk = Object.fromEntries(
    [...signatureKey.matchAll(/;(\w+)="([^"]*)"/g)].map(([, k, v]) => [k, v]));

  // ⚠️ Chrome always uses ES256 holder keys for now. Negotiating the
  // algorithm is tracked in https://issues.chromium.org/issues/597450944
  if (jwk.alg !== "ES256") return null;

  // Rebuild the signature base of RFC 9421, section 2.5.
  const params = req.get("Signature-Input").replace(/^sig=/, "");
  const base = [
    `"@method": ${req.method}`,
    `"@authority": ${req.get("Host")}`,
    `"@path": ${req.path}`,
    `"content-digest": ${req.get("Content-Digest")}`,
    `"signature-key": ${signatureKey}`,
    `"@signature-params": ${params}`,
  ].join("\n");

  // Signature: sig=:<base64 of the raw r||s ECDSA signature>:
  const signature = Buffer.from(req.get("Signature").match(/^sig=:(.*):$/)[1], "base64");
  const key = await webcrypto.subtle.importKey(
    "jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const ok = await webcrypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" }, key, signature, new TextEncoder().encode(base));
  // Also check that "created" in Signature-Input is recent.
  return ok ? jwk : null;
}
```

The issuer can also answer with `{"continue_on": "/consent"}` to show its own UI first, and return the token from it with `IdentityProvider.resolve(token)`, as with FedCM's Continuation API.

#### 6. The handle's DID document

Verifiers only accept an HVT from the issuer that the handle's DID document names, in a `HandleVerification` service (see "The HandleVerification Service" in [HVP](https://samuelgoto.github.io/handle-verification/draft-goto-handle-verification.html)). So the DID document of `alice.example` needs:

```jsonc
{
  "id": "did:plc:...",
  "alsoKnownAs": ["at://alice.example"],
  "service": [
    // ...
    {"id": "#handle_verification", "type": "HandleVerification", "serviceEndpoint": "https://issuer.example"}
  ]
}
```

### The verifier

#### 1. Request the token

```js
signInButton.onclick = async () => {
  const nonce = await fetchNonceFromServer();  // At least 128 random bits, bound to the session.
  const { token } = await navigator.credentials.get({
    identity: {
      mode: "active",
      providers: [{
        configURL: "https://issuer.example/fedcm.json",
        nonce,
        // ⚠️ Not needed by the spec (the issuer never sees it), but Chrome
        // still requires it: https://issues.chromium.org/issues/597450412
        clientId: "unused",
        // Optional: the profile claims to ask for. The default is
        // ["name", "email", "picture"], and [] asks for the handle only.
        fields: ["name", "picture"],
      }],
    },
  });
  await sendTokenToServer(token);  // "<HVT>~<disclosure>~...~<KB-JWT>"
};
```

#### 2. Verify the token on the server

The verifier MUST verify the token itself, and resolve the handle itself (see "HVT+KB Verification" in [HVP](https://samuelgoto.github.io/handle-verification/draft-goto-handle-verification.html)).

> [!IMPORTANT]
> ⚠️ Chrome doesn't verify the HVT before it hands it to you yet ([crbug.com/597451176](https://issues.chromium.org/issues/597451176), [597450841](https://issues.chromium.org/issues/597450841), [597450986](https://issues.chromium.org/issues/597450986), [597450014](https://issues.chromium.org/issues/597450014)). Your verifier has to verify it anyway, but this means an issuer that gets it wrong won't notice until the browser starts checking.

```js
import { jwtVerify, decodeJwt, importJWK, createRemoteJWKSet, base64url } from "jose";
import { createHash } from "node:crypto";

// Returns {did, handle, profile} if `token` proves that the user controls `handle`.
async function verifyHandleToken(token, { nonce, origin = "https://rp.example" }) {
  const parts = token.split("~");
  const [hvt, disclosures, kbJwt] = [parts[0], parts.slice(1, -1), parts.at(-1)];
  const digest = (d) => base64url.encode(createHash("sha256").update(d).digest());

  // 1. The HVT: signed by its issuer, with the keys of the issuer's metadata.
  const { iss } = decodeJwt(hvt);
  const metadata = await (await fetch(new URL("/.well-known/web-identity", iss))).json();
  const jwks = createRemoteJWKSet(new URL(metadata.jwks_uri, iss));
  const { payload: { handle, sub, cnf, _sd = [] } } =
    await jwtVerify(hvt, jwks, { issuer: iss, typ: "hvt+jwt", maxTokenAge: "5m" });

  // The profile claims that the browser disclosed, vouched for by the issuer.
  const profile = {};
  for (const d of disclosures) {
    if (!_sd.includes(digest(d))) throw new Error("Unknown disclosure");
    const [, name, value] = JSON.parse(new TextDecoder().decode(base64url.decode(d)));
    profile[name] = value;
  }

  // 2. The issuer is the authority for the handle, and the handle is the DID's.
  const { did, issuer } = await resolveHandle(handle);
  if (did !== sub || issuer !== iss) throw new Error("Unauthorized issuer");

  // 3. The Key Binding JWT: for this site and this session, signed by the holder key.
  const holderKey = await importJWK(cnf.jwk, cnf.jwk.alg);
  const { payload: kb } = await jwtVerify(kbJwt, holderKey,
      { audience: origin, typ: "kb+jwt", maxTokenAge: "5m" });
  if (kb.nonce !== nonce) throw new Error("Wrong nonce");
  // The hash of everything before the KB-JWT: "<HVT>~<disclosure>~...~".
  if (kb.sd_hash !== digest(token.slice(0, token.lastIndexOf("~") + 1))) {
    throw new Error("Wrong sd_hash");
  }

  // Identify the account by its DID: handles can change.
  return { did: sub, handle, profile };
}
```

And this is how to resolve a domain handle (see "Domain Handles" in [HVP](https://samuelgoto.github.io/handle-verification/draft-goto-handle-verification.html)). It's backwards compatible with the AT Protocol: if the handle publishes neither `_handle` nor `/.well-known/handle`, use `_atproto` and `/.well-known/atproto-did`.

```js
import { resolveTxt } from "node:dns/promises";

async function resolveHandle(handle) {
  // 1. Handle to DID.
  const did = await didFromDns(`_handle.${handle}`) ?? await didFromWellKnown(handle, "handle")
           ?? await didFromDns(`_atproto.${handle}`) ?? await didFromWellKnown(handle, "atproto-did");
  if (!did) throw new Error("No DID");
  // (The spec has more rules: fail when two lookups disagree, only fall back to the AT
  // Protocol names when the new ones name nothing, and only accept did:plc and did:web.)

  // 2. DID to DID document.
  const url = did.startsWith("did:web:")
      ? `https://${did.slice("did:web:".length)}/.well-known/did.json`
      : `https://plc.directory/${did}`;
  const doc = await (await fetch(url)).json();
  if (doc.id !== did) throw new Error("Wrong DID document");

  // 3. The DID document claims the handle back.
  const aka = doc.alsoKnownAs?.find((a) => a.startsWith("at://"));
  if (aka?.slice("at://".length).toLowerCase() !== handle) throw new Error("No back-link");

  // 4. The authorized issuer.
  const service = doc.service?.find((s) => s.id === "#handle_verification" || s.id === `${did}#handle_verification`);
  if (service?.type !== "HandleVerification") throw new Error("No authorized issuer");
  return { did, issuer: service.serviceEndpoint };
}
```

## Part 2: Delegation with the IdP Registration API

With the [IdP Registration API](https://w3c-fedid.github.io/idp-registration/), an issuer registers itself with the browser, and a verifier asks for **any registered issuer of a federation**, such as `https://atproto.com`, instead of naming one. Delegation works the same way once the user picks an account: the browser uses the `vc_issuance_endpoint` of the issuer that the user picked.

Enable the `#fedcm-idp-registration` and `#fedcm-lightweight-mode` flags too.

### The issuer

#### 1. List the federation in the config file

Add, to the config file of part 1:

```jsonc
{
  // ...
  // ⚠️ The spec reads this from the well-known file, as part of register():
  // https://issues.chromium.org/issues/597451015
  "federations": ["https://atproto.com"]
}
```

#### 2. Register

From a top-level page on your own origin, for example after the user signs in:

```js
// ⚠️ The spec's register() takes no parameters, and registers the caller's
// origin: https://issues.chromium.org/issues/597451015
await IdentityProvider.register("https://issuer.example/fedcm.json");
```

#### 3. Push the user's accounts

```js
// ⚠️ Chrome doesn't fetch the accounts endpoint of a registered IdP yet, so it
// only shows the accounts that the IdP pushes. This is also why you need the
// #fedcm-lightweight-mode flag: https://issues.chromium.org/issues/597451317
await navigator.login.setStatus("logged-in", {
  accounts: [{ id: "1234", name: "Alice", username: "@alice.example" }],
});
```

### The verifier

```js
const { token } = await navigator.credentials.get({
  identity: {
    mode: "active",
    providers: [{
      // ⚠️ The spec doesn't need `configURL: "any"` along with `federation`:
      // https://issues.chromium.org/issues/597450919
      configURL: "any",
      federation: "https://atproto.com",
      nonce,
      clientId: "unused",  // ⚠️ https://issues.chromium.org/issues/597450412
    }],
  },
});
```

The verifier verifies the token exactly as in part 1. That's the point: it doesn't need to know the issuer in advance, because resolving the handle tells it which issuer is authorized.

## Not supported yet

* Typing a handle, so that the browser discovers and registers its issuer ([crbug.com/597451236](https://issues.chromium.org/issues/597451236)).
* Choosing the format from the config's `formats`, and `userinfo+jwt` ([crbug.com/597450411](https://issues.chromium.org/issues/597450411)). Today Chrome uses `hvt+jwt` when the config lists it, and `vc+sd-jwt` when the verifier passes `format: "vc+sd-jwt"`.
* Negotiating the signing algorithm between the verifier and the issuer.

Please file bugs against [Blink > Identity > FedCM](https://issues.chromium.org/issues/new?component=1456331), and send feedback on the specs in this repo's issues.

## Changelog

Newest first. If you already followed an earlier version of this guide, each entry says what you need to change when you update Chrome Canary.

| Date | Change | Affects | Chrome Canary |
|---|---|---|---|
| December 16, 2026 | [Profile claims in the HVT](#december-16-2026-profile-claims-in-the-hvt) | Parts 1 and 2 | Any |
| December 16, 2026 | [`type` renamed to `federation`](#december-16-2026-type-renamed-to-federation) | Part 2 | From December 17, 2026 |
| December 15, 2026 | [First version of this guide](#december-15-2026-first-version) | — | From December 16, 2026 |

### December 16, 2026: profile claims in the HVT

[HVP](https://samuelgoto.github.io/handle-verification/draft-goto-handle-verification.html) now lets an HVT have profile claims, such as `name`, `email` and `picture`, as selective disclosures, like a User Info VC. So verifiers can ask for them along with the handle, including with the default `fields`. Nothing changed in Chrome:

* **Issuers:** add the account's name, email and picture to the HVT, as [disclosures](#5-the-issuance-endpoint). ⚠️ Until [crbug.com/597450748](https://issues.chromium.org/issues/597450748) is fixed, Chrome fails if the HVT doesn't have every field that the verifier requests.
* **Verifiers:** you no longer need `fields: []`. If you ask for profile claims, [verify their disclosures](#2-verify-the-token-on-the-server), and compute the `sd_hash` over the disclosures too.

### December 16, 2026: `type` renamed to `federation`

In Chrome Canary from December 17, 2026 (`main@{#1775202}`), the IdP Registration API's "type" was renamed to "federation" ([crbug.com/597450132](https://issues.chromium.org/issues/597450132), [crbug.com/597450430](https://issues.chromium.org/issues/597450430)). The old names no longer work. Only [part 2](#part-2-delegation-with-the-idp-registration-api) is affected:

* **Issuers:** rename `"types"` to `"federations"` in the [config file](#1-list-the-federation-in-the-config-file).
* **Verifiers:** rename `type` to `federation` in [`navigator.credentials.get()`](#the-verifier-1). It still goes along with `configURL: "any"`.
* **Issuers with an `id_assertion_endpoint`:** the request now has `federation=` instead of `type=`. The `vc_issuance_endpoint` isn't affected.

### December 15, 2026: first version

The first version of this guide, for Chrome Canary from December 16, 2026, which has the `hvt+jwt` support.
