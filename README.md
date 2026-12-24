# ssrfcage

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/ssrfcage/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/ssrfcage)

`ssrfcage` checks a URL before your Node.js server fetches it, and refuses the ones that lead to your own network, such as `127.0.0.1`, `10.0.0.5` or a cloud metadata address. It also checks DNS answers and redirects, so a public looking name cannot send the request inside.

It needs Node.js 18 or newer, has no runtime dependencies, and works with `import`, `require` and TypeScript.

## Install

The package is not on npm yet. Install it from GitHub:

```bash
npm install --allow-git=root github:draarivpatel-ui/ssrfcage
```

npm 12 and newer need `--allow-git=root` to install a package from GitHub.

## Example

```js
import { auditUrl, createSafeFetchGuard } from 'ssrfcage';
import { nodeResolve } from 'ssrfcage/runtime/node';

for (const url of [
  'https://example.com/',
  'https://2130706433/',
  'https://[::ffff:169.254.169.254]/',
  'https://intranet/',
]) {
  const result = auditUrl(url);
  console.log(url, result.ok ? 'allowed' : `blocked, ${result.code}`);
}

const safeFetch = createSafeFetchGuard({ dns: nodeResolve });
const response = await safeFetch('https://example.com/');
console.log('example.com answered', response.status);

try {
  await safeFetch('https://localtest.me/');
} catch (error) {
  console.log('localtest.me', error.code, error.reason);
}
```

Output:

```text
https://example.com/ allowed
https://2130706433/ blocked, PRIVATE_IP
https://[::ffff:169.254.169.254]/ blocked, PRIVATE_IP
https://intranet/ blocked, HOST_DENIED
example.com answered 200
localtest.me PRIVATE_IP DNS result ::1 is in non-public range loopback
```

`auditUrl` looks only at the URL text. The last case needs DNS: `localtest.me` is a public name that points back at your own machine, so it is caught only because the guard was given a resolver.

## What it blocks

- RFC 1918, RFC 4193, RFC 6598, loopback, link-local, multicast, unspecified, benchmark, documentation, protocol and reserved IPv4 and IPv6 ranges.
- Cloud metadata endpoints including `169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, Alibaba `100.100.100.200`, Azure `168.63.129.16`, `metadata.google.internal` and common local metadata names.
- Local names: `localhost` and names under `.localhost`, `.local`, `.localdomain`, `.internal`, `.home.arpa` and `.onion`.
- Single-label DNS hostnames such as `intranet`, `router`, `nas`, `local` and `internal`. They are accepted only with `allowSingleLabelHostnames: true` or an exact bare `hostPolicy.allow` entry. A bare single-label entry matches only that exact host unless `hostPolicy.allowPublicSuffix` is explicitly true.
- Other spellings of blocked IPv4 addresses: decimal integer such as `2130706433`, octal such as `0177.0.0.1`, hexadecimal such as `0x7f000001`, shorthand such as `127.1` and a trailing dot. The spelling is decoded first and the address behind it is judged, so `134744072` passes because it is `8.8.8.8`. Numeric-looking hosts that are not valid addresses are refused.
- IPv4-mapped, IPv4-compatible, translated, NAT64, 6to4, Teredo and ISATAP IPv6 transition forms. All of them are refused as literals, even when the IPv4 address inside is public.
- Zone identifiers, backslashes, embedded credentials, `@` authority confusion, unsafe schemes, noncanonical ports, missing authorities and non-default ports.
- DNS answers containing even one unsafe or invalid IP. `auditResolvedTarget` verifies every A and AAAA answer and enforces optional pinning and previous-answer consistency.
- Redirect loops, excessive hops, HTTPS to HTTP downgrade, and forwarding the credential headers listed under `createSafeFetchGuard`.

## API

```js
import {
  auditUrl,
  auditIp,
  auditResolvedTarget,
  auditRedirectChain,
  createSafeFetchGuard,
  normalizeHost,
} from 'ssrfcage';

const result = auditUrl('https://example.com/');
if (!result.ok) throw new Error(result.code);

console.log(normalizeHost('2130706433'));
// 127.0.0.1

const resolved = auditResolvedTarget(
  'https://example.com/',
  ['93.184.216.34'],
  { pinnedIp: '93.184.216.34' },
);
if (!resolved.ok) throw new Error(resolved.code);

const chain = await auditRedirectChain([
  'https://example.com/start',
  'https://example.com/final',
]);
```

### `auditUrl(input, options)`

Synchronous URL audit. The default policy allows only `https:` on port 443, forbids userinfo, and rejects non-public IP literals, local hostnames and single-label DNS hostnames. International names such as `bücher.example`, and their `xn--` spelling, are refused with `UNSUPPORTED_IDNA` unless you pass `idna: 'allow-unicode'`. It never resolves DNS or performs network I/O. Host policy patterns are trimmed, case-folded, limited to one root trailing dot after URL-compatible IDNA dot folding and canonicalized through URL-compatible IDNA with canonical punycode retained. They use URL-compatible host shape validation rather than the stricter public `normalizeHost` DNS-label validation, so target-valid spellings such as underscore labels keep existing policy matches. IPv6 literal rules accept bare or bracketed spellings and canonicalize compressed and expanded forms. Allow and deny rules share this normalization. A pattern such as `example.com` or `*.example.com` matches the name and every name under it. Allowlist evaluation is order-independent, a configured allowlist with no usable entries remains restrictive, and broad public suffix entries fail closed unless `hostPolicy.allowPublicSuffix` is true. `hostPolicy.allow` and `hostPolicy.deny` accept an array, a `Set`, one string or another finite iterable. A bare `*` in a deny list matches every host. The same entry in an allow list has no effect, and a configured empty allow list matches no host. A host policy value that cannot be read as a list throws `INVALID_OPTIONS`.

`denyCidrs` and `allowCidrs` take ranges such as `203.0.114.0/24` or single addresses. They accept an array, a `Set`, one string or another finite iterable, and apply to IP literals here and to every DNS answer in the functions below. Entries are trimmed. IPv4 entries need all four parts without leading zeros. An entry that cannot be parsed, or a value that is not a list, throws `INVALID_OPTIONS` instead of being ignored.

### `auditIp(input)`

Structured audit of one IPv4 or IPv6 literal. Legacy IPv4 spellings are canonicalized before classification.

### `normalizeHost(input)`

Canonicalizes a hostname or IP literal and returns `null` for malformed input. It lowercases DNS names, removes one root trailing dot and rejects additional trailing dots, canonicalizes legacy IPv4 forms and compresses IPv6.

### `auditResolvedTarget(input, resolvedIps, options)`

Verifies a URL after DNS resolution. Every resolved address must parse, be globally public, satisfy CIDR policy and remain consistent with optional `pinnedIp` and `previousIps` values. For an IP literal URL, the resolution set must contain that exact canonical literal.

### `auditRedirectChain(urls, options)`

Validates every absolute URL in a redirect chain, enforces the maximum hop count, rejects loops and HTTPS downgrade, and reports which credential headers must be stripped once the origin has changed. It knows the names listed under `createSafeFetchGuard`, not custom ones. Pass the headers you plan to send as `headers`. DNS is checked only when you pass `dns`.

### `createSafeFetchGuard(options)`

Wraps `fetch` with manual redirect handling. Every hop is validated again, a redirect from HTTPS to HTTP is rejected, and methods and bodies follow the usual redirect rules, except that a body is never sent to another origin. It accepts a URL string or a `Request`.

- **Pass `dns`.** Without it no name is looked up, and a public name that points at a private address is allowed. With it every hop is resolved and checked.
- **A redirect cannot take your request body elsewhere.** The usual rules send the method and body again after a 307 or 308, and after a 301 or 302 when the method is not `POST`. If such a redirect points to a different scheme, host or port, the guard throws `REDIRECT_BODY_BLOCKED` before it contacts that address. `error.input` shows the address. If you trust it, make the request to it yourself. A redirect that turns the request into a `GET` without a body is followed.
- **Common credential headers are never sent.** These headers are removed from every request, the first one too: `Authorization`, `Proxy-Authorization`, `Cookie`, `Cookie2`, `Referer`, `X-Api-Key`, `X-Auth-Token`, `X-Csrf-Token` and `X-Xsrf-Token`. If the target needs one of them, check the URL with `auditUrl` and `resolveSafe` and make the request yourself.
- **Every other header is sent, also to the host a redirect points to.** The guard cannot know which custom headers are secret, so a key in a header of your own, such as `X-Access-Token`, is still sent. Do not put secrets in other headers when you use the guard. The exceptions are `Host`, dropped when a redirect leaves the origin, and `Content-Type`, `Content-Length`, `Content-Encoding` and `Transfer-Encoding`, dropped together with the body.
- **`fetch` does its own DNS lookup** after the check. To close that gap, pass a `fetch` that connects to the address that was checked.

### `scanToolArguments(value, options)`

Recursively scans nested JSON-shaped tool arguments for URL strings without evaluating the input. It checks strings that start with a URL. It does not look for URLs in the middle of a sentence, in object keys, or for bare hosts such as `127.0.0.1`. An address without a scheme, such as `//127.0.0.1/`, is checked only when it is the direct value of a key such as `url`, `href`, `callback` or `endpoint`, or a string inside an array under such a key. Under those keys a tab or line break inside the URL does not hide it, because browsers drop those characters. In any other text, a scheme that is not `http`, `https`, `ws`, `wss`, `ftp` or `file` is found only when no tab or line break splits it, so that a note with a URL on its second line is not refused. Finding `value` fields are credential-masked and shortened like error inputs. The scan is bounded by `maxDepth` and `maxNodes`. If either bound truncates coverage, the result has `truncated: true` and `ok: false`, because an incomplete scan cannot approve its input.

### Resolver contract (`options.dns`)

`resolveSafe`, `auditRedirectChain`, and `createSafeFetchGuard` accept an optional async resolver `dns(hostname)` (`dns: false`, or leaving it out, skips resolution). In Node.js you can pass `nodeResolve` from `ssrfcage/runtime/node`:

- **String records:** Arrays of IP literal strings such as `['93.184.216.34']`.
- **Object records:** Arrays of `{ address: string, family?: number }` objects (compatible with `dns.lookup(..., { all: true })`); entries without a string `address` (such as `null` or non-objects) are ignored.
- **Empty answers:** Returning `[]`, a non-array, or only invalid entries fails closed with `ok: false` and `code: 'RESOLUTION_FAILED'`. A resolver that throws or rejects also fails with `RESOLUTION_FAILED` without leaking internal error text. ssrfcage sets no timeout of its own, so a slow resolver should reject by itself.
- **Mixed families:** IPv4 and IPv6 answers may appear together. Every returned address is audited and classified; if even one address is private, loopback, link-local, or otherwise non-public, the lookup fails with `code: 'PRIVATE_IP'`. Validated addresses are returned sorted.
- **Rebinding checks:** When `checkRebinding: true` is set, the resolver is called twice and the sorted answer sets must match (`code: 'DNS_REBIND'` otherwise).

```js
import { lookup } from 'node:dns/promises';
import { createSafeFetchGuard } from 'ssrfcage';

// Every address returned by `dns` is audited before `fetch` is called.
const safeFetch = createSafeFetchGuard({
  dns: async (hostname) => lookup(hostname, { all: true, verbatim: true }),
  checkRebinding: true,
});
```

## CLI

```bash
npx --no ssrfcage audit-url https://example.com/
npx --no ssrfcage audit-ip 2130706433
npx --no ssrfcage normalize-host EXAMPLE.COM.
npx --no ssrfcage audit-resolved https://example.com/ 93.184.216.34
npx --no ssrfcage audit-chain https://example.com/a https://example.com/b
```

`--no` stops npx from downloading a package with that name.

The exit code is 0 when the input is accepted, 1 when it is refused and 2 for a usage mistake. From a clone, use `node bin/ssrfcage.mjs` instead of `npx --no ssrfcage`.

## Examples

Run these from a clone of this repository.

```bash
node examples/basic.mjs
node examples/resolved-target.mjs
node examples/redirect-chain.mjs
```

## Limits

- This library checks and refuses. It does not open the connection, so it cannot stop a transport that connects somewhere else than the checked address. An attacker who controls DNS can change the answer between the check and the connection. `checkRebinding` makes that harder, not impossible.
- `checkRebinding` can refuse honest sites whose DNS answers rotate between lookups.
- The list of public suffixes behind `allowPublicSuffix` is short. It knows `com` and `co.uk`, not shared hosting names such as `github.io`.
- Keep other layers in place too: outbound firewall rules, response size limits and content type checks.

## Development

The deterministic suite contains 730 `node:test` tests. No install step is needed to run it.

```bash
npm test
node --test tests/*.test.mjs
node scripts/build-cjs.mjs --check
node scripts/check-types.mjs
node scripts/check-pack.mjs
```
