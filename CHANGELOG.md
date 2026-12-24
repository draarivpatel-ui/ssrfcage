# Changelog

## 1.0.1 - 2026-12-24

- Security: Passwords are masked in error `input` fields and scanner finding `value` fields, including scheme-relative addresses, missing or incomplete authority slashes, unknown schemes, leading controls and passwords split by a newline.
- Security: Host and CIDR lists accept one string, a `Set` or another finite iterable, and the entries are copied when the policy is read. A generator therefore keeps working on later uses of the same guard. An unreadable container or a malformed CIDR entry throws `INVALID_OPTIONS` instead of becoming an empty policy.
- Security: A bare `*` in `hostPolicy.deny` blocks every host. In `hostPolicy.allow` it still has no effect, and a configured empty allow list stays closed.
- Security: Scanner findings no longer expose the original credential-bearing string in `value`, and arrays under URL-named keys are scanned as URL-valued lists.

- Reject IPv4 parts that start with `0` but contain `8` or `9` (for example `127.0.0.08`) instead of decoding them as decimal, matching the WHATWG URL parser and `inet_aton`.
- `isPublicHostname`, and `validateUrl` with a custom scheme, refuse a host that ends in a number but is not a valid IPv4 address (for example `127.0.0.08` or `127.0.0.256`) instead of treating it as a DNS name.
- `resolveSafe`, `auditRedirectChain` and `createSafeFetchGuard` apply `denyCidrs` and `allowCidrs` to DNS answers. Before, only `auditResolvedTarget` did.
- A bare address in `denyCidrs` or `allowCidrs`, such as `8.8.8.8`, means that one address. Before, it never matched.
- `scanToolArguments` finds URLs that start with spaces or control characters, or that have a tab or newline inside the scheme. It reports them as `INVALID_URL`.
- `scanToolArguments` reads the value of a URL-named key as a browser would, so a tab or newline can no longer hide any scheme or the slashes of `//host`.
- `createSafeFetchGuard` follows a form post that redirects back to its own URL, and keeps the method, headers, signal and body of a `Request`.
- `createSafeFetchGuard` throws `REDIRECT_BODY_BLOCKED` when a redirect would send the request body to another origin. Before, it followed the redirect with a `GET` and no body, without saying so.
- `auditRedirectChain` reports stripped headers when `headers` is a `Headers` object or an array of pairs, and keeps them stripped when a chain returns to its first origin.
- `home.arpa` itself is refused, like the names under it.
- TypeScript projects that use `require` with `module: node16` get CommonJS declarations. Before, they got error TS1479.
- Write CIDR entries without leading zeros. An entry that does not parse, such as `008.008.008.008/32`, throws `INVALID_OPTIONS`.
- Add a table-driven IPv4 mutation fixture covering decimal, octal, hex, binary, shorthand, overlong and malformed-separator forms.

## 1.0.0

Initial release.

- Strict SSRF URL, IP literal, DNS resolution set and redirect-chain auditing.
- Legacy IPv4 integer, octal, hexadecimal and shorthand decoding.
- IPv4-mapped, IPv4-compatible, NAT64, 6to4, Teredo, translated and ISATAP transition defenses.
- Cloud metadata endpoint and special-purpose range blocking.
- Redirect downgrade, loop, hop-limit and cross-origin credential stripping checks.
- Dual ESM and CommonJS entry points with TypeScript declarations.
