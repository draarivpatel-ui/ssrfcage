import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  auditIp, auditRedirectChain, auditUrl, cidrContains, createSafeFetchGuard,
  isPublicHostname, parseCidr, resolveSafe, scanToolArguments,
} from '../src/index.mjs';

const PUBLIC = async () => ['93.184.216.34'];

function reply(status, location) {
  return { status, headers: new Headers(location ? { location } : {}) };
}

// A fetch double that records each call and answers with respond(url, init).
function recorder(respond = () => reply(200)) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    return respond(url, init);
  };
  return { calls, fetch };
}

test('denyCidrs applies to resolved addresses in every resolving API', async () => {
  const options = { dns: PUBLIC, denyCidrs: ['93.184.216.0/24'] };
  assert.equal((await resolveSafe('example.com', options)).code, 'HOST_DENIED');
  const chain = await auditRedirectChain(['https://example.com/'], options);
  assert.equal(chain.code, 'HOST_DENIED');
  assert.equal(chain.hop, 0);
  const { calls, fetch } = recorder();
  await assert.rejects(
    () => createSafeFetchGuard({ ...options, fetch })('https://example.com/'),
    (error) => error.code === 'HOST_DENIED',
  );
  assert.equal(calls.length, 0);
});

test('allowCidrs applies to resolved addresses in every resolving API', async () => {
  const outside = { dns: PUBLIC, allowCidrs: ['8.8.8.0/24'] };
  assert.equal((await resolveSafe('example.com', outside)).code, 'HOST_NOT_ALLOWED');
  assert.equal((await auditRedirectChain(['https://example.com/'], outside)).code, 'HOST_NOT_ALLOWED');
  const { calls, fetch } = recorder();
  await assert.rejects(
    () => createSafeFetchGuard({ ...outside, fetch })('https://example.com/'),
    (error) => error.code === 'HOST_NOT_ALLOWED',
  );
  assert.equal(calls.length, 0);
  const inside = { dns: PUBLIC, allowCidrs: ['93.184.216.0/24'] };
  assert.equal((await resolveSafe('example.com', inside)).ok, true);
  assert.equal((await auditRedirectChain(['https://example.com/'], inside)).ok, true);
});

test('CIDR policy covers the second lookup and policies passed as base options', async () => {
  let call = 0;
  const second = await resolveSafe('example.com', {
    dns: async () => { call += 1; return call === 1 ? ['8.8.8.8'] : ['93.184.216.34']; },
    checkRebinding: true,
    rebindDelayMs: 0,
    denyCidrs: ['93.184.216.34/32'],
  });
  assert.equal(second.code, 'HOST_DENIED');
  for (const odd of [' 93.184.216.34 ', '93.184.216.34%x']) {
    const result = await resolveSafe('example.com', { dns: async () => [odd], denyCidrs: ['93.184.216.0/24'] });
    assert.equal(result.code, 'HOST_DENIED', odd);
  }
  const base = await resolveSafe('example.com', undefined, { dns: PUBLIC, denyCidrs: ['93.184.216.0/24'] });
  assert.equal(base.code, 'HOST_DENIED');
});

test('a bare address in a CIDR list means exactly that address', () => {
  assert.equal(auditUrl('https://8.8.8.8/', { denyCidrs: ['8.8.8.8'] }).code, 'HOST_DENIED');
  assert.equal(auditUrl('https://8.8.4.4/', { denyCidrs: ['8.8.8.8'] }).ok, true);
  assert.equal(auditUrl('https://8.8.8.8/', { allowCidrs: ['8.8.8.8'] }).ok, true);
  assert.equal(auditUrl('https://[2606:4700::1]/', { denyCidrs: ['2606:4700::1'] }).code, 'HOST_DENIED');
  assert.equal(cidrContains('2606:4700::1', '2606:4700::2'), false);
  assert.equal(parseCidr('8.8.8.8').bits, 32);
  assert.equal(parseCidr('2606:4700::1').bits, 128);
  for (const bad of ['', '/', '/8', '8.8.8.8/', '8.8.8.8/33', 'example.com', 'not-a-cidr']) {
    assert.equal(parseCidr(bad), null, bad);
  }
});

test('the scanner sees URLs hidden behind characters the URL parser drops', () => {
  const hidden = [
    ' https://127.0.0.1/', '\nhttps://127.0.0.1/', '\u0000https://127.0.0.1/',
    'ht\ttps://127.0.0.1/', 'https:\n//127.0.0.1/', ' https:127.0.0.1',
  ];
  for (const value of hidden) {
    assert.equal(new URL(value).hostname, '127.0.0.1', JSON.stringify(value));
    for (const input of [value, [value], { url: value }, { note: value }]) {
      const result = scanToolArguments(input);
      assert.equal(result.ok, false, JSON.stringify(input));
      assert.equal(result.rejected, 1);
    }
  }
  for (const value of [' //127.0.0.1/', '\\\\127.0.0.1\\x', '/\\127.0.0.1/']) {
    assert.equal(scanToolArguments({ url: value }).ok, false, JSON.stringify(value));
  }
});

test('the scanner reads a URL-named key as a browser would, wherever a tab or newline splits it', () => {
  const split = [
    'java\nscript:alert(1)', 'custom\tscheme:probe', 'custom\nscheme://127.0.0.1/',
    '/\n/127.0.0.1/', '\\\t\\127.0.0.1/', 'customscheme\n://127.0.0.1/', ' \n/\r\t\\127.0.0.1/',
  ];
  for (const plain of ['javascript:alert(1)', 'custom://127.0.0.1/', 'https:127.0.0.1', '//127.0.0.1/', '/\\127.0.0.1/']) {
    for (let at = 0; at <= plain.length; at += 1) {
      for (const dropped of ['\t', '\n', '\r', '\r\n']) split.push(plain.slice(0, at) + dropped + plain.slice(at));
    }
  }
  for (const url of split) {
    const parsed = new URL(url, 'http://base.example/');
    assert.notEqual(parsed.origin, 'http://base.example', JSON.stringify(url));
    const result = scanToolArguments({ url });
    assert.equal(result.ok, false, JSON.stringify(url));
    assert.equal(result.scanned, 1);
    assert.equal(result.rejected, 1);
  }
});

test('the scanner still leaves ordinary text alone', () => {
  const plain = [
    'hello', ' indented note', 'Docs\nhttps is good', 'see\nhttps://example.com/ for more',
    'see\ncustom://host for more', 'default:\n// nothing to do', 'Steps\nfirst: open the lid', 'a\tb\tc: d',
    'note: hello', 'a // comment', '/local/path', '',
  ];
  const paths = { next: '/local/path', target: 'main\nbranch', link: 'see the docs\nnote: later', src: '/a\n/b', href: '#top' };
  const result = scanToolArguments({ plain, text: plain[3], ...paths });
  assert.equal(result.ok, true);
  assert.equal(result.scanned, 0);
});

test('safe fetch follows a form post that redirects back to the same URL', async () => {
  for (const status of [301, 302, 303]) {
    const { calls, fetch } = recorder((url, init) => (init.method === 'POST' ? reply(status, '/form') : reply(200)));
    const response = await createSafeFetchGuard({ dns: PUBLIC, fetch })('https://example.com/form', { method: 'POST', body: 'a=1' });
    assert.equal(response.status, 200);
    assert.deepEqual(calls.map(({ init }) => init.method), ['POST', 'GET']);
    assert.equal(calls[1].init.body, undefined);
  }
});

test('safe fetch still stops real loops', async () => {
  const get = recorder(() => reply(302, '/a'));
  await assert.rejects(() => createSafeFetchGuard({ dns: PUBLIC, fetch: get.fetch })('https://example.com/a'),
    (error) => error.code === 'REDIRECT_LOOP');
  assert.equal(get.calls.length, 1);
  const post = recorder(() => reply(307, '/a'));
  await assert.rejects(() => createSafeFetchGuard({ dns: PUBLIC, fetch: post.fetch })('https://example.com/a', { method: 'post' }),
    (error) => error.code === 'REDIRECT_LOOP');
  assert.equal(post.calls.length, 1);
});

test('safe fetch keeps the method, headers, signal and body of a Request', async () => {
  const controller = new AbortController();
  const request = () => new Request('https://example.com/a', {
    method: 'POST', body: 'hello', headers: { 'X-Kept': '1', Authorization: 'secret' }, signal: controller.signal,
  });
  const { calls, fetch } = recorder((url) => (url.endsWith('/a') ? reply(307, '/b') : reply(200)));
  const safeFetch = createSafeFetchGuard({ dns: PUBLIC, fetch });
  await safeFetch(request());
  assert.equal(calls.length, 2);
  for (const { init } of calls) {
    assert.equal(init.method, 'POST');
    assert.equal(new TextDecoder().decode(init.body), 'hello');
    assert.equal(init.headers.get('x-kept'), '1');
    assert.equal(init.headers.get('authorization'), null);
    assert.equal(init.signal.aborted, false);
  }
  controller.abort();
  assert.equal(calls[0].init.signal.aborted, true);
  calls.length = 0;
  await safeFetch(request(), { method: 'PUT', body: 'other' });
  assert.equal(calls[0].init.method, 'PUT');
  assert.equal(calls[0].init.body, 'other');
  calls.length = 0;
  await safeFetch(request(), { method: undefined, body: undefined });
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.body.byteLength, 5);
});

test('safe fetch refuses a redirect that would carry a body to another origin', async () => {
  const cases = [[307, 'POST'], [308, 'POST'], [307, 'PUT'], [308, 'PATCH'], [301, 'PUT'], [302, 'DELETE']];
  for (const [status, method] of cases) {
    for (const input of [['https://example.com/a', { method, body: 'private' }],
      [new Request('https://example.com/a', { method, body: 'private' })]]) {
      const { calls, fetch } = recorder(() => reply(status, 'https://other.example/next'));
      await assert.rejects(() => createSafeFetchGuard({ dns: PUBLIC, fetch })(...input), (error) => {
        assert.equal(error.code, 'REDIRECT_BODY_BLOCKED', `${status} ${method}`);
        assert.equal(error.input, 'https://other.example/next');
        return true;
      });
      assert.deepEqual(calls.map(({ url }) => url), ['https://example.com/a']);
    }
  }
});

test('safe fetch follows the redirects that carry no body to another origin', async () => {
  const cases = [
    [301, { method: 'POST', body: 'x' }, 'GET'], [302, { method: 'POST', body: 'x' }, 'GET'],
    [303, { method: 'PUT', body: 'x' }, 'GET'], [307, { method: 'POST' }, 'POST'],
    [308, { method: 'DELETE', body: null }, 'DELETE'], [302, { method: 'HEAD' }, 'HEAD'],
  ];
  for (const [status, init, method] of cases) {
    const { calls, fetch } = recorder((url) => (url.endsWith('/a') ? reply(status, 'https://other.example/next') : reply(200)));
    const response = await createSafeFetchGuard({ dns: PUBLIC, fetch })('https://example.com/a', init);
    assert.equal(response.status, 200);
    assert.equal(calls.length, 2);
    assert.equal(calls[1].init.method, method, `${status} ${init.method}`);
    assert.equal(calls[1].init.body ?? null, null);
  }
});

test('the README names exactly the credential headers that safe fetch removes', async () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  const listed = /These headers are removed from every request[^:]*: ([^.]*)\./.exec(readme);
  assert.ok(listed, 'README has the list');
  const names = [...listed[1].matchAll(/`([^`]+)`/g)].map((match) => match[1].toLowerCase());
  const candidates = [
    'authorization', 'proxy-authorization', 'cookie', 'cookie2', 'referer', 'x-api-key', 'x-auth-token',
    'x-csrf-token', 'x-xsrf-token', 'x-access-token', 'x-amz-security-token', 'api-key', 'x-normal',
  ];
  const headers = Object.fromEntries([...candidates, ...names].map((name) => [name, 'value']));
  const { calls, fetch } = recorder((url) => (url.endsWith('/a') ? reply(302, 'https://other.example/') : reply(200)));
  await createSafeFetchGuard({ dns: PUBLIC, fetch })('https://example.com/a', { headers });
  assert.equal(calls.length, 2);
  for (const { init } of calls) {
    const removed = Object.keys(headers).filter((name) => !init.headers.has(name));
    assert.deepEqual(removed.sort(), [...names].sort());
  }
  const chain = await auditRedirectChain(['https://example.com/', 'https://other.example/'], { headers });
  assert.deepEqual([...chain.hops[1].strippedHeaders].sort(), [...names].sort());
  assert.ok(readme.includes('`X-Access-Token`, is still sent'));
  // The other headers that can go missing on a hop to another origin.
  const rest = /The exceptions are ([^.]*)\./.exec(readme);
  assert.ok(rest, 'README has the exceptions');
  const named = [...rest[1].matchAll(/`([^`]+)`/g)].map((match) => match[1].toLowerCase());
  const more = ['host', 'content-type', 'content-length', 'content-encoding', 'transfer-encoding', 'content-language', 'accept', 'user-agent', 'origin'];
  calls.length = 0;
  await createSafeFetchGuard({ dns: PUBLIC, fetch })('https://example.com/a', {
    method: 'POST', body: 'x', headers: Object.fromEntries(more.map((name) => [name, '1'])),
  });
  assert.deepEqual(more.filter((name) => !calls[0].init.headers.has(name)), []);
  assert.deepEqual(more.filter((name) => !calls[1].init.headers.has(name)).sort(), [...named].sort());
});

test('safe fetch does not read the body of a Request it refuses', async () => {
  const { calls, fetch } = recorder();
  const request = new Request('https://127.0.0.1/', { method: 'POST', body: 'hello' });
  await assert.rejects(() => createSafeFetchGuard({ dns: PUBLIC, fetch })(request), (error) => error.code === 'PRIVATE_IP');
  assert.equal(request.bodyUsed, false);
  assert.equal(calls.length, 0);
});

test('chain audit reports stripped headers for every way of writing headers', async () => {
  const forms = [
    { Authorization: 'x', 'X-Normal': '1' },
    new Headers({ Authorization: 'x', 'X-Normal': '1' }),
    [['Authorization', 'x'], ['X-Normal', '1']],
  ];
  for (const headers of forms) {
    const chain = await auditRedirectChain(['https://a.example.com/', 'https://b.example.com/'], { headers });
    assert.deepEqual(chain.hops[0].strippedHeaders, []);
    assert.deepEqual(chain.hops[1].strippedHeaders, ['authorization']);
  }
});

test('a chain that leaves an origin and returns does not get its credentials back', async () => {
  const chain = await auditRedirectChain(
    ['https://a.example.com/', 'https://b.example.com/', 'https://a.example.com/back'],
    { headers: { Cookie: 'x' } },
  );
  assert.deepEqual(chain.hops.map((hop) => hop.crossOrigin), [false, true, true]);
  assert.deepEqual(chain.hops[2].strippedHeaders, ['cookie']);
  assert.equal(chain.hops[2].credentialsRetained, false);
});

test('home.arpa itself is a local name like the names under it', () => {
  for (const host of ['home.arpa', 'HOME.ARPA', 'nas.home.arpa']) {
    assert.equal(auditUrl(`https://${host}/`).code, 'HOST_DENIED', host);
    assert.equal(isPublicHostname(host), false, host);
  }
  assert.equal(auditUrl('https://home.arpa.example.com/').ok, true);
});

test('ordinary public addresses on the edge of blocked ranges pass', () => {
  const edges = [
    '1.1.1.1', '8.8.8.8', '9.255.255.255', '11.0.0.0', '100.63.255.255', '100.128.0.0',
    '126.255.255.255', '128.0.0.0', '169.253.255.255', '169.255.0.0', '172.15.255.255', '172.32.0.0',
    '192.0.1.0', '192.0.3.0', '192.167.255.255', '192.169.0.0', '198.17.255.255', '198.20.0.0',
    '223.255.255.255', '2001:200::1', '2001:db7::1', '2001:db9::1', '2001:4860:4860::8888',
    '2606:4700:4700::1111', '2620:fe::fe', '3fff:1000::1',
  ];
  for (const ip of edges) assert.equal(auditIp(ip).ok, true, ip);
});

test('safe fetch inherits a Request body when init.body is null, like fetch', async () => {
  const request = new Request('https://example.com/form', { method: 'POST', body: 'name=Alex' });
  const init = { body: null };
  const expected = await new Request(request.clone(), init).text();
  assert.equal(expected, 'name=Alex');
  const { calls, fetch } = recorder();
  await createSafeFetchGuard({ dns: PUBLIC, fetch })(request, init);
  assert.equal(await new Request(calls[0].url, calls[0].init).text(), expected);
});
