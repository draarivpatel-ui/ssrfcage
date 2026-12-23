import test from 'node:test';
import assert from 'node:assert/strict';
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

test('the scanner still leaves ordinary text alone', () => {
  const plain = [
    'hello', ' indented note', 'Docs\nhttps is good', 'see\nhttps://example.com/ for more',
    'note: hello', 'a // comment', '/local/path', '',
  ];
  const result = scanToolArguments({ plain, text: plain[3], next: '/local/path' });
  assert.equal(result.ok, true);
  assert.equal(result.scanned, 0);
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
