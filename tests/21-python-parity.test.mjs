import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import * as esm from "../src/index.mjs";
import { redactInput } from "../src/errors.mjs";

const require = createRequire(import.meta.url);
const cjs = require("../cjs/index.cjs");
const { redactInput: cjsRedactInput } = require("../cjs/errors.cjs");

function* oneCidr() {
  yield "8.8.8.0/24";
}

function* oneHost() {
  yield "a.example";
}

const PASSWORD_SPELLINGS = [
  "https://bob:hunter2@h/",
  "//bob:hunter2@h/",
  "https:bob:hunter2@h/",
  "https:/bob:hunter2@h/",
  "https:\\\\bob:hunter2@h/",
  " https://bob:hunter2@h/",
  "https://bob:hun\nter2@h/",
  "ht\ntps://bob:hunter2@h/",
  "https:/\n/bob:hunter2@h/",
  "bob.smith:hunter2@h/",
  "see https://bob:hunter2@h/",
  "https://bob:x@hunter2@h/",
  "https://bob:a\\hunter2@h/",
];

for (const [format, u] of [["esm", esm], ["cjs", cjs]]) {
  test(`${format}: passwords never reach errors or scanner findings`, () => {
    for (const input of PASSWORD_SPELLINGS) {
      let error;
      try {
        u.assertSafeUrl(input);
      } catch (caught) {
        error = caught;
      }
      assert.ok(error, input);
      const scan = u.scanToolArguments({ url: input });
      const shown = JSON.stringify({
        input: error.input,
        reason: error.reason,
        text: String(error),
        scan,
      });
      assert.doesNotMatch(shown, /hunter2|ter2/, input);
    }
  });

  test(`${format}: broad password-shaped text is masked`, () => {
    for (const input of [
      "https://bob:SECRET@exa\uff03mple.com/",
      "\x01https:bob:SECRET@h/",
      "\ufeffhttps:bob:SECRET@h/",
      "john_doe:SECRET@h.example",
      "1bob:SECRET@h.example",
      ":SECRET@h.example",
      "bob@corp.com:SECRET@h.example",
      "HTTP ://bob:SECRET@h/",
    ]) {
      let error;
      try {
        u.assertSafeUrl(input);
      } catch (caught) {
        error = caught;
      }
      assert.ok(error, input);
      const scan = u.scanToolArguments({ url: input });
      const shown = JSON.stringify({ input: error.input, reason: error.reason, text: String(error), scan });
      assert.doesNotMatch(shown, /SECRET/, input);
    }
  });

  test(`${format}: generators, Sets and single strings are list entries`, () => {
    for (const cidrs of [oneCidr(), new Set(["8.8.8.0/24"]), "8.8.8.0/24"]) {
      assert.equal(u.validateUrl("https://8.8.8.8/", { denyCidrs: cidrs }).code, "HOST_DENIED");
    }
    for (const hosts of [oneHost(), new Set(["a.example"]), "a.example"]) {
      assert.equal(u.validateUrl("https://a.example/", { hostPolicy: { deny: hosts } }).code, "HOST_DENIED");
    }
    assert.equal(u.validateUrl("https://a.example/", { hostPolicy: { allow: "a.example" } }).ok, true);
    assert.equal(u.validateUrl("https://b.example/", { hostPolicy: { allow: "a.example" } }).code, "HOST_NOT_ALLOWED");
    const guard = u.createGuard({ hostPolicy: { deny: oneHost() }, denyCidrs: oneCidr() });
    assert.equal(guard.validate("https://a.example/").code, "HOST_DENIED");
    assert.equal(guard.validate("https://a.example/").code, "HOST_DENIED");
    assert.equal(guard.validate("https://8.8.8.8/").code, "HOST_DENIED");
    assert.equal(guard.validate("https://8.8.8.8/").code, "HOST_DENIED");
    for (const allow of ["", [], new Set()]) {
      assert.equal(u.validateUrl("https://a.example/", { hostPolicy: { allow } }).code, "HOST_NOT_ALLOWED");
    }
  });

  test(`${format}: malformed CIDR entries and unreadable containers are options errors`, () => {
    for (const cidrs of [["not-a-cidr"], [""], [null], 42, { 0: "8.8.8.0/24" }]) {
      assert.throws(() => u.validateUrl("https://8.8.8.8/", { denyCidrs: cidrs }), (error) => error.code === "INVALID_OPTIONS");
    }
    assert.throws(() => u.validateUrl("https://a.example/", { hostPolicy: { deny: 42 } }), (error) => error.code === "INVALID_OPTIONS");
  });

  test(`${format}: star denies everything but never opens an allow list`, () => {
    for (const url of ["https://example.com/", "https://8.8.8.8/"]) {
      assert.equal(u.validateUrl(url, { hostPolicy: { deny: ["*"] } }).code, "HOST_DENIED");
    }
    for (const allow of ["*", new Set(["*"]), ["*"]]) {
      assert.equal(u.validateUrl("https://b.example/", { hostPolicy: { allow } }).code, "HOST_NOT_ALLOWED");
    }
    assert.equal(u.validateUrl("https://a.example/", { hostPolicy: { allow: ["*", "a.example"] } }).ok, true);
    assert.equal(u.validateUrl("https://b.example/", { hostPolicy: { allow: ["*", "a.example"] } }).code, "HOST_NOT_ALLOWED");
  });

  test(`${format}: lists under URL-named keys are scanned`, () => {
    for (const value of [["//127.0.0.1/"], [["gopher:x"]], ["javascript:alert(1)"]]) {
      const scan = u.scanToolArguments({ url: value });
      assert.equal(scan.ok, false, JSON.stringify(scan));
      assert.ok(scan.scanned > 0, JSON.stringify(scan));
    }
    assert.equal(u.scanToolArguments({ url: ["https://a.example/"] }).findings[0].path, "$.url[0]");
    assert.equal(u.scanToolArguments({ note: ["//127.0.0.1/", "re: lunch"] }).ok, true);
  });
}

test("ordinary text is unchanged by redaction", () => {
  for (const text of ["https://h/?q=a@b", "https://h/@me", "/a/b@c", "plain", ""]) {
    assert.equal(redactInput(text), text);
    assert.equal(cjsRedactInput(text), text);
  }
  assert.equal(redactInput("https://u:p@h/x"), "https://[redacted]@h/x");
  assert.equal(redactInput("mailto:bob@example.com"), "mailto:[redacted]@example.com");
});
