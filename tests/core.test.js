/*
 * Unit tests for PHISHLENS core logic. Run: node tests/core.test.js
 */
"use strict";

var assert = require("assert");
var core = require("../docs/assets/core.js");

var passed = 0;
var failures = [];

function test(name, fn) {
  try {
    fn();
    passed += 1;
    console.log("ok   " + name);
  } catch (error) {
    failures.push({ name: name, error: error });
    console.log("FAIL " + name);
  }
}

function ids(result) {
  return result.findings.map(function (item) {
    return item.id;
  });
}

// ------------------------------------------------------------------- parsing
test("parses a full URL into parts", function () {
  var parsed = core.parseUrl("https://user:pass@example.com:8443/a/b?q=1#frag");
  assert.strictEqual(parsed.scheme, "https");
  assert.strictEqual(parsed.username, "user");
  assert.strictEqual(parsed.host, "example.com");
  assert.strictEqual(parsed.port, "8443");
  assert.strictEqual(parsed.path, "/a/b");
  assert.strictEqual(parsed.query, "q=1");
  assert.strictEqual(parsed.hash, "frag");
});

test("adds https to a bare host", function () {
  var parsed = core.parseUrl("example.com/login");
  assert.strictEqual(parsed.scheme, "https");
  assert.strictEqual(parsed.host, "example.com");
});

test("keeps an explicit http scheme", function () {
  assert.strictEqual(core.parseUrl("http://example.com/").scheme, "http");
});

test("rejects empty input", function () {
  assert.strictEqual(core.parseUrl("   ").ok, false);
});

test("rejects garbage", function () {
  assert.strictEqual(core.parseUrl("not a url at all").ok, false);
});

test("accepts a javascript scheme for inspection", function () {
  var result = core.inspectUrl("javascript:alert(1)");
  assert.ok(ids(result).indexOf("scheme") !== -1);
});

// ---------------------------------------------------------------- registrable
test("registrable keeps the last two labels", function () {
  assert.strictEqual(core.registrable("mail.google.com"), "google.com");
  assert.strictEqual(core.registrable("a.b.c.example.org"), "example.org");
});

test("registrable understands second-level suffixes", function () {
  assert.strictEqual(core.registrable("shop.example.co.uk"), "example.co.uk");
});

test("registrable returns IPs unchanged", function () {
  assert.strictEqual(core.registrable("192.168.1.10"), "192.168.1.10");
});

// ------------------------------------------------------------------ punycode
test("decodes a punycode label", function () {
  assert.strictEqual(core.punycodeDecode("mnchen-3ya"), "münchen");
  assert.strictEqual(core.punycodeDecode("bcher-kva"), "bücher");
});

test("decodeHost expands xn-- labels", function () {
  assert.strictEqual(core.decodeHost("xn--bcher-kva.example"), "bücher.example");
});

test("decodeHost leaves ASCII hosts alone", function () {
  assert.strictEqual(core.decodeHost("example.com"), "example.com");
});

// ----------------------------------------------------------------- skeleton
test("skeleton maps Cyrillic lookalikes", function () {
  assert.strictEqual(core.skeleton("\u0440\u0430\u0443\u0440\u0430\u04cf"), "paypal");
});

test("skeleton maps fullwidth letters", function () {
  assert.strictEqual(core.skeleton("\uff47\uff4f\uff4f\uff47\uff4c\uff45"), "google");
});

test("skeleton keeps normal text", function () {
  assert.strictEqual(core.skeleton("example.com"), "example.com");
});

// ------------------------------------------------------------------ scripts
test("detects mixed scripts", function () {
  var scripts = core.scriptsIn("\u0440\u0430y\u0440\u0430l");
  assert.ok(scripts.indexOf("Latin") !== -1);
  assert.ok(scripts.indexOf("Cyrillic") !== -1);
});

test("single script stays single", function () {
  assert.deepStrictEqual(core.scriptsIn("example"), ["Latin"]);
});

// ---------------------------------------------------------------- levenshtein
test("levenshtein distance", function () {
  assert.strictEqual(core.levenshtein("paypal", "paypal"), 0);
  assert.strictEqual(core.levenshtein("paypa1", "paypal"), 1);
  assert.strictEqual(core.levenshtein("micros0ft", "microsoft"), 1);
});

// -------------------------------------------------------------- clean URL
test("a plain https URL scores clean", function () {
  var result = core.inspectUrl("https://www.torproject.org/download/");
  assert.strictEqual(result.verdict, "clean");
  assert.strictEqual(result.score, 0);
});

test("plain http is only a low warning", function () {
  var result = core.inspectUrl("http://example.org/");
  assert.ok(ids(result).indexOf("plain-http") !== -1);
  assert.strictEqual(result.verdict, "clean");
});

// --------------------------------------------------------------- userinfo
test("flags credentials before the host", function () {
  var result = core.inspectUrl("https://paypal.com@evil.example/login");
  assert.ok(ids(result).indexOf("userinfo") !== -1);
  assert.strictEqual(result.domain, "evil.example");
});

// ---------------------------------------------------------------- IP hosts
test("flags an IPv4 host", function () {
  assert.ok(ids(core.inspectUrl("http://192.168.1.1/admin")).indexOf("ip-host") !== -1);
});

test("flags a numeric host", function () {
  assert.ok(ids(core.inspectUrl("http://3232235777/")).indexOf("numeric-host") !== -1);
});

// ------------------------------------------------------------------- ports
test("flags a non-standard port", function () {
  assert.ok(ids(core.inspectUrl("https://example.com:8080/")).indexOf("port") !== -1);
});

// ------------------------------------------------------------- homoglyphs
test("flags mixed alphabets as critical", function () {
  var result = core.inspectUrl("https://p\u0430ypal.com/login");
  assert.ok(ids(result).indexOf("mixed-script") !== -1);
  assert.ok(ids(result).indexOf("homoglyph") !== -1);
  assert.strictEqual(result.verdict, "danger");
});

test("a single-script IDN is not mixed", function () {
  var result = core.inspectUrl("https://\u0440\u0430\u0443\u0440\u0430\u04cf.com/login");
  assert.strictEqual(ids(result).indexOf("mixed-script"), -1);
  assert.ok(ids(result).indexOf("idn") !== -1);
  assert.ok(ids(result).indexOf("homoglyph") !== -1);
});

test("flags invisible characters", function () {
  var result = core.inspectUrl("https://exa\u200bmple.com/");
  assert.ok(ids(result).indexOf("invisible") !== -1);
});

test("flags punycode", function () {
  var result = core.inspectUrl("https://xn--bcher-kva.example/");
  assert.ok(ids(result).indexOf("punycode") !== -1);
  assert.strictEqual(result.displayHost, "bücher.example");
});

// --------------------------------------------------------- brand tricks
test("flags a brand in a subdomain of another domain", function () {
  var result = core.inspectUrl("https://paypal.com.secure-login.example/");
  assert.ok(ids(result).indexOf("brand-subdomain") !== -1);
  assert.strictEqual(result.domain, "secure-login.example");
});

test("does not flag the brand's own domain", function () {
  var result = core.inspectUrl("https://www.paypal.com/signin");
  assert.strictEqual(ids(result).indexOf("brand-subdomain"), -1);
  assert.strictEqual(ids(result).indexOf("typosquat"), -1);
});

test("flags a brand in the path", function () {
  var result = core.inspectUrl("https://example.org/apple/id/verify");
  assert.ok(ids(result).indexOf("brand-path") !== -1);
});

test("flags a typosquat", function () {
  var result = core.inspectUrl("https://paypa1.com/login");
  assert.ok(ids(result).indexOf("typosquat") !== -1);
});

// ------------------------------------------------------------ infrastructure
test("flags a suspicious TLD", function () {
  assert.ok(ids(core.inspectUrl("https://example.tk/")).indexOf("tld") !== -1);
});

test("flags a link shortener", function () {
  assert.ok(ids(core.inspectUrl("https://bit.ly/abc123")).indexOf("shortener") !== -1);
});

test("flags deep subdomain nesting", function () {
  assert.ok(ids(core.inspectUrl("https://a.b.c.d.example.com/")).indexOf("depth") !== -1);
});

test("flags many hyphens", function () {
  assert.ok(ids(core.inspectUrl("https://secure-login-account-update.example/")).indexOf("hyphens") !== -1);
});

test("digit-heavy registrable domains", function () {
  assert.ok(ids(core.inspectUrl("https://1234pay5678.example/")).indexOf("digits") !== -1);
});

test("punycode labels are not digit-heavy", function () {
  var result = core.inspectUrl("https://xn--80aa0cbo65f.com/");
  assert.strictEqual(ids(result).indexOf("digits"), -1);
});

// --------------------------------------------------------------- path checks
test("flags an executable download", function () {
  assert.ok(ids(core.inspectUrl("https://example.org/docs/invoice.pdf.exe")).indexOf("executable") !== -1);
});

test("flags credential-themed paths", function () {
  assert.ok(ids(core.inspectUrl("https://example.org/account/verify")).indexOf("cred-words") !== -1);
});

test("flags redirect parameters", function () {
  assert.ok(ids(core.inspectUrl("https://example.org/out?url=https%3A%2F%2Fevil.example")).indexOf("redirect") !== -1);
});

test("flags a nested URL in a parameter", function () {
  assert.ok(ids(core.inspectUrl("https://example.org/out?next=https%3A%2F%2Fevil.example")).indexOf("nested-url") !== -1);
});

test("flags very long URLs", function () {
  var long = "https://example.org/" + new Array(140).join("a");
  assert.ok(ids(core.inspectUrl(long)).indexOf("long-url") !== -1);
});

// ------------------------------------------------------------------- scoring
test("score is capped at 100", function () {
  var result = core.inspectUrl("javascript:alert(1)");
  assert.ok(result.score <= 100);
  assert.ok(result.score >= 70);
});

test("findings are sorted by severity", function () {
  var result = core.inspectUrl("http://user@\u0440\u0430\u0443\u0440\u0430\u04cf.tk/login?url=x");
  var order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  for (var index = 1; index < result.findings.length; index += 1) {
    assert.ok(order[result.findings[index - 1].severity] <= order[result.findings[index].severity]);
  }
});

test("verdict bands", function () {
  assert.strictEqual(core.inspectUrl("https://example.com/").verdict, "clean");
  assert.strictEqual(core.inspectUrl("https://paypa1.com/login").verdict !== "clean", true);
});

// --------------------------------------------------------------------- batch
test("batch deduplicates and sorts by score", function () {
  var rows = core.inspectBatch(
    "https://example.com/\nhttps://paypa1.com/login\nhttps://example.com/\n# comment\n\nhttps://bit.ly/x"
  );
  assert.strictEqual(rows.length, 3);
  assert.strictEqual(rows[0].input, "https://paypa1.com/login");
});

test("batch keeps invalid rows", function () {
  var rows = core.inspectBatch("http://192.168.1.1/\nnot a url");
  assert.strictEqual(rows.length, 2);
  assert.strictEqual(rows[rows.length - 1].ok, false);
  assert.strictEqual(rows[rows.length - 1].verdict, "invalid");
});

test("csv export quotes cells", function () {
  var rows = core.inspectBatch('https://example.com/a,b\nhttps://example.org/');
  var csv = core.toCsv(rows);
  assert.ok(csv.indexOf('"https://example.com/a,b"') !== -1);
  assert.strictEqual(csv.split("\n").length, 3);
});

test("formatScore clamps", function () {
  assert.strictEqual(core.formatScore(120), "100 / 100");
  assert.strictEqual(core.formatScore(-4), "0 / 100");
});

// ------------------------------------------------------------------- result
if (failures.length) {
  console.error("\n" + failures.length + " test(s) failed:");
  failures.forEach(function (failure) {
    console.error("  " + failure.name + ": " + failure.error.message);
  });
  process.exit(1);
}
console.log("\n" + passed + " tests passed");
