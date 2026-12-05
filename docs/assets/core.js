/*
 * core.js — pure analysis logic for PHISHLENS.
 *
 * No DOM, no network, no storage. Unit tested in Node (tests/core.test.js).
 * Everything here is explainable: every heuristic returns a finding with an
 * id, a severity and a sentence a human can read.
 */
(function (root) {
  "use strict";

  // ---------------------------------------------------------------- constants
  var SUSPICIOUS_TLDS = {
    zip: 1, mov: 1, tk: 1, ml: 1, ga: 1, cf: 1, gq: 1, top: 1, click: 1,
    xyz: 1, buzz: 1, monster: 1, rest: 1, cam: 1, sbs: 1, cyou: 1, icu: 1,
    lol: 1, quest: 1, fit: 1, cfd: 1, shop: 1
  };

  var SHORTENERS = {
    "bit.ly": 1, "t.co": 1, "tinyurl.com": 1, "goo.gl": 1, "ow.ly": 1,
    "is.gd": 1, "buff.ly": 1, "cutt.ly": 1, "rb.gy": 1, "shorturl.at": 1,
    "tiny.cc": 1, "lnkd.in": 1, "t.ly": 1, "s.id": 1, "rebrand.ly": 1
  };

  var BRANDS = [
    "paypal", "apple", "microsoft", "google", "amazon", "github", "netflix",
    "facebook", "instagram", "whatsapp", "telegram", "coinbase", "binance",
    "metamask", "steam", "discord", "spotify", "dropbox", "adobe", "icloud",
    "outlook", "dhl", "fedex", "ups", "usps", "chase", "wellsfargo", "hsbc",
    "revolut", "wise", "stripe", "shopify", "ebay", "alibaba", "tiktok"
  ];

  var BRAND_DOMAINS = {
    paypal: "paypal.com", apple: "apple.com", microsoft: "microsoft.com",
    google: "google.com", amazon: "amazon.com", github: "github.com",
    netflix: "netflix.com", facebook: "facebook.com", instagram: "instagram.com",
    whatsapp: "whatsapp.com", telegram: "telegram.org", coinbase: "coinbase.com",
    binance: "binance.com", metamask: "metamask.io", steam: "steampowered.com",
    discord: "discord.com", spotify: "spotify.com", dropbox: "dropbox.com",
    adobe: "adobe.com", icloud: "icloud.com", outlook: "outlook.com",
    dhl: "dhl.com", fedex: "fedex.com", ups: "ups.com", usps: "usps.com",
    chase: "chase.com", wellsfargo: "wellsfargo.com", hsbc: "hsbc.com",
    revolut: "revolut.com", wise: "wise.com", stripe: "stripe.com",
    shopify: "shopify.com", ebay: "ebay.com", alibaba: "alibaba.com",
    tiktok: "tiktok.com"
  };

  // Curated confusables: characters that render like Latin letters.
  var CONFUSABLES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0501": "d",
    "\u04bb": "h", "\u04cf": "l", "\u0261": "g", "\u0458": "j", "\u04f6": "f",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03b9": "i",
    "\u03ba": "k", "\u03b5": "e", "\u03bd": "v", "\u03b3": "y", "\u03c7": "x",
    "\u03c9": "w", "\u0131": "i", "\u00e0": "a", "\u00e9": "e", "\u00f6": "o",
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-",
    "\u2018": "'", "\u2019": "'", "\u201c": "\"", "\u201d": "\"",
    "\uff41": "a", "\uff42": "b", "\uff43": "c", "\uff44": "d", "\uff45": "e",
    "\uff46": "f", "\uff47": "g", "\uff48": "h", "\uff49": "i", "\uff4a": "j",
    "\uff4b": "k", "\uff4c": "l", "\uff4d": "m", "\uff4e": "n", "\uff4f": "o",
    "\uff50": "p", "\uff51": "q", "\uff52": "r", "\uff53": "s", "\uff54": "t",
    "\uff55": "u", "\uff56": "v", "\uff57": "w", "\uff58": "x", "\uff59": "y",
    "\uff5a": "z"
  };

  var INVISIBLE = /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad]/;

  var DANGEROUS_SCHEMES = { javascript: 1, data: 1, blob: 1, vbscript: 1, file: 1 };

  var EXECUTABLE_EXT = /\.(exe|scr|msi|apk|dmg|pkg|bat|cmd|com|jar|vbs|ps1|hta)$/i;

  var CRED_WORDS = /(login|signin|sign-in|verify|verification|secure|account|update|wallet|seed|recovery|unlock|invoice|payment|billing|password|confirm|support|helpdesk)/i;

  var REDIRECT_PARAMS = /^(url|redirect|redirect_uri|next|target|dest|destination|continue|return|returnurl|r|u|q)$/i;

  var SEVERITY_POINTS = { info: 0, low: 5, medium: 15, high: 25, critical: 40 };

  // -------------------------------------------------------------------- text
  function skeleton(text) {
    var out = "";
    for (var index = 0; index < text.length; index += 1) {
      var character = text[index];
      out += CONFUSABLES[character] || CONFUSABLES[character.toLowerCase()] || character;
    }
    return out;
  }

  function scriptOf(code) {
    if (
      (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a) ||
      (code >= 0xc0 && code <= 0x24f && code !== 0xd7 && code !== 0xf7)
    ) return "Latin";
    if (code >= 0x400 && code <= 0x4ff) return "Cyrillic";
    if (code >= 0x370 && code <= 0x3ff) return "Greek";
    if (code >= 0x590 && code <= 0x5ff) return "Hebrew";
    if (code >= 0x600 && code <= 0x6ff) return "Arabic";
    if (code >= 0x900 && code <= 0x97f) return "Devanagari";
    if (code >= 0x3040 && code <= 0x30ff) return "Japanese";
    if (code >= 0x4e00 && code <= 0x9fff) return "Han";
    if (code >= 0xac00 && code <= 0xd7af) return "Hangul";
    return "";
  }

  function scriptsIn(text) {
    var found = {};
    for (var index = 0; index < text.length; index += 1) {
      var name = scriptOf(text.charCodeAt(index));
      if (name) found[name] = 1;
    }
    return Object.keys(found);
  }

  function hasNonAscii(text) {
    return /[^\x00-\x7f]/.test(text);
  }

  function countInvisible(text) {
    var count = 0;
    for (var index = 0; index < text.length; index += 1) {
      if (INVISIBLE.test(text[index])) count += 1;
    }
    return count;
  }

  // ---------------------------------------------------------------- punycode
  // RFC 3492 decoder, enough to display "xn--" labels readably.
  function punycodeDecode(input) {
    var base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    var output = [];
    var delimiter = input.lastIndexOf("-");
    var index = 0;
    var n = 128, bias = 72, i = 0;

    if (delimiter > 0) {
      for (var j = 0; j < delimiter; j += 1) output.push(input.charCodeAt(j));
      index = delimiter + 1;
    }

    while (index < input.length) {
      var oldi = i, w = 1;
      for (var k = base; ; k += base) {
        if (index >= input.length) return "";
        var c = input.charCodeAt(index);
        index += 1;
        var digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
        if (digit >= base) return "";
        i += digit * w;
        var t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        w *= base - t;
      }
      var out = output.length + 1;
      var delta = i - oldi;
      delta = Math.floor(delta / (oldi === 0 ? damp : 2));
      delta += Math.floor(delta / out);
      var k2 = 0;
      while (delta > ((base - tMin) * tMax) >> 1) {
        delta = Math.floor(delta / (base - tMin));
        k2 += base;
      }
      bias = k2 + Math.floor((base - tMin + 1) * delta / (delta + skew));
      n += Math.floor(i / out);
      i = i % out;
      output.splice(i, 0, n);
      i += 1;
    }

    try {
      return String.fromCodePoint.apply(String, output);
    } catch (error) {
      return "";
    }
  }

  function decodeHost(host) {
    return String(host || "")
      .split(".")
      .map(function (label) {
        if (label.indexOf("xn--") !== 0) return label;
        var decoded = punycodeDecode(label.slice(4));
        return decoded || label;
      })
      .join(".");
  }

  // ------------------------------------------------------------ registrable
  var SECOND_LEVEL = {
    "co.uk": 1, "org.uk": 1, "ac.uk": 1, "gov.uk": 1, "com.au": 1, "net.au": 1,
    "org.au": 1, "co.jp": 1, "com.br": 1, "co.in": 1, "co.nz": 1, "co.za": 1,
    "com.mx": 1, "com.tr": 1, "com.cn": 1, "com.sg": 1, "com.hk": 1, "co.kr": 1
  };

  function isIpv4(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
  }

  function isIpv6(host) {
    return host.indexOf(":") !== -1 && /^[0-9a-f:]+$/i.test(host);
  }

  function registrable(host) {
    host = String(host || "").toLowerCase();
    if (!host || isIpv4(host) || isIpv6(host)) return host;
    var labels = host.split(".");
    if (labels.length <= 2) return host;
    var lastTwo = labels.slice(-2).join(".");
    if (SECOND_LEVEL[lastTwo] && labels.length >= 3) return labels.slice(-3).join(".");
    return lastTwo;
  }

  // ------------------------------------------------------------------ parse
  var RE_SCHEME = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;

  function parseUrl(raw) {
    var value = String(raw == null ? "" : raw).trim();
    if (!value) return { ok: false, error: "Paste a URL to inspect." };

    var hadScheme = RE_SCHEME.test(value);
    if (!hadScheme) value = "https://" + value;
    // A bare "example.com:8080" parses "example.com:" as a scheme; repair it.
    if (!hadScheme && /^[^/:]+:\d+/.test(value.replace(/^https:\/\//, ""))) {
      value = "https://" + value.replace(/^https:\/\//, "");
    }

    var url;
    try {
      url = new URL(value);
    } catch (error) {
      return { ok: false, error: "That is not a valid URL." };
    }

    var scheme = url.protocol.replace(/:$/, "").toLowerCase();
    var host = url.hostname.toLowerCase();

    // The WHATWG parser rewrites some hosts (e.g. "3232235777" becomes an
    // IPv4 address), so keep the authority as typed for display and checks.
    var authority = value.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split(/[/?#]/)[0];
    var rawHost = authority
      .replace(/^.*@/, "")
      .replace(/:\d+$/, "")
      .replace(/^\[([^\]]+)\]$/, "$1")
      .toLowerCase();

    return {
      ok: true,
      raw: String(raw).trim(),
      normalised: url.href,
      scheme: scheme,
      username: url.username,
      password: url.password,
      host: host,
      rawHost: rawHost,
      displayHost: decodeHost(host),
      port: url.port,
      path: url.pathname,
      query: url.search ? url.search.slice(1) : "",
      hash: url.hash ? url.hash.slice(1) : "",
      hadScheme: hadScheme
    };
  }

  // ---------------------------------------------------------------- findings
  function finding(id, severity, title, detail) {
    return { id: id, severity: severity, title: title, detail: detail };
  }

  function levenshtein(left, right) {
    left = String(left);
    right = String(right);
    var previous = [];
    for (var j = 0; j <= right.length; j += 1) previous.push(j);
    for (var i = 1; i <= left.length; i += 1) {
      var current = [i];
      for (var k = 1; k <= right.length; k += 1) {
        current.push(Math.min(
          previous[k] + 1,
          current[k - 1] + 1,
          previous[k - 1] + (left[i - 1] === right[k - 1] ? 0 : 1)
        ));
      }
      previous = current;
    }
    return previous[right.length];
  }

  function brandIn(text) {
    var lower = String(text || "").toLowerCase();
    for (var index = 0; index < BRANDS.length; index += 1) {
      if (lower.indexOf(BRANDS[index]) !== -1) return BRANDS[index];
    }
    return "";
  }

  function inspectUrl(raw) {
    var parsed = parseUrl(raw);
    if (!parsed.ok) return { ok: false, error: parsed.error };

    var findings = [];
    var host = parsed.host;
    var domain = registrable(host);
    var labels = host.split(".");
    var registrableLabel = domain.split(".")[0];

    if (DANGEROUS_SCHEMES[parsed.scheme]) {
      findings.push(finding(
        "scheme", "critical", "Executable scheme",
        "This is not a web address. '" + parsed.scheme + ":' URLs can run code or embed content directly, so never open one from an untrusted message."
      ));
    } else if (parsed.scheme !== "http" && parsed.scheme !== "https") {
      findings.push(finding(
        "scheme-other", "high", "Unusual scheme",
        "The scheme is '" + parsed.scheme + ":', not http or https."
      ));
    } else if (parsed.scheme === "http") {
      findings.push(finding(
        "plain-http", "low", "No transport encryption",
        "Plain http sends the address and page contents unencrypted."
      ));
    }

    if (parsed.username || parsed.password) {
      findings.push(finding(
        "userinfo", "high", "Credentials before the host",
        "Everything before '@' is ignored for navigation. The real destination is '" + host + "', not the name in the userinfo part."
      ));
    }

    if (isIpv4(host) || isIpv6(host)) {
      findings.push(finding(
        "ip-host", "medium", "Raw IP address",
        "Legitimate services almost always use a domain name. An IP host hides who owns it."
      ));
    }
    if (/^\d+$/.test(parsed.rawHost || "")) {
      findings.push(finding(
        "numeric-host", "high", "Numeric host",
        "The host is a bare number ('" + parsed.rawHost + "'), which browsers convert to an IP address. This is a common way to hide a destination."
      ));
    }

    if (parsed.port) {
      findings.push(finding(
        "port", "medium", "Non-standard port",
        "The URL uses port " + parsed.port + ". Normal web traffic does not need an explicit port."
      ));
    }

    if (hasNonAscii(parsed.displayHost)) {
      // Ignore the TLD: ".com" is Latin even on a Cyrillic domain, and would
      // otherwise make every internationalised host look mixed-script.
      var displayLabels = parsed.displayHost.split(".");
      displayLabels.pop();
      var scripts = scriptsIn(displayLabels.join("."));
      if (scripts.length > 1) {
        findings.push(finding(
          "mixed-script", "critical", "Mixed alphabets in the host",
          "The host mixes " + scripts.join(" + ") + ". Attackers do this to make a foreign domain look like a familiar brand."
        ));
      } else {
        findings.push(finding(
          "idn", "medium", "Internationalised host",
          "The host contains non-ASCII characters (" + scripts.join(", ") + "). Many are legitimate, but lookalike letters are a common phishing trick."
        ));
      }
      if (skeleton(parsed.displayHost) !== parsed.displayHost) {
        findings.push(finding(
          "homoglyph", "high", "Lookalike characters",
          "Read as ASCII the host becomes '" + skeleton(parsed.displayHost) + "'. Compare it letter by letter with the real site."
        ));
      }
    }

    if (host.indexOf("xn--") !== -1) {
      findings.push(finding(
        "punycode", "medium", "Punycode label",
        "Part of the host is encoded (xn--). The readable form is '" + parsed.displayHost + "'. Browsers may show either form."
      ));
    }

    var invisible = countInvisible(parsed.raw);
    if (invisible) {
      findings.push(finding(
        "invisible", "critical", "Invisible characters",
        invisible + " zero-width or bidirectional character(s) were found. They can reverse or hide parts of the address."
      ));
    }

    if (host.split(".").length >= 5) {
      findings.push(finding(
        "depth", "medium", "Deeply nested subdomains",
        "The host has " + host.split(".").length + " labels. Long chains push the real domain out of sight on small screens."
      ));
    }

    if (host.length >= 40) {
      findings.push(finding(
        "long-host", "low", "Unusually long host",
        "The host is " + host.length + " characters long, which makes it hard to read at a glance."
      ));
    }

    if ((host.match(/-/g) || []).length >= 3) {
      findings.push(finding(
        "hyphens", "medium", "Many hyphens",
        "Several hyphens are typical of generated lookalike domains such as 'secure-login-account'."
      ));
    }

    if (
      !isIpv4(host) && !isIpv6(host) &&
      !/^xn--/i.test(registrableLabel) && !hasNonAscii(registrableLabel) &&
      (registrableLabel.match(/\d/g) || []).length >= 4
    ) {
      findings.push(finding(
        "digits", "medium", "Digit-heavy domain",
        "The registrable domain contains many digits, which is typical of throwaway phishing hosts."
      ));
    }

    var tld = host.split(".").pop();
    if (SUSPICIOUS_TLDS[tld]) {
      findings.push(finding(
        "tld", "low", "High-abuse top-level domain",
        "A '." + tld + "' domain is frequently used for disposable and phishing sites. It is not proof of abuse by itself."
      ));
    }

    if (SHORTENERS[domain]) {
      findings.push(finding(
        "shortener", "medium", "Link shortener",
        "The real destination is hidden behind '" + domain + "'. Expand it before trusting it."
      ));
    }

    // Brand impersonation: brand appears, but the registrable domain is not the brand's.
    var brandInHost = brandIn(host.replace(/-|\./g, ""));
    var brandInPath = brandIn(parsed.path + " " + parsed.query);
    if (brandInHost && domain.indexOf(brandInHost) === -1) {
      findings.push(finding(
        "brand-subdomain", "high", "Brand name outside the domain",
        "'" + brandInHost + "' appears in the address, but the registrable domain is '" + domain + "'. The part that decides where you go is '" + domain + "'."
      ));
    } else if (brandInPath && domain.indexOf(brandInPath) === -1) {
      findings.push(finding(
        "brand-path", "medium", "Brand name in the path",
        "'" + brandInPath + "' appears in the path or query, not in the domain '" + domain + "'."
      ));
    }

    // Typo-squatting against brand domains.
    if (!isIpv4(host) && !isIpv6(host) && registrableLabel.length >= 4) {
      for (var index = 0; index < BRANDS.length; index += 1) {
        var brand = BRANDS[index];
        var target = BRAND_DOMAINS[brand].split(".")[0];
        if (registrableLabel === target) break;
        var distance = levenshtein(registrableLabel, target);
        if (distance > 0 && distance <= (target.length >= 8 ? 2 : 1)) {
          findings.push(finding(
            "typosquat", "high", "Lookalike of a known brand",
            "'" + registrableLabel + "' is " + distance + " character edit(s) away from '" + target + "'. It may be a typosquat of " + BRAND_DOMAINS[brand] + "."
          ));
          break;
        }
      }
    }

    if (EXECUTABLE_EXT.test(parsed.path)) {
      findings.push(finding(
        "executable", "high", "Downloadable executable",
        "The path ends in an executable file type. A link that claims to be a document but downloads a program is a classic infection route."
      ));
    }

    if (CRED_WORDS.test(parsed.path + " " + parsed.query)) {
      findings.push(finding(
        "cred-words", "low", "Credential-themed words",
        "Words such as login, verify or wallet appear in the path. Combined with an unfamiliar domain this is a common phishing pattern."
      ));
    }

    if (parsed.query) {
      var params = parsed.query.split("&");
      var decodedValues = params.map(function (pair) {
        var name = pair.split("=")[0];
        return { name: name, value: decodeURIComponent(pair.slice(name.length + 1)) };
      });

      for (var n = 0; n < decodedValues.length; n += 1) {
        if (/^https?:\/\//i.test(decodedValues[n].value)) {
          findings.push(finding(
            "nested-url", "medium", "URL inside the URL",
            "The parameter '" + decodedValues[n].name + "' contains another address. The visible link may not be the final destination."
          ));
          break;
        }
      }

      for (var p = 0; p < decodedValues.length; p += 1) {
        if (REDIRECT_PARAMS.test(decodedValues[p].name)) {
          findings.push(finding(
            "redirect", "medium", "Redirect parameter",
            "The parameter '" + decodedValues[p].name + "' often carries a second destination. Check where it actually leads."
          ));
          break;
        }
      }
    }

    if (parsed.raw.length >= 120) {
      findings.push(finding(
        "long-url", "low", "Very long address",
        "Long URLs are used to bury the important part of the address off-screen."
      ));
    }

    if (host === "localhost" || /\.(local|internal)$/.test(host)) {
      findings.push(finding(
        "local", "medium", "Local address",
        "Local and private hosts can point at services on your own network."
      ));
    }

    var score = 0;
    findings.forEach(function (item) {
      score += SEVERITY_POINTS[item.severity] || 0;
    });
    if (DANGEROUS_SCHEMES[parsed.scheme]) score = Math.max(score, 80);
    score = Math.max(0, Math.min(100, score));

    var verdict;
    if (score >= 70) verdict = "danger";
    else if (score >= 45) verdict = "suspicious";
    else if (score >= 20) verdict = "caution";
    else verdict = "clean";

    var order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    findings.sort(function (left, right) {
      return order[left.severity] - order[right.severity];
    });

    return {
      ok: true,
      parsed: parsed,
      host: host,
      displayHost: parsed.displayHost,
      skeletonHost: skeleton(parsed.displayHost),
      domain: domain,
      labels: labels,
      registrable: domain,
      findings: findings,
      score: score,
      verdict: verdict
    };
  }

  // ------------------------------------------------------------------ batch
  function inspectBatch(text) {
    var seen = {};
    var rows = [];
    String(text || "")
      .split(/\r?\n/)
      .forEach(function (line) {
        var value = line.trim();
        if (!value || value.charAt(0) === "#") return;
        var key = value.toLowerCase();
        if (seen[key]) return;
        seen[key] = 1;
        var result = inspectUrl(value);
        rows.push({
          input: value,
          ok: result.ok,
          error: result.ok ? "" : result.error,
          score: result.ok ? result.score : -1,
          verdict: result.ok ? result.verdict : "invalid",
          host: result.ok ? result.domain : "",
          findings: result.ok ? result.findings.length : 0
        });
      });
    rows.sort(function (left, right) {
      return right.score - left.score;
    });
    return rows;
  }

  function toCsv(rows) {
    var lines = ["input,verdict,score,domain,findings"];
    rows.forEach(function (row) {
      var cells = [row.input, row.verdict, String(row.score), row.host, String(row.findings)];
      lines.push(cells.map(function (cell) {
        return '"' + String(cell).replace(/"/g, '""') + '"';
      }).join(","));
    });
    return lines.join("\n");
  }

  function formatScore(score) {
    return String(Math.max(0, Math.min(100, score))) + " / 100";
  }

  var api = {
    SUSPICIOUS_TLDS: SUSPICIOUS_TLDS,
    SHORTENERS: SHORTENERS,
    BRANDS: BRANDS,
    CONFUSABLES: CONFUSABLES,
    skeleton: skeleton,
    scriptsIn: scriptsIn,
    punycodeDecode: punycodeDecode,
    decodeHost: decodeHost,
    registrable: registrable,
    levenshtein: levenshtein,
    parseUrl: parseUrl,
    inspectUrl: inspectUrl,
    inspectBatch: inspectBatch,
    toCsv: toCsv,
    formatScore: formatScore
  };

  if (typeof module === "object" && module.exports) module.exports = api;
  root.PhishLensCore = api;
})(typeof window !== "undefined" ? window : globalThis);
