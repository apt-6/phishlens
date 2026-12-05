/*
 * app.js — DOM layer for PHISHLENS. All analysis lives in core.js.
 */
(function () {
  "use strict";

  var core = window.PhishLensCore;
  var TABS = ["inspect", "batch", "about"];
  var SEV_ICON = {
    critical: "i-critical",
    high: "i-high",
    medium: "i-medium",
    low: "i-low",
    info: "i-info"
  };
  var VERDICT_COLOR = {
    clean: "#7fbf9a",
    caution: "#d9b64a",
    suspicious: "#e08a3c",
    danger: "#e0654a",
    invalid: "#6e685d"
  };
  var CIRCUMFERENCE = 2 * Math.PI * 54;

  var els = {};
  var state = { rows: [] };

  function $(id) {
    return document.getElementById(id);
  }

  function cache() {
    [
      "url", "url-form", "url-clear", "samples",
      "result", "verdict-card", "gauge-arc", "score-value", "verdict-label",
      "verdict-host", "verdict-note", "meta-domain", "meta-scheme",
      "finding-count", "url-anatomy", "host-chain", "display-host",
      "display-host-value", "skeleton-host-value", "findings",
      "states", "empty", "error", "error-title", "error-detail",
      "tab-inspect", "tab-batch", "tab-about",
      "panel-inspect", "panel-batch", "panel-about",
      "batch-input", "batch-run", "batch-clear", "batch-export-csv",
      "batch-export-json", "batch-copy", "batch-summary",
      "batch-table-wrap", "batch-results", "batch-empty", "toast"
    ].forEach(function (id) {
      els[id] = $(id);
    });
  }

  // ------------------------------------------------------------------- tabs
  function route() {
    var name = (window.location.hash || "#inspect").slice(1);
    if (TABS.indexOf(name) === -1) name = "inspect";
    TABS.forEach(function (tab) {
      var active = tab === name;
      els["tab-" + tab].classList.toggle("is-active", active);
      if (active) els["tab-" + tab].setAttribute("aria-current", "page");
      else els["tab-" + tab].removeAttribute("aria-current");
      els["panel-" + tab].hidden = !active;
      els["panel-" + tab].classList.toggle("is-active", active);
    });
  }

  // --------------------------------------------------------------- inspect
  var timer = null;

  function scheduleInspect() {
    clearTimeout(timer);
    timer = window.setTimeout(inspect, 180);
  }

  function inspect() {
    clearTimeout(timer);
    var value = els.url.value.trim();
    els["url-clear"].hidden = !value;

    if (!value) {
      els.result.hidden = true;
      els.error.hidden = true;
      els.empty.hidden = false;
      return;
    }

    var result = core.inspectUrl(value);
    if (!result.ok) {
      els.result.hidden = true;
      els.empty.hidden = true;
      els.error.hidden = false;
      els["error-title"].textContent = "Cannot read that address.";
      els["error-detail"].textContent = result.error;
      return;
    }

    els.empty.hidden = true;
    els.error.hidden = true;
    els.result.hidden = false;
    renderResult(result);
  }

  function renderResult(result) {
    var verdict = result.verdict;
    els["verdict-card"].className = "verdict-card v-" + verdict;
    els["verdict-label"].textContent = verdict;
    els["verdict-host"].textContent = result.displayHost || result.host;
    els["verdict-note"].textContent = {
      clean: "No structural red flags. That is not a guarantee of safety.",
      caution: "Some signals deserve a second look.",
      suspicious: "Several phishing patterns are present. Verify the domain before entering anything.",
      danger: "Strong indicators of a deceptive link. Do not open it unless you are certain."
    }[verdict];

    els["score-value"].textContent = String(result.score);
    els["gauge-arc"].setAttribute("stroke", VERDICT_COLOR[verdict]);
    els["gauge-arc"].setAttribute(
      "stroke-dashoffset",
      String(CIRCUMFERENCE - (CIRCUMFERENCE * result.score) / 100)
    );

    els["meta-domain"].textContent = result.domain || "—";
    els["meta-scheme"].textContent = result.parsed.scheme;
    els["finding-count"].textContent = String(result.findings.length);

    renderAnatomy(result.parsed);
    renderHostChain(result);
    renderFindings(result.findings);
  }

  function segment(text, className) {
    var span = document.createElement("span");
    span.className = className;
    span.textContent = text;
    return span;
  }

  function renderAnatomy(parsed) {
    var fragment = document.createDocumentFragment();
    fragment.appendChild(segment(parsed.scheme + "://", "seg-scheme"));

    if (parsed.username) {
      fragment.appendChild(segment(
        parsed.username + (parsed.password ? ":" + parsed.password : "") + "@",
        "seg-user"
      ));
    }

    var labels = parsed.host.split(".");
    var domainLabels = core.registrable(parsed.host).split(".");
    var domainStart = labels.length - domainLabels.length;
    labels.forEach(function (label, index) {
      if (index > 0) fragment.appendChild(segment(".", "seg-host"));
      fragment.appendChild(segment(
        label,
        index >= domainStart ? "seg-domain" : "seg-host"
      ));
    });

    if (parsed.port) fragment.appendChild(segment(":" + parsed.port, "seg-port"));
    if (parsed.path && parsed.path !== "/") fragment.appendChild(segment(parsed.path, "seg-path"));
    if (parsed.query) fragment.appendChild(segment("?" + parsed.query, "seg-query"));
    if (parsed.hash) fragment.appendChild(segment("#" + parsed.hash, "seg-hash"));

    els["url-anatomy"].replaceChildren(fragment);
  }

  function renderHostChain(result) {
    var fragment = document.createDocumentFragment();
    var labels = result.labels;
    var domainLabels = result.domain.split(".").length;
    var start = labels.length - domainLabels;

    labels.forEach(function (label, index) {
      if (index > 0) {
        var dot = document.createElement("span");
        dot.className = "host-dot";
        dot.textContent = ".";
        fragment.appendChild(dot);
      }
      var chip = document.createElement("span");
      chip.className = "host-label" + (index >= start ? " is-domain" : "");
      chip.textContent = label;
      fragment.appendChild(chip);
    });

    els["host-chain"].replaceChildren(fragment);

    var differs = result.displayHost !== result.host ||
      result.skeletonHost !== result.displayHost;
    els["display-host"].hidden = !differs;
    if (differs) {
      els["display-host-value"].textContent = result.displayHost;
      els["skeleton-host-value"].textContent = result.skeletonHost;
    }
  }

  function renderFindings(findings) {
    if (!findings.length) {
      var empty = document.createElement("li");
      empty.className = "no-findings";
      empty.textContent = "No signals. Nothing in the structure of this address looks deceptive.";
      els.findings.replaceChildren(empty);
      return;
    }

    var fragment = document.createDocumentFragment();
    findings.forEach(function (item) {
      var row = document.createElement("li");
      row.className = "finding f-" + item.severity;

      var icon = document.createElement("span");
      icon.className = "finding-icon";
      var svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      svg.setAttribute("width", "20");
      svg.setAttribute("height", "20");
      svg.setAttribute("aria-hidden", "true");
      var use = document.createElementNS("http://www.w3.org/2000/svg", "use");
      use.setAttribute("href", "#" + (SEV_ICON[item.severity] || "i-info"));
      svg.appendChild(use);
      icon.appendChild(svg);

      var body = document.createElement("div");
      var title = document.createElement("p");
      title.className = "finding-title";
      title.textContent = item.title;
      var detail = document.createElement("p");
      detail.className = "finding-detail";
      detail.textContent = item.detail;
      body.append(title, detail);

      var severity = document.createElement("span");
      severity.className = "sev sev-" + item.severity;
      severity.textContent = item.severity;

      row.append(icon, body, severity);
      fragment.appendChild(row);
    });
    els.findings.replaceChildren(fragment);
  }

  // ------------------------------------------------------------------ batch
  function runBatch() {
    var rows = core.inspectBatch(els["batch-input"].value);
    state.rows = rows;

    var counts = { clean: 0, caution: 0, suspicious: 0, danger: 0, invalid: 0 };
    rows.forEach(function (row) {
      counts[row.verdict] = (counts[row.verdict] || 0) + 1;
    });

    els["batch-summary"].textContent = rows.length
      ? rows.length + " unique address(es) · " +
        counts.danger + " danger · " + counts.suspicious + " suspicious · " +
        counts.caution + " caution · " + counts.clean + " clean · " + counts.invalid + " invalid"
      : "";

    var hasRows = rows.length > 0;
    els["batch-empty"].hidden = hasRows;
    els["batch-table-wrap"].hidden = !hasRows;
    els["batch-export-csv"].disabled = !hasRows;
    els["batch-export-json"].disabled = !hasRows;
    els["batch-copy"].disabled = !hasRows;

    var fragment = document.createDocumentFragment();
    rows.forEach(function (row) {
      var tr = document.createElement("tr");

      var scoreCell = document.createElement("td");
      var bar = document.createElement("div");
      bar.className = "score-bar";
      var track = document.createElement("span");
      track.className = "score-track";
      var fill = document.createElement("span");
      fill.className = "score-fill";
      fill.style.width = Math.max(0, row.score) + "%";
      fill.style.background = VERDICT_COLOR[row.verdict] || VERDICT_COLOR.invalid;
      track.appendChild(fill);
      var number = document.createElement("span");
      number.className = "score-num";
      number.textContent = row.ok ? String(row.score) : "—";
      bar.append(track, number);
      scoreCell.appendChild(bar);

      var verdictCell = document.createElement("td");
      var chip = document.createElement("span");
      chip.className = "v-chip " + row.verdict;
      chip.textContent = row.verdict;
      verdictCell.appendChild(chip);

      var urlCell = document.createElement("td");
      urlCell.className = "url-cell";
      urlCell.textContent = row.input;
      if (!row.ok) urlCell.title = row.error;

      var domainCell = document.createElement("td");
      domainCell.className = "domain-cell";
      domainCell.textContent = row.ok ? row.host : "—";

      var findingsCell = document.createElement("td");
      findingsCell.textContent = row.ok ? String(row.findings) : "—";

      tr.append(scoreCell, verdictCell, urlCell, domainCell, findingsCell);
      fragment.appendChild(tr);
    });
    els["batch-results"].replaceChildren(fragment);
  }

  function clearBatch() {
    els["batch-input"].value = "";
    state.rows = [];
    els["batch-results"].replaceChildren();
    els["batch-summary"].textContent = "";
    els["batch-table-wrap"].hidden = true;
    els["batch-empty"].hidden = false;
    els["batch-export-csv"].disabled = true;
    els["batch-export-json"].disabled = true;
    els["batch-copy"].disabled = true;
    els["batch-input"].focus();
  }

  function download(name, text, type) {
    var blob = new Blob([text], { type: type });
    var link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = name;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(function () {
      URL.revokeObjectURL(link.href);
    }, 1000);
    toast("Downloaded " + name);
  }

  function exportCsv() {
    if (!state.rows.length) return;
    download("phishlens-results.csv", core.toCsv(state.rows), "text/csv");
  }

  function exportJson() {
    if (!state.rows.length) return;
    download(
      "phishlens-results.json",
      JSON.stringify({ tool: "phishlens", rows: state.rows }, null, 2),
      "application/json"
    );
  }

  function copyTable() {
    if (!state.rows.length) return;
    var lines = ["verdict\tscore\turl\tdomain\tsignals"];
    state.rows.forEach(function (row) {
      lines.push([row.verdict, row.score, row.input, row.host, row.findings].join("\t"));
    });
    copyText(lines.join("\n"));
  }

  // -------------------------------------------------------------- clipboard
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function () {
        toast("Copied");
      }, function () {
        fallbackCopy(text);
      });
    } else {
      fallbackCopy(text);
    }
  }

  function fallbackCopy(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
      toast("Copied");
    } catch (error) {
      toast("Copy failed");
    }
    area.remove();
  }

  var toastTimer = null;
  function toast(message) {
    els.toast.textContent = message;
    els.toast.classList.add("is-visible");
    clearTimeout(toastTimer);
    toastTimer = window.setTimeout(function () {
      els.toast.classList.remove("is-visible");
    }, 1700);
  }

  // ----------------------------------------------------------------- events
  function bind() {
    els.url.addEventListener("input", scheduleInspect);
    els["url-form"].addEventListener("submit", function (event) {
      event.preventDefault();
      inspect();
    });
    els["url-clear"].addEventListener("click", function () {
      els.url.value = "";
      els["url-clear"].hidden = true;
      inspect();
      els.url.focus();
    });

    els.samples.addEventListener("click", function (event) {
      var button = event.target.closest("button[data-url]");
      if (!button) return;
      els.url.value = button.dataset.url;
      inspect();
      els.url.focus();
    });

    els["batch-run"].addEventListener("click", runBatch);
    els["batch-clear"].addEventListener("click", clearBatch);
    els["batch-export-csv"].addEventListener("click", exportCsv);
    els["batch-export-json"].addEventListener("click", exportJson);
    els["batch-copy"].addEventListener("click", copyTable);

    document.addEventListener("keydown", function (event) {
      var target = event.target;
      var editing = target && (
        target.tagName === "INPUT" || target.tagName === "TEXTAREA" ||
        target.tagName === "SELECT" || target.isContentEditable
      );
      if (event.key === "/" && !editing) {
        event.preventDefault();
        if (!els["panel-inspect"].hidden) els.url.focus();
        else if (!els["panel-batch"].hidden) els["batch-input"].focus();
      }
    });

    window.addEventListener("hashchange", route);
  }

  function init() {
    cache();
    bind();
    route();
    if (els.url.value) inspect();
  }

  init();
})();
