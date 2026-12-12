"use strict";
(() => {
  const PUBLISHED_PINS_SHA256 =
    "9f4c3ca81f955afda29e61ce1ca8b263a267dc75499177c70f745b482ccd811d";
  const PINS_URL = "evidence/fleet-pins.json";
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const fmt = (n) => n.toLocaleString("en-US");
  const $ = (id) => document.getElementById(id);

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  /* Copy buttons */
  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const area = el("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.append(area);
    area.select();
    const ok = document.execCommand("copy");
    area.remove();
    if (!ok) throw new Error("copy refused");
  }
  for (const button of document.querySelectorAll("[data-copy]")) {
    const label = button.textContent;
    button.addEventListener("click", async () => {
      const source = $(button.dataset.copy);
      let message;
      try {
        await copyText(source.textContent);
        message = "Copied";
      } catch (error) {
        message = "Copy failed: select the text below";
      }
      button.textContent = message === "Copied" ? "Copied" : "Select it";
      setTimeout(() => {
        button.textContent = label;
      }, 1600);
    });
  }

  /* Hero: the same poison, two supervisors */
  (() => {
    const SENDS = 30;
    const sides = ["screen-restart", "screen-reprieve"].map((id) => {
      const root = $(id);
      const field = (key) => root.querySelector('[data-k="' + key + '"]');
      return {
        root,
        strip: root.querySelector(".strip"),
        state: field("state"),
        sent: field("sent"),
        crashes: field("crashes"),
        refused: field("refused"),
        counts: { sent: 0, crashes: 0, refused: 0 },
      };
    });
    const toggle = $("duel-toggle");
    let step = 0;
    let timer = null;

    function reset() {
      step = 0;
      for (const side of sides) {
        side.counts = { sent: 0, crashes: 0, refused: 0 };
        side.strip.replaceChildren();
        side.root.classList.remove("is-down");
        side.state.textContent = "UP";
        side.state.classList.remove("down");
        side.sent.textContent =
          side.crashes.textContent =
          side.refused.textContent =
            "0";
      }
    }

    function send(side, crash, animate) {
      side.counts.sent += 1;
      side.sent.textContent = fmt(side.counts.sent);
      if (crash) {
        side.counts.crashes += 1;
        side.crashes.textContent = fmt(side.counts.crashes);
        side.strip.append(el("span", "mark well-crash"));
        if (animate) {
          side.root.classList.add("is-down");
          side.state.textContent = "DOWN";
          side.state.classList.add("down");
          setTimeout(() => {
            side.root.classList.remove("is-down");
            side.state.textContent =
              side === sides[0]
                ? "UP, restarted " + side.counts.crashes + "x"
                : "UP, case armed";
            side.state.classList.remove("down");
          }, 260);
        } else {
          side.state.textContent =
            side === sides[0]
              ? "UP, restarted " + side.counts.crashes + "x"
              : "UP, case armed";
        }
      } else {
        side.counts.refused += 1;
        side.refused.textContent = fmt(side.counts.refused);
        side.strip.append(el("span", "mark well-refused"));
      }
    }

    function tick(animate) {
      step += 1;
      send(sides[0], true, animate);
      send(sides[1], step === 1, animate);
    }

    function stop() {
      clearTimeout(timer);
      timer = null;
    }

    function run() {
      toggle.textContent = "Pause";
      const next = () => {
        if (step >= SENDS) {
          stop();
          toggle.textContent = "Replay";
          return;
        }
        tick(true);
        timer = setTimeout(next, step === 1 ? 900 : 420);
      };
      timer = setTimeout(next, 600);
    }

    function finish() {
      stop();
      while (step < SENDS) tick(false);
      toggle.textContent = "Replay";
    }

    toggle.hidden = false;
    toggle.addEventListener("click", () => {
      if (timer) {
        stop();
        toggle.textContent = "Resume";
      } else if (step >= SENDS) {
        reset();
        run();
      } else {
        run();
      }
    });

    reset();
    if (reduced) finish();
    else run();
  })();

  /* The run of record */
  const report = window.REPRIEVE_REPORT;
  const now = $("replay-now");
  const plate = $("plate");

  function validate(r) {
    const fail = (message) => {
      throw new Error(message);
    };
    if (!r || r.schema !== "reprieve-report-v1")
      fail("The fleet report is missing or has the wrong schema.");
    if (r.verified !== true || r.record !== true)
      fail("The fleet report is not a verified run of record.");
    if (!Array.isArray(r.unit_reports) || r.unit_reports.length !== r.units)
      fail("The unit reports do not match the unit count.");
    let exposures = 0;
    let crashes = 0;
    r.unit_reports.forEach((u, i) => {
      if (u.order !== i + 1) fail("The units are out of order.");
      if (
        !Number.isSafeInteger(u.exposures) ||
        !Number.isSafeInteger(u.crashes)
      )
        fail("A unit's counters are not integers.");
      if (i > 0 && !(u.verdict && u.verdict.armed === true))
        fail("A receiver has no armed verdict.");
      for (const v of [u.verdict, u.harmless_decline]) {
        if (v && !(typeof v.crashes === "string" && /^\d+\/\d+$/.test(v.crashes))) fail("A re-proof verdict has no copy count.");
      }
      exposures += u.exposures;
      crashes += u.crashes;
    });
    if (exposures !== r.exposures || crashes !== r.crashes)
      fail("The fleet totals disagree with the unit reports.");
    return r;
  }

  const tally = {};
  for (const node of document.querySelectorAll("[data-t]"))
    tally[node.dataset.t] = node;
  const counts = { units: 0, exposures: 0, crashes: 0, refused: 0 };
  function setTally() {
    for (const key of Object.keys(counts))
      tally[key].textContent = fmt(counts[key]);
  }

  let rows = [];
  function drawRow(row) {
    const canvas = row.canvas;
    const width = canvas.clientWidth;
    if (!width) return;
    const cell = Math.min(10, Math.max(6, Math.floor(width / row.n)));
    const cols = Math.max(1, Math.floor(width / cell));
    const lines = Math.ceil(row.n / cols);
    const height = lines * cell + 2;
    const ratio = window.devicePixelRatio || 1;
    canvas.style.height = height + "px";
    canvas.width = Math.floor(width * ratio);
    canvas.height = Math.floor(height * ratio);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, width, height);
    const styles = getComputedStyle(document.documentElement);
    const crashColor = styles.getPropertyValue("--crash").trim();
    const formColor = styles.getPropertyValue("--form").trim();
    const hairColor = styles.getPropertyValue("--hair").trim();
    for (let i = 0; i < row.n; i++) {
      const x = (i % cols) * cell + cell / 2;
      const y = Math.floor(i / cols) * cell + cell / 2 + 1;
      ctx.beginPath();
      if (i >= row.filled) {
        ctx.fillStyle = hairColor;
        ctx.arc(x, y, 1, 0, Math.PI * 2);
        ctx.fill();
      } else if (i < row.crashes) {
        ctx.fillStyle = crashColor;
        ctx.arc(x, y, cell * 0.4, 0, Math.PI * 2);
        ctx.fill();
      } else {
        ctx.strokeStyle = formColor;
        ctx.lineWidth = 1.4;
        ctx.arc(x, y, cell * 0.32, 0, Math.PI * 2);
        ctx.stroke();
      }
    }
  }

  function buildPlate(r) {
    plate.replaceChildren();
    rows = r.unit_reports.map((u) => {
      const li = el("li", "unit");
      const name = el("p", "unit-name", u.unit);
      name.append(
        el("span", undefined, u.role === "origin" ? "origin" : "receiver"),
      );
      const copies = el("div", "copies");
      copies.setAttribute("aria-hidden", "true");
      const copyMarks = [];
      const total = [u.verdict, u.harmless_decline].filter((v) => v).reduce((sum, v) => sum + copyCounts(v)[1], 0);
      for (let i = 0; i < total; i++) {
        const mark = el("span", "mark empty");
        copies.append(mark);
        copyMarks.push(mark);
      }
      const canvas = el("canvas", "wells");
      canvas.setAttribute("aria-hidden", "true");
      const count = el("p", "unit-count", "");
      const verdict = el("p", "unit-verdict", "");
      li.append(name, copies, canvas, count, verdict);
      plate.append(li);
      return {
        u,
        li,
        canvas,
        count,
        verdict,
        copyMarks,
        n: u.exposures,
        filled: 0,
        crashes: u.crashes,
      };
    });
    for (const row of rows) drawRow(row);
  }

  function setCount(row) {
    const crashed = Math.min(row.filled, row.crashes);
    row.count.textContent = fmt(row.filled) + " exposures" + (crashed ? ", " + crashed + (crashed === 1 ? " crash" : " crashes") : "");
  }

  function copyCounts(v) {
    const [faulted, total] = v.crashes.split("/").map(Number);
    return [faulted, total];
  }

  function verdictText(v, armedWord) {
    return v.verdict + " " + v.crashes + ", " + armedWord;
  }

  /* The replay stop: one receiver, two signed cases, two opposite decisions */
  const decision = $("decision");
  function showDecision(u, origin) {
    $("decision-unit").textContent = u.unit;
    $("decision-origin").textContent = origin.unit;
    $("decision-armed").textContent =
      verdictText(u.verdict, u.verdict.armed ? "armed" : "not armed");
    $("decision-declined").textContent =
      verdictText(u.harmless_decline, u.harmless_decline.armed ? "armed" : "declined, not armed");
    decision.hidden = false;
  }

  function buildActions(r) {
    const actions = [];
    const origin = r.unit_reports[0];
    rows.forEach((row, index) => {
      const u = row.u;
      actions.push(() => {
        rows.forEach((other) =>
          other.li.classList.toggle("is-active", other === row),
        );
        counts.units += 1;
        setTally();
        setCount(row);
        now.textContent =
          index === 0
            ? u.unit + " boots alone and receives the poison."
            : u.unit +
              " boots alone and takes the antidote signed from " +
              origin.unit +
              "'s case.";
        return 700;
      });
      const proofs = [
        [u.verdict, "armed", "re-proof on clean copies: "],
        [u.harmless_decline, "declined", "signed harmless case: "],
      ].filter(([v]) => v);
      let offset = 0;
      for (const [v, className, prefix] of proofs) {
        const [faulted, total] = copyCounts(v);
        const marks = row.copyMarks.slice(offset, offset + total);
        offset += total;
        marks.forEach((mark, i) =>
          actions.push(() => {
            mark.className = i < faulted ? "mark copy-fault" : "mark copy-clear";
            if (i < total - 1) return 160;
            const text = el("span", className, prefix + verdictText(v, v.armed ? "armed" : "not armed"));
            if (className === "armed") row.verdict.replaceChildren(text);
            else row.verdict.append(document.createTextNode("; "), text);
            now.textContent = className === "armed"
              ? u.unit + ": " + faulted + " of " + total + " clean copies of its own service fault on the case. " + v.verdict + " " + v.crashes + ", " + (v.armed ? "armed." : "not armed.")
              : u.unit + " is also offered a signed harmless case: " + v.verdict + " " + v.crashes + ", " + (v.armed ? "armed." : "not armed.");
            return className === "armed" ? 650 : 750;
          }),
        );
      }
      if (u.verdict && u.harmless_decline) {
        actions.push(() => {
          showDecision(u, origin);
          now.textContent =
            "Stop: " + u.unit + " armed one signed case and declined the other. Resume to continue.";
          return -1;
        });
      }
      const batch = Math.max(1, Math.ceil(row.n / 14));
      if (row.crashes > 0) {
        actions.push(() => {
          row.filled = Math.min(row.n, row.crashes);
          counts.exposures += row.filled;
          counts.crashes += row.filled;
          setTally();
          setCount(row);
          drawRow(row);
          row.verdict.textContent = "faulted once; the supervisor wrote the case and armed the door";
          now.textContent = u.unit + " faults once on the poison. The supervisor writes the case before teardown and arms the door.";
          return 1100;
        });
      }
      const steps = Math.ceil((row.n - Math.min(row.n, row.crashes)) / batch);
      for (let s = 0; s < steps; s++) {
        actions.push(() => {
          const add = Math.min(batch, row.n - row.filled);
          row.filled += add;
          counts.exposures += add;
          counts.refused += add;
          setTally();
          setCount(row);
          drawRow(row);
          if (row.filled === row.n) {
            now.textContent = u.unit + ": " + fmt(row.n) + " exposures, " + row.crashes + (row.crashes === 1 ? " crash" : " crashes") + ".";
            return index === 0 ? 900 : 450;
          }
          return 55;
        });
      }
      if (index === 0) {
        actions.push(() => {
          now.textContent =
            "The operator signs " +
            u.unit +
            "'s case as an antidote for the fleet.";
          return 1000;
        });
      }
    });
    actions.push(() => {
      rows.forEach((other) => other.li.classList.remove("is-active"));
      now.textContent =
        "Done: " +
        r.units +
        " units, " +
        fmt(r.exposures) +
        " exposures to the poison, " +
        r.crashes +
        (r.crashes === 1 ? " crash" : " crashes") +
        " of the live service.";
      return 0;
    });
    return actions;
  }

  const replay = (() => {
    if (!report) return null;
    let r;
    try {
      r = validate(report);
    } catch (error) {
      now.textContent = "";
      const box = el(
        "p",
        "error-state",
        error.message +
          " The replay needs evidence/packs/fleet-report.js beside this page, as published at the tag.",
      );
      plate.replaceWith(box);
      return null;
    }
    const fields = {};
    for (const node of document.querySelectorAll("[data-f]"))
      fields[node.dataset.f] = node;
    fields.policy.textContent =
      r.policy === "secure"
        ? "secure (enforcing security policy)"
        : String(r.policy || "not stated");
    fields.commit.textContent = r.commit;
    fields.denials.textContent = r.denials
      ? r.denials.passed + " passed, " + r.denials.failed + " failed"
      : "not recorded";

    const toggle = $("replay-toggle");
    const restart = $("replay-restart");
    const end = $("replay-end");
    let actions = [];
    let index = 0;
    let timer = null;

    function reset() {
      clearTimeout(timer);
      timer = null;
      for (const key of Object.keys(counts)) counts[key] = 0;
      setTally();
      decision.hidden = true;
      buildPlate(r);
      actions = buildActions(r);
      index = 0;
    }
    function step() {
      if (index >= actions.length) {
        timer = null;
        toggle.textContent = "Play again";
        return;
      }
      const wait = actions[index++]();
      if (wait < 0) {
        timer = null;
        toggle.textContent = "Resume";
        return;
      }
      timer = setTimeout(step, wait);
    }
    function play() {
      toggle.textContent = "Pause";
      if (index >= actions.length) reset();
      step();
    }
    function pause() {
      clearTimeout(timer);
      timer = null;
      toggle.textContent = "Resume";
    }
    function finish() {
      clearTimeout(timer);
      timer = null;
      while (index < actions.length) actions[index++]();
      toggle.textContent = "Play again";
    }

    toggle.addEventListener("click", () => {
      if (timer) pause();
      else play();
    });
    restart.addEventListener("click", () => {
      reset();
      play();
    });
    end.addEventListener("click", finish);

    reset();
    if (reduced) {
      finish();
    } else {
      toggle.textContent = "Play";
      now.textContent = "Ready. The replay starts when it scrolls into view.";
      const start = new IntersectionObserver(
        (entries) => {
          if (entries.some((e) => e.isIntersecting)) {
            start.disconnect();
            if (!timer && index === 0) play();
          }
        },
        { threshold: 0.5 },
      );
      start.observe($("tally"));
    }

    let width = 0;
    new ResizeObserver(() => {
      if (plate.clientWidth === width) return;
      width = plate.clientWidth;
      for (const row of rows) drawRow(row);
    }).observe(plate);
    return r;
  })();
  if (!report) {
    plate.replaceWith(
      el(
        "p",
        "error-state",
        "The fleet report did not load. The replay needs evidence/packs/fleet-report.js beside this page, as published at the tag.",
      ),
    );
    now.textContent = "";
  }

  /* Pins digest, computed here */
  const seal = $("seal");
  const verdictLine = $("seal-verdict");
  const computedOut = $("digest-computed");
  const checks = $("seal-checks");
  const fallback = $("seal-fallback");
  $("digest-published").textContent = PUBLISHED_PINS_SHA256;

  function crossCheck(bytes, digest) {
    if (!replay) {
      checks.textContent =
        "No fleet report loaded, so there is nothing to compare with these pins.";
      return;
    }
    let pins;
    try {
      pins = JSON.parse(new TextDecoder().decode(bytes));
    } catch (error) {
      checks.textContent = "The pins file is not valid JSON.";
      return;
    }
    const pinned =
      pins.units && typeof pins.units === "object"
        ? Object.keys(pins.units).length
        : NaN;
    const disagreements = [];
    if (pinned !== replay.units) disagreements.push("units");
    if (pins.exposures !== replay.exposures) disagreements.push("exposures");
    if (pins.crashes !== replay.crashes) disagreements.push("crashes");
    if (pins.commit !== replay.commit) disagreements.push("code commit");
    if (replay.pins !== digest)
      disagreements.push("the digest the report names");
    if (disagreements.length) {
      checks.textContent =
        "The fleet report disagrees with these pins on: " +
        disagreements.join(", ") +
        ".";
      checks.style.color = "var(--crash)";
    } else {
      checks.textContent =
        "The fleet report agrees with these pins: " +
        pinned +
        " units, " +
        fmt(pins.exposures) +
        " exposures, " +
        pins.crashes +
        (pins.crashes === 1 ? " crash" : " crashes") +
        ", code commit " +
        pins.commit.slice(0, 7) +
        ", and it names this digest.";
      checks.style.color = "";
    }
  }

  async function hashBytes(bytes, source) {
    const buffer = await crypto.subtle.digest("SHA-256", bytes);
    const hex = Array.from(new Uint8Array(buffer), (b) =>
      b.toString(16).padStart(2, "0"),
    ).join("");
    computedOut.textContent = hex;
    if (hex === PUBLISHED_PINS_SHA256) {
      seal.dataset.state = "match";
      verdictLine.textContent =
        "Match. The pins file " +
        source +
        " is the one published in the signed tag.";
    } else {
      seal.dataset.state = "mismatch";
      verdictLine.textContent =
        "Mismatch. The pins file " +
        source +
        " is not the published one; do not trust the figures it pins.";
    }
    crossCheck(bytes, hex);
  }

  function offerPicker(reason) {
    seal.dataset.state = "pending";
    computedOut.textContent = "not computed";
    verdictLine.textContent = reason;
    fallback.hidden = false;
  }

  $("pins-file").addEventListener("change", (event) => {
    const file = event.target.files[0];
    if (!file) return;
    if (file.size > 65536) {
      offerPicker(
        "That file is too large to be fleet-pins.json. Choose evidence/fleet-pins.json.",
      );
      return;
    }
    file
      .arrayBuffer()
      .then((bytes) => hashBytes(bytes, "you chose"))
      .catch((error) =>
        offerPicker("The chosen file could not be read: " + error.message),
      );
  });

  if (!(window.crypto && crypto.subtle)) {
    computedOut.textContent = "not computed";
    verdictLine.textContent =
      "This browser offers no SHA-256 here. Open the page from a local server (http://localhost) or compare with: sha256sum evidence/fleet-pins.json";
  } else if (location.protocol === "file:") {
    offerPicker("Opened straight from disk, the page cannot read evidence/fleet-pins.json by itself. Choose the file below to hash it here, or serve the folder locally.");
  } else {
    fetch(PINS_URL, { cache: "no-store" })
      .then((response) => {
        if (!response.ok) throw new Error("HTTP " + response.status);
        return response.arrayBuffer();
      })
      .then((bytes) => hashBytes(bytes, "this page loaded"))
      .catch((error) => offerPicker("This page could not read evidence/fleet-pins.json (" + error.message + "). Choose the file below to hash it here."));
  }
})();
