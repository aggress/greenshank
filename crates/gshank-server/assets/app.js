// Greenshank web UI. Served from /static/app.js (CSP: script-src 'self'; nothing inline).
// Shows times in local time, and runs the passkey ceremonies.
(function () {
  "use strict";

  // ---------- base64url ----------
  function b64uToBytes(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bytesToB64u(buf) {
    var b = new Uint8Array(buf), s = "";
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  // ---------- The project filter (Builds, Deploys) ----------
  // Picking a project shows it at once; "All projects" goes back to the plain address. The
  // Show button stays for a browser without script.
  document.querySelectorAll("form.gs-filter").forEach(function (f) {
    var sel = f.querySelector("select"), btn = f.querySelector("button");
    if (!sel) return;
    if (btn) btn.hidden = true;
    sel.addEventListener("change", function () {
      if (sel.value) f.submit(); else window.location.assign(f.getAttribute("action"));
    });
  });

  // ---------- Waiting while the tab is hidden ----------
  // A poll that falls due while the page is hidden waits until it is shown again, then runs
  // at once: no background traffic, and the answer is fresh when the approver comes back.
  function later(fn, ms) {
    setTimeout(function () {
      if (!document.hidden) { fn(); return; }
      document.addEventListener("visibilitychange", function shown() {
        if (document.hidden) return;
        document.removeEventListener("visibilitychange", shown); fn();
      });
    }, ms);
  }

  // ---------- Lists stay current ----------
  // The Overview, Deploys and Builds lists are read once, when the page loads. On a phone the
  // browser keeps a tab, or a page from the back button, and shows it again later as it was:
  // an approver came back to an Overview with a deploy and a root step long since done. So a
  // list hidden for a minute or more reloads when it is shown again, and a page brought back
  // from the browser's cache reloads at once. Pages with a passkey ceremony are not lists.
  if (/^\/(deploys|builds)?$/.test(location.pathname)) {
    var hiddenAt = document.hidden ? Date.now() : 0; // opened in a background tab
    document.addEventListener("visibilitychange", function () {
      if (document.hidden) { hiddenAt = Date.now(); return; }
      if (hiddenAt && Date.now() - hiddenAt >= 60000) location.reload();
    });
    window.addEventListener("pageshow", function (e) { if (e.persisted) location.reload(); });
  }

  // ---------- A theme kit's shell ----------
  // A kit that wires its own light/dark switch and services menu defines themeReady; without
  // one, the plain look's plain.js has already wired the switch.
  if (window.themeReady) window.themeReady();

  // ---------- Local times ----------
  var days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  var months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  function two(n) { return (n < 10 ? "0" : "") + n; }
  document.querySelectorAll("time[data-ms]").forEach(function (t) {
    var d = new Date(Number(t.dataset.ms)), now = new Date();
    if ("day" in t.dataset) { t.textContent = d.getDate() + " " + months[d.getMonth()]; return; }
    var hm = two(d.getHours()) + ":" + two(d.getMinutes());
    var sameDay = d.toDateString() === now.toDateString();
    var age = now - d;
    t.textContent = sameDay ? hm : age < 6 * 864e5 ? days[d.getDay()] + " " + hm : d.getDate() + " " + months[d.getMonth()] + " " + hm;
  });

  // ---------- A command to run, with a Copy button ----------
  // Each code.run-line gets a button beside it; a command that won't fit wraps instead of scrolling.
  function copyable(code) {
    if (code.parentNode && code.parentNode.classList.contains("cmd")) return;
    var wrap = document.createElement("div"); wrap.className = "cmd";
    // A short command (a run line, a short code) keeps its button beside it even on a phone; only a
    // long one puts the button under it there, so it keeps the width.
    if (code.textContent.trim().length > 40) wrap.classList.add("long");
    code.parentNode.insertBefore(wrap, code); wrap.appendChild(code);
    var b = document.createElement("button"); b.type = "button"; b.className = "house-btn copy";
    b.textContent = "Copy";
    // Its name is "Copy"; the command it copies is its description.
    if (!code.id) code.id = "cmd-" + (++copyable.n);
    // A code with a label of its own (a short code beside the run line) is described by both.
    b.setAttribute("aria-describedby", (code.dataset.label ? code.dataset.label + " " : "") + code.id);
    var said = document.createElement("span"); said.className = "sr"; said.setAttribute("aria-live", "polite");
    wrap.appendChild(b); wrap.appendChild(said);
    var timer, last = "";
    // VoiceOver skips a message equal to the one before: vary it with a no-break space.
    function done(text) { b.textContent = text; said.textContent = last = (last === text ? text + "\u00a0" : text); clearTimeout(timer); timer = setTimeout(function () { b.textContent = "Copy"; said.textContent = ""; }, 2000); }
    b.addEventListener("click", function () {
      var text = code.textContent;
      var pick = function () { var g = document.createRange(); g.selectNodeContents(code); var sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(g); done("Selected: press Ctrl+C"); };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(function () { done("Copied"); }, pick);
      else pick();
    });
  }
  copyable.n = 0;
  document.querySelectorAll("code.run-line").forEach(copyable);

  // ---------- Hash ----------
  document.querySelectorAll("[data-hash]").forEach(function (box) {
    var h = box.dataset.hash, full = false, out = box.querySelector(".hash"), btn = box.querySelector(".linkbtn");
    function render() {
      out.textContent = "blake3:";
      ((full ? h : h.slice(0, 16)).match(/.{1,4}/g) || []).forEach(function (g) {
        var s = document.createElement("span"); s.className = "grp"; s.textContent = g; out.appendChild(s);
      });
      if (!full) out.appendChild(document.createTextNode("…"));
      btn.textContent = full ? "Show less" : "Show full hash";
      btn.setAttribute("aria-expanded", String(full));
    }
    btn.addEventListener("click", function () { full = !full; render(); });
    render();
  });

  // ---------- A running build's log, followed ----------
  document.querySelectorAll("pre.log[data-live-url]").forEach(function (pre) {
    var tries = 0;
    (function poll() {
      fetch(pre.dataset.liveUrl, { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (b) {
        if (b.state === "finished") { location.reload(); return; }
        var end = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 4;
        if (pre.textContent !== b.log) pre.textContent = b.log;
        var now = document.getElementById("buildNow");
        if (now && b.now) now.textContent = b.now;
        if (end) pre.scrollTop = pre.scrollHeight;
        if (++tries < 1200) later(poll, 3000);
      }).catch(function () { if (++tries < 1200) later(poll, 5000); });
    })();
  });

  // ---------- Talking to the server ----------
  function post(url, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      // The sign-in proxy answers an expired sign-in with a redirect to another site: say so
      // instead of following it.
      redirect: "manual"
    }).then(function (r) {
      if (r.type === "opaqueredirect") { var x = new Error("your sign-in has expired, so nothing was sent: reload the page, sign in, and try again"); x.server = true; throw x; }
      return r.json().catch(function () { return {}; }).then(function (j) {
        // A 502 or 504 with Greenshank's own words keeps them; one from the proxy has none.
        if ((r.status === 502 || r.status === 504) && !j.error) { var g = new Error("Greenshank didn't answer in time: reload the page to see whether it went through"); g.server = true; throw g; }
        if (!r.ok) { var e = new Error(j.error || ("the server said " + r.status)); e.server = true; throw e; }
        return j;
      });
    }, function (e) { e.network = true; throw e; });   // fetch itself failed: no reply came back
  }

  // Browser and passkey errors, in plain words.
  function plain(e) {
    if (!e) return "something went wrong";
    if (e.server) return e.message;
    if (e.network) return "the connection to Greenshank dropped";
    switch (e.name) {
      case "NotAllowedError": return "cancelled or timed out; nothing changed";
      case "InvalidStateError": return "this device or key is already registered (a passkey synced through iCloud or Google counts as the same key)";
      case "SecurityError": return "open Greenshank at its real address, the one its passkeys were made for";
      case "NotSupportedError": return "this device can't make the kind of passkey Greenshank needs (ES256)";
      case "AbortError": return "cancelled; nothing changed";
      default: return e.message || "something went wrong";
    }
  }

  function toAssertion(a) {
    return {
      credential_id: bytesToB64u(a.rawId),
      authenticator_data: bytesToB64u(a.response.authenticatorData),
      client_data_json: bytesToB64u(a.response.clientDataJSON),
      signature: bytesToB64u(a.response.signature)
    };
  }

  // Called directly inside a click handler: iPhone Safari only allows a passkey prompt that
  // follows a tap straight away, so nothing (no fetch, no await) may come first.
  function getAssertion(challenge, rpId, creds) {
    var p;
    try {
      p = navigator.credentials.get({
        publicKey: {
          challenge: b64uToBytes(challenge),
          rpId: rpId,
          allowCredentials: creds.filter(Boolean).map(function (c) { return { type: "public-key", id: b64uToBytes(c) }; }),
          userVerification: "required",
          timeout: 60000
        }
      });
    } catch (e) { p = Promise.reject(e); }
    return p.then(toAssertion);
  }

  // A result of a tap takes focus. Good news that turns up later (quiet) is read out by a
  // screen reader instead, and the page stays where you are; bad news still
  // takes focus, so it is never missed off-screen.
  function say(box, kind, text, quiet) {
    box.textContent = "";
    var d = document.createElement("div");
    d.className = "result " + (kind === "ok" ? "ok" : "no");
    d.textContent = text;
    box.appendChild(d);
    if (!quiet && box.focus) box.focus();
  }
  // Mark a box whose later results should be read out; set before they arrive.
  function listen(box) { box.setAttribute("aria-live", "polite"); }
  function waiting(el, on) { el.classList.toggle("is-waiting", on); }

  // ---------- Approve / reject ----------
  var act = document.getElementById("actions");
  if (act) {
    var approveBtn = document.getElementById("approveBtn"), label = document.getElementById("approveLabel");
    var rejectBtn = document.getElementById("rejectBtn"), body = document.getElementById("actBody");
    var expires = document.getElementById("expires");
    var creds = (act.dataset.creds || "").split(",");
    var host = act.dataset.host || "the machine";
    // The outcome that means it went well: a deploy is "deployed"; a root step "root_step_waiting".
    var okOutcome = act.dataset.okOutcome || "deployed";
    var busy = false;
    var ack = document.getElementById("ack");
    function canApprove() { return !busy && (!ack || ack.checked); }
    if (ack && approveBtn) ack.addEventListener("change", function () { approveBtn.disabled = !canApprove(); });

    // After approving, follow the deploy (or root step) to its outcome.
    function gaveUp() { waiting(expires, false); expires.textContent = "Still no answer after a while: reload to check."; }
    function follow() {
      var tries = 0;
      (function poll() {
        fetch(act.dataset.stateUrl, { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (s) {
          if (s.state === "finished") {
            waiting(expires, false);
            say(body, s.outcome === okOutcome ? "ok" : "no", s.words, s.outcome === okOutcome);
            expires.textContent = s.outcome === okOutcome ? "" : "Open the overview to see what is live now.";
            return;
          }
          if (++tries < 400) later(poll, 3000); else gaveUp();
        }).catch(function () { if (++tries < 400) later(poll, 5000); else gaveUp(); });
      })();
    }

    // data-watch (a waiting mesh table on /mesh): once it expires, is cancelled or is decided
    // elsewhere, reload, so its card and button go; never while a touch is under way.
    if (act.dataset.watch) (function watch() {
      fetch(act.dataset.stateUrl, { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (s) {
        // Finished during a touch: look again later, so a touch given up leaves no dead card.
        if (s.state === "finished") { if (busy) later(watch, 15000); else location.reload(); return; }
        later(watch, 15000);
      }).catch(function () { later(watch, 30000); });
    })();

    if (approveBtn) approveBtn.addEventListener("click", function () {
      if (!canApprove()) return;
      busy = true;
      var original = label.textContent;
      approveBtn.disabled = true; label.textContent = "Touch your passkey…";
      rejectBtn.hidden = true; expires.textContent = "Use your fingerprint, face or PIN.";
      getAssertion(act.dataset.challenge, act.dataset.rpid, creds)
        .then(function (a) { label.textContent = "Checking with " + host + "…"; return post(act.dataset.approveUrl, a); })
        .then(function (r) {
          say(body, "ok", r.message || ("Approved. Sending to " + host + "…"));
          expires.textContent = "This page shows the result when " + host + " answers.";
          listen(body); waiting(expires, true);
          follow();
        })
        .catch(function (e) {
          // Lost reply, or it was approved meanwhile: the page itself says what's true now.
          // A mesh table that changed meanwhile (a newer one, or overtaken) is refused the same way.
          if ((e && e.network) || (e && e.message && (e.message.indexOf("no longer waiting") >= 0 || e.message.indexOf("changed while you were approving") >= 0))) { location.reload(); return; }
          busy = false; label.textContent = original; approveBtn.disabled = !canApprove();
          if (!approveBtn.disabled) approveBtn.focus();
          rejectBtn.hidden = false;
          expires.textContent = "Not approved: " + plain(e) + ".";
        });
    });
    rejectBtn.addEventListener("click", function () {
      if (busy) return; busy = true;
      rejectBtn.disabled = true; rejectBtn.textContent = "Touch your passkey to reject…";
      getAssertion(act.dataset.rejectChallenge, act.dataset.rpid, creds)
        .then(function (a) { return post(act.dataset.rejectUrl, a); })
        .then(function (r) {
          say(body, "no", r.message || "Rejected."); rejectBtn.hidden = true; expires.textContent = "";
          if (approveBtn) approveBtn.hidden = true;
          if (ack) ack.disabled = true;
        })
        .catch(function (e) {
          busy = false; rejectBtn.disabled = false; rejectBtn.textContent = "Reject"; rejectBtn.focus();
          expires.textContent = e && e.network ? "The connection dropped: it may have gone through. Reload to check." : "Not rejected: " + plain(e) + ".";
        });
    });
  }

  // ---------- Locks ----------
  // Step one prepares the exact statement (asking the machine); step two, its own tap,
  // signs it with the passkey.
  document.querySelectorAll(".lockbox").forEach(function (box) {
    var sign = box.querySelector(".sign"), out = box.querySelector(".lock-out");
    if (!sign) return;
    var signBtn = sign.querySelector(".sign-btn"), text = sign.querySelector(".stmt-text");
    var creds = (box.dataset.creds || "").split(",").filter(Boolean);
    var pending = null;
    // What's shown for signing must match the form: any change hides it until prepared again.
    function forget() { pending = null; sign.hidden = true; }
    box.querySelectorAll(".reason, .hours").forEach(function (f) { f.addEventListener("input", forget); f.addEventListener("change", forget); });
    box.querySelectorAll(".prepare").forEach(function (b) {
      b.addEventListener("click", function () {
        forget();
        b.disabled = true;
        var reason = box.querySelector(".reason"), hours = box.querySelector(".hours");
        var req = { env: box.dataset.env, action: b.dataset.action, reason: reason ? reason.value : "", hours: hours ? Number(hours.value) : 0 };
        if (b.dataset.action === "unlock" && box.dataset.lockSeq) req.lock_seq = Number(box.dataset.lockSeq);
        post("/locks/prepare", req)
          .then(function (r) {
            pending = r; text.textContent = r.statement; sign.hidden = false;
            signBtn.querySelector("span").textContent = b.dataset.action === "unlock" ? "Unlock with passkey" : "Lock with passkey";
            say(out, "ok", r.summary + " Check the exact statement below, then sign it within 10 minutes.");
          })
          .catch(function (e) { say(out, "no", "Not prepared: " + plain(e) + "."); })
          .then(function () { b.disabled = false; });
      });
    });
    signBtn.addEventListener("click", function () {
      var p = pending;
      if (!p) return;
      signBtn.disabled = true;
      getAssertion(p.challenge, box.dataset.rpid, creds)
        .then(function (a) { return post("/locks/" + p.id + "/apply", a); })
        .then(function (r) { forget(); say(out, "ok", r.message + " Reload to see the machine's state."); })
        .catch(function (e) { say(out, "no", e && e.network ? "The connection dropped: it may have gone through. Reload to check." : "Not done: " + plain(e) + "."); })
        .then(function () { signBtn.disabled = false; });
    });
  });

  // ---------- Register a passkey ----------
  // In steps, each started by its own tap: (1) the one-time code, for the first passkey;
  // (2) create the passkey; (3) for a later passkey, confirm with one you already have.
  var reg = document.getElementById("register");
  if (reg) {
    var out = document.getElementById("registerOut"), nameIn = document.getElementById("keyName");
    var codeIn = document.getElementById("keyCode"), checkBtn = document.getElementById("checkCodeBtn");
    var createBtn = document.getElementById("createBtn"), confirmBtn = document.getElementById("confirmBtn");
    var phoneBtn = document.getElementById("phoneBtn");
    var existing = (reg.dataset.creds || "").split(",").filter(Boolean);
    var made = null, boundChallenge = null;
    // Renew the challenge every 2 minutes until a key is made, so the server's 10 minutes start
    // near the Create tap, not at page load (refused after PIN dialogs).
    var renew = setInterval(function () {
      if (made) { clearInterval(renew); return; }
      if (createBtn.disabled) return;   // a Create is under way with the current challenge
      fetch("/passkeys/challenge", { credentials: "same-origin", priority: "low" }).then(function (x) { return x.ok ? x.json() : null; }).then(function (j) {
        if (j && !made && !createBtn.disabled && j.challenge && j.text) { reg.dataset.challenge = j.challenge; reg.dataset.text = j.text; }
      }).catch(function () {});
    }, 120000);

    function send(approval) {
      return post(reg.dataset.url, {
        name: nameIn.value || "passkey",
        credential_id: bytesToB64u(made.rawId),
        client_data_json: bytesToB64u(made.response.clientDataJSON),
        attestation_object: bytesToB64u(made.response.attestationObject),
        public_key: bytesToB64u(made.response.getPublicKey()),
        code: codeIn ? codeIn.value : null,
        approval: approval
      }).then(function (r) {
        createBtn.hidden = true; confirmBtn.hidden = true;
        say(out, "ok", r.message);
        var pre = document.createElement("pre"); pre.className = "log"; pre.textContent = r.pinned_key;
        out.appendChild(pre);
      });
    }
    function failed(e) {
      say(out, "no", "Not registered: " + plain(e) + "." + (made ? " If your device now lists an extra Greenshank passkey, you can delete it in its password settings." : ""));
    }

    if (checkBtn) checkBtn.addEventListener("click", function () {
      checkBtn.disabled = true;
      post(reg.dataset.codeUrl, { code: codeIn.value }).then(function () {
        say(out, "ok", "Code accepted. Now create the passkey.");
        checkBtn.hidden = true; codeIn.readOnly = true; createBtn.hidden = false; createBtn.focus();
      }).catch(function (e) { checkBtn.disabled = false; say(out, "no", plain(e) + "."); });
    });

    createBtn.addEventListener("click", function () {
      createBtn.disabled = true;
      var text = reg.dataset.text;   // this Create's challenge; a renewal mustn't change it midway
      var p;
      try {
        p = navigator.credentials.create({
          publicKey: {
            challenge: b64uToBytes(reg.dataset.challenge),
            rp: { id: reg.dataset.rpid, name: "Greenshank" },
            user: { id: b64uToBytes(reg.dataset.userId), name: reg.dataset.user, displayName: reg.dataset.user },
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
            excludeCredentials: existing.map(function (c) { return { type: "public-key", id: b64uToBytes(c) }; }),
            attestation: "none",
            timeout: 120000
          }
        });
      } catch (e) { p = Promise.reject(e); }
      p.then(function (c) {
        if (c.response.getPublicKeyAlgorithm() !== -7) { var e = new Error("this passkey doesn't use ES256"); e.server = true; throw e; }
        made = c;
        if (!existing.length) return send(null);
        // The confirming touch signs this registration together with the new key.
        var bound = text + "key=" + bytesToB64u(c.response.getPublicKey()) + "\n";
        return crypto.subtle.digest("SHA-256", new TextEncoder().encode(bound)).then(function (h) {
          boundChallenge = bytesToB64u(h);
          createBtn.hidden = true; confirmBtn.hidden = false; phoneBtn.hidden = false; phoneBtn.focus();
          say(out, "ok", "New passkey made. Now approve it from your phone (or with a passkey on this device).");
        });
      }).catch(function (e) { createBtn.disabled = false; failed(e); });
    });

    confirmBtn.addEventListener("click", function () {
      confirmBtn.disabled = true;
      getAssertion(boundChallenge, reg.dataset.rpid, existing)
        .then(send)
        .catch(function (e) { confirmBtn.disabled = false; failed(e); });
    });

    // The new passkey waits on the server; the phone approves it; this page follows.
    if (phoneBtn) phoneBtn.addEventListener("click", function () {
      phoneBtn.disabled = true; confirmBtn.hidden = true;
      post(reg.dataset.pendingUrl, {
        name: nameIn.value || "passkey",
        credential_id: bytesToB64u(made.rawId),
        client_data_json: bytesToB64u(made.response.clientDataJSON),
        attestation_object: bytesToB64u(made.response.attestationObject),
        public_key: bytesToB64u(made.response.getPublicKey()),
        code: null,
        approval: null
      }).then(function (r) {
        phoneBtn.hidden = true;
        say(out, "ok", r.message);
        listen(out); waiting(out, true);
        var tries = 0;
        (function poll() {
          fetch(r.state_url, { credentials: "same-origin" }).then(function (x) { return x.json(); }).then(function (s) {
            if (s.approved) { waiting(out, false); var good = s.results.every(function (h) { return h[1]; }); say(out, good ? "ok" : "no", s.words, good); return; }
            if (++tries < 1200) later(poll, 3000); else stuck();
          }).catch(function () { if (++tries < 1200) later(poll, 5000); else stuck(); });
        })();
        function stuck() { waiting(out, false); say(out, "no", "Still not approved after a while: reload to check."); }
      }).catch(function (e) { phoneBtn.disabled = false; confirmBtn.hidden = false; failed(e); });
    });
  }

  // ---------- Removing a passkey: ask, then a touch ----------
  document.querySelectorAll(".rm").forEach(function (rm) {
    var ask = rm.querySelector(".rm-ask"), box = rm.querySelector(".rm-confirm");
    var yes = rm.querySelector(".rm-yes"), no = rm.querySelector(".rm-no"), out = rm.querySelector(".rm-out");
    function show(open) { box.hidden = !open; ask.hidden = open; ask.setAttribute("aria-expanded", open ? "true" : "false"); (open ? yes : ask).focus(); }
    ask.addEventListener("click", function () { out.textContent = ""; show(true); });
    no.addEventListener("click", function () { show(false); });
    yes.addEventListener("click", function () {
      yes.disabled = no.disabled = true;
      // The prompt must follow the tap straight away (iPhone Safari).
      getAssertion(rm.dataset.rmChallenge, rm.dataset.rpid, (rm.dataset.creds || "").split(","))
        .then(function (a) { return post(rm.dataset.url, a); })
        .then(function (r) {
          // The page's nonce is spent and the list is stale: no other Remove here can work.
          box.hidden = true;
          document.querySelectorAll(".rm-ask").forEach(function (b) { b.disabled = true; });
          var row = rm.closest("li"), st = row && row.querySelector(".status");
          if (row) row.classList.add("removed");
          if (st) { st.className = "status quiet house-badge house-neutral"; st.lastChild.textContent = "Removed"; }
          // One column: what happened, what to run on each machine (with Copy), then the notes.
          say(out, "ok", "");
          var d = document.createElement("div"); d.className = "result-body"; out.firstChild.appendChild(d);
          function line(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; e.textContent = text; d.appendChild(e); return e; }
          line("p", "result-head", r.message);
          line("p", "", r.machines);
          if (r.cancel) {
            copyable(line("code", "run-line", r.cancel));
            line("p", "muted", r.by_hand);
          }
          var reload = line("p", "muted", "Reload the page to remove another.");
          // Ask this device's password store to drop the removed key too: only
          // the key the server says it removed, and only when it is this row's, so a stray 200
          // from something in front of Greenshank can never delete a key it still accepts.
          var P = window.PublicKeyCredential;
          if (P && typeof P.signalUnknownCredential === "function" && r.removed && r.removed === rm.dataset.cred) {
            P.signalUnknownCredential({ rpId: rm.dataset.rpid, credentialId: r.removed }).then(function () {
              var n = document.createElement("p"); n.className = "muted";
              n.textContent = "If this device's passkey store (such as iCloud Keychain or Google) held it, it was asked to delete it; a key synced that way goes from your other devices too. A key kept on one device only, such as Windows Hello or a security key, stays there until you delete it.";
              d.insertBefore(n, reload);
            }, function () {});
          }
        })
        .catch(function (e) { yes.disabled = no.disabled = false; say(out, "no", "Not removed: " + plain(e) + "."); });
    });
  });

  // ---------- Testing a passkey: the exact words, from the browser or the server ----------
  var tk = document.getElementById("testKey");
  if (tk) {
    var tkBtn = document.getElementById("testKeyBtn"), tkOut = document.getElementById("testKeyOut");
    tkBtn.addEventListener("click", function () {
      tkBtn.disabled = true;
      // The prompt must follow the tap straight away (iPhone Safari).
      getAssertion(tk.dataset.testChallenge, tk.dataset.rpid, (tk.dataset.creds || "").split(","))
        .then(function (a) { return post(tk.dataset.testUrl, a); })
        .then(function (r) { tkBtn.disabled = false; say(tkOut, "ok", r.message); })
        .catch(function (e) {
          tkBtn.disabled = false;
          var raw = e && !e.server && !e.network && e.name ? " (the browser said " + e.name + ": " + (e.message || "no details") + ")" : "";
          say(tkOut, "no", "It didn't work: " + plain(e) + raw + ".");
        });
    });
  }

  // ---------- A waiting passkey, approved from this device ----------
  var ka = document.getElementById("keyApprove");
  if (ka) {
    var kaBtn = document.getElementById("keyApproveBtn"), kaOut = document.getElementById("keyApproveOut");
    kaBtn.addEventListener("click", function () {
      kaBtn.disabled = true;
      getAssertion(ka.dataset.challenge, ka.dataset.rpid, (ka.dataset.creds || "").split(","))
        .then(function (a) { return post(ka.dataset.url, a); })
        .then(function (r) {
          var all = r.results.every(function (h) { return h[1]; });
          kaBtn.hidden = all; kaBtn.disabled = false;
          if (!all) kaBtn.textContent = "Approve again, to send it again";
          say(kaOut, r.results.every(function (h) { return h[1]; }) ? "ok" : "no", r.message);
          var ul = document.createElement("ul"); ul.className = "rows";
          r.results.forEach(function (h) { var li = document.createElement("li"); li.textContent = h[0] + ": " + (h[1] ? "added" : "not added") + " (" + h[2] + ")"; ul.appendChild(li); });
          kaOut.appendChild(ul);
        })
        .catch(function (e) { kaBtn.disabled = false; say(kaOut, "no", e && e.network ? "The connection dropped: it may have gone through. Reload to check." : "Not approved: " + plain(e) + "."); });
    });
  }
})();
