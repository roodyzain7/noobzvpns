// ROODYZAIN SlowDNS di dalam panel: menu SlowDNS di bottom-nav +
// output SlowDNS/DNSTT di modal Configuration Links. Memakai sesi
// panel yang sudah login (token localStorage + cookie sid), jadi
// tidak ada login kedua. API: /panel/slowdns/api/* (slowdns-output.py).
(function () {
"use strict";
if (window.__rzSlowdns) return;
window.__rzSlowdns = true;
var API = "/panel/slowdns/api";
function tok() { return localStorage.getItem("accessToken") || ""; }
function api(path, opts) {
  opts = opts || {};
  opts.headers = Object.assign({}, opts.headers, { "Authorization": "Bearer " + tok() });
  return fetch(API + path, opts);
}
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
  });
}
function copyText(v, btn) {
  function done() { var t = btn.textContent; btn.textContent = "Tersalin"; setTimeout(function () { btn.textContent = t; }, 1500); }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(v).then(done).catch(function () { fb(); });
  } else fb();
  function fb() {
    var ta = document.createElement("textarea"); ta.value = v;
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); } catch (e) {}
    document.body.removeChild(ta); done();
  }
}
function sectionHtml(s) {
  return '<div style="border:1px solid var(--border,#334155);border-radius:12px;padding:14px;background:rgba(255,255,255,.02);margin-top:12px;text-align:left">'
    + '<div style="font-weight:700;margin-bottom:8px">◇ ' + esc(s[0]) + '</div>'
    + '<div style="font-family:monospace;font-size:12px;word-break:break-all;white-space:pre-wrap;background:rgba(0,0,0,.25);padding:10px;border-radius:8px">' + esc(s[1]) + '</div>'
    + '<button type="button" class="btn-sm btn-primary rz-copy" data-v="' + esc(s[1]) + '" style="margin-top:8px;padding:8px 16px">Salin</button></div>';
}
function bindCopy(root) {
  root.querySelectorAll(".rz-copy").forEach(function (b) {
    if (b.dataset.rzBound) return; b.dataset.rzBound = "1";
    b.addEventListener("click", function () { copyText(b.getAttribute("data-v"), b); });
  });
}
function card(title, inner) {
  return '<div style="border:1px solid var(--border,#334155);border-radius:14px;padding:16px;background:var(--card,rgba(17,25,40,.65));margin-bottom:14px;text-align:left">'
    + '<div style="font-weight:700;margin-bottom:10px">◇ ' + esc(title) + '</div>' + inner + '</div>';
}
var view = null;
function render(html) { if (view) { view.innerHTML = html; bindCopy(view); } }
function showSections(name, sections) {
  render('<button type="button" class="btn-sm btn-secondary" id="rzBack" style="padding:8px 16px;margin-bottom:12px">Kembali</button>'
    + card(name, sections.map(sectionHtml).join("")));
  document.getElementById("rzBack").addEventListener("click", loadView);
}
async function loadView() {
  render(card("SlowDNS", "Memuat..."));
  try {
    var st = await (await api("/status")).json();
    var svc = Object.keys(st.services).map(function (k) {
      return esc(k) + ": " + (st.services[k] === "active" ? "jalan" : "<b>" + esc(st.services[k]) + "</b>");
    }).join("<br>");
    var users = (await (await api("/users")).json()).users || [];
    var html = card("Status SlowDNS",
        '<div style="color:var(--muted,#94a3b8);font-size:13px;line-height:1.7">' + svc
        + "<br>Query terakhir: " + esc(st.last_query)
        + "<br>Akun online (15 menit terakhir): " + (st.online.length ? esc(st.online.join(", ")) : "tidak ada") + "</div>"
        + '<button type="button" class="btn-sm btn-secondary" id="rzRefresh" style="margin-top:10px;padding:8px 16px">Refresh status</button>')
      + card("Akun Trial",
        '<div style="color:var(--muted,#94a3b8);font-size:13px;margin-bottom:10px">Buat akun trial 1 hari (VLESS+VMess+Trojan), output langsung tampil.</div>'
        + '<button type="button" class="btn-sm btn-primary" id="rzTrial" style="padding:10px 18px">Buat trial 1 hari</button>');
    html += users.length ? users.map(function (u) {
      return card(u.username,
        '<div style="color:var(--muted,#94a3b8);font-size:13px;margin-bottom:10px">'
        + esc((u.protocols || []).join(", ")) + "<br>Expired: " + esc(u.expiredText || "-") + "</div>"
        + '<button type="button" class="btn-sm btn-primary rz-out" data-u="' + esc(u.username) + '" style="padding:10px 18px">Lihat output</button>');
    }).join("") : card("Akun", "Tidak ada akun Xray.");
    render(html);
    document.getElementById("rzRefresh").addEventListener("click", loadView);
    document.getElementById("rzTrial").addEventListener("click", async function () {
      this.disabled = true; this.textContent = "Membuat...";
      var r = await api("/trial", { method: "POST" });
      var d = await r.json().catch(function () { return {}; });
      if (!r.ok) { alert(d.error || "Gagal membuat trial"); loadView(); return; }
      showSections(d.username, d.sections);
    });
    view.querySelectorAll(".rz-out").forEach(function (b) {
      b.addEventListener("click", async function () {
        var d = await (await api("/output?user=" + encodeURIComponent(b.dataset.u))).json();
        showSections(b.dataset.u, d.sections || []);
      });
    });
  } catch (e) {
    render(card("SlowDNS", "Gagal memuat. Pastikan sudah login panel, lalu refresh."));
  }
}
function ensureMenu() {
  var nav = document.querySelector(".bottom-nav");
  if (!nav || document.getElementById("navSlowdns")) return;
  view = document.createElement("div");
  view.id = "slowdns-view"; view.className = "view-section";
  var anchor = document.getElementById("settings-view");
  if (anchor && anchor.parentNode) anchor.parentNode.appendChild(view);
  else return;
  var btn = document.createElement("button");
  btn.type = "button"; btn.className = "bottom-nav-item"; btn.id = "navSlowdns";
  btn.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"></circle>'
    + '<path d="M3 12h18M12 3c2.5 2.6 3.9 5.7 3.9 9S14.5 18.4 12 21c-2.5-2.6-3.9-5.7-3.9-9S9.5 5.6 12 3z"></path></svg>'
    + '<span class="nav-label">SlowDNS</span>';
  btn.addEventListener("click", function () {
    if (typeof switchTab === "function") switchTab(btn, "slowdns-view");
    loadView();
  });
  nav.appendChild(btn);
}
// Output SlowDNS/DNSTT sekalian di modal Configuration Links panel.
function currentUser() {
  try { return xrayCurrentUser || ""; } catch (e) { return ""; }
}
function injectModal() {
  document.querySelectorAll(".swal2-popup").forEach(function (popup) {
    var title = popup.querySelector(".swal2-title");
    if (!title || title.textContent.indexOf("Configuration Links") < 0) return;
    if (popup.querySelector(".rz-slowdns-modal")) return;
    var user = currentUser();
    if (!user) return;
    var box = document.createElement("div");
    box.className = "rz-slowdns-modal";
    box.innerHTML = '<div style="margin-top:12px;color:var(--muted,#94a3b8);font-size:13px">Memuat SlowDNS/DNSTT...</div>';
    var container = popup.querySelector("[data-xray-config]") || popup.querySelector(".swal2-html-container");
    if (!container) return;
    container.appendChild(box);
    api("/output?user=" + encodeURIComponent(user)).then(function (r) { return r.json(); })
      .then(function (d) {
        // Modal sudah menampilkan link WS; di sini SlowDNS/DNSTT saja.
        var secs = (d.sections || []).filter(function (s) {
          return /SlowDNS|HC|Surya|1FTunnel|DNSTT|MaxDNS|Catatan/.test(s[0]);
        });
        box.innerHTML = secs.map(sectionHtml).join("");
        bindCopy(box);
      })
      .catch(function () { box.innerHTML = ""; });
  });
}
var obs = new MutationObserver(function () { ensureMenu(); injectModal(); });
obs.observe(document.documentElement, { childList: true, subtree: true });
document.addEventListener("DOMContentLoaded", function () { ensureMenu(); });
ensureMenu();
})();
