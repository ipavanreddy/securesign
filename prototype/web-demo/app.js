// SetuSign web-view demo — deliberately contains NO cryptography.
// It builds a document, sends it to the local SetuSign bridge, and renders the
// result. This is the whole point: any web page, in any stack, signs in ~3 calls.

const $ = (id) => document.getElementById(id);

// A tiny document to sign (bytes are what get hashed + signed by the token).
function buildDocument() {
  const body = [
    "FORM 26AS — SELF DECLARATION",
    "",
    "I, the undersigned, declare that the particulars furnished in this",
    "return are true and correct to the best of my knowledge.",
    "",
    "Assessment Year: 2026-27",
    "Signed on a mobile device using a SetuSign Type-C DSC dongle.",
  ].join("\n");
  return new TextEncoder().encode(body);
}

function toBase64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

const doc = buildDocument();
$("docSize").textContent = `${doc.length} bytes · PDF/A`;
$("bridge").textContent = location.host;

async function refreshToken() {
  try {
    const r = await fetch("/v1/token");
    const t = await r.json();
    if (t.present) {
      $("tokenDot").classList.add("on");
      const name = (t.subject || t.label || "Token").split(",")[0].replace(/^CN=/, "");
      $("tokenLabel").textContent = `Token ready · ${name}`;
      $("signBtn").disabled = false;
    } else {
      $("tokenLabel").textContent = "No token detected — plug in the dongle";
    }
  } catch {
    $("tokenLabel").textContent = "Bridge offline — run `npm run bridge`";
  }
}

async function sign() {
  const btn = $("signBtn");
  $("err").textContent = "";
  btn.disabled = true;
  btn.classList.add("busy");
  btn.textContent = "Signing on token…";
  try {
    const res = await fetch("/v1/sign", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        documentName: "Form26AS-Declaration.pdf",
        documentBase64: toBase64(doc),
        pin: $("pin").value.trim(),
        origin: "web-demo",
      }),
    });
    const data = await res.json();
    if (!data.ok) {
      const extra = data.triesRemaining != null ? ` (${data.triesRemaining} tries left)` : "";
      throw new Error(data.message + extra);
    }
    showDone(data);
  } catch (e) {
    $("err").textContent = e.message;
  } finally {
    btn.classList.remove("busy");
    btn.disabled = false;
    btn.textContent = "Apply Digital Signature";
  }
}

function showDone(data) {
  const name = (data.certificate.subject.split(",")[0] || "").replace(/^CN=/, "");
  $("doneSub").textContent = `Digitally signed by ${name}`;
  const facts = $("facts");
  facts.innerHTML = "";
  const rows = [
    ["Signed by", name],
    ["Algorithm", data.algorithm.replace("_", " / ")],
    ["Signed at", new Date(data.signedAt).toLocaleString()],
    ["Serial", data.certificate.serialNumber],
    ["Signature (CMS)", `${Math.round((data.cmsBase64.length * 3) / 4)} bytes`],
  ];
  for (const [k, v] of rows) {
    const d = document.createElement("div");
    d.innerHTML = `<dt>${k}</dt><dd>${v}</dd>`;
    facts.appendChild(d);
  }
  $("stage-doc").classList.add("hidden");
  $("stage-done").classList.remove("hidden");
}

$("signBtn").addEventListener("click", sign);
$("againBtn").addEventListener("click", () => {
  $("stage-done").classList.add("hidden");
  $("stage-doc").classList.remove("hidden");
});

refreshToken();
