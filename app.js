let map = null;
let marker = null;

async function fetchIpIntel(ip = "") {
  const base = ["https://ipwho.is", "/"].join("");
  const res = await fetch(`${base}${encodeURIComponent(ip)}`);
  return res.json();
}

function classifyNetwork(data) {
  const org = `${data.connection?.org || ""} ${data.connection?.isp || ""}`.toLowerCase();
  const cloudKeywords = ["amazon", "aws", "google", "microsoft", "azure", "digitalocean", "linode", "ovh", "hetzner", "vultr", "cloudflare", "tor", "vpn", "hosting"];
  const isHosting = cloudKeywords.some(k => org.includes(k));
  if (isHosting) return { label: "Cloud / Hosting / Infra", color: "var(--warn)" };
  return { label: "ISP / Residential / Enterprise", color: "var(--ok)" };
}

function updateMap(lat, lon, popupText) {
  if (!map) {
    map = L.map("map").setView([lat, lon], 10);
    L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
      attribution: "&copy; OpenStreetMap contributors"
    }).addTo(map);
    marker = L.marker([lat, lon]).addTo(map);
  } else {
    map.setView([lat, lon], 10);
    marker.setLatLng([lat, lon]);
  }
  marker.bindPopup(popupText).openPopup();
  setTimeout(() => map.invalidateSize(), 150);
}

async function runSingleLookup(ipQuery) {
  const resultsEl = document.getElementById("singleResults");
  resultsEl.classList.remove("hidden");

  document.getElementById("geoLocation").textContent = "Querying...";
  document.getElementById("geoCoords").textContent = "Querying...";
  document.getElementById("geoAsn").textContent = "Querying...";
  document.getElementById("geoRisk").textContent = "Analysing...";

  try {
    const data = await fetchIpIntel(ipQuery);
    if (!data.success) {
      document.getElementById("geoLocation").textContent = data.message || "Invalid or private IP";
      return;
    }

    document.getElementById("ipInput").value = data.ip;
    document.getElementById("geoLocation").textContent = `${data.city || "Unknown"}, ${data.region || ""} (${data.country})`;
    document.getElementById("geoCoords").textContent = `${data.latitude.toFixed(4)}, ${data.longitude.toFixed(4)} • ${data.timezone?.id || "UTC"}`;
    document.getElementById("geoAsn").textContent = data.connection?.asn ? `AS${data.connection.asn} — ${data.connection.org || data.connection.isp}` : "Unknown ASN";

    const risk = classifyNetwork(data);
    const riskEl = document.getElementById("geoRisk");
    riskEl.textContent = risk.label;
    riskEl.style.color = risk.color;

    updateMap(data.latitude, data.longitude, `<strong>${data.ip}</strong><br>${data.city}, ${data.country}`);

    const encodedIp = encodeURIComponent(data.ip);
    document.getElementById("pivotAbuse").href = `https://abuseipdb.com{encodedIp}`;
    document.getElementById("pivotVt").href = `https://virustotal.com{encodedIp}`;
    document.getElementById("pivotShodan").href = `https://shodan.io{encodedIp}`;
  } catch {
    document.getElementById("geoLocation").textContent = "Network error while querying API";
  }
}

document.getElementById("lookupBtn").addEventListener("click", () => {
  const ip = document.getElementById("ipInput").value.trim();
  if (!ip) return alert("Enter an IP address first.");
  runSingleLookup(ip);
});

document.getElementById("myIpBtn").addEventListener("click", () => {
  runSingleLookup("");
});

document.getElementById("bulkBtn").addEventListener("click", async () => {
  const raw = document.getElementById("bulkInput").value;
  const out = document.getElementById("bulkResults");
  const ipv4Regex = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;
  const ips = [...new Set(raw.match(ipv4Regex) || [])].slice(0, 10);

  if (!ips.length) return alert("No valid IPv4 addresses detected.");

  out.classList.remove("hidden");
  out.innerHTML = "<p>Enriching up to 10 IPs...</p>";

  const results = await Promise.all(ips.map(ip => fetchIpIntel(ip).catch(() => ({ ip, success: false }))));

  const rows = results.map(r => {
    if (!r.success) return `<tr><td>${r.ip}</td><td colspan="3">Lookup failed or reserved IP</td></tr>`;
    const risk = classifyNetwork(r);
    return `
      <tr>
        <td><strong>${r.ip}</strong></td>
        <td>${r.city || "-"}, ${r.country || "-"}</td>
        <td>${r.connection?.asn ? `AS${r.connection.asn} ${r.connection.org || ""}` : "-"}</td>
        <td style="color:${risk.color}">${risk.label}</td>
      </tr>
    `;
  }).join("");

  out.innerHTML = `
    <table class="bulk-table">
      <thead>
        <tr><th>IP Address</th><th>Location</th><th>ASN / Host</th><th>Classification</th></tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  `;
});

