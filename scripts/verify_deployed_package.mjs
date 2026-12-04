import crypto from "node:crypto";

const baseURL = (process.argv[2] || "https://magic-adblock-rules.pages.dev").replace(/\/$/, "");
const PUBLIC_KEY_BASE64 = "fmYT0ijQAYNWeuJArdW1BrpG6NauvzCZRvnoQypPqOc=";

async function fetchBytes(name) {
  const response = await fetch(`${baseURL}/${name}`, { cache: "no-store" });
  if (!response.ok) {
    throw new Error(`${name} returned HTTP ${response.status}`);
  }
  return Buffer.from(await response.arrayBuffer());
}

function sha256(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

const [manifestBytes, rulesBytes, whitelistBytes, changelogBytes] = await Promise.all([
  fetchBytes("manifest.json"),
  fetchBytes("rules.json"),
  fetchBytes("whitelist.json"),
  fetchBytes("changelog.json"),
]);
const manifest = JSON.parse(manifestBytes.toString("utf8"));

const hashes = {
  rulesSHA256: sha256(rulesBytes),
  whitelistSHA256: sha256(whitelistBytes),
  changelogSHA256: sha256(changelogBytes),
};
for (const [field, actual] of Object.entries(hashes)) {
  if (manifest[field] !== actual) {
    throw new Error(`${field} mismatch`);
  }
}

const header = [
  manifest.schema,
  manifest.rulesVersion,
  manifest.generatedAt,
  manifest.upstreamRepository,
  manifest.upstreamCommit,
  manifest.upstreamTag,
  manifest.rulesSHA256,
  manifest.whitelistSHA256,
  manifest.changelogSHA256,
  manifest.minimumAppVersion,
  String(manifest.ruleCount),
  String(manifest.whitelistCount),
  manifest.changelogSummary,
  manifest.signingKeyID,
  "",
].join("\n");
const payload = Buffer.concat([
  Buffer.from(header, "utf8"),
  rulesBytes,
  Buffer.from("\n", "utf8"),
  whitelistBytes,
  Buffer.from("\n", "utf8"),
  changelogBytes,
]);
const rawPublicKey = Buffer.from(PUBLIC_KEY_BASE64, "base64");
const spkiPublicKey = Buffer.concat([
  Buffer.from("302a300506032b6570032100", "hex"),
  rawPublicKey,
]);
const signatureValid = crypto.verify(
  null,
  payload,
  { key: spkiPublicKey, format: "der", type: "spki" },
  Buffer.from(manifest.releaseSignature, "base64"),
);
if (!signatureValid) {
  throw new Error("releaseSignature verification failed");
}

console.log(JSON.stringify({
  baseURL,
  rulesVersion: manifest.rulesVersion,
  ruleCount: manifest.ruleCount,
  signatureValid,
  hashes,
}, null, 2));
