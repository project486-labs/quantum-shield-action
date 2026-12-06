#!/usr/bin/env node
// PROJECT486 Quantum Shield — free post-quantum readiness scanner, CBOM generator, remediation and PQC toolkit (SCAN → FIX → VERIFY).
// @project486/quantum-shield 0.2.1 — Apache-2.0. Bundles @noble/post-quantum (MIT).
var __defProp = Object.defineProperty;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __esm = (fn, res, err) => function __init() {
  if (err) throw err[0];
  try {
    return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
  } catch (e) {
    throw err = [e], e;
  }
};
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};

// packages/quantum-shield/src/core/types.ts
function sortFindings(f) {
  return [...f].sort(
    (a, b) => severityRank(a.severity) - severityRank(b.severity) || (a.location?.file ?? "").localeCompare(b.location?.file ?? "") || (a.location?.line ?? 0) - (b.location?.line ?? 0) || a.id.localeCompare(b.id)
  );
}
function findingKey(f) {
  const l = f.location ?? {};
  return [f.id, f.algorithm ?? "", l.host ?? "", l.port ?? "", l.file ?? "", (l.snippet ?? "").trim().slice(0, 120)].join("|");
}
var TOOL, SEVERITY_ORDER, severityRank, atLeast;
var init_types = __esm({
  "packages/quantum-shield/src/core/types.ts"() {
    "use strict";
    TOOL = { name: "PROJECT486 Quantum Shield", version: "0.2.1" };
    SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
    severityRank = (s) => SEVERITY_ORDER.indexOf(s);
    atLeast = (s, threshold) => severityRank(s) <= severityRank(threshold);
  }
});

// packages/quantum-shield/src/core/catalog.ts
var KEX_REPL, SIG_REPL, CATALOG, TLS_GROUPS, PQ_TLS_GROUPS, isPqGroup, OIDS, CURVE_OIDS;
var init_catalog = __esm({
  "packages/quantum-shield/src/core/catalog.ts"() {
    "use strict";
    KEX_REPL = "Hybrid X25519MLKEM768 for TLS / mlkem768x25519-sha256 for SSH; ML-KEM (FIPS 203) for application key establishment";
    SIG_REPL = "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); keep classical signatures only where a hybrid/composite transition is required";
    CATALOG = {
      // ---- quantum-vulnerable public-key ----
      RSA: { id: "RSA", name: "RSA", primitive: "pke", quantum: "quantum-vulnerable", oid: "1.2.840.113549.1.1.1", note: "Factoring-based; broken by Shor's algorithm.", replacement: `${KEX_REPL}; ${SIG_REPL}` },
      "RSA-PSS": { id: "RSA-PSS", name: "RSA-PSS", primitive: "signature", quantum: "quantum-vulnerable", oid: "1.2.840.113549.1.1.10", note: "RSA signature; broken by Shor's algorithm.", replacement: SIG_REPL },
      "RSA-OAEP": { id: "RSA-OAEP", name: "RSA-OAEP", primitive: "pke", quantum: "quantum-vulnerable", note: "RSA encryption; recorded ciphertexts can be decrypted later (harvest now, decrypt later).", replacement: "ML-KEM (FIPS 203), optionally hybrid with X25519" },
      ECDSA: { id: "ECDSA", name: "ECDSA", primitive: "signature", quantum: "quantum-vulnerable", note: "Elliptic-curve signature; broken by Shor's algorithm.", replacement: SIG_REPL },
      ECDH: { id: "ECDH", name: "ECDH", primitive: "key-agree", quantum: "quantum-vulnerable", note: "Elliptic-curve key agreement; recorded traffic can be decrypted later.", replacement: KEX_REPL },
      X25519: { id: "X25519", name: "X25519", primitive: "key-agree", quantum: "quantum-vulnerable", curve: "Curve25519", note: "Modern classical key agreement; quantum-vulnerable on its own.", replacement: KEX_REPL },
      X448: { id: "X448", name: "X448", primitive: "key-agree", quantum: "quantum-vulnerable", curve: "Curve448", note: "Classical key agreement; quantum-vulnerable.", replacement: KEX_REPL },
      Ed25519: { id: "Ed25519", name: "Ed25519", primitive: "signature", quantum: "quantum-vulnerable", curve: "Edwards25519", oid: "1.3.101.112", note: "EdDSA signature; broken by Shor's algorithm.", replacement: SIG_REPL },
      Ed448: { id: "Ed448", name: "Ed448", primitive: "signature", quantum: "quantum-vulnerable", curve: "Edwards448", oid: "1.3.101.113", note: "EdDSA signature; broken by Shor's algorithm.", replacement: SIG_REPL },
      DH: { id: "DH", name: "Finite-field Diffie-Hellman", primitive: "key-agree", quantum: "quantum-vulnerable", note: "Discrete-log key agreement; broken by Shor's algorithm.", replacement: KEX_REPL },
      DSA: { id: "DSA", name: "DSA", primitive: "signature", quantum: "quantum-vulnerable", note: "Discrete-log signature; withdrawn for signing in FIPS 186-5 and quantum-vulnerable.", replacement: SIG_REPL },
      secp256k1: { id: "secp256k1", name: "ECDSA secp256k1", primitive: "signature", quantum: "quantum-vulnerable", curve: "secp256k1", note: "Curve used by Bitcoin/Ethereum; broken by Shor's algorithm.", replacement: SIG_REPL },
      "BLS12-381": { id: "BLS12-381", name: "BLS signatures (BLS12-381)", primitive: "signature", quantum: "quantum-vulnerable", curve: "BLS12-381", note: "Pairing-based signatures used for Ethereum consensus and signature aggregation; discrete-log based, broken by Shor's algorithm.", replacement: `${SIG_REPL}; Ethereum post-quantum research focuses on hash-based signatures with SNARK/STARK aggregation` },
      KZG: { id: "KZG", name: "KZG polynomial commitments", primitive: "other", quantum: "quantum-vulnerable", curve: "BLS12-381", note: "Pairing-based commitments (e.g. EIP-4844 blobs); binding relies on discrete-log assumptions that Shor's algorithm breaks.", replacement: "Hash-based commitments (FRI / STARK-style)" },
      // ---- post-quantum (FIPS 203/204/205) ----
      "ML-KEM-512": { id: "ML-KEM-512", name: "ML-KEM-512", primitive: "kem", quantum: "quantum-resistant", nistLevel: 1, parameterSet: "512", oid: "2.16.840.1.101.3.4.4.1", note: "FIPS 203 KEM, category 1." },
      "ML-KEM-768": { id: "ML-KEM-768", name: "ML-KEM-768", primitive: "kem", quantum: "quantum-resistant", nistLevel: 3, parameterSet: "768", oid: "2.16.840.1.101.3.4.4.2", note: "FIPS 203 KEM, category 3 (general-purpose default)." },
      "ML-KEM-1024": { id: "ML-KEM-1024", name: "ML-KEM-1024", primitive: "kem", quantum: "quantum-resistant", nistLevel: 5, parameterSet: "1024", oid: "2.16.840.1.101.3.4.4.3", note: "FIPS 203 KEM, category 5 (CNSA 2.0)." },
      "ML-DSA-44": { id: "ML-DSA-44", name: "ML-DSA-44", primitive: "signature", quantum: "quantum-resistant", nistLevel: 2, parameterSet: "44", oid: "2.16.840.1.101.3.4.3.17", note: "FIPS 204 signature, category 2." },
      "ML-DSA-65": { id: "ML-DSA-65", name: "ML-DSA-65", primitive: "signature", quantum: "quantum-resistant", nistLevel: 3, parameterSet: "65", oid: "2.16.840.1.101.3.4.3.18", note: "FIPS 204 signature, category 3." },
      "ML-DSA-87": { id: "ML-DSA-87", name: "ML-DSA-87", primitive: "signature", quantum: "quantum-resistant", nistLevel: 5, parameterSet: "87", oid: "2.16.840.1.101.3.4.3.19", note: "FIPS 204 signature, category 5 (CNSA 2.0)." },
      "SLH-DSA": { id: "SLH-DSA", name: "SLH-DSA", primitive: "signature", quantum: "quantum-resistant", note: "FIPS 205 stateless hash-based signature; conservative, large signatures." },
      LMS: { id: "LMS", name: "LMS", primitive: "signature", quantum: "quantum-resistant", note: "Stateful hash-based signature (SP 800-208); CNSA 2.0 for firmware signing." },
      XMSS: { id: "XMSS", name: "XMSS", primitive: "signature", quantum: "quantum-resistant", note: "Stateful hash-based signature (SP 800-208)." },
      // ---- hybrids ----
      X25519MLKEM768: { id: "X25519MLKEM768", name: "X25519MLKEM768", primitive: "kem", quantum: "hybrid", nistLevel: 3, note: "TLS 1.3 hybrid group (0x11EC): X25519 + ML-KEM-768. Deployed by major browsers and CDNs." },
      SecP256r1MLKEM768: { id: "SecP256r1MLKEM768", name: "SecP256r1MLKEM768", primitive: "kem", quantum: "hybrid", nistLevel: 3, note: "TLS 1.3 hybrid group (0x11EB): P-256 + ML-KEM-768." },
      SecP384r1MLKEM1024: { id: "SecP384r1MLKEM1024", name: "SecP384r1MLKEM1024", primitive: "kem", quantum: "hybrid", nistLevel: 5, note: "TLS 1.3 hybrid group (0x11ED): P-384 + ML-KEM-1024." },
      X25519Kyber768Draft00: { id: "X25519Kyber768Draft00", name: "X25519Kyber768Draft00", primitive: "kem", quantum: "hybrid", note: "Pre-standard Kyber draft group (0x6399); superseded by X25519MLKEM768.", replacement: "X25519MLKEM768" },
      "mlkem768x25519-sha256": { id: "mlkem768x25519-sha256", name: "mlkem768x25519-sha256", primitive: "kem", quantum: "hybrid", note: "SSH hybrid key exchange (OpenSSH 9.9+, default from 10.0)." },
      "sntrup761x25519-sha512": { id: "sntrup761x25519-sha512", name: "sntrup761x25519-sha512", primitive: "kem", quantum: "hybrid", note: "SSH hybrid key exchange with Streamlined NTRU Prime (OpenSSH 9.0+ default). Not a NIST standard; prefer mlkem768x25519-sha256 where available." },
      // ---- symmetric / hashes ----
      "AES-128": { id: "AES-128", name: "AES-128", primitive: "block-cipher", quantum: "quantum-weakened", nistLevel: 1, classicalBits: 128, note: "Grover's algorithm reduces the margin; NIST still accepts AES-128 (category 1). CNSA 2.0 requires AES-256.", replacement: "AES-256" },
      "AES-192": { id: "AES-192", name: "AES-192", primitive: "block-cipher", quantum: "quantum-resistant", nistLevel: 3, classicalBits: 192, note: "Adequate margin against Grover." },
      "AES-256": { id: "AES-256", name: "AES-256", primitive: "block-cipher", quantum: "quantum-resistant", nistLevel: 5, classicalBits: 256, note: "Adequate margin against Grover; CNSA 2.0." },
      "ChaCha20-Poly1305": { id: "ChaCha20-Poly1305", name: "ChaCha20-Poly1305", primitive: "ae", quantum: "quantum-resistant", classicalBits: 256, note: "256-bit AEAD; adequate margin against Grover." },
      "3DES": { id: "3DES", name: "Triple DES", primitive: "block-cipher", quantum: "classically-broken", classicalBits: 112, note: "64-bit block (Sweet32); disallowed for encryption by NIST after 2023.", replacement: "AES-256-GCM or ChaCha20-Poly1305" },
      DES: { id: "DES", name: "DES", primitive: "block-cipher", quantum: "classically-broken", classicalBits: 56, note: "56-bit key; brute-forceable today.", replacement: "AES-256-GCM" },
      RC4: { id: "RC4", name: "RC4", primitive: "stream-cipher", quantum: "classically-broken", note: "Biased keystream; prohibited in TLS (RFC 7465).", replacement: "AES-256-GCM or ChaCha20-Poly1305" },
      Blowfish: { id: "Blowfish", name: "Blowfish", primitive: "block-cipher", quantum: "classically-broken", note: "64-bit block cipher (Sweet32-style attacks).", replacement: "AES-256-GCM" },
      "AES-ECB": { id: "AES-ECB", name: "AES in ECB mode", primitive: "block-cipher", quantum: "classically-broken", note: "ECB leaks plaintext patterns regardless of key size.", replacement: "AES-256-GCM" },
      MD5: { id: "MD5", name: "MD5", primitive: "hash", quantum: "classically-broken", note: "Practical collisions; unsafe for signatures, certificates and integrity.", replacement: "SHA-256 / SHA-384 / SHA3-256" },
      "SHA-1": { id: "SHA-1", name: "SHA-1", primitive: "hash", quantum: "classically-broken", note: "Practical collisions (SHAttered, 2017); unsafe for signatures.", replacement: "SHA-256 / SHA-384" },
      "SHA-256": { id: "SHA-256", name: "SHA-256", primitive: "hash", quantum: "quantum-resistant", classicalBits: 128, note: "Fine for general use; CNSA 2.0 requires SHA-384 or SHA-512." },
      "SHA-384": { id: "SHA-384", name: "SHA-384", primitive: "hash", quantum: "quantum-resistant", note: "CNSA 2.0 hash." },
      "SHA-512": { id: "SHA-512", name: "SHA-512", primitive: "hash", quantum: "quantum-resistant", note: "CNSA 2.0 hash." }
    };
    TLS_GROUPS = {
      23: { name: "secp256r1", algorithm: "ECDH" },
      24: { name: "secp384r1", algorithm: "ECDH" },
      25: { name: "secp521r1", algorithm: "ECDH" },
      29: { name: "x25519", algorithm: "X25519" },
      30: { name: "x448", algorithm: "X448" },
      256: { name: "ffdhe2048", algorithm: "DH" },
      257: { name: "ffdhe3072", algorithm: "DH" },
      258: { name: "ffdhe4096", algorithm: "DH" },
      4587: { name: "SecP256r1MLKEM768", algorithm: "SecP256r1MLKEM768" },
      4588: { name: "X25519MLKEM768", algorithm: "X25519MLKEM768" },
      4589: { name: "SecP384r1MLKEM1024", algorithm: "SecP384r1MLKEM1024" },
      25497: { name: "X25519Kyber768Draft00", algorithm: "X25519Kyber768Draft00" }
    };
    PQ_TLS_GROUPS = [4588, 4587, 4589];
    isPqGroup = (g) => PQ_TLS_GROUPS.includes(g) || g === 25497;
    OIDS = {
      "1.2.840.113549.1.1.1": { name: "rsaEncryption", algorithm: "RSA" },
      "1.2.840.113549.1.1.4": { name: "md5WithRSAEncryption", algorithm: "RSA", hash: "MD5" },
      "1.2.840.113549.1.1.5": { name: "sha1WithRSAEncryption", algorithm: "RSA", hash: "SHA-1" },
      "1.2.840.113549.1.1.10": { name: "RSASSA-PSS", algorithm: "RSA-PSS" },
      "1.2.840.113549.1.1.11": { name: "sha256WithRSAEncryption", algorithm: "RSA", hash: "SHA-256" },
      "1.2.840.113549.1.1.12": { name: "sha384WithRSAEncryption", algorithm: "RSA", hash: "SHA-384" },
      "1.2.840.113549.1.1.13": { name: "sha512WithRSAEncryption", algorithm: "RSA", hash: "SHA-512" },
      "1.2.840.10045.2.1": { name: "id-ecPublicKey", algorithm: "ECDSA" },
      "1.2.840.10045.4.1": { name: "ecdsa-with-SHA1", algorithm: "ECDSA", hash: "SHA-1" },
      "1.2.840.10045.4.3.2": { name: "ecdsa-with-SHA256", algorithm: "ECDSA", hash: "SHA-256" },
      "1.2.840.10045.4.3.3": { name: "ecdsa-with-SHA384", algorithm: "ECDSA", hash: "SHA-384" },
      "1.2.840.10045.4.3.4": { name: "ecdsa-with-SHA512", algorithm: "ECDSA", hash: "SHA-512" },
      "1.2.840.10040.4.1": { name: "id-dsa", algorithm: "DSA" },
      "1.2.840.10040.4.3": { name: "dsa-with-sha1", algorithm: "DSA", hash: "SHA-1" },
      "1.2.840.113549.1.3.1": { name: "dhKeyAgreement", algorithm: "DH" },
      "1.3.101.110": { name: "X25519", algorithm: "X25519" },
      "1.3.101.111": { name: "X448", algorithm: "X448" },
      "1.3.101.112": { name: "Ed25519", algorithm: "Ed25519" },
      "1.3.101.113": { name: "Ed448", algorithm: "Ed448" },
      "2.16.840.1.101.3.4.4.1": { name: "id-alg-ml-kem-512", algorithm: "ML-KEM-512" },
      "2.16.840.1.101.3.4.4.2": { name: "id-alg-ml-kem-768", algorithm: "ML-KEM-768" },
      "2.16.840.1.101.3.4.4.3": { name: "id-alg-ml-kem-1024", algorithm: "ML-KEM-1024" },
      "2.16.840.1.101.3.4.3.17": { name: "id-ml-dsa-44", algorithm: "ML-DSA-44" },
      "2.16.840.1.101.3.4.3.18": { name: "id-ml-dsa-65", algorithm: "ML-DSA-65" },
      "2.16.840.1.101.3.4.3.19": { name: "id-ml-dsa-87", algorithm: "ML-DSA-87" },
      // SLH-DSA (FIPS 205) pure OIDs 2.16.840.1.101.3.4.3.20 .. 31
      "2.16.840.1.101.3.4.3.20": { name: "id-slh-dsa-sha2-128s", algorithm: "SLH-DSA" },
      "2.16.840.1.101.3.4.3.21": { name: "id-slh-dsa-sha2-128f", algorithm: "SLH-DSA" },
      "2.16.840.1.101.3.4.3.22": { name: "id-slh-dsa-sha2-192s", algorithm: "SLH-DSA" },
      "2.16.840.1.101.3.4.3.23": { name: "id-slh-dsa-sha2-192f", algorithm: "SLH-DSA" },
      "2.16.840.1.101.3.4.3.24": { name: "id-slh-dsa-sha2-256s", algorithm: "SLH-DSA" },
      "2.16.840.1.101.3.4.3.25": { name: "id-slh-dsa-sha2-256f", algorithm: "SLH-DSA" },
      "2.16.840.1.101.3.4.3.26": { name: "id-slh-dsa-shake-128s", algorithm: "SLH-DSA" },
      "2.16.840.1.101.3.4.3.27": { name: "id-slh-dsa-shake-128f", algorithm: "SLH-DSA" },
      "2.16.840.1.101.3.4.3.28": { name: "id-slh-dsa-shake-192s", algorithm: "SLH-DSA" },
      "2.16.840.1.101.3.4.3.29": { name: "id-slh-dsa-shake-192f", algorithm: "SLH-DSA" },
      "2.16.840.1.101.3.4.3.30": { name: "id-slh-dsa-shake-256s", algorithm: "SLH-DSA" },
      "2.16.840.1.101.3.4.3.31": { name: "id-slh-dsa-shake-256f", algorithm: "SLH-DSA" }
    };
    CURVE_OIDS = {
      "1.2.840.10045.3.1.7": "P-256",
      "1.3.132.0.34": "P-384",
      "1.3.132.0.35": "P-521",
      "1.3.132.0.10": "secp256k1",
      "1.2.840.10045.3.1.1": "P-192",
      "1.3.132.0.33": "P-224"
    };
  }
});

// packages/quantum-shield/src/core/risk.ts
function profileFromShelfLife(years) {
  return { ...DEFAULT_PROFILE, dataShelfLifeYears: years };
}
function contextualize(findings, profile2 = DEFAULT_PROFILE, now = /* @__PURE__ */ new Date()) {
  const year = now.getUTCFullYear();
  return findings.map((f) => {
    const base = f.baseSeverity ?? f.severity;
    if (f.quantum !== "quantum-vulnerable") return { ...f, baseSeverity: base };
    let sev;
    if (f.hndl) {
      const horizon = year + profile2.dataShelfLifeYears + profile2.migrationYears;
      sev = horizon >= POLICY_DISALLOW_YEAR ? "high" : horizon >= POLICY_DEPRECATE_YEAR ? "medium" : "low";
    } else {
      const horizon = year + profile2.systemLifetimeYears + profile2.migrationYears;
      sev = horizon >= POLICY_DISALLOW_YEAR ? "medium" : "low";
    }
    if (base === "critical") sev = "critical";
    return { ...f, severity: sev, baseSeverity: base };
  });
}
function moscaExplanation(profile2, now = /* @__PURE__ */ new Date()) {
  const y = now.getUTCFullYear();
  const h = y + profile2.dataShelfLifeYears + profile2.migrationYears;
  return `Data that must stay secret for ${profile2.dataShelfLifeYears} years, plus ${profile2.migrationYears} years to migrate, needs protection until about ${h}. NIST plans to deprecate quantum-vulnerable public-key algorithms after ${POLICY_DEPRECATE_YEAR} and disallow them after ${POLICY_DISALLOW_YEAR} (NIST IR 8547, initial public draft). ` + (h >= POLICY_DISALLOW_YEAR ? "Traffic recorded today could still be sensitive when quantum attacks become possible, so key exchange is rated high." : h >= POLICY_DEPRECATE_YEAR ? "Your window overlaps the deprecation period, so key exchange is rated medium." : "Your data's sensitivity ends before the deprecation period, so key exchange is rated low.");
}
function grade(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byRule = /* @__PURE__ */ new Map();
  for (const f of findings) {
    counts[f.severity]++;
    const k = `${f.id}|${f.severity}`;
    const e = byRule.get(k);
    if (e) e.n++;
    else byRule.set(k, { sev: f.severity, n: 1 });
  }
  let penalty = 0;
  for (const { sev, n } of byRule.values()) penalty += WEIGHTS[sev] * (1 + 0.25 * Math.min(n - 1, 8));
  const score = Math.max(0, Math.round(100 - penalty));
  const g = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  return {
    score,
    grade: g,
    counts,
    formula: "100 \u2212 \u03A3 per rule: weight \xD7 (1 + 0.25 \xD7 extra occurrences, max 8); weights critical 35, high 15, medium 6, low 2, info 0. A \u2265 90, B \u2265 75, C \u2265 60, D \u2265 40, F < 40."
  };
}
function policyFindings(observed, existing, policy2) {
  if (!policy2.approved) return [];
  const covered = new Set(existing.map((f) => f.algorithm).filter(Boolean));
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const o2 of observed) {
    if (policy2.approved.includes(o2.algorithm) || covered.has(o2.algorithm) || seen.has(o2.algorithm)) continue;
    const info = CATALOG[o2.algorithm];
    if (!info || info.quantum === "not-applicable") continue;
    seen.add(o2.algorithm);
    out.push({
      id: "QS-POLICY-CNSA2",
      title: `${info.name} is outside the CNSA 2.0 suite`,
      severity: "low",
      category: "configuration",
      algorithm: o2.algorithm,
      quantum: info.quantum,
      plain: `${info.name} is acceptable under NIST guidance but is not one of the CNSA 2.0 algorithms. This only matters if you must follow CNSA 2.0 (U.S. national security systems and their suppliers).`,
      recommendation: "Use ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512 where CNSA 2.0 applies.",
      fixability: "manual",
      location: o2.location,
      references: ["https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF"]
    });
  }
  return out;
}
var DEFAULT_PROFILE, POLICY_DEPRECATE_YEAR, POLICY_DISALLOW_YEAR, WEIGHTS, POLICIES;
var init_risk = __esm({
  "packages/quantum-shield/src/core/risk.ts"() {
    "use strict";
    init_catalog();
    DEFAULT_PROFILE = { dataShelfLifeYears: 10, systemLifetimeYears: 5, migrationYears: 3 };
    POLICY_DEPRECATE_YEAR = 2030;
    POLICY_DISALLOW_YEAR = 2035;
    WEIGHTS = { critical: 35, high: 15, medium: 6, low: 2, info: 0 };
    POLICIES = {
      nist: {
        id: "nist",
        name: "NIST PQC transition (default)",
        description: "FIPS 203/204/205 algorithms and hybrids are approved; quantum-vulnerable public-key algorithms are deprecated after 2030 and disallowed after 2035 (NIST IR 8547 ipd)."
      },
      cnsa2: {
        id: "cnsa2",
        name: "NSA CNSA 2.0 (reference profile)",
        description: "Reference check against the CNSA 2.0 algorithm suite: ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512. This is a self-check aid, not a certification or compliance claim.",
        approved: ["ML-KEM-1024", "ML-DSA-87", "LMS", "XMSS", "AES-256", "SHA-384", "SHA-512", "SecP384r1MLKEM1024"]
      }
    };
  }
});

// packages/quantum-shield/src/core/report.ts
function buildReport(input) {
  const profile2 = input.profile ?? DEFAULT_PROFILE;
  const policy2 = input.policy ?? "nist";
  const now = input.now ?? /* @__PURE__ */ new Date();
  let f = contextualize(input.findings, profile2, now);
  const observed = input.assets.filter((a) => a.algorithm).map((a) => ({ algorithm: a.algorithm, location: a.occurrences[0] }));
  f = [...f, ...policyFindings(observed, f, POLICIES[policy2])];
  const seen = /* @__PURE__ */ new Set();
  f = f.filter((x) => {
    const k = findingKey(x);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  f = sortFindings(f);
  const actionable = f.filter((x) => x.severity !== "info");
  const g = grade(f);
  return {
    tool: TOOL.name,
    version: TOOL.version,
    generatedAt: now.toISOString(),
    kind: input.kind,
    subject: input.subject,
    profile: profile2,
    policy: policy2,
    grade: g,
    pq: input.pq,
    summary: {
      total: actionable.length,
      auto: actionable.filter((x) => x.fixability === "auto").length,
      assisted: actionable.filter((x) => x.fixability === "assisted").length,
      manual: actionable.filter((x) => x.fixability === "manual").length,
      bySeverity: g.counts
    },
    findings: f,
    fixes: input.fixes ?? [],
    assets: input.assets,
    tls: input.tls,
    stats: input.stats,
    errors: input.errors,
    context: moscaExplanation(profile2, now)
  };
}
function compareReports(before, after) {
  const key = (f) => findingKey({ ...f, location: f.location ? { ...f.location, line: void 0, snippet: void 0 } : void 0 });
  const b = new Map(before.findings.map((f) => [key(f), f]));
  const a = new Map(after.findings.map((f) => [key(f), f]));
  return {
    resolved: [...b.entries()].filter(([k]) => !a.has(k)).map(([, f]) => f),
    remaining: [...a.entries()].filter(([k]) => b.has(k)).map(([, f]) => f),
    introduced: [...a.entries()].filter(([k]) => !b.has(k)).map(([, f]) => f),
    gradeBefore: before.grade,
    gradeAfter: after.grade
  };
}
function toMarkdown(r) {
  const out = [];
  out.push(`# Quantum Shield report \u2014 ${r.subject}`, "");
  out.push(`Generated ${r.generatedAt} by ${r.tool} ${r.version}. Policy: ${POLICIES[r.policy].name}.`, "");
  out.push(`**Grade ${r.grade.grade} (${r.grade.score}/100)** \u2014 ${r.summary.total} issue(s): ${r.summary.auto} automatic, ${r.summary.assisted} assisted, ${r.summary.manual} manual.`, "");
  if (r.pq) out.push(`**Post-quantum key exchange:** ${r.pq.status.replace(/-/g, " ")}${r.pq.group ? ` (${r.pq.group})` : ""}. ${r.pq.detail}`, "");
  out.push(`> ${r.context}`, "");
  out.push("| Severity | Issue | Where | Fix |", "|---|---|---|---|");
  for (const f of r.findings) out.push(`| ${f.severity} | ${f.title.replace(/\|/g, "\\|")} | ${loc(f).replace(/\|/g, "\\|")} | ${FIXLABEL[f.fixability]} |`);
  out.push("");
  for (const f of r.findings.filter((x) => x.severity !== "info")) {
    out.push(`## [${f.severity.toUpperCase()}] ${f.title}`, "");
    if (loc(f)) out.push(`Location: \`${loc(f)}\``, "");
    out.push(f.plain, "", `**What to do:** ${f.recommendation}`, "");
    if (f.evidence) out.push(`Evidence: ${f.evidence}`, "");
    if (f.references?.length) out.push(`References: ${f.references.join(", ")}`, "");
  }
  if (r.fixes.length) {
    out.push("## Proposed changes", "");
    for (const p of r.fixes) {
      out.push(`### ${p.title} \u2014 \`${p.file}\``, "");
      if (p.requires.length) out.push(`Requires: ${p.requires.join(" ")}`, "");
      out.push("```diff", p.diff.trimEnd(), "```", "");
    }
  }
  out.push("---", `Score formula: ${r.grade.formula}`, "", "Post-quantum readiness is not a guarantee of security against all future attacks.");
  return out.join("\n");
}
function toHtml(r) {
  const sevColor = { critical: "#b3261e", high: "#c4511a", medium: "#9a6b00", low: "#4a6a8a", info: "#5b6670" };
  const rows = r.findings.map(
    (f) => `<tr><td><span class="sev" style="color:${sevColor[f.severity]}">${esc(f.severity)}</span></td><td><b>${esc(f.title)}</b><div class="p">${esc(f.plain)}</div><div class="p"><i>What to do:</i> ${esc(f.recommendation)}</div>${f.evidence ? `<div class="e">${esc(f.evidence)}</div>` : ""}</td><td class="m">${esc(loc(f))}</td><td>${esc(FIXLABEL[f.fixability])}</td></tr>`
  ).join("");
  const fixes = r.fixes.map((p) => `<h3>${esc(p.title)} \u2014 <code>${esc(p.file)}</code></h3>${p.requires.length ? `<p class="p">Requires: ${esc(p.requires.join(" "))}</p>` : ""}<pre>${esc(p.diff)}</pre>`).join("");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Quantum Shield report \u2014 ${esc(r.subject)}</title>
<style>body{font:14px/1.5 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#111;background:#fff;max-width:1000px;margin:24px auto;padding:0 16px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}h3{font-size:14px;margin:18px 0 6px}.meta{color:#555;font-size:12px}.grade{display:inline-block;font-size:32px;font-weight:700;border:2px solid #111;padding:2px 14px;margin:12px 12px 0 0}table{width:100%;border-collapse:collapse;margin-top:8px}td,th{border-top:1px solid #ddd;padding:8px 6px;vertical-align:top;text-align:left}th{font-size:12px;color:#555}.sev{font-weight:700;text-transform:uppercase;font-size:11px}.p{color:#333;margin-top:3px}.e{color:#666;font-size:12px;margin-top:3px;font-family:ui-monospace,Menlo,monospace}.m{font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all}pre{background:#f6f6f6;padding:10px;overflow:auto;font-size:12px}blockquote{margin:12px 0;padding:8px 12px;border-left:3px solid #999;color:#333;background:#fafafa}@media print{pre{white-space:pre-wrap}}</style></head><body>
<h1>Quantum Shield report \u2014 ${esc(r.subject)}</h1><div class="meta">Generated ${esc(r.generatedAt)} \xB7 ${esc(r.tool)} ${esc(r.version)} \xB7 Policy: ${esc(POLICIES[r.policy].name)}</div>
<div><span class="grade">${esc(r.grade.grade)}</span><b>${r.grade.score}/100</b> \xB7 ${r.summary.total} issue(s): ${r.summary.auto} automatic, ${r.summary.assisted} assisted, ${r.summary.manual} manual</div>
${r.pq ? `<p><b>Post-quantum key exchange:</b> ${esc(r.pq.status.replace(/-/g, " "))}${r.pq.group ? ` (${esc(r.pq.group)})` : ""}. ${esc(r.pq.detail)}</p>` : ""}
<blockquote>${esc(r.context)}</blockquote>
<h2>Findings</h2><table><tr><th>Severity</th><th>Issue</th><th>Where</th><th>Fix</th></tr>${rows || `<tr><td colspan="4">No findings.</td></tr>`}</table>
${fixes ? `<h2>Proposed changes</h2>${fixes}` : ""}
<h2>Method</h2><p class="p">Score: ${esc(r.grade.formula)}</p><p class="p">Post-quantum readiness reduces risk from future quantum computers; it is not a guarantee against all attacks. Severity of quantum findings follows NIST IR 8547 (initial public draft) timelines and your data-retention context.</p>
</body></html>`;
}
var loc, FIXLABEL, esc;
var init_report = __esm({
  "packages/quantum-shield/src/core/report.ts"() {
    "use strict";
    init_types();
    init_risk();
    loc = (f) => {
      const l = f.location;
      if (!l) return "";
      if (l.file) return `${l.file}${l.line ? `:${l.line}` : ""}`;
      if (l.host) return `${l.host}:${l.port ?? 443}`;
      return "";
    };
    FIXLABEL = { auto: "Automatic fix available", assisted: "Fix available (check requirements)", manual: "Manual change" };
    esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c2) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c2]);
  }
});

// packages/quantum-shield/src/core/inventory.ts
function mergeAssets(assets) {
  const map = /* @__PURE__ */ new Map();
  for (const a of assets) {
    const k = [a.kind, a.algorithm ?? "", a.name, a.keySize ?? "", a.curve ?? "", a.key?.type ?? "", a.library?.version ?? ""].join("|");
    const e = map.get(k);
    if (e) {
      for (const o2 of a.occurrences) {
        if (!e.occurrences.some((x) => x.file === o2.file && x.line === o2.line && x.host === o2.host && x.port === o2.port)) e.occurrences.push(o2);
      }
      if (a.functions) e.functions = [.../* @__PURE__ */ new Set([...e.functions ?? [], ...a.functions])];
    } else map.set(k, { ...a, occurrences: [...a.occurrences], functions: a.functions ? [...a.functions] : void 0 });
  }
  return [...map.values()];
}
function slug(s) {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 80);
}
function uuid() {
  const b = new Uint8Array(16);
  globalThis.crypto.getRandomValues(b);
  b[6] = b[6] & 15 | 64;
  b[8] = b[8] & 63 | 128;
  const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
function occurrences(a) {
  const occ = a.occurrences.filter((o2) => o2.file || o2.host).slice(0, 500).map((o2) => {
    const x = { location: o2.file ?? `${o2.host}:${o2.port ?? 443}` };
    if (o2.line) x.line = o2.line;
    if (o2.column) x.offset = o2.column;
    return x;
  });
  return occ.length ? { evidence: { occurrences: occ } } : {};
}
function toCycloneDx(assetsIn, o2 = {}) {
  const assets = mergeAssets(assetsIn);
  const refs = /* @__PURE__ */ new Set();
  const ref = (base) => {
    let r = base;
    let i = 2;
    while (refs.has(r)) r = `${base}-${i++}`;
    refs.add(r);
    return r;
  };
  const algRefs = /* @__PURE__ */ new Map();
  const components = [];
  const algorithmComponent = (id2, name, extra = {}) => {
    const key = `${id2}|${name}|${extra.keySize ?? ""}|${extra.curve ?? ""}`;
    const existing = algRefs.get(key);
    if (existing) return existing;
    const info = CATALOG[id2];
    const r = ref(`crypto/algorithm/${slug(name)}${extra.keySize ? `-${extra.keySize}` : ""}`);
    algRefs.set(key, r);
    const props = {
      primitive: info ? CDX_PRIMITIVE[info.primitive] : "unknown",
      executionEnvironment: "unknown",
      implementationPlatform: "unknown",
      certificationLevel: ["none"],
      cryptoFunctions: (extra.functions ?? ["unknown"]).filter((f) => CDX_FUNCS.has(f))
    };
    if (!props.cryptoFunctions.length) props.cryptoFunctions = ["unknown"];
    if (info?.parameterSet) props.parameterSetIdentifier = info.parameterSet;
    else if (extra.keySize) props.parameterSetIdentifier = String(extra.keySize);
    if (extra.curve ?? info?.curve) props.curve = extra.curve ?? info?.curve;
    if (info?.nistLevel !== void 0) props.nistQuantumSecurityLevel = info.nistLevel;
    else if (info?.quantum === "quantum-vulnerable" || info?.quantum === "classically-broken") props.nistQuantumSecurityLevel = 0;
    if (info?.classicalBits) props.classicalSecurityLevel = info.classicalBits;
    const comp = {
      type: "cryptographic-asset",
      "bom-ref": r,
      name,
      cryptoProperties: { assetType: "algorithm", algorithmProperties: props, ...info?.oid ? { oid: info.oid } : {} },
      properties: [{ name: "project486:quantum-status", value: info?.quantum ?? "unknown" }]
    };
    components.push(comp);
    return r;
  };
  for (const a of assets) {
    if (a.kind === "algorithm") {
      const r = algorithmComponent(a.algorithm ?? a.name, a.name, a);
      const comp = components.find((c2) => c2["bom-ref"] === r);
      Object.assign(comp, occurrences(a));
    } else if (a.kind === "certificate" && a.certificate) {
      const keyRef = algorithmComponent(a.algorithm ?? "unknown", `${a.algorithm ?? "unknown"}${a.keySize ? `-${a.keySize}` : ""}${a.curve ? ` ${a.curve}` : ""}`, { keySize: a.keySize, curve: a.curve, functions: ["verify"] });
      const sigName = a.certificate.signatureAlgorithm;
      const sigRef = algorithmComponent(sigName.includes("RSA") ? "RSA" : sigName.includes("ecdsa") ? "ECDSA" : sigName, sigName, { functions: ["sign", "verify"] });
      components.push({
        type: "cryptographic-asset",
        "bom-ref": ref(`crypto/certificate/${slug(a.name)}`),
        name: a.name,
        cryptoProperties: {
          assetType: "certificate",
          certificateProperties: {
            subjectName: a.certificate.subject,
            issuerName: a.certificate.issuer,
            notValidBefore: a.certificate.notBefore,
            notValidAfter: a.certificate.notAfter,
            signatureAlgorithmRef: sigRef,
            subjectPublicKeyRef: keyRef,
            certificateFormat: "X.509",
            certificateExtension: "crt"
          }
        },
        ...occurrences(a)
      });
    } else if (a.kind === "protocol" && a.protocol) {
      const groupRefs = a.protocol.groups.map((g) => algorithmComponent(CATALOG[g] ? g : /25519/i.test(g) ? "X25519" : "ECDH", g, { functions: ["keygen"] }));
      components.push({
        type: "cryptographic-asset",
        "bom-ref": ref(`crypto/protocol/${slug(a.name)}`),
        name: a.name,
        cryptoProperties: {
          assetType: "protocol",
          protocolProperties: {
            type: a.protocol.type,
            version: a.protocol.versions.join(", "),
            cipherSuites: a.protocol.cipherSuites.map((cs) => ({ name: cs, algorithms: groupRefs }))
          }
        },
        properties: a.protocol.groups.map((g) => ({ name: "project486:key-exchange-group", value: g })),
        ...occurrences(a)
      });
    } else if (a.kind === "key" && a.key) {
      const algRef = algorithmComponent(a.algorithm ?? "unknown", `${a.algorithm ?? "unknown"}${a.keySize ? `-${a.keySize}` : ""}${a.curve ? ` ${a.curve}` : ""}`, { keySize: a.keySize, curve: a.curve });
      const rcm = { type: a.key.type, algorithmRef: algRef, format: a.key.format ?? "PEM" };
      if (a.keySize) rcm.size = a.keySize;
      components.push({
        type: "cryptographic-asset",
        "bom-ref": ref(`crypto/key/${slug(a.name)}`),
        name: a.name,
        cryptoProperties: { assetType: "related-crypto-material", relatedCryptoMaterialProperties: rcm },
        properties: a.key.encrypted !== void 0 ? [{ name: "project486:encrypted-at-rest", value: String(a.key.encrypted) }] : void 0,
        ...occurrences(a)
      });
    } else if (a.kind === "library" && a.library) {
      components.push({
        type: "library",
        "bom-ref": ref(`pkg/${slug(a.library.ecosystem)}/${slug(a.library.name)}`),
        name: a.library.name,
        ...a.library.version ? { version: a.library.version } : {},
        ...purl(a.library) ? { purl: purl(a.library) } : {},
        properties: [{ name: "project486:crypto-library", value: "true" }],
        ...occurrences(a)
      });
    }
  }
  for (const c2 of components) if (c2.properties === void 0) delete c2.properties;
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${o2.serial ?? uuid()}`,
    version: 1,
    metadata: {
      timestamp: o2.timestamp ?? (/* @__PURE__ */ new Date()).toISOString(),
      tools: { components: [{ type: "application", name: TOOL.name, version: TOOL.version, publisher: "PROJECT 486 Labs" }] },
      ...o2.subjectName ? { component: { type: "application", "bom-ref": "subject", name: o2.subjectName } } : {}
    },
    components
  };
}
function purl(l) {
  const type = { npm: "npm", pypi: "pypi", go: "golang", cargo: "cargo", maven: "maven", nuget: "nuget", gem: "gem", composer: "composer" }[l.ecosystem];
  if (!type) return void 0;
  let name = l.name;
  if (type === "maven") name = l.name.replace(":", "/");
  else if (type === "npm" && name.startsWith("@")) name = `%40${name.slice(1)}`;
  return `pkg:${type}/${name}${l.version ? `@${encodeURIComponent(l.version)}` : ""}`;
}
var CDX_PRIMITIVE, CDX_FUNCS;
var init_inventory = __esm({
  "packages/quantum-shield/src/core/inventory.ts"() {
    "use strict";
    init_catalog();
    init_types();
    CDX_PRIMITIVE = {
      pke: "pke",
      signature: "signature",
      kem: "kem",
      "key-agree": "key-agree",
      hash: "hash",
      ae: "ae",
      "block-cipher": "block-cipher",
      "stream-cipher": "stream-cipher",
      mac: "mac",
      kdf: "kdf",
      combiner: "combiner",
      other: "other"
    };
    CDX_FUNCS = /* @__PURE__ */ new Set(["generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify", "encapsulate", "decapsulate", "other", "unknown"]);
  }
});

// packages/quantum-shield/src/core/assess-tls.ts
function pqStatus(d) {
  const pref = d.pqPreferred?.outcome;
  const only = d.pqOnly?.outcome;
  const gname = (g) => g === null ? null : TLS_GROUPS[g]?.name ?? `0x${g.toString(16)}`;
  if (pref?.kind === "server-hello" && pref.group !== null && isPqGroup(pref.group))
    return { status: "hybrid-negotiated", group: gname(pref.group), detail: `Server selected ${gname(pref.group)} when offered hybrid and classical groups.` };
  if (pref?.kind === "hello-retry" && pref.group !== null && isPqGroup(pref.group))
    return { status: "hybrid-negotiated", group: gname(pref.group), detail: `Server asked for ${gname(pref.group)} (HelloRetryRequest).` };
  if (pref?.kind === "server-hello" && pref.version !== 772)
    return { status: "no-tls13", group: null, detail: "Server answered with TLS 1.2 or lower; hybrid key exchange needs TLS 1.3." };
  const onlyPq = (only?.kind === "server-hello" || only?.kind === "hello-retry") && only.group !== null && isPqGroup(only.group);
  if (onlyPq) return { status: "hybrid-supported-not-preferred", group: gname(only.group), detail: `Server supports ${gname(only.group)} but chose ${gname(pref && "group" in pref ? pref.group ?? null : null) ?? "a classical group"} when both were offered.` };
  if (pref?.kind === "server-hello" || pref?.kind === "hello-retry") {
    const chosen = gname(pref.group);
    return { status: "classical-only", group: chosen, detail: `Server selected ${chosen ?? "a classical group"}; offering only hybrid groups ${only?.kind === "alert" ? `was refused (alert ${only.description})` : `gave: ${describe(d.pqOnly)}`}.` };
  }
  return { status: "unknown", group: null, detail: `Could not determine: ${describe(d.pqPreferred)}` };
}
function describe(p) {
  if (!p) return "not run";
  const o2 = p.outcome;
  if (o2.kind === "alert") return `alert ${o2.description}`;
  if (o2.kind === "error") return o2.message;
  return `${o2.kind} group ${o2.group === null ? "none" : TLS_GROUPS[o2.group]?.name ?? o2.group}`;
}
function assessTls(d) {
  const f = [];
  const loc2 = { host: d.host, port: d.port };
  const pq2 = pqStatus(d);
  if (!d.negotiated && d.errors.length) {
    f.push({
      id: "QS-TLS-UNREACHABLE",
      title: "TLS connection failed",
      severity: "info",
      category: "protocol",
      quantum: "not-applicable",
      plain: `We could not complete a TLS handshake with ${d.host}:${d.port}. Results below may be incomplete.`,
      recommendation: "Check that the host serves HTTPS on this port.",
      fixability: "manual",
      location: loc2,
      evidence: d.errors.join("; ")
    });
  }
  if (pq2.status === "hybrid-negotiated") {
    f.push({
      id: "QS-TLS-KEX-HYBRID",
      title: `Post-quantum hybrid key exchange in use (${pq2.group})`,
      severity: "info",
      category: "key-exchange",
      algorithm: pq2.group === "X25519MLKEM768" ? "X25519MLKEM768" : pq2.group === "SecP256r1MLKEM768" ? "SecP256r1MLKEM768" : pq2.group === "SecP384r1MLKEM1024" ? "SecP384r1MLKEM1024" : void 0,
      quantum: "hybrid",
      plain: "Clients that support it get a key exchange combining a classical and a post-quantum algorithm (ML-KEM). Traffic recorded today stays protected even if quantum computers later break the classical part.",
      recommendation: "Keep it enabled. Older clients still fall back to classical key exchange; that is expected.",
      fixability: "manual",
      location: loc2,
      evidence: pq2.detail,
      references: [REF.mlkemTls, REF.fips203]
    });
  } else if (pq2.status === "hybrid-supported-not-preferred") {
    f.push({
      id: "QS-TLS-KEX-PQ-NOT-PREFERRED",
      title: "Hybrid post-quantum key exchange supported but not preferred",
      severity: "medium",
      baseSeverity: "medium",
      category: "key-exchange",
      algorithm: "X25519",
      quantum: "quantum-vulnerable",
      hndl: true,
      plain: "The server can do post-quantum key exchange, but when a browser offers both it picks the classical one, so most visitors are not protected.",
      recommendation: "Put X25519MLKEM768 first in the server's group preference list (e.g. nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;).",
      fixability: "auto",
      location: loc2,
      evidence: pq2.detail,
      references: [REF.mlkemTls]
    });
  } else if (pq2.status === "classical-only" || pq2.status === "no-tls13") {
    const g = d.negotiated?.group ?? pq2.group ?? "classical ECDHE";
    f.push({
      id: "QS-TLS-KEX-CLASSICAL",
      title: "Key exchange is not quantum-safe",
      severity: "high",
      baseSeverity: "high",
      category: "key-exchange",
      algorithm: /25519/i.test(g) ? "X25519" : /ffdhe|DH/i.test(g) ? "DH" : "ECDH",
      quantum: "quantum-vulnerable",
      hndl: true,
      plain: `Connections use ${g}, a classical key exchange. Someone who records this encrypted traffic today could decrypt it later with a large quantum computer ("harvest now, decrypt later").`,
      recommendation: pq2.status === "no-tls13" ? "Enable TLS 1.3 first, then the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, or a CDN that supports it)." : "Enable the hybrid group X25519MLKEM768 (needs OpenSSL 3.5+ / a TLS library with ML-KEM, or a CDN that supports it).",
      fixability: "auto",
      location: loc2,
      evidence: pq2.detail,
      references: [REF.mlkemTls, REF.ir8547]
    });
  }
  if (d.versions.TLSv1 || d.versions["TLSv1.1"]) {
    const which2 = [d.versions.TLSv1 ? "TLS 1.0" : null, d.versions["TLSv1.1"] ? "TLS 1.1" : null].filter(Boolean).join(" and ");
    f.push({
      id: "QS-TLS-LEGACY-VERSION",
      title: `${which2} still enabled`,
      severity: "high",
      category: "protocol",
      quantum: "classically-broken",
      plain: `${which2} are deprecated (RFC 8996) and weaker than TLS 1.2/1.3 even without quantum computers.`,
      recommendation: "Allow only TLS 1.2 and TLS 1.3.",
      fixability: "auto",
      location: loc2,
      references: [REF.rfc8996]
    });
  }
  if (d.versions["TLSv1.3"] === false) {
    f.push({
      id: "QS-TLS-NO-TLS13",
      title: "TLS 1.3 not supported",
      severity: "medium",
      category: "protocol",
      quantum: "not-applicable",
      plain: "Post-quantum hybrid key exchange is only available in TLS 1.3.",
      recommendation: "Enable TLS 1.3.",
      fixability: "auto",
      location: loc2
    });
  }
  if (d.rsaKeyTransport) {
    f.push({
      id: "QS-TLS-RSA-KEY-TRANSPORT",
      title: "RSA key transport accepted (no forward secrecy)",
      severity: "high",
      category: "key-exchange",
      algorithm: "RSA",
      quantum: "quantum-vulnerable",
      hndl: true,
      plain: "The server accepts TLS 1.2 cipher suites where the session key is encrypted with the certificate's RSA key. Anyone who later obtains that key \u2014 by theft or by a quantum computer \u2014 can decrypt all recorded sessions.",
      recommendation: "Disable non-ECDHE suites (allow only ECDHE/TLS 1.3 suites).",
      fixability: "auto",
      location: loc2
    });
  }
  if (d.tripleDes) {
    f.push({
      id: "QS-TLS-3DES",
      title: "3DES cipher suites accepted",
      severity: "high",
      category: "symmetric",
      algorithm: "3DES",
      quantum: "classically-broken",
      plain: "3DES has a 64-bit block size and is vulnerable to the Sweet32 attack.",
      recommendation: "Remove 3DES from the cipher list.",
      fixability: "auto",
      location: loc2
    });
  }
  const leaf = d.certificates[0];
  if (leaf) {
    const k = leaf.key;
    const keyAlg = k.algorithm;
    const info = CATALOG[keyAlg];
    if (keyAlg === "RSA" && (k.bits ?? 0) < 2048) {
      f.push({
        id: "QS-CERT-RSA-WEAK",
        title: `Certificate key is RSA-${k.bits}`,
        severity: "critical",
        category: "certificate",
        algorithm: "RSA",
        quantum: "quantum-vulnerable",
        plain: "RSA keys shorter than 2048 bits can be factored with classical computers today.",
        recommendation: "Issue a new certificate with ECDSA P-256 or RSA-3072, and plan ML-DSA certificates when your CA and clients support them.",
        fixability: "manual",
        location: loc2,
        evidence: leaf.subject
      });
    } else if (info?.quantum === "quantum-vulnerable") {
      f.push({
        id: "QS-CERT-SIG-CLASSICAL",
        title: `Certificate uses ${keyAlg}${k.bits ? `-${k.bits}` : ""}${k.curve ? ` (${k.curve})` : ""}`,
        severity: "medium",
        baseSeverity: "medium",
        category: "certificate",
        algorithm: keyAlg,
        quantum: "quantum-vulnerable",
        hndl: false,
        plain: "Your certificate proves the site's identity with a classical signature. A future quantum computer could forge it, but only while it is valid \u2014 this is less urgent than key exchange and depends on your certificate authority offering post-quantum (ML-DSA) certificates.",
        recommendation: "No action needed today beyond normal renewal. Track your CA's ML-DSA / composite certificate roadmap and keep certificate lifetimes short.",
        fixability: "manual",
        location: loc2,
        evidence: `${leaf.subject} \u2014 key ${keyAlg}${k.bits ? ` ${k.bits} bit` : ""}, signed with ${leaf.signatureName}`,
        references: [REF.fips204]
      });
    }
    for (const c2 of d.certificates) {
      if (c2.signatureHash === "SHA-1" || c2.signatureHash === "MD5") {
        if (c2.selfIssued && c2 !== leaf) continue;
        f.push({
          id: "QS-CERT-WEAK-HASH",
          title: `Certificate signed with ${c2.signatureName}`,
          severity: "high",
          category: "certificate",
          algorithm: c2.signatureHash,
          quantum: "classically-broken",
          plain: `${c2.signatureHash} signatures can be forged with today's computers.`,
          recommendation: "Re-issue the certificate with a SHA-256 or stronger signature.",
          fixability: "manual",
          location: loc2,
          evidence: c2.subject
        });
      }
    }
    if (leaf.daysRemaining < 0) {
      f.push({ id: "QS-CERT-EXPIRED", title: "Certificate expired", severity: "critical", category: "certificate", quantum: "not-applicable", plain: `The certificate expired on ${leaf.notAfter.slice(0, 10)}.`, recommendation: "Renew the certificate now.", fixability: "manual", location: loc2 });
    } else if (leaf.daysRemaining < 14) {
      f.push({ id: "QS-CERT-EXPIRING", title: `Certificate expires in ${leaf.daysRemaining} days`, severity: "medium", category: "certificate", quantum: "not-applicable", plain: `The certificate expires on ${leaf.notAfter.slice(0, 10)}.`, recommendation: "Renew soon or enable automatic renewal.", fixability: "manual", location: loc2 });
    }
  }
  if (d.trusted === false) {
    f.push({
      id: "QS-CERT-UNTRUSTED",
      title: "Certificate not trusted",
      severity: "high",
      category: "certificate",
      quantum: "not-applicable",
      plain: "Browsers will show a security warning for this certificate.",
      recommendation: "Use a certificate from a publicly trusted CA and serve the full chain.",
      fixability: "manual",
      location: loc2,
      evidence: d.trustError ?? void 0
    });
  }
  if (d.hostnameMatch === false) {
    f.push({ id: "QS-CERT-NAME-MISMATCH", title: "Certificate does not match the host name", severity: "high", category: "certificate", quantum: "not-applicable", plain: `The certificate is not valid for ${d.host}.`, recommendation: "Add the host name to the certificate's subject alternative names.", fixability: "manual", location: loc2 });
  }
  if (d.hsts && !d.hsts.present) {
    f.push({
      id: "QS-HTTP-NO-HSTS",
      title: "No HSTS header",
      severity: "low",
      category: "hygiene",
      quantum: "not-applicable",
      plain: "Without HSTS, a first visit over plain HTTP can be downgraded by an attacker on the network.",
      recommendation: 'Send "Strict-Transport-Security: max-age=31536000; includeSubDomains".',
      fixability: "auto",
      location: loc2,
      references: [REF.rfc6797]
    });
  }
  const assets = [];
  const at = `${d.host}:${d.port}`;
  if (d.negotiated) {
    const versions = Object.entries(d.versions).filter(([, v]) => v).map(([k]) => k);
    assets.push({
      kind: "protocol",
      name: `TLS ${at}`,
      protocol: {
        type: "tls",
        versions: versions.length ? versions : [d.negotiated.protocol ?? "unknown"],
        cipherSuites: d.negotiated.cipher ? [d.negotiated.cipher] : [],
        groups: [d.negotiated.group, pq2.status === "hybrid-negotiated" || pq2.status === "hybrid-supported-not-preferred" ? pq2.group : null].filter((x) => !!x)
      },
      occurrences: [{ host: d.host, port: d.port }]
    });
    if (d.negotiated.group) {
      const gAlg = /25519/i.test(d.negotiated.group) ? "X25519" : "ECDH";
      assets.push({ kind: "algorithm", algorithm: gAlg, name: d.negotiated.group, functions: ["keygen"], occurrences: [{ host: d.host, port: d.port }] });
    }
    if (pq2.group && (pq2.status === "hybrid-negotiated" || pq2.status === "hybrid-supported-not-preferred")) {
      assets.push({ kind: "algorithm", algorithm: pq2.group, name: pq2.group, functions: ["encapsulate", "decapsulate"], occurrences: [{ host: d.host, port: d.port }] });
    }
  }
  for (const c2 of d.certificates) {
    assets.push({
      kind: "certificate",
      name: c2.subject || c2.serial,
      algorithm: c2.key.algorithm,
      keySize: c2.key.bits,
      curve: c2.key.curve,
      certificate: { subject: c2.subject, issuer: c2.issuer, notBefore: c2.notBefore, notAfter: c2.notAfter, signatureAlgorithm: c2.signatureName },
      occurrences: [{ host: d.host, port: d.port }]
    });
  }
  return { findings: f, assets, pq: pq2 };
}
var REF;
var init_assess_tls = __esm({
  "packages/quantum-shield/src/core/assess-tls.ts"() {
    "use strict";
    init_catalog();
    REF = {
      mlkemTls: "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/",
      ir8547: "https://csrc.nist.gov/pubs/ir/8547/ipd",
      fips203: "https://csrc.nist.gov/pubs/fips/203/final",
      fips204: "https://csrc.nist.gov/pubs/fips/204/final",
      rfc8996: "https://www.rfc-editor.org/rfc/rfc8996",
      rfc6797: "https://www.rfc-editor.org/rfc/rfc6797"
    };
  }
});

// packages/quantum-shield/src/core/assess-ssh.ts
function opensshVersion(banner) {
  const m = banner?.match(/OpenSSH_(\d+)\.(\d+)/);
  return m ? [Number(m[1]), Number(m[2])] : null;
}
function assessSsh(d) {
  const f = [];
  const loc2 = { host: d.host, port: d.port };
  if (d.error) {
    f.push({ id: "QS-SSH-UNREACHABLE", title: "SSH handshake failed", severity: "info", category: "protocol", quantum: "not-applicable", plain: `Could not read the SSH key-exchange offer from ${d.host}:${d.port}.`, recommendation: "Check host and port.", fixability: "manual", location: loc2, evidence: d.error });
    return { findings: f, assets: [] };
  }
  const pq2 = d.kex.filter((k) => PQ.includes(k));
  const ver = opensshVersion(d.banner);
  if (pq2.length) {
    f.push({ id: "QS-SSH-KEX-HYBRID", title: `Post-quantum hybrid SSH key exchange offered (${pq2.join(", ")})`, severity: "info", category: "key-exchange", algorithm: pq2.includes("mlkem768x25519-sha256") ? "mlkem768x25519-sha256" : "sntrup761x25519-sha512", quantum: "hybrid", plain: "Clients that support these methods (OpenSSH 9.0+/9.9+) get quantum-resistant session keys.", recommendation: pq2.includes("mlkem768x25519-sha256") ? "Keep it." : "Upgrade to OpenSSH 9.9+ to also offer the NIST-standard mlkem768x25519-sha256.", fixability: "manual", location: loc2, evidence: d.banner ?? void 0 });
  } else {
    f.push({ id: "QS-SSH-KEX-CLASSICAL", title: "SSH key exchange is not quantum-safe", severity: "high", baseSeverity: "high", category: "key-exchange", algorithm: d.kex.some((k) => k.includes("25519")) ? "X25519" : "ECDH", quantum: "quantum-vulnerable", hndl: true, plain: "The server offers only classical key exchange, so recorded SSH sessions (including any data or credentials typed in them) could be decrypted by a future quantum computer.", recommendation: ver && (ver[0] > 9 || ver[0] === 9 && ver[1] >= 9) ? "Add mlkem768x25519-sha256 to KexAlgorithms (or remove the KexAlgorithms override to use the defaults)." : "Upgrade OpenSSH to 9.9+ (mlkem768x25519-sha256; default in 10.0). On 9.0\u20139.8 enable sntrup761x25519-sha512@openssh.com.", fixability: "assisted", location: loc2, evidence: `${d.banner ?? ""} kex: ${d.kex.join(",")}` });
  }
  const wk = d.kex.filter((k) => WEAK_KEX.includes(k));
  if (wk.length) f.push({ id: "QS-SSH-WEAK-KEX", title: `Weak SSH key exchange offered: ${wk.join(", ")}`, severity: "high", category: "key-exchange", quantum: "classically-broken", plain: "SHA-1 / small-group Diffie-Hellman methods are deprecated.", recommendation: "Remove them from KexAlgorithms.", fixability: "assisted", location: loc2 });
  const sha1 = d.hostKey.filter((k) => k === "ssh-rsa" || k === "ssh-dss");
  if (sha1.length) f.push({ id: "QS-SSH-SHA1-SIG", title: `SHA-1 host-key signatures offered: ${sha1.join(", ")}`, severity: "high", category: "signature", algorithm: "SHA-1", quantum: "classically-broken", plain: "ssh-rsa / ssh-dss use SHA-1 signatures.", recommendation: "Offer rsa-sha2-512/256 or ssh-ed25519 only.", fixability: "assisted", location: loc2 });
  const wc = d.ciphers.filter((c2) => WEAK_CIPHERS.includes(c2));
  if (wc.length) f.push({ id: "QS-SSH-WEAK-CIPHER", title: `Weak SSH ciphers offered: ${wc.join(", ")}`, severity: "high", category: "symmetric", quantum: "classically-broken", plain: "Deprecated ciphers are enabled.", recommendation: "Remove them from Ciphers.", fixability: "assisted", location: loc2 });
  const wm = d.macs.filter((c2) => WEAK_MACS.includes(c2));
  if (wm.length) f.push({ id: "QS-SSH-WEAK-MAC", title: `Weak SSH MACs offered: ${wm.join(", ")}`, severity: "medium", category: "symmetric", quantum: "classically-broken", plain: "Deprecated MAC algorithms are enabled.", recommendation: "Remove them from MACs.", fixability: "assisted", location: loc2 });
  const hk = d.hostKey.filter((k) => /rsa|ecdsa|ed25519|dss/.test(k));
  if (hk.length) f.push({ id: "QS-SSH-HOSTKEY-CLASSICAL", title: "SSH host keys are classical", severity: "low", baseSeverity: "low", category: "signature", algorithm: hk.some((k) => k.includes("ed25519")) ? "Ed25519" : hk.some((k) => k.includes("ecdsa")) ? "ECDSA" : "RSA", quantum: "quantum-vulnerable", hndl: false, plain: "Server authentication uses classical signatures. Forgery would need a working quantum computer at connection time, so this is lower priority than key exchange; OpenSSH has no standardized post-quantum host keys yet.", recommendation: "No action today; track OpenSSH post-quantum signature support.", fixability: "manual", location: loc2, evidence: hk.join(",") });
  const assets = [{ kind: "protocol", name: `SSH ${d.host}:${d.port}`, protocol: { type: "ssh", versions: ["2.0"], cipherSuites: d.ciphers.slice(0, 12), groups: d.kex.slice(0, 12) }, occurrences: [loc2] }];
  if (pq2.length) assets.push({ kind: "algorithm", algorithm: pq2.includes("mlkem768x25519-sha256") ? "mlkem768x25519-sha256" : "sntrup761x25519-sha512", name: pq2[0], functions: ["encapsulate", "decapsulate"], occurrences: [loc2] });
  return { findings: f, assets };
}
var PQ, WEAK_KEX, WEAK_CIPHERS, WEAK_MACS;
var init_assess_ssh = __esm({
  "packages/quantum-shield/src/core/assess-ssh.ts"() {
    "use strict";
    PQ = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"];
    WEAK_KEX = ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"];
    WEAK_CIPHERS = ["3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc"];
    WEAK_MACS = ["hmac-md5", "hmac-md5-96", "hmac-sha1-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com", "hmac-sha1-96-etm@openssh.com"];
  }
});

// packages/quantum-shield/src/core/scan/rules.ts
function num(s) {
  if (!s) return void 0;
  const n = Number(s);
  return Number.isFinite(n) ? n : void 0;
}
function langOf(path5) {
  const p = path5.toLowerCase();
  const ext2 = p.slice(p.lastIndexOf(".") + 1);
  if (["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx"].includes(ext2)) return "js";
  if (ext2 === "py") return "py";
  if (ext2 === "go") return "go";
  if (["java", "kt", "kts", "scala", "groovy"].includes(ext2)) return "jvm";
  if (ext2 === "cs") return "cs";
  if (ext2 === "rs") return "rust";
  if (["c", "h", "cc", "cpp", "cxx", "hpp", "hh", "m", "mm"].includes(ext2)) return "c";
  if (ext2 === "php") return "php";
  if (ext2 === "rb") return "ruby";
  if (ext2 === "swift") return "swift";
  if (ext2 === "sol") return "sol";
  return null;
}
function isCommentLine(line, lang) {
  const t = line.trimStart();
  if (t.startsWith("//") || t.startsWith("/*") || t.startsWith("* ") || t === "*") return lang !== "py" && lang !== "ruby";
  if (t.startsWith("#")) return lang === "py" || lang === "ruby" || lang === "php";
  return false;
}
var lc, nodeKeyType, jwtAlg, javaAlg, cipherName, CODE_RULES;
var init_rules = __esm({
  "packages/quantum-shield/src/core/scan/rules.ts"() {
    "use strict";
    lc = (s) => (s ?? "").toLowerCase();
    nodeKeyType = (t) => ({ rsa: "RSA", "rsa-pss": "RSA-PSS", ec: "ECDSA", dsa: "DSA", dh: "DH", ed25519: "Ed25519", ed448: "Ed448", x25519: "X25519", x448: "X448" })[lc(t)] ?? null;
    jwtAlg = (a) => {
      const x = a.toUpperCase();
      if (x.startsWith("RS")) return "RSA";
      if (x.startsWith("PS")) return "RSA-PSS";
      if (x.startsWith("ES")) return x === "ES256K" ? "secp256k1" : "ECDSA";
      if (x === "EDDSA") return "Ed25519";
      return null;
    };
    javaAlg = (a) => {
      const x = a.toUpperCase();
      if (x === "RSA" || x.startsWith("RSA/")) return "RSA";
      if (x === "EC" || x === "ECDSA") return "ECDSA";
      if (x === "ECDH") return "ECDH";
      if (x === "DSA") return "DSA";
      if (x === "DH" || x === "DIFFIEHELLMAN") return "DH";
      if (x === "ED25519" || x === "EDDSA") return "Ed25519";
      if (x === "ED448") return "Ed448";
      if (x === "X25519" || x === "XDH") return "X25519";
      if (x === "X448") return "X448";
      if (x === "DES" || x.startsWith("DES/")) return "DES";
      if (x.startsWith("DESEDE") || x.startsWith("TRIPLEDES")) return "3DES";
      if (x.startsWith("RC4") || x === "ARCFOUR") return "RC4";
      if (x.startsWith("BLOWFISH")) return "Blowfish";
      if (/^AES(_\d+)?\/ECB/.test(x)) return "AES-ECB";
      if (x === "MD5") return "MD5";
      if (x === "SHA-1" || x === "SHA1" || x === "SHA") return "SHA-1";
      return null;
    };
    cipherName = (c2) => {
      const x = lc(c2);
      if (/^des-ede3|^des3|^3des|^tripledes/.test(x)) return "3DES";
      if (/^des(-|$)/.test(x)) return "DES";
      if (/^rc4|^arcfour/.test(x)) return "RC4";
      if (/^bf-|^blowfish/.test(x)) return "Blowfish";
      if (/^aes-?(128|192|256)?-?ecb/.test(x)) return "AES-ECB";
      if (/^aes-?128/.test(x)) return "AES-128";
      return null;
    };
    CODE_RULES = [
      // ---------------- JavaScript / TypeScript ----------------
      { id: "js-generatekeypair", langs: ["js"], re: /\bgenerateKeyPair(?:Sync)?\s*\(\s*['"`]([a-z0-9-]+)['"`]/g, alg: (m) => nodeKeyType(m[1]), usage: "keygen", api: "crypto.generateKeyPair" },
      { id: "js-modulus", langs: ["js"], re: /\bmodulusLength\s*:\s*(\d{3,5})/g, alg: "RSA", usage: "keygen", keySize: (m) => Number(m[1]), api: "RSA modulusLength" },
      { id: "js-createecdh", langs: ["js"], re: /\bcreateECDH\s*\(/g, alg: "ECDH", usage: "kex", api: "crypto.createECDH" },
      { id: "js-createdh", langs: ["js"], re: /\bcreateDiffieHellman(?:Group)?\s*\(/g, alg: "DH", usage: "kex", api: "crypto.createDiffieHellman" },
      { id: "js-publicencrypt", langs: ["js"], re: /\b(?:publicEncrypt|privateDecrypt)\s*\(/g, alg: "RSA", usage: "encrypt", api: "crypto.publicEncrypt / privateDecrypt" },
      { id: "js-subtle", langs: ["js"], re: /\bsubtle\.(?:generateKey|importKey|deriveKey|deriveBits|encrypt|decrypt|sign|verify|wrapKey|unwrapKey)\s*\([^;]{0,240}?\bname\s*:\s*['"`](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)['"`]/g, alg: (m) => ({ "RSA-OAEP": "RSA-OAEP", "RSASSA-PKCS1-v1_5": "RSA", "RSA-PSS": "RSA-PSS", ECDSA: "ECDSA", ECDH: "ECDH", Ed25519: "Ed25519", X25519: "X25519" })[m[1]] ?? null, usage: "keygen", api: "WebCrypto subtle" },
      { id: "js-createhash-weak", langs: ["js"], re: /\bcreate(?:Hash|Hmac)\s*\(\s*['"`](md5|sha1|sha-1)['"`]/gi, alg: (m) => lc(m[1]) === "md5" ? "MD5" : "SHA-1", usage: "hash", api: "crypto.createHash" },
      { id: "js-cipher", langs: ["js"], re: /\bcreate(?:Cipher|Decipher)(?:iv)?\s*\(\s*['"`]([a-z0-9-]+)['"`]/gi, alg: (m) => cipherName(m[1]), usage: "cipher", api: "crypto.createCipheriv" },
      { id: "js-jwt-alg", langs: ["js"], re: /\balg(?:orithm)?s?\s*:\s*\[?\s*['"`]((?:RS|PS|ES)(?:256|384|512)K?|EdDSA)['"`]/g, alg: (m) => jwtAlg(m[1]), usage: "jwt", api: "JWT signature algorithm" },
      { id: "js-forge-rsa", langs: ["js"], re: /\bforge\.pki\.rsa\.generateKeyPair\s*\(/g, alg: "RSA", usage: "keygen", api: "node-forge RSA" },
      { id: "js-elliptic", langs: ["js"], re: /\bnew\s+(?:EC|elliptic\.ec)\s*\(\s*['"`](secp256k1|p256|p384|p521|ed25519|curve25519)['"`]/gi, alg: (m) => lc(m[1]) === "secp256k1" ? "secp256k1" : lc(m[1]) === "ed25519" ? "Ed25519" : lc(m[1]) === "curve25519" ? "X25519" : "ECDSA", usage: "keygen", api: "elliptic" },
      { id: "js-noble-curves", langs: ["js"], re: /\b(secp256k1|p256|p384|p521|ed25519|x25519)\.(?:sign|getPublicKey|getSharedSecret|keygen|utils\.randomPrivateKey|utils\.randomSecretKey)\s*\(/g, alg: (m) => ({ secp256k1: "secp256k1", p256: "ECDSA", p384: "ECDSA", p521: "ECDSA", ed25519: "Ed25519", x25519: "X25519" })[m[1]] ?? null, usage: "keygen", api: "@noble/curves" },
      { id: "js-tweetnacl", langs: ["js"], re: /\bnacl\.(sign|box)\.keyPair\s*\(/g, alg: (m) => m[1] === "sign" ? "Ed25519" : "X25519", usage: "keygen", api: "tweetnacl" },
      { id: "js-solana-keypair", langs: ["js"], re: /\bKeypair\.(?:generate|fromSecretKey|fromSeed)\s*\(/g, alg: "Ed25519", usage: "keygen", api: "@solana/web3.js Keypair (Ed25519)" },
      { id: "js-tls-minversion", langs: ["js"], re: /\bminVersion\s*:\s*['"`](TLSv1(?:\.1)?)['"`]/g, alg: "TLS-LEGACY", usage: "protocol", api: "tls minVersion" },
      { id: "js-tls-secureprotocol", langs: ["js"], re: /\bsecureProtocol\s*:\s*['"`](TLSv1_method|TLSv1_1_method|SSLv3_method|SSLv23_method)['"`]/g, alg: "TLS-LEGACY", usage: "protocol", api: "tls secureProtocol" },
      { id: "js-ecdhcurve", langs: ["js"], re: /\becdhCurve\s*:\s*['"`]([A-Za-z0-9:_-]+)['"`]/g, alg: (m) => /MLKEM/i.test(m[1]) ? null : "TLS-GROUPS-CLASSICAL", usage: "protocol", api: "tls ecdhCurve" },
      // Ethereum (JS): ethers / viem accounts, BLS12-381
      { id: "js-ethers-wallet", langs: ["js"], re: /\bnew\s+ethers\.Wallet\s*\(|\bWallet\.(?:createRandom|fromPhrase|fromMnemonic|fromEncryptedJson)\s*\(/g, alg: "secp256k1", usage: "sign", api: "ethers Wallet" },
      { id: "js-viem-account", langs: ["js"], re: /\b(?:privateKeyToAccount|mnemonicToAccount|hdKeyToAccount)\s*\(/g, alg: "secp256k1", usage: "sign", api: "viem local account" },
      { id: "js-noble-bls", langs: ["js"], re: /\bbls12_381\.(?:sign|verify|getPublicKey|longSignatures|shortSignatures|aggregateSignatures)\b/g, alg: "BLS12-381", usage: "sign", api: "@noble/curves bls12_381" },
      // ---------------- Python ----------------
      { id: "py-rsa-gen", langs: ["py"], re: /\brsa\.generate_private_key\s*\(([^)]*)\)/g, alg: "RSA", usage: "keygen", keySize: (m) => num(m[1].match(/key_size\s*=\s*(\d+)/)?.[1]), api: "cryptography rsa.generate_private_key" },
      { id: "py-ec-gen", langs: ["py"], re: /\bec\.generate_private_key\s*\(\s*(?:curve\s*=\s*)?ec\.(\w+)/g, alg: (m) => m[1] === "SECP256K1" ? "secp256k1" : "ECDSA", usage: "keygen", api: "cryptography ec.generate_private_key" },
      { id: "py-ecdh", langs: ["py"], re: /\.exchange\s*\(\s*ec\.ECDH\s*\(\s*\)/g, alg: "ECDH", usage: "kex", api: "cryptography ECDH exchange" },
      { id: "py-dsa-gen", langs: ["py"], re: /\bdsa\.generate_private_key\s*\(/g, alg: "DSA", usage: "keygen", api: "cryptography dsa" },
      { id: "py-dh-gen", langs: ["py"], re: /\bdh\.generate_parameters\s*\(/g, alg: "DH", usage: "kex", api: "cryptography dh" },
      { id: "py-ed25519", langs: ["py"], re: /\bEd25519PrivateKey\.generate\s*\(/g, alg: "Ed25519", usage: "keygen", api: "Ed25519PrivateKey.generate" },
      { id: "py-x25519", langs: ["py"], re: /\bX25519PrivateKey\.generate\s*\(/g, alg: "X25519", usage: "kex", api: "X25519PrivateKey.generate" },
      { id: "py-oaep", langs: ["py"], re: /\bpadding\.OAEP\s*\(/g, alg: "RSA-OAEP", usage: "encrypt", api: "RSA OAEP encryption" },
      { id: "py-pycryptodome-rsa", langs: ["py"], re: /\bRSA\.generate\s*\(\s*(\d+)?/g, alg: "RSA", usage: "keygen", keySize: (m) => num(m[1]), api: "PyCryptodome RSA.generate" },
      { id: "py-pycryptodome-ecc", langs: ["py"], re: /\bECC\.generate\s*\(/g, alg: "ECDSA", usage: "keygen", api: "PyCryptodome ECC.generate" },
      { id: "py-pkcs1-oaep", langs: ["py"], re: /\bPKCS1_OAEP\.new\s*\(/g, alg: "RSA-OAEP", usage: "encrypt", api: "PKCS1_OAEP" },
      { id: "py-hashlib-weak", langs: ["py"], re: /\bhashlib\.(md5|sha1)\s*\(/g, alg: (m) => m[1] === "md5" ? "MD5" : "SHA-1", usage: "hash", api: "hashlib" },
      { id: "py-weak-cipher", langs: ["py"], re: /\b(DES3?|ARC4|Blowfish)\.new\s*\(/g, alg: (m) => ({ DES: "DES", DES3: "3DES", ARC4: "RC4", Blowfish: "Blowfish" })[m[1]] ?? null, usage: "cipher", api: "PyCryptodome cipher" },
      { id: "py-ecb", langs: ["py"], re: /\bAES\.MODE_ECB\b|\bmodes\.ECB\s*\(/g, alg: "AES-ECB", usage: "cipher", api: "AES ECB mode" },
      // Ethereum (Python): eth_account / eth_keys / coincurve, py_ecc BLS, crypto-module imports of curves
      { id: "py-eth-account", langs: ["py"], re: /\bAccount\.(?:create|from_key|from_mnemonic|sign_message|sign_transaction|unsafe_sign_hash|sign_typed_data|recover_message)\s*\(/g, alg: "secp256k1", usage: "sign", api: "eth_account" },
      { id: "py-eth-keys", langs: ["py"], re: /\bkeys\.PrivateKey\s*\(|\bcoincurve\.PrivateKey\s*\(/g, alg: "secp256k1", usage: "sign", api: "eth_keys / coincurve" },
      { id: "py-bls", langs: ["py"], re: /\bfrom\s+py_ecc(?:\.bls)?\s+import\s+[^\n#]*\b(?:bls|G2ProofOfPossession|G2Basic|G2MessageAugmentation)\b|^\s*import\s+blst\b/gm, alg: "BLS12-381", usage: "sign", api: "py_ecc / blst BLS" },
      { id: "py-import-secp256k1", langs: ["py"], re: /^\s*from\s+[\w.]*(?:crypt|ecc)[\w.]*\s+import\s+[^\n#]*\bsecp256k1\b/gm, alg: "secp256k1", usage: "sign", api: "secp256k1 module import" },
      { id: "py-import-secp256r1", langs: ["py"], re: /^\s*from\s+[\w.]*(?:crypt|ecc)[\w.]*\s+import\s+[^\n#]*\b(?:secp256r1|p256)\b/gm, alg: "ECDSA", usage: "sign", api: "P-256 module import" },
      { id: "py-import-bls", langs: ["py"], re: /^\s*from\s+[\w.]*crypt[\w.]*\s+import\s+[^\n#]*\bbls\b/gm, alg: "BLS12-381", usage: "sign", api: "BLS module import" },
      { id: "py-import-kzg", langs: ["py"], re: /^\s*from\s+[\w.]*crypt[\w.]*\s+import\s+[^\n#]*\bkzg\b|\bckzg\.(?:blob_to_kzg_commitment|compute_blob_kzg_proof|verify_blob_kzg_proof)\s*\(/gm, alg: "KZG", usage: "sign", api: "KZG commitments" },
      { id: "py-jwt", langs: ["py"], re: /\balgorithms?\s*=\s*\[?\s*['"]((?:RS|PS|ES)(?:256|384|512)K?|EdDSA)['"]/g, alg: (m) => jwtAlg(m[1]), usage: "jwt", api: "JWT signature algorithm" },
      { id: "py-paramiko-rsa", langs: ["py"], re: /\b(RSAKey|ECDSAKey|DSSKey)\.generate\s*\(/g, alg: (m) => ({ RSAKey: "RSA", ECDSAKey: "ECDSA", DSSKey: "DSA" })[m[1]] ?? null, usage: "keygen", api: "paramiko key generation" },
      { id: "py-ssl-legacy", langs: ["py"], re: /\bssl\.(PROTOCOL_TLSv1(?:_1)?|PROTOCOL_SSLv3|TLSVersion\.TLSv1(?:_1)?)\b/g, alg: "TLS-LEGACY", usage: "protocol", api: "ssl protocol version" },
      // ---------------- Go ----------------
      { id: "go-rsa", langs: ["go"], re: /\brsa\.GenerateKey\s*\(\s*[^,]+,\s*(\d+)?/g, alg: "RSA", usage: "keygen", keySize: (m) => num(m[1]), api: "rsa.GenerateKey" },
      { id: "go-rsa-enc", langs: ["go"], re: /\brsa\.(?:EncryptOAEP|EncryptPKCS1v15)\s*\(/g, alg: "RSA-OAEP", usage: "encrypt", api: "rsa.Encrypt" },
      { id: "go-ecdsa", langs: ["go"], re: /\becdsa\.GenerateKey\s*\(/g, alg: "ECDSA", usage: "keygen", api: "ecdsa.GenerateKey" },
      { id: "go-ecdh", langs: ["go"], re: /\becdh\.(P256|P384|P521|X25519)\s*\(\s*\)/g, alg: (m) => m[1] === "X25519" ? "X25519" : "ECDH", usage: "kex", api: "crypto/ecdh" },
      { id: "go-ed25519", langs: ["go"], re: /\bed25519\.GenerateKey\s*\(/g, alg: "Ed25519", usage: "keygen", api: "ed25519.GenerateKey" },
      { id: "go-dsa", langs: ["go"], re: /\bdsa\.GenerateParameters\s*\(/g, alg: "DSA", usage: "keygen", api: "dsa.GenerateParameters" },
      { id: "go-weak-hash", langs: ["go"], re: /\b(md5|sha1)\.(?:New|Sum)\s*\(/g, alg: (m) => m[1] === "md5" ? "MD5" : "SHA-1", usage: "hash", api: "crypto/md5, crypto/sha1" },
      { id: "go-weak-cipher", langs: ["go"], re: /\b(des\.NewCipher|des\.NewTripleDESCipher|rc4\.NewCipher)\s*\(/g, alg: (m) => m[1].startsWith("rc4") ? "RC4" : m[1].includes("Triple") ? "3DES" : "DES", usage: "cipher", api: "legacy cipher" },
      { id: "go-tls-legacy", langs: ["go"], re: /\bMinVersion\s*:\s*tls\.(VersionTLS10|VersionTLS11|VersionSSL30)\b/g, alg: "TLS-LEGACY", usage: "protocol", api: "tls.Config MinVersion" },
      { id: "go-curveprefs", langs: ["go"], re: /\bCurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{([^}]*)\}/g, alg: (m) => /X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024/.test(m[1]) ? null : "TLS-GROUPS-CLASSICAL", usage: "protocol", api: "tls.Config CurvePreferences" },
      { id: "go-jwt", langs: ["go"], re: /\bjwt\.SigningMethod(RS|PS|ES)(256|384|512)\b/g, alg: (m) => jwtAlg(m[1] + m[2]), usage: "jwt", api: "golang-jwt signing method" },
      // ---------------- Java / Kotlin / Scala ----------------
      { id: "jvm-kpg", langs: ["jvm"], re: /\bKeyPairGenerator\.getInstance\s*\(\s*"([A-Za-z0-9]+)"/g, alg: (m) => javaAlg(m[1]), usage: "keygen", api: "KeyPairGenerator" },
      { id: "jvm-kpg-init", langs: ["jvm"], re: /\b\w*(?:kpg|keyPairGen\w*|generator)\.initialize\s*\(\s*(\d{3,5})\b/gi, alg: "RSA", usage: "keygen", keySize: (m) => num(m[1]), api: "KeyPairGenerator.initialize" },
      { id: "jvm-signature", langs: ["jvm"], re: /\bSignature\.getInstance\s*\(\s*"(\w+?)with(RSA|ECDSA|DSA|RSA\/PSS)"/gi, alg: (m) => /^md5$/i.test(m[1]) ? "MD5" : /^sha1$/i.test(m[1]) ? "SHA-1" : javaAlg(m[2]), usage: "sign", api: "Signature" },
      { id: "jvm-cipher", langs: ["jvm"], re: /\bCipher\.getInstance\s*\(\s*"([A-Za-z0-9/_-]+)"/g, alg: (m) => javaAlg(m[1]), usage: "encrypt", api: "Cipher" },
      { id: "jvm-keyagreement", langs: ["jvm"], re: /\bKeyAgreement\.getInstance\s*\(\s*"([A-Za-z0-9]+)"/g, alg: (m) => javaAlg(m[1]), usage: "kex", api: "KeyAgreement" },
      { id: "jvm-md", langs: ["jvm"], re: /\bMessageDigest\.getInstance\s*\(\s*"(MD5|SHA-?1|SHA)"/g, alg: (m) => javaAlg(m[1]), usage: "hash", api: "MessageDigest" },
      { id: "jvm-sslcontext", langs: ["jvm"], re: /\bSSLContext\.getInstance\s*\(\s*"(TLSv1(?:\.1)?|SSLv3|SSL)"/g, alg: "TLS-LEGACY", usage: "protocol", api: "SSLContext" },
      // ---------------- C# / .NET ----------------
      { id: "cs-rsa", langs: ["cs"], re: /\b(?:RSA\.Create|new\s+RSACryptoServiceProvider|new\s+RSACng)\s*\(\s*(\d{3,5})?/g, alg: "RSA", usage: "keygen", keySize: (m) => num(m[1]), api: "RSA" },
      { id: "cs-ecdsa", langs: ["cs"], re: /\bECDsa\.Create\s*\(/g, alg: "ECDSA", usage: "keygen", api: "ECDsa.Create" },
      { id: "cs-ecdh", langs: ["cs"], re: /\bECDiffieHellman\.Create\s*\(/g, alg: "ECDH", usage: "kex", api: "ECDiffieHellman.Create" },
      { id: "cs-dsa", langs: ["cs"], re: /\bDSA\.Create\s*\(/g, alg: "DSA", usage: "keygen", api: "DSA.Create" },
      { id: "cs-weak-hash", langs: ["cs"], re: /\b(MD5|SHA1)\.(?:Create|HashData)\s*\(|\bnew\s+(MD5|SHA1)CryptoServiceProvider\b/g, alg: (m) => (m[1] ?? m[2]) === "MD5" ? "MD5" : "SHA-1", usage: "hash", api: "System.Security.Cryptography hash" },
      { id: "cs-weak-cipher", langs: ["cs"], re: /\b(TripleDES|DES|RC2)\.Create\s*\(/g, alg: (m) => m[1] === "TripleDES" ? "3DES" : m[1] === "DES" ? "DES" : "RC4", usage: "cipher", api: "legacy cipher" },
      { id: "cs-ssl-legacy", langs: ["cs"], re: /\bSslProtocols\.(Tls|Tls11|Ssl3)\b/g, alg: "TLS-LEGACY", usage: "protocol", api: "SslProtocols" },
      // ---------------- Rust ----------------
      { id: "rs-rsa", langs: ["rust"], re: /\bRsaPrivateKey::new\s*\(\s*&?mut\s+\w+\s*,\s*(\d+)?/g, alg: "RSA", usage: "keygen", keySize: (m) => num(m[1]), api: "rsa crate" },
      { id: "rs-blst", langs: ["rust"], re: /\bblst::min_(?:pk|sig)::(?:SecretKey|Signature)\b/g, alg: "BLS12-381", usage: "sign", api: "blst BLS" },
      { id: "rs-eth-signer", langs: ["rust"], re: /\bPrivateKeySigner::(?:random|from_bytes|from_slice|from_signing_key)\b|\bLocalWallet::new\b|"\w*"\.parse::<(?:PrivateKeySigner|LocalWallet)>/g, alg: "secp256k1", usage: "sign", api: "alloy / ethers-rs local signer" },
      { id: "rs-p256", langs: ["rust"], re: /\b(p256|p384|k256)::ecdsa::SigningKey\b/g, alg: (m) => m[1] === "k256" ? "secp256k1" : "ECDSA", usage: "sign", api: "RustCrypto ECDSA" },
      { id: "rs-ecdh", langs: ["rust"], re: /\b(p256|p384)::ecdh::EphemeralSecret\b|\bx25519_dalek::(?:EphemeralSecret|StaticSecret)\b/g, alg: (m) => m[1] ? "ECDH" : "X25519", usage: "kex", api: "ECDH / X25519" },
      { id: "rs-ed25519", langs: ["rust"], re: /\bed25519_dalek::SigningKey\b|\bSigningKey::generate\s*\(/g, alg: "Ed25519", usage: "keygen", api: "ed25519-dalek" },
      { id: "rs-ring-sig", langs: ["rust"], re: /\bsignature::(RSA_PKCS1_\w+|RSA_PSS_\w+|ECDSA_P\d+_\w+|ED25519)\b/g, alg: (m) => m[1].startsWith("RSA") ? "RSA" : m[1].startsWith("ECDSA") ? "ECDSA" : "Ed25519", usage: "sign", api: "ring::signature" },
      { id: "rs-ring-agree", langs: ["rust"], re: /\bagreement::(X25519|ECDH_P256|ECDH_P384)\b/g, alg: (m) => m[1] === "X25519" ? "X25519" : "ECDH", usage: "kex", api: "ring::agreement" },
      // ---------------- C / C++ (OpenSSL) ----------------
      { id: "c-rsa-gen", langs: ["c"], re: /\bRSA_generate_key(?:_ex)?\s*\(\s*(?:\w+\s*,\s*)?(\d{3,5})?/g, alg: "RSA", usage: "keygen", keySize: (m) => num(m[1]), api: "RSA_generate_key" },
      { id: "c-evp-rsa", langs: ["c"], re: /\bEVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_(RSA|EC|DSA|DH|X25519|ED25519)\b|\bEVP_PKEY_Q_keygen\s*\([^,]*,[^,]*,\s*"(RSA|EC|X25519|ED25519)"/g, alg: (m) => nodeKeyType(m[1] ?? m[2]), usage: "keygen", api: "OpenSSL EVP keygen" },
      { id: "c-ec-key", langs: ["c"], re: /\bEC_KEY_new_by_curve_name\s*\(\s*NID_(\w+)/g, alg: (m) => m[1] === "secp256k1" ? "secp256k1" : "ECDSA", usage: "keygen", api: "EC_KEY_new_by_curve_name" },
      { id: "c-dh", langs: ["c"], re: /\bDH_generate_key\s*\(/g, alg: "DH", usage: "kex", api: "DH_generate_key" },
      { id: "c-weak-hash", langs: ["c"], re: /\bEVP_(md5|sha1)\s*\(\s*\)|\b(MD5|SHA1)\s*\(\s*[^)]/g, alg: (m) => lc(m[1] ?? m[2]) === "md5" ? "MD5" : "SHA-1", usage: "hash", api: "OpenSSL digest" },
      { id: "c-weak-cipher", langs: ["c"], re: /\bEVP_(des_\w+|rc4\w*|bf_\w+|aes_\d+_ecb)\s*\(\s*\)/g, alg: (m) => cipherName(m[1].replace(/_/g, "-")), usage: "cipher", api: "OpenSSL cipher" },
      { id: "c-groups", langs: ["c"], re: /\bSSL_(?:CTX_)?set1_(?:groups|curves)_list\s*\([^,]+,\s*"([^"]+)"/g, alg: (m) => /MLKEM/i.test(m[1]) ? null : "TLS-GROUPS-CLASSICAL", usage: "protocol", api: "SSL_CTX_set1_groups_list" },
      { id: "c-tls-legacy", langs: ["c"], re: /\b(TLSv1_method|TLSv1_1_method|SSLv3_method)\s*\(|SSL_CTX_set_min_proto_version\s*\([^,]+,\s*(TLS1_VERSION|TLS1_1_VERSION|SSL3_VERSION)\s*\)/g, alg: "TLS-LEGACY", usage: "protocol", api: "OpenSSL protocol version" },
      // ---------------- PHP ----------------
      { id: "php-pkey", langs: ["php"], re: /OPENSSL_KEYTYPE_(RSA|EC|DSA|DH)\b/g, alg: (m) => ({ RSA: "RSA", EC: "ECDSA", DSA: "DSA", DH: "DH" })[m[1]] ?? null, usage: "keygen", api: "openssl_pkey_new" },
      { id: "php-weak-cipher", langs: ["php"], re: /\bopenssl_(?:encrypt|decrypt)\s*\([^,]+,\s*['"]([a-z0-9-]+)['"]/gi, alg: (m) => cipherName(m[1]), usage: "cipher", api: "openssl_encrypt" },
      { id: "php-jwt", langs: ["php"], re: /JWT::(?:encode|decode)\s*\([^;]*['"]((?:RS|ES|PS)(?:256|384|512))['"]/g, alg: (m) => jwtAlg(m[1]), usage: "jwt", api: "firebase/php-jwt" },
      // ---------------- Ruby ----------------
      { id: "rb-rsa", langs: ["ruby"], re: /\bOpenSSL::PKey::RSA\.(?:new|generate)\s*\(\s*(\d{3,5})?/g, alg: "RSA", usage: "keygen", keySize: (m) => num(m[1]), api: "OpenSSL::PKey::RSA" },
      { id: "rb-ec", langs: ["ruby"], re: /\bOpenSSL::PKey::EC\.(?:new|generate)\s*\(\s*['"](\w+)['"]/g, alg: (m) => m[1] === "secp256k1" ? "secp256k1" : "ECDSA", usage: "keygen", api: "OpenSSL::PKey::EC" },
      { id: "rb-weak-hash", langs: ["ruby"], re: /\bDigest::(MD5|SHA1)\b|\bOpenSSL::Digest::(MD5|SHA1)\b/g, alg: (m) => (m[1] ?? m[2]) === "MD5" ? "MD5" : "SHA-1", usage: "hash", api: "Digest" },
      { id: "rb-weak-cipher", langs: ["ruby"], re: /\bOpenSSL::Cipher\.new\s*\(\s*['"]([a-z0-9-]+)['"]/gi, alg: (m) => cipherName(m[1]), usage: "cipher", api: "OpenSSL::Cipher" },
      // ---------------- Swift (CryptoKit / Security) ----------------
      { id: "swift-cryptokit", langs: ["swift"], re: /\b(P256|P384|P521|Curve25519)\.(Signing|KeyAgreement)\.PrivateKey\s*\(/g, alg: (m) => m[1] === "Curve25519" ? m[2] === "Signing" ? "Ed25519" : "X25519" : m[2] === "Signing" ? "ECDSA" : "ECDH", usage: "keygen", api: "CryptoKit" },
      { id: "swift-seckey", langs: ["swift"], re: /\bkSecAttrKeyType(RSA|ECSECPrimeRandom|EC)\b/g, alg: (m) => m[1] === "RSA" ? "RSA" : "ECDSA", usage: "keygen", api: "Security framework SecKey" },
      // ---------------- Go (go-ethereum) ----------------
      { id: "go-geth-crypto", langs: ["go"], re: /\bcrypto\.(?:GenerateKey|HexToECDSA|ToECDSA|Sign|Ecrecover|SigToPub|VerifySignature)\s*\(/g, alg: "secp256k1", usage: "sign", api: "go-ethereum crypto (secp256k1)" },
      // ---------------- Solidity ----------------
      { id: "sol-ecrecover", langs: ["sol"], re: /\becrecover\s*\(/g, alg: "secp256k1", usage: "sign", api: "Solidity ecrecover" },
      { id: "sol-oz-ecdsa", langs: ["sol"], re: /\bECDSA\.(?:recover|tryRecover)(?:Calldata)?\s*\(/g, alg: "secp256k1", usage: "sign", api: "OpenZeppelin ECDSA.recover" },
      { id: "sol-sigchecker", langs: ["sol"], re: /\bSignatureChecker\.isValidSignatureNow\s*\(/g, alg: "secp256k1", usage: "sign", api: "OpenZeppelin SignatureChecker" },
      { id: "sol-p256", langs: ["sol"], re: /\bP256\.verify(?:Native|Solidity)?\s*\(/g, alg: "ECDSA", usage: "sign", api: "P-256 verification (RIP-7212)" }
    ];
  }
});

// packages/quantum-shield/src/core/scan/config.ts
function detectConfig(path5, content2) {
  const name = basename(path5).toLowerCase();
  const p = path5.replace(/\\/g, "/").toLowerCase();
  if (name === "sshd_config" || /\/sshd_config\.d\/[^/]+\.conf$/.test(p)) return "sshd";
  if (name === "caddyfile" || name.endsWith(".caddyfile")) return "caddy";
  if (name === "haproxy.cfg" || name.endsWith(".cfg") && /^\s*(global|frontend|backend|listen)\b/m.test(content2) && /\bssl\b/.test(content2)) return "haproxy";
  if (name === "openssl.cnf" || name.endsWith(".cnf") && /^\s*\[\s*system_default_sect\s*\]/m.test(content2)) return "openssl";
  if (/\.(conf|vhost|site)$/.test(name) || /\/(sites-available|sites-enabled|conf\.d|nginx|apache2|httpd)\//.test(p) || name === "nginx.conf") {
    if (/^\s*ssl_(protocols|certificate|ciphers|ecdh_curve)\b/m.test(content2)) return "nginx";
    if (/^\s*SSL(Engine|Protocol|CipherSuite|CertificateFile)\b/m.test(content2)) return "apache";
  }
  return null;
}
function weakCipherTokens(list) {
  const toks = list.split(/[:\s,]+/).filter(Boolean);
  const weak = [];
  const rsaKx = [];
  const keep = [];
  for (const t of toks) {
    if (t.length > 80 || /^[!-]/.test(t)) {
      keep.push(t);
      continue;
    }
    const u = t.replace(/^\+/, "").toUpperCase();
    if (/(^|[-_])(RC4|3DES|DES-CBC3|DES-CBC|DES|MD5|NULL|EXPORT|EXP|ANULL|ENULL|ADH|AECDH|SEED|IDEA|RC2)($|[-_])/.test(u)) weak.push(t);
    else if (/^(AES\d*|AES-?\d+|CAMELLIA\d*|ARIA\d*)(-[A-Z0-9]+)*$/.test(u) && !/^(AES\d*|CAMELLIA|ARIA)$/.test(u) && /SHA|GCM|CCM|CBC/.test(u)) rsaKx.push(t);
    else if (u === "KRSA" || u === "RSA") rsaKx.push(t);
    else keep.push(t);
  }
  return { weak, rsaKx, cleaned: keep.join(":") };
}
function finding(partial) {
  return { quantum: "not-applicable", category: "configuration", fixability: "auto", ...partial };
}
function nginx(path5, content2) {
  const d = parse(content2);
  const findings = [];
  const changes = [];
  const requires = [];
  let fixability = "auto";
  const loc2 = (i) => ({ file: path5, line: i + 1, snippet: d.lines[i].trim() });
  const hasTls = /^\s*(ssl_certificate\b|listen\b[^;]*\bssl\b)/m.test(content2);
  let protocolsLine = -1;
  let certKeyLine = -1;
  let curveLine = -1;
  d.lines.forEach((line, i) => {
    if (isComment(line)) return;
    let m;
    if (m = line.match(/^(\s*)ssl_protocols\s+([^;]+);/)) {
      protocolsLine = i;
      const v = m[2].split(/\s+/);
      const legacy = v.filter((x) => /^(SSLv2|SSLv3|TLSv1|TLSv1\.1)$/.test(x));
      if (legacy.length || !v.includes("TLSv1.3")) {
        if (legacy.length)
          findings.push(finding({ id: "QS-CONF-TLS-LEGACY", title: `nginx enables ${legacy.join(", ")}`, severity: "high", quantum: "classically-broken", category: "protocol", plain: "Old TLS versions are deprecated (RFC 8996) and weaker than TLS 1.2/1.3.", recommendation: "ssl_protocols TLSv1.2 TLSv1.3;", location: loc2(i) }));
        if (!v.includes("TLSv1.3"))
          findings.push(finding({ id: "QS-CONF-NO-TLS13", title: "nginx does not enable TLS 1.3", severity: "medium", category: "protocol", plain: "Post-quantum hybrid key exchange requires TLS 1.3.", recommendation: "ssl_protocols TLSv1.2 TLSv1.3;", location: loc2(i) }));
        d.lines[i] = `${m[1]}ssl_protocols TLSv1.2 TLSv1.3;`;
        changes.push(`line ${i + 1}: ssl_protocols \u2192 TLSv1.2 TLSv1.3`);
      }
    } else if (m = line.match(/^(\s*)ssl_ecdh_curve\s+([^;]+);/)) {
      curveLine = i;
      if (!/MLKEM/i.test(m[2])) {
        findings.push(finding({ id: "QS-CONF-GROUPS-CLASSICAL", title: "nginx key-exchange groups exclude post-quantum hybrids", severity: "high", baseSeverity: "high", quantum: "quantum-vulnerable", hndl: true, category: "key-exchange", algorithm: "ECDH", plain: `ssl_ecdh_curve is set to "${m[2].trim()}", which disables the X25519MLKEM768 hybrid even when the TLS library supports it.`, recommendation: `ssl_ecdh_curve ${HYBRID_NGINX};`, location: loc2(i) }));
        const value = m[2].trim().toLowerCase() === "auto" ? HYBRID_NGINX : `X25519MLKEM768:${m[2].trim()}`;
        d.lines[i] = `${m[1]}ssl_ecdh_curve ${value};`;
        changes.push(`line ${i + 1}: ssl_ecdh_curve \u2192 ${value}`);
        requires.push(OPENSSL35);
      }
    } else if (m = line.match(/^(\s*)ssl_ciphers\s+(['"]?)([^;'"]+)\2\s*;/)) {
      const w = weakCipherTokens(m[3]);
      if (w.weak.length || w.rsaKx.length) {
        if (w.weak.length) findings.push(finding({ id: "QS-CONF-WEAK-CIPHER", title: `nginx allows weak ciphers (${w.weak.join(", ")})`, severity: "high", quantum: "classically-broken", category: "symmetric", plain: "These cipher suites are broken or deprecated today.", recommendation: "Remove them from ssl_ciphers.", location: loc2(i) }));
        if (w.rsaKx.length) findings.push(finding({ id: "QS-CONF-RSA-KX", title: "nginx allows RSA key-transport suites", severity: "high", quantum: "quantum-vulnerable", hndl: true, category: "key-exchange", algorithm: "RSA", plain: `Suites without ECDHE (${w.rsaKx.slice(0, 4).join(", ")}) have no forward secrecy: one stolen or quantum-broken RSA key decrypts every recorded session.`, recommendation: "Keep only ECDHE / TLS 1.3 suites.", location: loc2(i) }));
        if (w.cleaned) {
          d.lines[i] = `${m[1]}ssl_ciphers ${m[2]}${w.cleaned}${m[2]};`;
          changes.push(`line ${i + 1}: removed ${[...w.weak, ...w.rsaKx].join(", ")} from ssl_ciphers`);
        }
      }
    } else if (/^\s*ssl_certificate_key\b/.test(line)) certKeyLine = i;
  });
  if (hasTls && curveLine < 0) {
    const at = protocolsLine >= 0 ? protocolsLine : certKeyLine;
    findings.push(finding({ id: "QS-CONF-GROUPS-DEFAULT", title: "nginx uses the TLS library's default key-exchange groups", severity: "info", category: "key-exchange", fixability: "assisted", plain: "ssl_ecdh_curve is not set, so nginx uses OpenSSL's defaults. OpenSSL 3.5+ already prefers X25519MLKEM768; older versions are classical-only. The website scan shows what is actually negotiated.", recommendation: `Optionally pin: ssl_ecdh_curve ${HYBRID_NGINX};`, location: at >= 0 ? loc2(at) : { file: path5 } }));
    if (at >= 0) {
      d.lines.splice(at + 1, 0, `${indentOf(d.lines[at])}ssl_ecdh_curve ${HYBRID_NGINX};`);
      changes.push(`after line ${at + 1}: add ssl_ecdh_curve ${HYBRID_NGINX}`);
      requires.push(OPENSSL35);
      if (!findings.some((f) => f.fixability === "auto")) fixability = "assisted";
    }
  }
  return { kind: "nginx", findings, fixed: changes.length ? render(d) : void 0, changes, requires: [...new Set(requires)], fixability };
}
function apacheProtocols(value) {
  const all = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
  const set = /* @__PURE__ */ new Set();
  for (const t of value.split(/\s+/).filter(Boolean)) {
    const sign2 = t[0] === "+" || t[0] === "-" ? t[0] : "";
    const name = sign2 ? t.slice(1) : t;
    const items = name.toLowerCase() === "all" ? all : [name];
    for (const it of items) {
      if (sign2 === "-") set.delete(it);
      else set.add(it);
    }
  }
  return set;
}
function apache(path5, content2) {
  const d = parse(content2);
  const findings = [];
  const changes = [];
  const requires = [];
  let fixability = "auto";
  const loc2 = (i) => ({ file: path5, line: i + 1, snippet: d.lines[i].trim() });
  let groupsLine = -1;
  let anchor = -1;
  d.lines.forEach((line, i) => {
    if (isComment(line)) return;
    let m;
    if (m = line.match(/^(\s*)SSLProtocol\s+(.+?)\s*$/i)) {
      anchor = i;
      const on = apacheProtocols(m[2]);
      const legacy = ["SSLv3", "TLSv1", "TLSv1.1"].filter((p) => on.has(p));
      if (legacy.length) {
        findings.push(finding({ id: "QS-CONF-TLS-LEGACY", title: `Apache enables ${legacy.join(", ")}`, severity: "high", quantum: "classically-broken", category: "protocol", plain: "Old TLS versions are deprecated (RFC 8996).", recommendation: "SSLProtocol -all +TLSv1.2 +TLSv1.3", location: loc2(i) }));
        d.lines[i] = `${m[1]}SSLProtocol -all +TLSv1.2 +TLSv1.3`;
        changes.push(`line ${i + 1}: SSLProtocol \u2192 -all +TLSv1.2 +TLSv1.3`);
      }
    } else if (m = line.match(/^(\s*)SSLOpenSSLConfCmd\s+(Groups|Curves)\s+(\S+)/i)) {
      groupsLine = i;
      if (!/MLKEM/i.test(m[3])) {
        findings.push(finding({ id: "QS-CONF-GROUPS-CLASSICAL", title: "Apache key-exchange groups exclude post-quantum hybrids", severity: "high", baseSeverity: "high", quantum: "quantum-vulnerable", hndl: true, category: "key-exchange", algorithm: "ECDH", plain: `The group list "${m[3]}" disables X25519MLKEM768.`, recommendation: "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1", location: loc2(i) }));
        d.lines[i] = `${m[1]}SSLOpenSSLConfCmd ${m[2]} X25519MLKEM768:${m[3]}`;
        changes.push(`line ${i + 1}: prepend X25519MLKEM768 to ${m[2]}`);
        requires.push(OPENSSL35);
      }
    } else if (m = line.match(/^(\s*)SSLCipherSuite\s+(?:(TLSv1\.3|SSL)\s+)?(\S+)\s*$/i)) {
      const w = weakCipherTokens(m[3]);
      if (w.weak.length || w.rsaKx.length) {
        findings.push(finding({ id: w.weak.length ? "QS-CONF-WEAK-CIPHER" : "QS-CONF-RSA-KX", title: `Apache allows ${[...w.weak, ...w.rsaKx].join(", ")}`, severity: "high", quantum: w.weak.length ? "classically-broken" : "quantum-vulnerable", hndl: !w.weak.length, category: w.weak.length ? "symmetric" : "key-exchange", plain: "Weak or non-forward-secret cipher suites are enabled.", recommendation: "Keep only ECDHE AEAD suites.", location: loc2(i) }));
        if (w.cleaned) {
          d.lines[i] = `${m[1]}SSLCipherSuite ${m[2] ? `${m[2]} ` : ""}${w.cleaned}`;
          changes.push(`line ${i + 1}: removed weak suites from SSLCipherSuite`);
        }
      }
    } else if (/^\s*SSLCertificateKeyFile\b/i.test(line) && anchor < 0) anchor = i;
  });
  if (groupsLine < 0 && /^\s*SSLEngine\s+on/im.test(content2) && anchor >= 0) {
    findings.push(finding({ id: "QS-CONF-GROUPS-DEFAULT", title: "Apache uses the TLS library's default key-exchange groups", severity: "info", category: "key-exchange", fixability: "assisted", plain: "No group list is configured, so OpenSSL's defaults apply (hybrid with OpenSSL 3.5+, classical with older versions).", recommendation: "Optionally pin: SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1", location: loc2(anchor) }));
    d.lines.splice(anchor + 1, 0, `${indentOf(d.lines[anchor])}SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1`);
    changes.push(`after line ${anchor + 1}: add SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1`);
    requires.push(OPENSSL35);
    if (!findings.some((f) => f.fixability === "auto")) fixability = "assisted";
  }
  return { kind: "apache", findings, fixed: changes.length ? render(d) : void 0, changes, requires: [...new Set(requires)], fixability };
}
function haproxy(path5, content2) {
  const d = parse(content2);
  const findings = [];
  const changes = [];
  const requires = [];
  const loc2 = (i) => ({ file: path5, line: i + 1, snippet: d.lines[i].trim() });
  let curves = -1;
  let globalLine = -1;
  let globalAnchor = -1;
  let section = "";
  d.lines.forEach((line, i) => {
    if (isComment(line)) return;
    const sec = line.match(/^(global|defaults|frontend|backend|listen|peers|resolvers|userlist|program|mailers|cache|http-errors|ring)\b/);
    if (sec) {
      section = sec[1];
      if (section === "global") globalLine = i;
      return;
    }
    let m;
    if (m = line.match(/\bssl-min-ver\s+(SSLv3|TLSv1\.0|TLSv1\.1)\b/)) {
      findings.push(finding({ id: "QS-CONF-TLS-LEGACY", title: `HAProxy allows ${m[1]}`, severity: "high", quantum: "classically-broken", category: "protocol", plain: "Old TLS versions are deprecated (RFC 8996).", recommendation: "ssl-min-ver TLSv1.2", location: loc2(i) }));
      d.lines[i] = line.replace(/\bssl-min-ver\s+(SSLv3|TLSv1\.0|TLSv1\.1)\b/, "ssl-min-ver TLSv1.2");
      changes.push(`line ${i + 1}: ssl-min-ver \u2192 TLSv1.2`);
    }
    if ((m = line.match(/^(\s*)(ssl-default-bind-curves)\s+(\S+)/)) || (m = line.match(/^(\s*bind\b.*\bcurves\s+)(\S+)()/))) {
      curves = i;
      const value = m[3] || m[2];
      if (!/MLKEM/i.test(value)) {
        findings.push(finding({ id: "QS-CONF-GROUPS-CLASSICAL", title: "HAProxy curves exclude post-quantum hybrids", severity: "high", baseSeverity: "high", quantum: "quantum-vulnerable", hndl: true, category: "key-exchange", algorithm: "ECDH", plain: `Curve list "${value}" disables X25519MLKEM768.`, recommendation: "Prepend X25519MLKEM768 to the curve list.", location: loc2(i) }));
        d.lines[i] = line.replace(value, `X25519MLKEM768:${value}`);
        changes.push(`line ${i + 1}: prepend X25519MLKEM768 to curves`);
        requires.push(OPENSSL35);
      }
    }
    if (section === "global" && /^\s*ssl-default-bind-(options|ciphers|ciphersuites)\b/.test(line)) globalAnchor = i;
    if (m = line.match(/^(\s*)(ssl-default-bind-ciphers|ciphers)\s+(\S+)/)) {
      const w = weakCipherTokens(m[3]);
      if (w.weak.length || w.rsaKx.length) {
        findings.push(finding({ id: w.weak.length ? "QS-CONF-WEAK-CIPHER" : "QS-CONF-RSA-KX", title: `HAProxy allows ${[...w.weak, ...w.rsaKx].join(", ")}`, severity: "high", quantum: w.weak.length ? "classically-broken" : "quantum-vulnerable", hndl: !w.weak.length, category: w.weak.length ? "symmetric" : "key-exchange", plain: "Weak or non-forward-secret cipher suites are enabled.", recommendation: "Keep only ECDHE AEAD suites.", location: loc2(i) }));
        if (w.cleaned) {
          d.lines[i] = line.replace(m[3], w.cleaned);
          changes.push(`line ${i + 1}: removed weak suites`);
        }
      }
    }
  });
  let fixability = "assisted";
  if (curves < 0 && globalLine >= 0 && /\bssl\b/.test(content2)) {
    const at = globalAnchor >= 0 ? globalAnchor : globalLine;
    const ind = globalAnchor >= 0 ? indentOf(d.lines[globalAnchor]) : "    ";
    findings.push(finding({ id: "QS-CONF-GROUPS-DEFAULT", title: "HAProxy uses the TLS library's default curves", severity: "info", category: "key-exchange", fixability: "assisted", plain: "No curve list is configured, so the TLS library's defaults apply (hybrid with OpenSSL 3.5+, classical with older versions).", recommendation: "Optionally pin: ssl-default-bind-curves X25519MLKEM768:X25519:P-256", location: loc2(at) }));
    d.lines.splice(at + 1, 0, `${ind}ssl-default-bind-curves X25519MLKEM768:X25519:P-256`);
    changes.push(`after line ${at + 1}: add ssl-default-bind-curves X25519MLKEM768:X25519:P-256`);
    requires.push(OPENSSL35, "HAProxy version must support the ssl-default-bind-curves keyword (check `haproxy -vv`).");
  }
  if (findings.some((f) => f.severity !== "info")) fixability = "auto";
  return { kind: "haproxy", findings, fixed: changes.length ? render(d) : void 0, changes, requires: [...new Set(requires)], fixability };
}
function sshd(path5, content2) {
  const d = parse(content2);
  const findings = [];
  const changes = [];
  const requires = [];
  const loc2 = (i) => ({ file: path5, line: i + 1, snippet: d.lines[i].trim() });
  let inMatch = false;
  d.lines.forEach((line, i) => {
    if (isComment(line)) return;
    if (/^\s*Match\b/i.test(line)) inMatch = true;
    const m = line.match(/^(\s*)(\w+)(\s+|\s*=\s*)(.+?)\s*$/);
    if (!m) return;
    const [, ind, key, sep3, value] = m;
    const k = key.toLowerCase();
    const list = value.replace(/^[+^-]/, "").split(",").map((s) => s.trim()).filter(Boolean);
    const mod = /^[+^-]/.test(value) ? value[0] : "";
    if (k === "protocol" && /\b1\b/.test(value)) {
      findings.push(finding({ id: "QS-SSH-PROTOCOL1", title: "SSH protocol 1 enabled", severity: "critical", quantum: "classically-broken", category: "protocol", plain: "SSH-1 is fundamentally broken.", recommendation: "Remove the Protocol line (modern OpenSSH only speaks SSH-2).", location: loc2(i), fixability: "manual" }));
    }
    if (k === "kexalgorithms" && mod !== "-") {
      const weak = list.filter((x) => SSH_WEAK_KEX.includes(x));
      const hasPq = list.some((x) => SSH_PQ.includes(x));
      let next = list.filter((x) => !weak.includes(x));
      if (weak.length) findings.push(finding({ id: "QS-SSH-WEAK-KEX", title: `Weak SSH key exchange: ${weak.join(", ")}`, severity: "high", quantum: "classically-broken", category: "key-exchange", plain: "SHA-1 based or 1024-bit Diffie-Hellman key exchange is deprecated.", recommendation: "Remove them from KexAlgorithms.", location: loc2(i) }));
      if (!hasPq && mod === "") {
        findings.push(finding({ id: "QS-SSH-KEX-CLASSICAL", title: "SSH key exchange is not quantum-safe", severity: "high", baseSeverity: "high", quantum: "quantum-vulnerable", hndl: true, category: "key-exchange", algorithm: list.some((x) => x.includes("25519")) ? "X25519" : "ECDH", plain: "KexAlgorithms lists only classical methods, so recorded SSH sessions could be decrypted by a future quantum computer.", recommendation: "Prepend mlkem768x25519-sha256 (OpenSSH 9.9+) and sntrup761x25519-sha512@openssh.com (OpenSSH 9.0+).", location: loc2(i) }));
        next = ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", ...next];
        requires.push("OpenSSH 9.9+ for mlkem768x25519-sha256 (9.0\u20139.8: remove it and keep sntrup761x25519-sha512@openssh.com). The CLI runs `sshd -t` and rolls back if the server rejects the change.");
      }
      if (weak.length || !hasPq && mod === "") {
        if (!next.length) next = ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"];
        d.lines[i] = `${ind}${key}${sep3}${mod === "^" || mod === "+" ? mod : ""}${next.join(",")}`;
        changes.push(`line ${i + 1}: KexAlgorithms \u2192 ${next.join(",")}`);
      }
    }
    if ((k === "ciphers" || k === "macs") && mod !== "-") {
      const bad = list.filter((x) => (k === "ciphers" ? SSH_WEAK_CIPHERS : SSH_WEAK_MACS).includes(x));
      if (bad.length) {
        findings.push(finding({ id: k === "ciphers" ? "QS-SSH-WEAK-CIPHER" : "QS-SSH-WEAK-MAC", title: `Weak SSH ${k === "ciphers" ? "ciphers" : "MACs"}: ${bad.join(", ")}`, severity: k === "ciphers" ? "high" : "medium", quantum: "classically-broken", category: "symmetric", plain: "Deprecated algorithms are enabled.", recommendation: `Remove them from ${key}.`, location: loc2(i) }));
        const next = list.filter((x) => !bad.includes(x));
        if (next.length) {
          d.lines[i] = `${ind}${key}${sep3}${mod}${next.join(",")}`;
          changes.push(`line ${i + 1}: removed ${bad.join(", ")} from ${key}`);
        }
      }
    }
    if (["hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes", "casignaturealgorithms"].includes(k) && mod !== "-") {
      const bad = list.filter((x) => SSH_SHA1_SIG.includes(x));
      if (bad.length) {
        findings.push(finding({ id: "QS-SSH-SHA1-SIG", title: `SHA-1 SSH signatures allowed (${bad.join(", ")})`, severity: "high", quantum: "classically-broken", category: "signature", algorithm: "SHA-1", plain: "ssh-rsa / ssh-dss use SHA-1 signatures, disabled by default since OpenSSH 8.8.", recommendation: "Use rsa-sha2-512/rsa-sha2-256 or ssh-ed25519.", location: loc2(i) }));
        const next = list.filter((x) => !bad.includes(x));
        if (next.length) {
          d.lines[i] = `${ind}${key}${sep3}${mod}${next.join(",")}`;
          changes.push(`line ${i + 1}: removed ${bad.join(", ")} from ${key}`);
        }
      }
    }
    if (k === "hostkey" && /dsa_key\b/.test(value) && !/ecdsa/.test(value)) {
      findings.push(finding({ id: "QS-SSH-DSA-HOSTKEY", title: "DSA host key configured", severity: "high", quantum: "classically-broken", category: "key-material", algorithm: "DSA", plain: "DSA host keys are deprecated and removed from current OpenSSH.", recommendation: "Remove the DSA HostKey line and use ssh_host_ed25519_key.", location: loc2(i), fixability: "manual" }));
    }
  });
  void inMatch;
  const fixability = requires.length ? "assisted" : "auto";
  return { kind: "sshd", findings, fixed: changes.length ? render(d) : void 0, changes, requires: [...new Set(requires)], fixability };
}
function openssl(path5, content2) {
  const d = parse(content2);
  const findings = [];
  const changes = [];
  const requires = [];
  const loc2 = (i) => ({ file: path5, line: i + 1, snippet: d.lines[i].trim() });
  d.lines.forEach((line, i) => {
    if (isComment(line)) return;
    let m;
    if (m = line.match(/^(\s*)MinProtocol(\s*=\s*)(SSLv3|TLSv1|TLSv1\.1)\s*$/)) {
      findings.push(finding({ id: "QS-CONF-TLS-LEGACY", title: `OpenSSL MinProtocol ${m[3]}`, severity: "high", quantum: "classically-broken", category: "protocol", plain: "System-wide minimum TLS version allows deprecated protocols.", recommendation: "MinProtocol = TLSv1.2", location: loc2(i) }));
      d.lines[i] = `${m[1]}MinProtocol${m[2]}TLSv1.2`;
      changes.push(`line ${i + 1}: MinProtocol \u2192 TLSv1.2`);
    } else if (m = line.match(/^(\s*)(Groups|Curves)(\s*=\s*)(\S+)\s*$/)) {
      if (!/MLKEM/i.test(m[4])) {
        findings.push(finding({ id: "QS-CONF-GROUPS-CLASSICAL", title: "OpenSSL system groups exclude post-quantum hybrids", severity: "medium", baseSeverity: "medium", quantum: "quantum-vulnerable", hndl: true, category: "key-exchange", algorithm: "ECDH", plain: `${m[2]} = ${m[4]} restricts every application using this OpenSSL config to classical key exchange.`, recommendation: "Prepend X25519MLKEM768 (OpenSSL 3.5+).", location: loc2(i), fixability: "assisted" }));
        d.lines[i] = `${m[1]}${m[2]}${m[3]}X25519MLKEM768:${m[4]}`;
        changes.push(`line ${i + 1}: prepend X25519MLKEM768 to ${m[2]}`);
        requires.push("This file affects every application on the system that uses OpenSSL; requires OpenSSL 3.5+.");
      }
    } else if (m = line.match(/^(\s*)CipherString(\s*=\s*)(\S+)\s*$/)) {
      const w = weakCipherTokens(m[3]);
      if (w.weak.length) {
        findings.push(finding({ id: "QS-CONF-WEAK-CIPHER", title: `OpenSSL CipherString allows ${w.weak.join(", ")}`, severity: "high", quantum: "classically-broken", category: "symmetric", plain: "Weak cipher suites are enabled system-wide.", recommendation: "Remove them.", location: loc2(i) }));
        if (w.cleaned) {
          d.lines[i] = `${m[1]}CipherString${m[2]}${[w.cleaned, ...w.rsaKx].join(":")}`;
          changes.push(`line ${i + 1}: removed ${w.weak.join(", ")}`);
        }
      }
    }
  });
  return { kind: "openssl", findings, fixed: changes.length ? render(d) : void 0, changes, requires: [...new Set(requires)], fixability: requires.length ? "assisted" : "auto" };
}
function caddy(path5, content2) {
  const d = parse(content2);
  const findings = [];
  const changes = [];
  const requires = [];
  const loc2 = (i) => ({ file: path5, line: i + 1, snippet: d.lines[i].trim() });
  d.lines.forEach((line, i) => {
    if (isComment(line)) return;
    let m;
    if (m = line.match(/^(\s*)protocols\s+(tls1\.[0-3])(\s+tls1\.[0-3])?\s*$/)) {
      if (m[2] === "tls1.0" || m[2] === "tls1.1") {
        findings.push(finding({ id: "QS-CONF-TLS-LEGACY", title: `Caddy allows ${m[2]}`, severity: "high", quantum: "classically-broken", category: "protocol", plain: "Old TLS versions are deprecated (RFC 8996).", recommendation: "protocols tls1.2 tls1.3", location: loc2(i) }));
        d.lines[i] = `${m[1]}protocols tls1.2 tls1.3`;
        changes.push(`line ${i + 1}: protocols \u2192 tls1.2 tls1.3`);
      }
    } else if (m = line.match(/^(\s*)curves\s+(.+?)\s*$/)) {
      if (!/mlkem/i.test(m[2])) {
        findings.push(finding({ id: "QS-CONF-GROUPS-CLASSICAL", title: "Caddy curves exclude post-quantum hybrids", severity: "high", baseSeverity: "high", quantum: "quantum-vulnerable", hndl: true, category: "key-exchange", algorithm: "X25519", plain: `curves ${m[2]} overrides Caddy's default, which includes x25519mlkem768 on recent versions.`, recommendation: "Remove the curves line or prepend x25519mlkem768.", location: loc2(i) }));
        d.lines[i] = `${m[1]}curves x25519mlkem768 ${m[2]}`;
        changes.push(`line ${i + 1}: prepend x25519mlkem768`);
        requires.push("Caddy built with Go 1.24+ (x25519mlkem768 curve name).");
      }
    }
  });
  return { kind: "caddy", findings, fixed: changes.length ? render(d) : void 0, changes, requires, fixability: requires.length ? "assisted" : "auto" };
}
function analyzeConfig(kind, path5, content2) {
  switch (kind) {
    case "nginx":
      return nginx(path5, content2);
    case "apache":
      return apache(path5, content2);
    case "haproxy":
      return haproxy(path5, content2);
    case "sshd":
      return sshd(path5, content2);
    case "openssl":
      return openssl(path5, content2);
    case "caddy":
      return caddy(path5, content2);
  }
}
var basename, parse, render, indentOf, isComment, HYBRID_NGINX, OPENSSL35, SSH_PQ, SSH_WEAK_KEX, SSH_WEAK_CIPHERS, SSH_WEAK_MACS, SSH_SHA1_SIG, SERVER_SNIPPETS;
var init_config = __esm({
  "packages/quantum-shield/src/core/scan/config.ts"() {
    "use strict";
    basename = (p) => p.replace(/\\/g, "/").split("/").pop() ?? p;
    parse = (s) => ({ lines: s.split(/\r?\n/), eol: s.includes("\r\n") ? "\r\n" : "\n" });
    render = (d) => d.lines.join(d.eol);
    indentOf = (l) => l.match(/^\s*/)?.[0] ?? "";
    isComment = (l) => /^\s*#/.test(l);
    HYBRID_NGINX = "X25519MLKEM768:X25519:prime256v1:secp384r1";
    OPENSSL35 = "Server TLS library must support ML-KEM: OpenSSL 3.5+ (or BoringSSL / AWS-LC). With an older OpenSSL the server will refuse to start \u2014 the CLI validates and rolls back automatically.";
    SSH_PQ = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"];
    SSH_WEAK_KEX = ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "ecdh-sha2-nistp256@openssh.com"];
    SSH_WEAK_CIPHERS = ["3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc", "rijndael-cbc@lysator.liu.se"];
    SSH_WEAK_MACS = ["hmac-md5", "hmac-md5-96", "hmac-sha1-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com", "hmac-sha1-96-etm@openssh.com", "umac-64@openssh.com"];
    SSH_SHA1_SIG = ["ssh-rsa", "ssh-dss", "ssh-rsa-cert-v01@openssh.com", "ssh-dss-cert-v01@openssh.com"];
    SERVER_SNIPPETS = {
      nginx: { label: "nginx", requires: "nginx linked against OpenSSL 3.5+ (check: nginx -V)", groups: `ssl_ecdh_curve ${HYBRID_NGINX};`, protocols: "ssl_protocols TLSv1.2 TLSv1.3;", hsts: 'add_header Strict-Transport-Security "max-age=31536000" always;' },
      apache: { label: "Apache httpd", requires: "mod_ssl linked against OpenSSL 3.5+", groups: "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1", protocols: "SSLProtocol -all +TLSv1.2 +TLSv1.3", hsts: 'Header always set Strict-Transport-Security "max-age=31536000"' },
      caddy: { label: "Caddy", requires: "Caddy built with Go 1.24+ enables x25519mlkem768 by default \u2014 remove any custom `curves` line", groups: "# default (no curves directive) \u2014 or: curves x25519mlkem768 x25519 secp256r1", protocols: "protocols tls1.2 tls1.3", hsts: 'header Strict-Transport-Security "max-age=31536000"' },
      haproxy: { label: "HAProxy", requires: "HAProxy linked against OpenSSL 3.5+ / AWS-LC", groups: "ssl-default-bind-curves X25519MLKEM768:X25519:P-256", protocols: "ssl-default-bind-options ssl-min-ver TLSv1.2", hsts: 'http-response set-header Strict-Transport-Security "max-age=31536000"' },
      node: { label: "Node.js (https / tls)", requires: "Node.js 24.5+ (OpenSSL 3.5)", groups: "ecdhCurve: 'X25519MLKEM768:X25519:P-256'", protocols: "minVersion: 'TLSv1.2'", hsts: "res.setHeader('Strict-Transport-Security', 'max-age=31536000')" },
      go: { label: "Go crypto/tls", requires: "Go 1.24+ enables X25519MLKEM768 by default when Config.CurvePreferences is nil", groups: "// leave CurvePreferences nil, or include tls.X25519MLKEM768 first", protocols: "MinVersion: tls.VersionTLS12", hsts: 'w.Header().Set("Strict-Transport-Security", "max-age=31536000")' },
      cdn: { label: "CDN / managed hosting", requires: "Many CDNs (e.g. Cloudflare) negotiate X25519MLKEM768 with browsers by default; check your provider's TLS / post-quantum settings", groups: "Enable post-quantum / hybrid key agreement in the provider's TLS settings if offered", protocols: "Set minimum TLS version to 1.2", hsts: "Enable HSTS in the provider's settings" }
    };
  }
});

// packages/quantum-shield/src/core/scan/deps.ts
function manifestEcosystem(path5) {
  const name = path5.replace(/\\/g, "/").split("/").pop() ?? "";
  if (MANIFEST[name]) return MANIFEST[name];
  if (/^requirements[-_.\w]*\.txt$/.test(name)) return "pypi";
  if (name.endsWith(".csproj")) return "nuget";
  return null;
}
function parseManifest(eco, path5, text) {
  const deps = [];
  const add2 = (name, version, idx) => deps.push({ ecosystem: eco, name, version: version?.trim() || void 0, line: lineOf(text, idx) });
  try {
    if (eco === "npm" && path5.endsWith("package.json")) {
      const j = JSON.parse(text);
      for (const sec of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
        for (const [n, v] of Object.entries(j[sec] ?? {})) add2(n, String(v), Math.max(0, text.indexOf(`"${n}"`)));
      }
    } else if (eco === "composer") {
      const j = JSON.parse(text);
      for (const sec of ["require", "require-dev"]) for (const [n, v] of Object.entries(j[sec] ?? {})) add2(n, String(v), Math.max(0, text.indexOf(`"${n}"`)));
    } else if (eco === "pypi") {
      if (path5.endsWith(".txt")) {
        for (const m of text.matchAll(/^[ \t]*([A-Za-z0-9][A-Za-z0-9_.-]*)[ \t]*(?:\[[^\]]*\])?[ \t]*((?:==|>=|<=|~=|!=|>|<)[ \t]*[\w.*+-]+)?/gm)) add2(m[1].toLowerCase(), m[2]?.replace(/\s+/g, ""), m.index ?? 0);
      } else if (path5.endsWith("pyproject.toml")) {
        for (const block of text.matchAll(/^\s*[\w-]*dependencies\s*=\s*\[([\s\S]*?)\]/gm)) {
          const base = block.index ?? 0;
          for (const m of block[1].matchAll(/["']([A-Za-z0-9][A-Za-z0-9_.-]*)\s*(?:\[[^\]]*\])?\s*((?:==|>=|<=|~=)\s*[\w.*+-]+)?[^"']*["']/g))
            add2(m[1].toLowerCase(), m[2]?.replace(/\s+/g, ""), base + (m.index ?? 0));
        }
        const poetry = text.match(/^\[tool\.poetry\.(?:dev-)?dependencies\]\s*\n([\s\S]*?)(?=^\[|$(?![\s\S]))/m);
        if (poetry) for (const m of poetry[1].matchAll(/^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*=\s*(?:"([^"]*)"|\{[^}]*version\s*=\s*"([^"]*)")?/gm)) add2(m[1].toLowerCase(), m[2] ?? m[3], (poetry.index ?? 0) + (m.index ?? 0));
      } else {
        for (const m of text.matchAll(/^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*=\s*"([^"]*)"/gm)) add2(m[1].toLowerCase(), m[2], m.index ?? 0);
      }
    } else if (eco === "go") {
      for (const m of text.matchAll(/^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}\/[^\s]+)\s+(v[^\s]+)/gm)) add2(m[1], m[2], m.index ?? 0);
      const g = text.match(/^go\s+(\d+\.\d+(?:\.\d+)?)/m);
      if (g) deps.push({ ecosystem: "go", name: "go", version: g[1], line: lineOf(text, g.index ?? 0) });
    } else if (eco === "cargo") {
      const sec = text.split(/^\[/m);
      let offset = 0;
      for (const s of sec) {
        if (/^(dependencies|dev-dependencies|build-dependencies|target\..*dependencies)\]/.test(s)) {
          for (const m of s.matchAll(/^([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")?/gm)) add2(m[1], m[2] ?? m[3], offset + 1 + (m.index ?? 0));
        }
        offset += s.length + 1;
      }
    } else if (eco === "maven") {
      for (const m of text.matchAll(/<groupId>([^<]+)<\/groupId>\s*<artifactId>([^<]+)<\/artifactId>(?:\s*<version>([^<]+)<\/version>)?/g)) add2(`${m[1].trim()}:${m[2].trim()}`, m[3], m.index ?? 0);
      for (const m of text.matchAll(/['"]([\w.-]+):([\w.-]+):([\w.+-]+)['"]/g)) add2(`${m[1]}:${m[2]}`, m[3], m.index ?? 0);
    } else if (eco === "nuget") {
      for (const m of text.matchAll(/<PackageReference\s+Include="([^"]+)"(?:\s+Version="([^"]+)")?/g)) add2(m[1], m[2], m.index ?? 0);
    } else if (eco === "gem") {
      for (const m of text.matchAll(/^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?/gm)) add2(m[1], m[2], m.index ?? 0);
    }
  } catch {
    throw new Error(`could not parse ${path5}`);
  }
  return deps;
}
function cleanVersion(v) {
  const m = v?.match(/(\d+)\.(\d+)(?:\.(\d+))?/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3] ?? 0)] : null;
}
function assessDeps(path5, deps) {
  const findings = [];
  const assets = [];
  for (const d of deps) {
    if (d.ecosystem === "go" && d.name === "go") {
      const v = cleanVersion(d.version);
      if (v && lt(v, [1, 24, 0]) < 0)
        findings.push({ id: "QS-DEP-GO-PRE124", title: `Module targets Go ${d.version}`, severity: "low", category: "dependency", quantum: "not-applicable", plain: "Go 1.24+ toolchains turn on the X25519MLKEM768 hybrid in crypto/tls by default (when Config.CurvePreferences is not set). Older toolchains are classical-only.", recommendation: "Build with Go 1.24 or newer.", fixability: "manual", location: { file: path5, line: d.line } });
      continue;
    }
    const lib = LIBS[d.ecosystem]?.[d.name] ?? (d.ecosystem === "maven" ? Object.entries(LIBS.maven).find(([k]) => k.split(":")[1] === d.name.split(":")[1])?.[1] : void 0);
    if (!lib) continue;
    assets.push({ kind: "library", name: d.name, library: { ecosystem: d.ecosystem, name: d.name, version: d.version }, occurrences: [{ file: path5, line: d.line }] });
    if (lib.pq)
      findings.push({ id: "QS-DEP-PQ-LIBRARY", title: `Post-quantum capable library: ${d.name}`, severity: "info", category: "dependency", quantum: "quantum-resistant", plain: `${d.name}: ${lib.note}. Good building block for migration.`, recommendation: "Use it for new key establishment / signatures where interoperability allows.", fixability: "manual", location: { file: path5, line: d.line } });
    if (d.ecosystem === "npm" && d.name === "jsonwebtoken") {
      const v = cleanVersion(d.version);
      if (v && lt(v, [9, 0, 0]) < 0)
        findings.push({ id: "QS-DEP-JSONWEBTOKEN-8", title: `jsonwebtoken ${d.version} (before 9.0.0)`, severity: "high", category: "dependency", quantum: "classically-broken", plain: "Versions before 9.0.0 have published vulnerabilities around key/algorithm handling (CVE-2022-23539, CVE-2022-23540, CVE-2022-23541).", recommendation: "Upgrade to jsonwebtoken 9.x and pin allowed algorithms.", fixability: "manual", location: { file: path5, line: d.line }, references: ["https://github.com/auth0/node-jsonwebtoken/security/advisories"] });
    }
  }
  return { findings, assets };
}
var LIBS, MANIFEST, lineOf, lt;
var init_deps = __esm({
  "packages/quantum-shield/src/core/scan/deps.ts"() {
    "use strict";
    LIBS = {
      npm: {
        "@noble/post-quantum": { pq: true, note: "ML-KEM / ML-DSA / SLH-DSA (pure JS)" },
        "@noble/curves": { note: "ECDSA / EdDSA / ECDH (classical)" },
        "@noble/secp256k1": { note: "secp256k1 ECDSA (classical)" },
        "@noble/ed25519": { note: "Ed25519 (classical)" },
        elliptic: { note: "ECDSA / ECDH (classical)" },
        secp256k1: { note: "secp256k1 ECDSA (classical)" },
        "node-rsa": { note: "RSA (classical)" },
        "node-forge": { note: "RSA / X.509 / TLS in JS (classical)" },
        jsrsasign: { note: "RSA / ECDSA / JWS (classical)" },
        tweetnacl: { note: "X25519 / Ed25519 (classical)" },
        jsonwebtoken: { note: "JWT (RS*/ES*/PS* are classical signatures)" },
        jose: { note: "JOSE / JWT (classical algorithms)" },
        "@solana/web3.js": { note: "Ed25519 keys (classical)" },
        ethers: { note: "secp256k1 ECDSA (classical)" },
        "crypto-js": { note: "symmetric / hashes (includes MD5, SHA-1, DES)" },
        "liboqs-node": { pq: true, note: "Open Quantum Safe bindings" }
      },
      pypi: {
        cryptography: { note: "pyca/cryptography (classical; PQ only with OpenSSL 3.5-backed builds where exposed)" },
        pycryptodome: { note: "RSA / ECC / DSA (classical)" },
        pycryptodomex: { note: "RSA / ECC / DSA (classical)" },
        rsa: { note: "pure-Python RSA (classical)" },
        ecdsa: { note: "pure-Python ECDSA (classical)" },
        pyjwt: { note: "JWT (classical algorithms)" },
        "python-jose": { note: "JOSE (classical algorithms)" },
        paramiko: { note: "SSH (classical key exchange unless the server offers hybrids it supports)" },
        pyopenssl: { note: "OpenSSL bindings" },
        pynacl: { note: "X25519 / Ed25519 (classical)" },
        "liboqs-python": { pq: true, note: "Open Quantum Safe bindings" },
        oqs: { pq: true, note: "Open Quantum Safe bindings" },
        pqcrypto: { pq: true, note: "PQC reference implementations" }
      },
      go: {
        "golang.org/x/crypto": { note: "extended crypto (ssh, nacl, \u2026)" },
        "github.com/cloudflare/circl": { pq: true, note: "CIRCL (includes ML-KEM, ML-DSA)" },
        "github.com/open-quantum-safe/liboqs-go": { pq: true, note: "Open Quantum Safe bindings" },
        "github.com/golang-jwt/jwt": { note: "JWT (classical algorithms)" },
        "github.com/golang-jwt/jwt/v5": { note: "JWT (classical algorithms)" },
        "github.com/ethereum/go-ethereum": { note: "secp256k1 ECDSA (classical)" }
      },
      cargo: {
        rsa: { note: "RSA (classical)" },
        p256: { note: "ECDSA / ECDH P-256 (classical)" },
        p384: { note: "ECDSA / ECDH P-384 (classical)" },
        k256: { note: "secp256k1 (classical)" },
        "ed25519-dalek": { note: "Ed25519 (classical)" },
        "x25519-dalek": { note: "X25519 (classical)" },
        ring: { note: "classical primitives" },
        rustls: { note: "TLS (recent versions with the aws-lc-rs provider support X25519MLKEM768)" },
        "ml-kem": { pq: true, note: "ML-KEM (RustCrypto)" },
        "ml-dsa": { pq: true, note: "ML-DSA (RustCrypto)" },
        "slh-dsa": { pq: true, note: "SLH-DSA (RustCrypto)" },
        "oqs": { pq: true, note: "Open Quantum Safe bindings" },
        "pqcrypto": { pq: true, note: "PQClean bindings" },
        "aws-lc-rs": { pq: true, note: "AWS-LC (includes ML-KEM)" }
      },
      maven: {
        "org.bouncycastle:bcprov-jdk18on": { pq: true, note: "Bouncy Castle (recent releases include ML-KEM / ML-DSA / SLH-DSA)" },
        "org.bouncycastle:bcprov-jdk15on": { note: "Bouncy Castle legacy line (no FIPS 203/204/205)" },
        "io.jsonwebtoken:jjwt": { note: "JWT (classical algorithms)" },
        "io.jsonwebtoken:jjwt-api": { note: "JWT (classical algorithms)" },
        "com.nimbusds:nimbus-jose-jwt": { note: "JOSE (classical algorithms)" }
      },
      nuget: {
        "BouncyCastle.Cryptography": { pq: true, note: "Bouncy Castle .NET (recent releases include ML-KEM / ML-DSA)" },
        "System.IdentityModel.Tokens.Jwt": { note: "JWT (classical algorithms)" }
      },
      gem: { jwt: { note: "JWT (classical algorithms)" }, rbnacl: { note: "X25519 / Ed25519 (classical)" }, "net-ssh": { note: "SSH" } },
      composer: { "firebase/php-jwt": { note: "JWT (classical algorithms)" }, "phpseclib/phpseclib": { note: "RSA / SSH (classical)" } }
    };
    MANIFEST = {
      "package.json": "npm",
      "requirements.txt": "pypi",
      "pyproject.toml": "pypi",
      Pipfile: "pypi",
      "go.mod": "go",
      "Cargo.toml": "cargo",
      "pom.xml": "maven",
      "build.gradle": "maven",
      "build.gradle.kts": "maven",
      Gemfile: "gem",
      "composer.json": "composer"
    };
    lineOf = (text, idx) => text.slice(0, idx).split("\n").length;
    lt = (a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
  }
});

// packages/quantum-shield/src/core/asn1.ts
function parseDer(buf, start = 0, end = buf.length, depth = 0) {
  if (depth > 32) throw new Asn1Error("ASN.1 nesting too deep");
  const out = [];
  let p = start;
  while (p < end) {
    const s = p;
    const tag = buf[p++];
    if (tag === void 0) throw new Asn1Error("truncated tag");
    if ((tag & 31) === 31) throw new Asn1Error("high tag numbers not supported");
    let len = buf[p++];
    if (len === void 0) throw new Asn1Error("truncated length");
    if (len & 128) {
      const n = len & 127;
      if (n === 0 || n > 4) throw new Asn1Error("unsupported length encoding");
      len = 0;
      for (let i = 0; i < n; i++) {
        const b = buf[p++];
        if (b === void 0) throw new Asn1Error("truncated length");
        len = len * 256 + b;
      }
    }
    const hdr = p - s;
    if (p + len > end) throw new Asn1Error("length exceeds buffer");
    const node = { tag, cls: tag >> 6, constructed: !!(tag & 32), num: tag & 31, start: s, hdr, len };
    if (node.constructed) node.children = parseDer(buf, p, p + len, depth + 1);
    out.push(node);
    p += len;
  }
  return out;
}
function oidToString(b) {
  if (!b.length) throw new Asn1Error("empty OID");
  const parts = [];
  const first = b[0];
  parts.push(first < 80 ? Math.floor(first / 40) : 2, first < 80 ? first % 40 : first - 80);
  let v = 0;
  for (let i = 1; i < b.length; i++) {
    v = v * 128 + (b[i] & 127);
    if (!(b[i] & 128)) {
      parts.push(v);
      v = 0;
    }
  }
  return parts.join(".");
}
function child(n, i) {
  return n?.children?.[i];
}
function req(n, what) {
  if (!n) throw new Asn1Error(`missing ${what}`);
  return n;
}
function readString(buf, n) {
  const c2 = content(buf, n);
  if (n.num === 30) {
    let s = "";
    for (let i = 0; i + 1 < c2.length; i += 2) s += String.fromCharCode(c2[i] << 8 | c2[i + 1]);
    return s;
  }
  return td.decode(c2);
}
function readTime(buf, n) {
  const s = td.decode(content(buf, n));
  const m = n.num === 23 ? s.match(/^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/) : s.match(/^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/);
  if (!m) throw new Asn1Error(`bad time ${s}`);
  let y = Number(m[1]);
  if (n.num === 23) y += y >= 50 ? 1900 : 2e3;
  return new Date(Date.UTC(y, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] ?? 0))).toISOString();
}
function readName(buf, n) {
  const parts = [];
  for (const rdn of n.children ?? []) {
    for (const atv of rdn.children ?? []) {
      const oid = oidToString(content(buf, req(child(atv, 0), "attr oid")));
      const v = child(atv, 1);
      if (!v) continue;
      parts.push(`${NAME_OIDS[oid] ?? oid}=${readString(buf, v)}`);
    }
  }
  return parts.join(", ");
}
function intBits(c2) {
  let i = 0;
  while (i < c2.length - 1 && c2[i] === 0) i++;
  if (i >= c2.length) return 0;
  let bits = (c2.length - i - 1) * 8;
  let top = c2[i];
  while (top) {
    bits++;
    top >>= 1;
  }
  return bits;
}
function spkiInfo(buf, spki) {
  const algId2 = req(child(spki, 0), "algorithm identifier");
  const oid = oidToString(content(buf, req(child(algId2, 0), "algorithm oid")));
  const known = OIDS[oid];
  const info = { algorithm: known?.algorithm ?? oid, oid, oidName: known?.name };
  const params = child(algId2, 1);
  if (oid === "1.2.840.10045.2.1" && params && params.num === 6) {
    const c2 = oidToString(content(buf, params));
    info.curve = CURVE_OIDS[c2] ?? c2;
    info.bits = info.curve === "P-256" || info.curve === "secp256k1" ? 256 : info.curve === "P-384" ? 384 : info.curve === "P-521" ? 521 : void 0;
    if (info.curve === "secp256k1") info.algorithm = "secp256k1";
  }
  if (oid === "1.2.840.113549.1.1.1" || oid === "1.2.840.113549.1.1.10") {
    const bs = child(spki, 1);
    if (bs && bs.num === 3) {
      const c2 = content(buf, bs).subarray(1);
      const seq = parseDer(c2)[0];
      const n = child(seq, 0);
      if (n) info.bits = intBits(content(c2, n));
    }
  }
  if (oid === "1.3.101.112" || oid === "1.3.101.110") info.bits = 256;
  if (oid === "1.3.101.113" || oid === "1.3.101.111") info.bits = 448;
  return info;
}
function parseCertificate(der) {
  const root = parseDer(der)[0];
  const tbs = req(child(root, 0), "tbsCertificate");
  let i = 0;
  if (child(tbs, 0)?.cls === 2 && child(tbs, 0)?.num === 0) i = 1;
  const serial = req(child(tbs, i), "serial");
  const sigAlg = req(child(root, 1), "signatureAlgorithm");
  const issuer = req(child(tbs, i + 2), "issuer");
  const validity = req(child(tbs, i + 3), "validity");
  const subject = req(child(tbs, i + 4), "subject");
  const spki = req(child(tbs, i + 5), "subjectPublicKeyInfo");
  const sigOid = oidToString(content(der, req(child(sigAlg, 0), "sig oid")));
  const known = OIDS[sigOid];
  const san = [];
  let isCA = false;
  const extWrap = (tbs.children ?? []).find((c2) => c2.cls === 2 && c2.num === 3);
  for (const ext2 of child(extWrap, 0)?.children ?? []) {
    const eoid = oidToString(content(der, req(child(ext2, 0), "ext oid")));
    const val = ext2.children?.[ext2.children.length - 1];
    if (!val) continue;
    const inner = content(der, val);
    try {
      if (eoid === "2.5.29.17") {
        const seq = parseDer(inner)[0];
        for (const g of seq.children ?? []) if (g.cls === 2 && g.num === 2) san.push(td.decode(content(inner, g)));
      } else if (eoid === "2.5.29.19") {
        const seq = parseDer(inner)[0];
        const b = child(seq, 0);
        if (b && b.num === 1) isCA = content(inner, b)[0] !== 0;
      }
    } catch {
    }
  }
  const subj = readName(der, subject);
  const iss = readName(der, issuer);
  const serialBytes = content(der, serial);
  return {
    subject: subj,
    issuer: iss,
    serial: Array.from(serialBytes, (b) => b.toString(16).padStart(2, "0")).join(""),
    notBefore: readTime(der, req(child(validity, 0), "notBefore")),
    notAfter: readTime(der, req(child(validity, 1), "notAfter")),
    signatureOid: sigOid,
    signatureName: known?.name ?? sigOid,
    signatureAlgorithm: known?.algorithm ?? sigOid,
    signatureHash: known?.hash,
    key: spkiInfo(der, spki),
    selfIssued: subj === iss,
    san,
    isCA
  };
}
function b64decode(s) {
  const clean2 = s.replace(/[^A-Za-z0-9+/=]/g, "");
  if (typeof atob === "function") {
    const bin = atob(clean2);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  throw new Error("base64 decoder unavailable");
}
function b64encode(b) {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}
function toPem(label, der) {
  const b = b64encode(der);
  const lines = b.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----
${lines.join("\n")}
-----END ${label}-----
`;
}
function findPem(text) {
  const out = [];
  for (const m of text.matchAll(PEM_RE)) {
    const before = text.slice(0, m.index ?? 0);
    const line = before.split("\n").length - 1;
    const body = m[2];
    const encrypted = /Proc-Type:\s*4,ENCRYPTED/.test(body) || m[1] === "ENCRYPTED PRIVATE KEY";
    let der = new Uint8Array();
    try {
      der = b64decode(body.split("\n").filter((l) => !l.includes(":")).join(""));
    } catch {
    }
    out.push({ label: m[1], der, line, encrypted });
  }
  return out;
}
function pemKeyInfo(block) {
  try {
    switch (block.label) {
      case "RSA PRIVATE KEY": {
        if (block.encrypted) return { algorithm: "RSA", oid: "1.2.840.113549.1.1.1" };
        const seq = parseDer(block.der)[0];
        const n = child(seq, 1);
        return { algorithm: "RSA", oid: "1.2.840.113549.1.1.1", bits: n ? intBits(content(block.der, n)) : void 0 };
      }
      case "RSA PUBLIC KEY": {
        const seq = parseDer(block.der)[0];
        const n = child(seq, 0);
        return { algorithm: "RSA", oid: "1.2.840.113549.1.1.1", bits: n ? intBits(content(block.der, n)) : void 0 };
      }
      case "EC PRIVATE KEY": {
        if (block.encrypted) return { algorithm: "ECDSA", oid: "1.2.840.10045.2.1" };
        const seq = parseDer(block.der)[0];
        const params = (seq.children ?? []).find((c2) => c2.cls === 2 && c2.num === 0);
        const coid = params ? oidToString(content(block.der, req(child(params, 0), "curve"))) : void 0;
        const curve = coid ? CURVE_OIDS[coid] ?? coid : void 0;
        return { algorithm: curve === "secp256k1" ? "secp256k1" : "ECDSA", oid: "1.2.840.10045.2.1", curve };
      }
      case "DSA PRIVATE KEY":
        return { algorithm: "DSA", oid: "1.2.840.10040.4.1" };
      case "PUBLIC KEY": {
        const spki = parseDer(block.der)[0];
        return spkiInfo(block.der, spki);
      }
      case "PRIVATE KEY": {
        const seq = parseDer(block.der)[0];
        const algId2 = req(child(seq, 1), "pkcs8 algorithm");
        const oid = oidToString(content(block.der, req(child(algId2, 0), "oid")));
        const info = { algorithm: OIDS[oid]?.algorithm ?? oid, oid, oidName: OIDS[oid]?.name };
        const params = child(algId2, 1);
        if (oid === "1.2.840.10045.2.1" && params && params.num === 6) {
          const c2 = oidToString(content(block.der, params));
          info.curve = CURVE_OIDS[c2] ?? c2;
          if (info.curve === "secp256k1") info.algorithm = "secp256k1";
        }
        if (oid === "1.2.840.113549.1.1.1") {
          const pk = child(seq, 2);
          if (pk) {
            const inner = content(block.der, pk);
            const rsa = parseDer(inner)[0];
            const n = child(rsa, 1);
            if (n) info.bits = intBits(content(inner, n));
          }
        }
        return info;
      }
      case "CERTIFICATE": {
        return parseCertificate(block.der).key;
      }
      default:
        return null;
    }
  } catch {
    return null;
  }
}
function sshString(b, p) {
  if (p + 4 > b.length) throw new Asn1Error("truncated ssh string");
  const n = (b[p] << 24 | b[p + 1] << 16 | b[p + 2] << 8 | b[p + 3]) >>> 0;
  if (p + 4 + n > b.length) throw new Asn1Error("truncated ssh string");
  return [b.subarray(p + 4, p + 4 + n), p + 4 + n];
}
function sshPublicKeyInfo(blob) {
  const [type, p] = sshString(blob, 0);
  const t = td.decode(type);
  const info = { algorithm: SSH_KEY_ALGS[t] ?? t, oid: `ssh:${t}` };
  if (t === "ssh-rsa") {
    const [, p2] = sshString(blob, p);
    const [n] = sshString(blob, p2);
    info.bits = intBits(n);
  } else if (t.startsWith("ecdsa-sha2-nistp")) {
    info.curve = `P-${t.slice("ecdsa-sha2-nistp".length)}`;
    info.bits = Number(t.slice("ecdsa-sha2-nistp".length));
  } else if (t === "ssh-ed25519") info.bits = 256;
  else if (t === "ssh-dss") {
    const [pp] = sshString(blob, p);
    info.bits = intBits(pp);
  }
  return info;
}
function opensshPrivateKeyInfo(der) {
  const magic = "openssh-key-v1\0";
  if (td.decode(der.subarray(0, magic.length)) !== magic) return null;
  let p = magic.length;
  const [cipher, p1] = sshString(der, p);
  const [, p2] = sshString(der, p1);
  const [, p3] = sshString(der, p2);
  p = p3 + 4;
  const [pub] = sshString(der, p);
  return { ...sshPublicKeyInfo(pub), encrypted: td.decode(cipher) !== "none" };
}
var Asn1Error, content, td, NAME_OIDS, PEM_RE, SSH_KEY_ALGS;
var init_asn1 = __esm({
  "packages/quantum-shield/src/core/asn1.ts"() {
    "use strict";
    init_catalog();
    Asn1Error = class extends Error {
    };
    content = (buf, n) => buf.subarray(n.start + n.hdr, n.start + n.hdr + n.len);
    td = new TextDecoder();
    NAME_OIDS = { "2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST" };
    PEM_RE = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
    SSH_KEY_ALGS = {
      "ssh-rsa": "RSA",
      "rsa-sha2-256": "RSA",
      "rsa-sha2-512": "RSA",
      "ssh-dss": "DSA",
      "ecdsa-sha2-nistp256": "ECDSA",
      "ecdsa-sha2-nistp384": "ECDSA",
      "ecdsa-sha2-nistp521": "ECDSA",
      "ssh-ed25519": "Ed25519",
      "sk-ssh-ed25519@openssh.com": "Ed25519",
      "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA",
      "ssh-ed448": "Ed448"
    };
  }
});

// packages/quantum-shield/src/core/diff.ts
function myers(a, b) {
  const n = a.length;
  const m = b.length;
  const max = n + m;
  const v = new Int32Array(2 * max + 2);
  const trace = [];
  const off = max + 1;
  outer: for (let d = 0; d <= max; d++) {
    trace.push(v.slice());
    for (let k = -d; k <= d; k += 2) {
      let x2 = k === -d || k !== d && v[off + k - 1] < v[off + k + 1] ? v[off + k + 1] : v[off + k - 1] + 1;
      let y2 = x2 - k;
      while (x2 < n && y2 < m && a[x2] === b[y2]) {
        x2++;
        y2++;
      }
      v[off + k] = x2;
      if (x2 >= n && y2 >= m) {
        trace.push(v.slice());
        break outer;
      }
    }
  }
  const ops = [];
  let x = n;
  let y = m;
  for (let d = trace.length - 2; d >= 0 && (x > 0 || y > 0); d--) {
    const vv = trace[d];
    const k = x - y;
    const prevK = k === -d || k !== d && vv[off + k - 1] < vv[off + k + 1] ? k + 1 : k - 1;
    const prevX = vv[off + prevK];
    const prevY = prevX - prevK;
    while (x > prevX && y > prevY) {
      ops.push({ t: "=", a: x - 1, b: y - 1, line: a[x - 1] });
      x--;
      y--;
    }
    if (d > 0) {
      if (x === prevX) ops.push({ t: "+", a: x, b: y - 1, line: b[y - 1] });
      else ops.push({ t: "-", a: x - 1, b: y, line: a[x - 1] });
    }
    x = prevX;
    y = prevY;
  }
  while (x > 0 && y > 0) {
    ops.push({ t: "=", a: x - 1, b: y - 1, line: a[x - 1] });
    x--;
    y--;
  }
  return ops.reverse();
}
function splitLines(s) {
  const finalNewline = s.endsWith("\n");
  const body = finalNewline ? s.slice(0, -1) : s;
  return { lines: body === "" && !finalNewline ? [] : body.split("\n"), finalNewline };
}
function unifiedDiff(path5, before, after, context = 3) {
  if (before === after) return "";
  const A = splitLines(before);
  const B2 = splitLines(after);
  const NOEOL = "\0noeol";
  const key = (x) => x.finalNewline || !x.lines.length ? x.lines : [...x.lines.slice(0, -1), x.lines[x.lines.length - 1] + NOEOL];
  const ops = myers(key(A), key(B2)).map((o2) => ({ ...o2, line: o2.line.endsWith(NOEOL) ? o2.line.slice(0, -NOEOL.length) : o2.line }));
  const hunks = [];
  let i = 0;
  while (i < ops.length) {
    if (ops[i].t === "=") {
      i++;
      continue;
    }
    let start = Math.max(0, i - context);
    let end = i;
    while (end < ops.length) {
      if (ops[end].t !== "=") {
        end++;
        continue;
      }
      let j = end;
      while (j < ops.length && ops[j].t === "=") j++;
      if (j < ops.length && j - end <= context * 2) end = j;
      else break;
    }
    const stop = Math.min(ops.length, end + context);
    const slice = ops.slice(start, stop);
    const aStart = slice.find((o2) => o2.t !== "+")?.a ?? (ops[start]?.a ?? 0);
    const bStart = slice.find((o2) => o2.t !== "-")?.b ?? (ops[start]?.b ?? 0);
    const aLen = slice.filter((o2) => o2.t !== "+").length;
    const bLen = slice.filter((o2) => o2.t !== "-").length;
    const lines = slice.map((o2) => `${o2.t === "=" ? " " : o2.t}${o2.line}`);
    const lastA = slice.filter((o2) => o2.t !== "+").pop();
    const lastB = slice.filter((o2) => o2.t !== "-").pop();
    const out = [];
    for (let k = 0; k < slice.length; k++) {
      out.push(lines[k]);
      const o2 = slice[k];
      const endA = o2.t !== "+" && o2 === lastA && o2.a === A.lines.length - 1 && !A.finalNewline;
      const endB = o2.t !== "-" && o2 === lastB && o2.b === B2.lines.length - 1 && !B2.finalNewline;
      if (endA || endB) out.push("\\ No newline at end of file");
    }
    hunks.push(`@@ -${aLen ? aStart + 1 : aStart},${aLen} +${bLen ? bStart + 1 : bStart},${bLen} @@
${out.join("\n")}`);
    i = stop;
    start = stop;
  }
  return `--- a/${path5}
+++ b/${path5}
${hunks.join("\n")}
`;
}
var init_diff = __esm({
  "packages/quantum-shield/src/core/diff.ts"() {
    "use strict";
  }
});

// packages/quantum-shield/src/core/fix.ts
async function sha256Hex(text) {
  const data = typeof text === "string" ? new TextEncoder().encode(text) : text;
  const h = await globalThis.crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(h), (b) => b.toString(16).padStart(2, "0")).join("");
}
async function makeProposal(p) {
  const baseSha256 = await sha256Hex(p.before);
  const { before, ...rest } = p;
  return { ...rest, id: `fix-${baseSha256.slice(0, 8)}-${(await sha256Hex(p.file)).slice(0, 6)}`, baseSha256, diff: unifiedDiff(p.file, before, p.after) };
}
function combinedPatch(proposals) {
  return proposals.map((p) => p.diff).join("");
}
var init_fix = __esm({
  "packages/quantum-shield/src/core/fix.ts"() {
    "use strict";
    init_diff();
  }
});

// packages/quantum-shield/src/core/scan/code.ts
function demoteTest(f) {
  if (!f.location?.file || !isTestPath(f.location.file) || f.severity === "info" || f.severity === "low") return f;
  return { ...f, severity: "low", baseSeverity: "low", hndl: false, title: `${f.title} \u2014 test code`, plain: `${f.plain} (Found in test or example code, so it is rated low; confirm it is not used in production.)` };
}
function shouldSkipPath(path5) {
  const parts = path5.split("/");
  return parts.some((p) => IGNORED_DIRS.has(p)) || SKIP_FILES.test(path5) || BINARY_EXT.test(path5);
}
function redact(line) {
  let s = line.trim().replace(/[A-Za-z0-9+/=_-]{40,}/g, "\u2026[redacted]");
  if (s.length > 180) s = s.slice(0, 177) + "\u2026";
  return s;
}
function severityFor(alg, usage, keySize) {
  const info = CATALOG[alg];
  if ((alg === "RSA" || alg === "RSA-OAEP" || alg === "RSA-PSS") && keySize && keySize < 2048) return { sev: "critical", hndl: usage === "encrypt" || usage === "kex" };
  if (!info) return { sev: "medium", hndl: false };
  if (info.quantum === "classically-broken") return { sev: usage === "hash" ? "medium" : "high", hndl: false };
  if (info.quantum === "quantum-weakened") return { sev: "low", hndl: false };
  if (info.quantum === "quantum-vulnerable") {
    const hndl = usage === "kex" || usage === "encrypt" || info.primitive === "key-agree" || alg === "RSA-OAEP";
    return { sev: hndl ? "high" : "medium", hndl };
  }
  return { sev: "info", hndl: false };
}
function codeFinding(rule, alg, file, line, col, text, keySize) {
  const loc2 = { file, line, column: col, snippet: redact(text) };
  if (alg === "TLS-LEGACY")
    return { id: "QS-CODE-TLS-LEGACY", title: `Legacy TLS version allowed (${rule.api})`, severity: "high", category: "protocol", quantum: "classically-broken", plain: "Code explicitly allows TLS 1.0/1.1 or SSLv3, which are deprecated (RFC 8996).", recommendation: "Require TLS 1.2 or newer.", fixability: rule.id === "js-tls-minversion" ? "auto" : "manual", location: loc2 };
  if (alg === "TLS-GROUPS-CLASSICAL")
    return { id: "QS-CODE-TLS-GROUPS", title: `TLS key-exchange groups set without a post-quantum hybrid (${rule.api})`, severity: "high", baseSeverity: "high", category: "key-exchange", algorithm: "ECDH", quantum: "quantum-vulnerable", hndl: true, plain: "This code pins the TLS group list, which turns off the X25519MLKEM768 hybrid that recent TLS libraries would otherwise use.", recommendation: rule.langs.includes("go") ? "Add tls.X25519MLKEM768 first (Go 1.24+), or leave CurvePreferences nil." : "Prepend X25519MLKEM768 (OpenSSL 3.5+ / Node.js 24.5+).", fixability: rule.id === "c-groups" ? "manual" : "assisted", location: loc2 };
  const info = CATALOG[alg];
  if (!info) return null;
  const { sev, hndl } = severityFor(alg, rule.usage, keySize);
  if (sev === "info") return null;
  const size = keySize ? `-${keySize}` : "";
  const what = alg === "KZG" ? "in use" : { keygen: "key generation", sign: "signatures", kex: "key exchange", encrypt: "public-key encryption", hash: "hashing", cipher: "encryption", protocol: "TLS", jwt: "JWT signatures" }[rule.usage];
  let plain;
  if (info.quantum === "quantum-vulnerable")
    plain = hndl ? `${info.name}${size} is used for ${what}. Data protected this way can be recorded now and decrypted later by a quantum computer ("harvest now, decrypt later").` : alg === "KZG" ? `${info.name} are in use. ${info.note}` : `${info.name}${size} is used for ${what}. A future quantum computer could forge these signatures or recover the private key.`;
  else if (info.quantum === "classically-broken") plain = `${info.name} is already unsafe today: ${info.note}${rule.usage === "hash" ? " (fine only for non-security uses such as cache keys)" : ""}`;
  else plain = `${info.name}: ${info.note}`;
  if (keySize && keySize < 2048) plain = `${info.name}-${keySize} can be broken with classical computers today. ` + plain;
  return {
    id: `QS-CODE-${alg.toUpperCase().replace(/[^A-Z0-9]+/g, "-")}`,
    title: `${info.name}${size} ${what} (${rule.api})`,
    severity: sev,
    baseSeverity: sev,
    category: rule.usage === "hash" ? "hash" : rule.usage === "cipher" ? "symmetric" : rule.usage === "kex" ? "key-exchange" : rule.usage === "encrypt" ? "encryption" : "signature",
    algorithm: alg,
    quantum: info.quantum,
    hndl,
    plain,
    recommendation: info.replacement ?? "Review this usage.",
    fixability: "manual",
    location: loc2
  };
}
function codeFixes(lang, text) {
  let after = text;
  const changes = [];
  const requires = [];
  if (lang === "js") {
    after = after.replace(/\b(ecdhCurve\s*:\s*)(['"`])([A-Za-z0-9:_-]+)\2/g, (m, a, q, v) => {
      if (/MLKEM/i.test(v)) return m;
      changes.push(`ecdhCurve: prepend X25519MLKEM768 to ${v}`);
      requires.push("Node.js 24.5+ (OpenSSL 3.5). Older Node.js throws on unknown group names.");
      return `${a}${q}X25519MLKEM768:${v}${q}`;
    });
    after = after.replace(/\b(minVersion\s*:\s*)(['"`])(TLSv1(?:\.1)?)\2/g, (_m, a, q, v) => {
      changes.push(`minVersion: ${v} \u2192 TLSv1.2`);
      return `${a}${q}TLSv1.2${q}`;
    });
  }
  if (lang === "go") {
    after = after.replace(/\b(CurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{)(\s*)([^}]*)\}/g, (m, a, ws, v) => {
      if (/MLKEM/.test(v)) return m;
      changes.push("CurvePreferences: add tls.X25519MLKEM768 first");
      requires.push("Go 1.24+ (tls.X25519MLKEM768).");
      return `${a}${ws}tls.X25519MLKEM768, ${v}}`;
    });
  }
  return { after, changes, requires: [...new Set(requires)] };
}
function keyFindings(file, k, kind, line, encrypted) {
  const findings = [];
  const loc2 = { file, line };
  const info = CATALOG[k.algorithm];
  const name = `${info?.name ?? k.algorithm}${k.bits ? `-${k.bits}` : ""}${k.curve ? ` (${k.curve})` : ""}`;
  if (kind === "private") {
    findings.push({ id: "QS-KEY-PRIVATE-IN-REPO", title: `Private key stored in project files (${name})`, severity: encrypted ? "medium" : "high", category: "key-material", algorithm: k.algorithm, quantum: info?.quantum ?? "not-applicable", plain: `A ${encrypted ? "passphrase-protected" : "plaintext"} private key is stored in the project. Anyone with access to the code or its history can use it. Quantum Shield never reads or sends the key material \u2014 only its type.`, recommendation: "Move the key to a secret manager or HSM, rotate it, and remove it from version-control history.", fixability: "manual", location: loc2 });
  }
  if ((k.algorithm === "RSA" || k.algorithm === "DSA") && k.bits && k.bits < 2048) {
    findings.push({ id: "QS-KEY-WEAK-SIZE", title: `${name} key is too short`, severity: "critical", category: "key-material", algorithm: k.algorithm, quantum: "quantum-vulnerable", plain: `${name} can be broken with classical computers today.`, recommendation: "Replace with a stronger key now and plan ML-DSA / ML-KEM migration.", fixability: "manual", location: loc2 });
  } else if (k.algorithm === "DSA") {
    findings.push({ id: "QS-KEY-DSA", title: "DSA key", severity: "high", category: "key-material", algorithm: "DSA", quantum: "classically-broken", plain: "DSA is withdrawn for signature generation (FIPS 186-5) and removed from current OpenSSH.", recommendation: "Replace with Ed25519/ECDSA today and plan ML-DSA.", fixability: "manual", location: loc2 });
  } else if (info?.quantum === "quantum-vulnerable") {
    findings.push({ id: kind === "certificate" ? "QS-CERT-FILE-CLASSICAL" : "QS-KEY-CLASSICAL", title: `${kind === "certificate" ? "Certificate" : kind === "private" ? "Private key" : "Public key"} uses ${name}`, severity: "low", baseSeverity: "low", category: kind === "certificate" ? "certificate" : "key-material", algorithm: k.algorithm, quantum: "quantum-vulnerable", hndl: false, plain: `${name} is a classical public-key algorithm that a future quantum computer could break. Inventory it for migration.`, recommendation: info.replacement ?? "Plan migration to ML-DSA / ML-KEM.", fixability: "manual", location: loc2 });
  }
  const asset = kind === "certificate" ? { kind: "algorithm", algorithm: k.algorithm, name, keySize: k.bits, curve: k.curve, functions: ["verify"], occurrences: [loc2] } : { kind: "key", algorithm: k.algorithm, name: `${file}${line > 1 ? `#L${line}` : ""}`, keySize: k.bits, curve: k.curve, key: { type: kind === "private" ? "private-key" : "public-key", encrypted, format: "PEM" }, occurrences: [loc2] };
  return { findings, asset };
}
async function scanProject(files, opts2 = {}) {
  const t0 = Date.now();
  const findings = [];
  const assets = [];
  const fixes = [];
  const errors = [];
  const byKind = {};
  let scanned = 0;
  let skipped = 0;
  let bytes = 0;
  const bump = (k) => byKind[k] = (byKind[k] ?? 0) + 1;
  for (let fi = 0; fi < files.length; fi++) {
    if (opts2.onProgress && fi % 200 === 0) await opts2.onProgress(fi, files.length);
    const f = files[fi];
    const path5 = f.path.replace(/\\/g, "/").replace(/^\.\//, "");
    if (shouldSkipPath(path5) && !/\.(der|cer|crt)$/i.test(path5)) {
      skipped++;
      continue;
    }
    let raw = f.content;
    const size = typeof raw === "string" ? raw.length : raw.byteLength;
    if (size > MAX_FILE_BYTES) {
      skipped++;
      continue;
    }
    bytes += size;
    try {
      if (typeof raw !== "string") {
        const head = raw.subarray(0, 8e3);
        if (head.includes(0)) {
          if (/\.(der|cer|crt)$/i.test(path5) && raw[0] === 48) {
            const c2 = parseCertificate(raw);
            const r = keyFindings(path5, c2.key, "certificate", 1);
            findings.push(...r.findings);
            assets.push({ kind: "certificate", name: c2.subject || path5, algorithm: c2.key.algorithm, keySize: c2.key.bits, curve: c2.key.curve, certificate: { subject: c2.subject, issuer: c2.issuer, notBefore: c2.notBefore, notAfter: c2.notAfter, signatureAlgorithm: c2.signatureName }, occurrences: [{ file: path5 }] });
            scanned++;
            bump("certificate");
          } else skipped++;
          continue;
        }
        raw = td2.decode(raw);
      }
      const text = raw;
      scanned++;
      if (text.includes("-----BEGIN ")) {
        for (const b of findPem(text)) {
          if (b.label === "CERTIFICATE") {
            try {
              const c2 = parseCertificate(b.der);
              const r = keyFindings(path5, c2.key, "certificate", b.line + 1);
              findings.push(...r.findings);
              assets.push({ kind: "certificate", name: c2.subject || `${path5}#L${b.line + 1}`, algorithm: c2.key.algorithm, keySize: c2.key.bits, curve: c2.key.curve, certificate: { subject: c2.subject, issuer: c2.issuer, notBefore: c2.notBefore, notAfter: c2.notAfter, signatureAlgorithm: c2.signatureName }, occurrences: [{ file: path5, line: b.line + 1 }] });
              if (c2.signatureHash === "SHA-1" || c2.signatureHash === "MD5")
                findings.push({ id: "QS-CERT-WEAK-HASH", title: `Certificate signed with ${c2.signatureName}`, severity: c2.selfIssued ? "low" : "high", category: "certificate", algorithm: c2.signatureHash, quantum: "classically-broken", plain: `${c2.signatureHash} certificate signatures can be forged today${c2.selfIssued ? " (self-signed: only matters if something trusts it directly)" : ""}.`, recommendation: "Re-issue with SHA-256 or stronger.", fixability: "manual", location: { file: path5, line: b.line + 1 } });
              bump("certificate");
            } catch (e) {
              errors.push({ file: path5, error: `certificate at line ${b.line + 1}: ${e.message}` });
            }
          } else if (b.label === "OPENSSH PRIVATE KEY") {
            const k = opensshPrivateKeyInfo(b.der);
            if (k) {
              const r = keyFindings(path5, k, "private", b.line + 1, k.encrypted);
              findings.push(...r.findings);
              assets.push(r.asset);
              bump("key");
            }
          } else if (/PRIVATE KEY$|PUBLIC KEY$/.test(b.label)) {
            const k = pemKeyInfo(b);
            if (k) {
              const r = keyFindings(path5, k, /PRIVATE/.test(b.label) ? "private" : "public", b.line + 1, b.encrypted);
              findings.push(...r.findings);
              assets.push(r.asset);
              bump("key");
            } else if (/PRIVATE/.test(b.label)) {
              findings.push({ id: "QS-KEY-PRIVATE-IN-REPO", title: `Private key stored in project files (${b.label})`, severity: b.encrypted ? "medium" : "high", category: "key-material", quantum: "not-applicable", plain: "A private key is stored in the project files.", recommendation: "Move it to a secret manager, rotate it and purge it from history.", fixability: "manual", location: { file: path5, line: b.line + 1 } });
            }
          }
        }
      }
      if (/\.pub$|(^|\/)authorized_keys2?$/.test(path5)) {
        const lines = text.split(/\r?\n/);
        lines.forEach((l, i) => {
          const m = l.match(/(?:^|\s)(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+/=]+)/);
          if (!m) return;
          try {
            const k = sshPublicKeyInfo(b64decode(m[2]));
            const r = keyFindings(path5, k, "public", i + 1);
            findings.push(...r.findings);
            assets.push(r.asset);
            bump("ssh-key");
          } catch (e) {
            errors.push({ file: path5, error: `ssh key line ${i + 1}: ${e.message}` });
          }
        });
      }
      const ck = detectConfig(path5, text);
      if (ck) {
        bump(`config:${ck}`);
        const r = analyzeConfig(ck, path5, text);
        let fixId2;
        if (r.fixed !== void 0 && r.fixed !== text) {
          const p = await makeProposal({ file: path5, title: `Harden ${ck} configuration`, changes: r.changes, requires: r.requires, fixability: r.fixability === "manual" ? "assisted" : r.fixability, before: text, after: r.fixed, findingIds: r.findings.map((x) => x.id), validator: ck === "nginx" || ck === "apache" || ck === "haproxy" || ck === "sshd" ? ck : "none" });
          fixes.push(p);
          fixId2 = p.id;
        }
        for (const x of r.findings) findings.push(fixId2 && x.fixability !== "manual" ? { ...x, fixId: fixId2 } : x);
        continue;
      }
      const eco = manifestEcosystem(path5);
      if (eco) {
        bump(`manifest:${eco}`);
        try {
          const r = assessDeps(path5, parseManifest(eco, path5, text));
          findings.push(...r.findings);
          assets.push(...r.assets);
        } catch (e) {
          errors.push({ file: path5, error: e.message });
        }
        continue;
      }
      const lang = langOf(path5);
      if (!lang) continue;
      bump(`code:${lang}`);
      const lineStarts = [0];
      for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) lineStarts.push(i + 1);
      const lineAt = (idx) => {
        let lo = 0;
        let hi = lineStarts.length - 1;
        while (lo < hi) {
          const mid = lo + hi + 1 >> 1;
          if (lineStarts[mid] <= idx) lo = mid;
          else hi = mid - 1;
        }
        return lo;
      };
      const seen = /* @__PURE__ */ new Set();
      const fileFindings = [];
      for (const rule of CODE_RULES) {
        if (!rule.langs.includes(lang)) continue;
        rule.re.lastIndex = 0;
        let m;
        let guard = 0;
        while ((m = rule.re.exec(text)) && guard++ < 1e3) {
          if (m[0].length === 0) rule.re.lastIndex++;
          const li = lineAt(m.index);
          const lineText = text.slice(lineStarts[li], (lineStarts[li + 1] ?? text.length + 1) - 1);
          if (isCommentLine(lineText, lang)) continue;
          const alg = typeof rule.alg === "string" ? rule.alg : rule.alg(m);
          if (!alg) continue;
          const keySize = rule.keySize?.(m);
          const key = `${rule.id}|${li}|${alg}`;
          if (seen.has(key)) continue;
          seen.add(key);
          const fnd = codeFinding(rule, alg, path5, li + 1, m.index - lineStarts[li] + 1, lineText, keySize);
          if (fnd) fileFindings.push(fnd);
          if (CATALOG[alg])
            assets.push({ kind: "algorithm", algorithm: alg, name: `${CATALOG[alg].name}${keySize ? `-${keySize}` : ""}`, keySize, functions: [rule.usage === "kex" ? "keygen" : rule.usage === "hash" ? "digest" : rule.usage === "encrypt" || rule.usage === "cipher" ? "encrypt" : rule.usage === "jwt" ? "sign" : rule.usage], occurrences: [{ file: path5, line: li + 1 }] });
        }
      }
      const fx = codeFixes(lang, text);
      let fixId;
      if (fx.changes.length) {
        const p = await makeProposal({ file: path5, title: "Enable post-quantum TLS settings in code", changes: fx.changes, requires: fx.requires, fixability: fx.requires.length ? "assisted" : "auto", before: text, after: fx.after, findingIds: fileFindings.filter((x) => x.fixability !== "manual").map((x) => x.id), validator: "none" });
        fixes.push(p);
        fixId = p.id;
      }
      for (const x of fileFindings) findings.push(fixId && x.fixability !== "manual" ? { ...x, fixId } : x);
    } catch (e) {
      errors.push({ file: path5, error: e.message });
    }
  }
  if (opts2.onProgress) await opts2.onProgress(files.length, files.length);
  return { findings: findings.map(demoteTest), assets, fixes, stats: { files: files.length, scanned, skipped, bytes, ms: Date.now() - t0, byKind }, errors };
}
var IGNORED_DIRS, MAX_FILE_BYTES, SKIP_FILES, BINARY_EXT, TEST_PATH, isTestPath, td2;
var init_code = __esm({
  "packages/quantum-shield/src/core/scan/code.ts"() {
    "use strict";
    init_catalog();
    init_rules();
    init_config();
    init_deps();
    init_asn1();
    init_fix();
    IGNORED_DIRS = /* @__PURE__ */ new Set(["node_modules", ".git", ".hg", ".svn", "dist", "build", "out", ".next", ".nuxt", "vendor", "target", "__pycache__", ".venv", "venv", "env", ".tox", "coverage", ".quantum-shield", ".idea", ".vscode", "bower_components", ".terraform", ".gradle", "Pods"]);
    MAX_FILE_BYTES = 2 * 1024 * 1024;
    SKIP_FILES = /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|go\.sum|poetry\.lock|composer\.lock|Gemfile\.lock)$|\.min\.(js|css)$|\.map$/;
    BINARY_EXT = /\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tgz|bz2|xz|7z|jar|war|class|so|dll|dylib|exe|bin|o|a|wasm|woff2?|ttf|otf|mp[34]|mov|avi|glb|gltf|hdr|psd)$/i;
    TEST_PATH = /(^|\/)(test|tests|__tests__|spec|specs|fixtures?|testdata|examples?)\/|\.(test|spec)\.[a-z]+$/i;
    isTestPath = (path5) => TEST_PATH.test(path5);
    td2 = new TextDecoder("utf-8", { fatal: false });
  }
});

// packages/quantum-shield/src/core/osv.ts
function osvQueries(assets) {
  const out = [];
  for (const a of assets) {
    if (a.kind !== "library" || !a.library?.version) continue;
    const eco = ECO[a.library.ecosystem];
    const m = a.library.version.match(/\d+(?:\.\d+){0,3}(?:[-+][\w.]+)?/);
    if (!eco || !m) continue;
    out.push({ ecosystem: eco, name: a.library.name, version: m[0], approximate: m[0] !== a.library.version.replace(/^[=v]/, ""), file: a.occurrences[0]?.file, line: a.occurrences[0]?.line });
  }
  return out.slice(0, 500);
}
async function queryOsv(queries, fetchImpl = fetch) {
  if (!queries.length) return [];
  const res = await fetchImpl("https://api.osv.dev/v1/querybatch", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ queries: queries.map((q) => ({ package: { ecosystem: q.ecosystem, name: q.name }, version: q.version })) })
  });
  if (!res.ok) throw new Error(`OSV.dev returned HTTP ${res.status}`);
  const j = await res.json();
  const ids = /* @__PURE__ */ new Map();
  j.results.forEach((r, i) => r.vulns?.forEach((v) => ids.set(v.id, [...ids.get(v.id) ?? [], i])));
  const details = /* @__PURE__ */ new Map();
  await Promise.all(
    [...ids.keys()].slice(0, 100).map(async (id2) => {
      const r = await fetchImpl(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id2)}`);
      if (r.ok) details.set(id2, await r.json());
    })
  );
  const findings = [];
  for (const [id2, idx] of ids) {
    const v = details.get(id2);
    const sev = (v?.database_specific?.severity ?? "").toUpperCase();
    for (const i of idx) {
      const q = queries[i];
      findings.push({
        id: "QS-DEP-OSV",
        title: `${q.name} ${q.version}: ${id2}${v?.summary ? ` \u2014 ${v.summary}` : ""}`,
        severity: sev === "CRITICAL" ? "critical" : sev === "HIGH" ? "high" : sev === "LOW" ? "low" : "medium",
        category: "dependency",
        quantum: "not-applicable",
        plain: `OSV.dev lists ${id2}${v?.aliases?.length ? ` (${v.aliases.slice(0, 3).join(", ")})` : ""} for ${q.name} ${q.version}${q.approximate ? " (version taken from a range; confirm with your lockfile)" : ""}.`,
        recommendation: "Upgrade to a fixed version listed in the advisory.",
        fixability: "manual",
        location: { file: q.file, line: q.line },
        references: [`https://osv.dev/vulnerability/${id2}`]
      });
    }
  }
  return findings;
}
var ECO;
var init_osv = __esm({
  "packages/quantum-shield/src/core/osv.ts"() {
    "use strict";
    ECO = { npm: "npm", pypi: "PyPI", go: "Go", cargo: "crates.io", maven: "Maven", nuget: "NuGet", gem: "RubyGems", composer: "Packagist" };
  }
});

// packages/quantum-shield/src/pqc/types.ts
function checkContext(ctx) {
  if (ctx && ctx.length > 255) throw new PqcError("context must be at most 255 bytes (FIPS 204/205)");
}
function derLen(n) {
  if (n < 128) return [n];
  if (n < 256) return [129, n];
  if (n < 65536) return [130, n >> 8, n & 255];
  return [131, n >> 16, n >> 8 & 255, n & 255];
}
function tlv(tag, body) {
  const l = derLen(body.length);
  const out = new Uint8Array(1 + l.length + body.length);
  out[0] = tag;
  out.set(l, 1);
  out.set(body, 1 + l.length);
  return out;
}
function cat(...parts) {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o2 = 0;
  for (const p of parts) {
    out.set(p, o2);
    o2 += p.length;
  }
  return out;
}
function encodeOid(oid) {
  const parts = oid.split(".").map(Number);
  const bytes = [parts[0] * 40 + parts[1]];
  for (const v of parts.slice(2)) {
    const stack = [v & 127];
    let x = Math.floor(v / 128);
    while (x > 0) {
      stack.unshift(x & 127 | 128);
      x = Math.floor(x / 128);
    }
    bytes.push(...stack);
  }
  return tlv(6, new Uint8Array(bytes));
}
function encodeSpki(alg, publicKey) {
  return tlv(48, cat(algId(alg), tlv(3, cat(new Uint8Array([0]), publicKey))));
}
function encodePkcs8(alg, privateKey) {
  let inner;
  if (isKem(alg) || isMlDsa(alg)) inner = tlv(128, privateKey);
  else inner = privateKey;
  return tlv(48, cat(new Uint8Array([2, 1, 0]), algId(alg), tlv(4, inner)));
}
function oidFromAlgId(der, offset) {
  if (der[offset] !== 48) throw new PqcError("expected AlgorithmIdentifier");
  const len = der[offset + 1];
  const oidTlv = der.subarray(offset + 2, offset + 2 + len);
  for (const a of ALL_PQ_ALGS) {
    const enc = encodeOid(PQ_OID[a]);
    if (enc.length === oidTlv.length && enc.every((b, i) => b === oidTlv[i])) return { alg: a, end: offset + 2 + len };
  }
  throw new PqcError("not a supported post-quantum algorithm identifier");
}
function readLen(der, p) {
  const b = der[p];
  if (b < 128) return [b, p + 1];
  const n = b & 127;
  let v = 0;
  for (let i = 0; i < n; i++) v = v * 256 + der[p + 1 + i];
  return [v, p + 1 + n];
}
function decodeSpki(der) {
  if (der[0] !== 48) throw new PqcError("not an SPKI structure");
  const [, p0] = readLen(der, 1);
  const { alg, end } = oidFromAlgId(der, p0);
  if (der[end] !== 3) throw new PqcError("expected BIT STRING");
  const [len, p1] = readLen(der, end + 1);
  if (der[p1] !== 0) throw new PqcError("unexpected unused bits");
  return { alg, publicKey: der.slice(p1 + 1, p1 + len) };
}
function decodePkcs8(der) {
  if (der[0] !== 48) throw new PqcError("not a PKCS#8 structure");
  const [, p0] = readLen(der, 1);
  if (der[p0] !== 2) throw new PqcError("expected version");
  const { alg, end } = oidFromAlgId(der, p0 + 3);
  if (der[end] !== 4) throw new PqcError("expected OCTET STRING");
  const [len, p1] = readLen(der, end + 1);
  const inner = der.subarray(p1, p1 + len);
  if (isSlh(alg)) return { alg, privateKey: inner.slice(), form: "raw" };
  if (inner[0] === 128) {
    const [l, q] = readLen(inner, 1);
    return { alg, privateKey: inner.slice(q, q + l), form: "seed" };
  }
  if (inner[0] === 48) {
    const [, q] = readLen(inner, 1);
    if (inner[q] !== 4) throw new PqcError("unexpected private key encoding");
    const [l, r] = readLen(inner, q + 1);
    return { alg, privateKey: inner.slice(r, r + l), form: "both" };
  }
  if (inner[0] === 4) throw new PqcError("expanded-only private keys are not supported; re-export the key in seed form");
  throw new PqcError("unknown private key encoding");
}
function unhex(s) {
  const c2 = s.replace(/\s+/g, "");
  if (c2.length % 2 || /[^0-9a-f]/i.test(c2)) throw new PqcError("invalid hex");
  const out = new Uint8Array(c2.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(c2.slice(i * 2, i * 2 + 2), 16);
  return out;
}
var KEM_ALGS, MLDSA_ALGS, SLH_ALGS, ALL_PQ_ALGS, isKem, isMlDsa, isSlh, isPqAlg, PQ_OID, nodeKeyType2, PqcError, algId, hex;
var init_types2 = __esm({
  "packages/quantum-shield/src/pqc/types.ts"() {
    "use strict";
    KEM_ALGS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];
    MLDSA_ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
    SLH_ALGS = [
      "SLH-DSA-SHA2-128s",
      "SLH-DSA-SHA2-128f",
      "SLH-DSA-SHA2-192s",
      "SLH-DSA-SHA2-192f",
      "SLH-DSA-SHA2-256s",
      "SLH-DSA-SHA2-256f",
      "SLH-DSA-SHAKE-128s",
      "SLH-DSA-SHAKE-128f",
      "SLH-DSA-SHAKE-192s",
      "SLH-DSA-SHAKE-192f",
      "SLH-DSA-SHAKE-256s",
      "SLH-DSA-SHAKE-256f"
    ];
    ALL_PQ_ALGS = [...KEM_ALGS, ...MLDSA_ALGS, ...SLH_ALGS];
    isKem = (a) => KEM_ALGS.includes(a);
    isMlDsa = (a) => MLDSA_ALGS.includes(a);
    isSlh = (a) => SLH_ALGS.includes(a);
    isPqAlg = (a) => isKem(a) || isMlDsa(a) || isSlh(a);
    PQ_OID = {
      "ML-KEM-512": "2.16.840.1.101.3.4.4.1",
      "ML-KEM-768": "2.16.840.1.101.3.4.4.2",
      "ML-KEM-1024": "2.16.840.1.101.3.4.4.3",
      "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
      "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
      "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
      "SLH-DSA-SHA2-128s": "2.16.840.1.101.3.4.3.20",
      "SLH-DSA-SHA2-128f": "2.16.840.1.101.3.4.3.21",
      "SLH-DSA-SHA2-192s": "2.16.840.1.101.3.4.3.22",
      "SLH-DSA-SHA2-192f": "2.16.840.1.101.3.4.3.23",
      "SLH-DSA-SHA2-256s": "2.16.840.1.101.3.4.3.24",
      "SLH-DSA-SHA2-256f": "2.16.840.1.101.3.4.3.25",
      "SLH-DSA-SHAKE-128s": "2.16.840.1.101.3.4.3.26",
      "SLH-DSA-SHAKE-128f": "2.16.840.1.101.3.4.3.27",
      "SLH-DSA-SHAKE-192s": "2.16.840.1.101.3.4.3.28",
      "SLH-DSA-SHAKE-192f": "2.16.840.1.101.3.4.3.29",
      "SLH-DSA-SHAKE-256s": "2.16.840.1.101.3.4.3.30",
      "SLH-DSA-SHAKE-256f": "2.16.840.1.101.3.4.3.31"
    };
    nodeKeyType2 = (a) => a.toLowerCase();
    PqcError = class extends Error {
    };
    algId = (a) => tlv(48, encodeOid(PQ_OID[a]));
    hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  }
});

// packages/quantum-shield/src/node/net-guard.ts
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
function parseTarget(input, defaultPort = 443) {
  let s = String(input ?? "").trim();
  if (!s) throw new TargetError("Enter a domain name.", "invalid");
  if (s.length > 300) throw new TargetError("Target is too long.", "invalid");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    let u;
    try {
      u = new URL(s);
    } catch {
      throw new TargetError("Not a valid URL.", "invalid");
    }
    if (u.username || u.password) throw new TargetError("URLs with credentials are not accepted.", "invalid");
    const port2 = u.port ? Number(u.port) : u.protocol === "http:" ? 443 : defaultPort;
    return checkHost(u.hostname.replace(/^\[|\]$/g, ""), port2);
  }
  s = s.split(/[/?#]/)[0];
  let host = s;
  let port = defaultPort;
  const v6 = s.match(/^\[([^\]]+)\](?::(\d+))?$/);
  if (v6) {
    host = v6[1];
    if (v6[2]) port = Number(v6[2]);
  } else if (isIP(s) !== 6) {
    const m = s.match(/^(.*):(\d+)$/);
    if (m) {
      host = m[1];
      port = Number(m[2]);
    }
  }
  return checkHost(host, port);
}
function checkHost(host, port) {
  host = host.toLowerCase().replace(/\.$/, "");
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new TargetError("Invalid port.", "port");
  if (!isIP(host) && !HOST_RE.test(host)) throw new TargetError("Not a valid domain name. International names must be entered in punycode (xn--\u2026).", "invalid");
  return { host, port };
}
function v4ToInt(ip) {
  return ip.split(".").reduce((a, o2) => a * 256 + Number(o2), 0);
}
function isPublicV4(ip) {
  const x = v4ToInt(ip);
  for (const [base, bits] of V4_BLOCKS) {
    const mask = bits === 0 ? 0 : 4294967295 << 32 - bits >>> 0;
    if ((x & mask) >>> 0 === (v4ToInt(base) & mask) >>> 0) return false;
  }
  return true;
}
function expandV6(ip) {
  let s = ip.toLowerCase();
  const zone = s.indexOf("%");
  if (zone >= 0) s = s.slice(0, zone);
  const v4 = s.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const x = v4ToInt(v4[1]);
    s = s.slice(0, -v4[1].length) + (x >>> 16 & 65535).toString(16) + ":" + (x & 65535).toString(16);
  }
  const [head, tail] = s.split("::");
  const h = head ? head.split(":") : [];
  const t = tail !== void 0 ? tail ? tail.split(":") : [] : [];
  const fill = tail !== void 0 ? 8 - h.length - t.length : 0;
  const parts = [...h, ...Array(Math.max(fill, 0)).fill("0"), ...t].map((p) => parseInt(p || "0", 16));
  if (parts.length !== 8 || parts.some((p) => !(p >= 0 && p <= 65535))) throw new TargetError("bad IPv6 address", "invalid");
  return parts;
}
function isPublicV6(ip) {
  const p = expandV6(ip);
  if (p.every((x) => x === 0)) return false;
  if (p.slice(0, 7).every((x) => x === 0) && p[7] === 1) return false;
  if (p.slice(0, 5).every((x) => x === 0) && p[5] === 65535) return isPublicV4(`${p[6] >> 8}.${p[6] & 255}.${p[7] >> 8}.${p[7] & 255}`);
  if (p[0] === 100 && p[1] === 65435) return isPublicV4(`${p[6] >> 8}.${p[6] & 255}.${p[7] >> 8}.${p[7] & 255}`);
  if ((p[0] & 65024) === 64512) return false;
  if ((p[0] & 65472) === 65152) return false;
  if ((p[0] & 65280) === 65280) return false;
  if (p[0] === 8193 && p[1] === 3512) return false;
  if (p[0] === 8194) return false;
  if (p[0] === 8193 && p[1] === 0) return false;
  if (p[0] === 256 && p[1] === 0 && p[2] === 0 && p[3] === 0) return false;
  return true;
}
function isPublicIp(ip) {
  const v = isIP(ip);
  if (v === 4) return isPublicV4(ip);
  if (v === 6) return isPublicV6(ip);
  return false;
}
async function resolveTarget(t, opts2) {
  if (opts2.allowedPorts && !opts2.allowedPorts.includes(t.port))
    throw new TargetError(`Port ${t.port} is not allowed here. Allowed: ${opts2.allowedPorts.join(", ")}. Use the CLI to scan other ports on systems you are authorized to test.`, "port");
  let addrs;
  if (isIP(t.host)) addrs = [{ address: t.host, family: isIP(t.host) }];
  else {
    try {
      addrs = await lookup(t.host, { all: true, verbatim: true });
    } catch (e) {
      throw new TargetError(`Could not resolve ${t.host} (${e.code ?? "DNS error"}).`, "dns");
    }
  }
  if (!addrs.length) throw new TargetError(`No address for ${t.host}.`, "dns");
  if (!opts2.allowPrivate) {
    const bad = addrs.find((a) => !isPublicIp(a.address));
    if (bad) throw new TargetError(`${t.host} resolves to a private or reserved address (${bad.address}); the public scanner only tests public internet hosts.`, "blocked");
  }
  const pick = addrs.find((a) => a.family === 4) ?? addrs[0];
  return { ...t, ip: pick.address, family: pick.family === 6 ? 6 : 4 };
}
var TargetError, HOST_RE, V4_BLOCKS;
var init_net_guard = __esm({
  "packages/quantum-shield/src/node/net-guard.ts"() {
    "use strict";
    TargetError = class extends Error {
      constructor(message, code) {
        super(message);
        this.code = code;
        this.name = "TargetError";
      }
    };
    HOST_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.?$/i;
    V4_BLOCKS = [
      ["0.0.0.0", 8],
      ["10.0.0.0", 8],
      ["100.64.0.0", 10],
      ["127.0.0.0", 8],
      ["169.254.0.0", 16],
      ["172.16.0.0", 12],
      ["192.0.0.0", 24],
      ["192.0.2.0", 24],
      ["192.88.99.0", 24],
      ["192.168.0.0", 16],
      ["198.18.0.0", 15],
      ["198.51.100.0", 24],
      ["203.0.113.0", 24],
      ["224.0.0.0", 4],
      ["240.0.0.0", 4]
    ];
  }
});

// packages/quantum-shield/src/pqc/native.ts
var native_exports = {};
__export(native_exports, {
  nativeProvider: () => nativeProvider,
  nativeSupport: () => nativeSupport
});
import * as nc from "node:crypto";
function nativeSupport() {
  const node = process.versions.node;
  const openssl2 = process.versions.openssl ?? "unknown";
  try {
    if (typeof nc.encapsulate !== "function") throw new Error("crypto.encapsulate unavailable");
    nc.generateKeyPairSync("ml-kem-768");
    nc.generateKeyPairSync("ml-dsa-44");
    nc.generateKeyPairSync("slh-dsa-sha2-128f");
    return { ok: true, node, openssl: openssl2 };
  } catch (e) {
    return { ok: false, reason: `Node.js ${node} / OpenSSL ${openssl2} has no native ML-KEM/ML-DSA/SLH-DSA (${e.message}). Use Node.js >= 24.7.`, node, openssl: openssl2 };
  }
}
function privKey(alg, privateKey) {
  return nc.createPrivateKey({ key: Buffer.from(encodePkcs8(alg, privateKey)), format: "der", type: "pkcs8" });
}
function pubKey(alg, publicKey) {
  return nc.createPublicKey({ key: Buffer.from(encodeSpki(alg, publicKey)), format: "der", type: "spki" });
}
function rawPublic(k) {
  return u8(k.export({ format: "raw-public" }));
}
var u8, pq, nativeProvider;
var init_native = __esm({
  "packages/quantum-shield/src/pqc/native.ts"() {
    "use strict";
    init_types2();
    u8 = (b) => new Uint8Array(b.buffer, b.byteOffset, b.byteLength).slice();
    pq = nc;
    nativeProvider = {
      id: "openssl",
      get label() {
        return `OpenSSL ${process.versions.openssl} via Node.js ${process.versions.node}`;
      },
      assurance: "OpenSSL 3.5+ implementations of FIPS 203/204/205 (widely deployed, open source; FIPS 140-3 validation status depends on your OpenSSL build). Verified here against NIST ACVP vectors.",
      keygen(alg, seed) {
        if (isKem(alg) || isMlDsa(alg)) {
          const s = seed ?? u8(nc.randomBytes(isKem(alg) ? 64 : 32));
          const k = privKey(alg, s);
          return { alg, publicKey: rawPublic(nc.createPublicKey(k)), privateKey: s };
        }
        if (isSlh(alg)) {
          if (seed) throw new PqcError("OpenSSL key generation from an SLH-DSA seed is not exposed by Node.js; omit the seed");
          const { privateKey, publicKey } = nc.generateKeyPairSync(nodeKeyType2(alg));
          const der = privateKey.export({ format: "der", type: "pkcs8" });
          const pk = rawPublic(publicKey);
          const sk = u8(der.subarray(der.length - pk.length * 2));
          return { alg, publicKey: pk, privateKey: sk };
        }
        throw new PqcError(`unsupported algorithm ${alg}`);
      },
      encapsulate(alg, publicKey) {
        const { sharedKey, ciphertext } = pq.encapsulate(pubKey(alg, publicKey));
        return { sharedSecret: u8(sharedKey), ciphertext: u8(ciphertext) };
      },
      decapsulate(alg, privateKey, ciphertext) {
        return u8(pq.decapsulate(privKey(alg, privateKey), Buffer.from(ciphertext)));
      },
      sign(alg, privateKey, message, context) {
        checkContext(context);
        const key = privKey(alg, privateKey);
        return u8(nc.sign(null, message, context && context.length ? { key, context } : key));
      },
      verify(alg, publicKey, message, signature, context) {
        checkContext(context);
        let key;
        try {
          key = pubKey(alg, publicKey);
        } catch {
          return false;
        }
        try {
          return nc.verify(null, message, context && context.length ? { key, context } : key, signature);
        } catch {
          return false;
        }
      }
    };
  }
});

// node_modules/@noble/hashes/_u64.js
function fromBig(n, le = false) {
  if (le)
    return { h: Number(n & U32_MASK64), l: Number(n >> _32n & U32_MASK64) };
  return { h: Number(n >> _32n & U32_MASK64) | 0, l: Number(n & U32_MASK64) | 0 };
}
function split(lst, le = false) {
  const len = lst.length;
  let Ah = new Uint32Array(len);
  let Al = new Uint32Array(len);
  for (let i = 0; i < len; i++) {
    const { h, l } = fromBig(lst[i], le);
    [Ah[i], Al[i]] = [h, l];
  }
  return [Ah, Al];
}
function setU64FromNum(view, byteOffset, n, isLE2) {
  const h = fromNumH(n);
  const l = fromNumL(n);
  view.setUint32(byteOffset, isLE2 ? l : h, isLE2);
  view.setUint32(byteOffset + 4, isLE2 ? h : l, isLE2);
}
function add(Ah, Al, Bh, Bl) {
  const l = (Al >>> 0) + (Bl >>> 0);
  return { h: Ah + Bh + (l / 2 ** 32 | 0) | 0, l: l | 0 };
}
var U32_MASK64, _32n, fromNumH, fromNumL, shrSH, shrSL, rotrSH, rotrSL, rotrBH, rotrBL, add3L, add3H, add4L, add4H, add5L, add5H;
var init_u64 = __esm({
  "node_modules/@noble/hashes/_u64.js"() {
    U32_MASK64 = /* @__PURE__ */ (() => BigInt(2 ** 32 - 1))();
    _32n = /* @__PURE__ */ BigInt(32);
    fromNumH = (n) => n / 2 ** 32 | 0;
    fromNumL = (n) => n >>> 0;
    shrSH = (h, _l, s) => h >>> s;
    shrSL = (h, l, s) => h << 32 - s | l >>> s;
    rotrSH = (h, l, s) => h >>> s | l << 32 - s;
    rotrSL = (h, l, s) => h << 32 - s | l >>> s;
    rotrBH = (h, l, s) => h << 64 - s | l >>> s - 32;
    rotrBL = (h, l, s) => h >>> s - 32 | l << 64 - s;
    add3L = (Al, Bl, Cl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0);
    add3H = (low, Ah, Bh, Ch) => Ah + Bh + Ch + (low / 2 ** 32 | 0) | 0;
    add4L = (Al, Bl, Cl, Dl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0);
    add4H = (low, Ah, Bh, Ch, Dh) => Ah + Bh + Ch + Dh + (low / 2 ** 32 | 0) | 0;
    add5L = (Al, Bl, Cl, Dl, El) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0) + (El >>> 0);
    add5H = (low, Ah, Bh, Ch, Dh, Eh) => Ah + Bh + Ch + Dh + Eh + (low / 2 ** 32 | 0) | 0;
  }
});

// node_modules/@noble/hashes/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
function anumber(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function abool(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abytes(value, length, title = "") {
  if (isBytes(value) && (length === void 0 || value.length === length))
    return value;
  if (length !== void 0)
    anumber(length, "length");
  const bytes = isBytes(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
}
function ahash(h) {
  if (typeof h !== "function" || typeof h.create !== "function")
    throw new TypeError("expected hash wrapped by utils.createHasher");
  anumber(h.outputLen);
  anumber(h.blockLen);
  if (h.outputLen < 1 || h.blockLen < 1)
    throw new Error("hash blockLen / outputLen must be >= 1");
}
function aexists(instance, checkFinished = true) {
  if (instance.destroyed)
    throw new Error("hash was destroyed");
  if (checkFinished && instance.finished)
    throw new Error("digest() was already called");
}
function aoutput(out, instance) {
  abytes(out, void 0, "output");
  const min = instance.outputLen;
  if (!(out.length >= min)) {
    throw new RangeError('"output" expected length >= ' + min);
  }
}
function u32(arr) {
  return new Uint32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
function createView(arr) {
  return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}
function rotr(word, shift) {
  return word << 32 - shift | word >>> shift;
}
function byteSwap(word) {
  return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
}
function byteSwap32(arr) {
  for (let i = 0; i < arr.length; i++) {
    arr[i] = byteSwap(arr[i]);
  }
  return arr;
}
function bytesToHex(bytes) {
  abytes(bytes);
  if (hasHexBuiltin)
    return bytes.toHex();
  let hex2 = "";
  for (let i = 0; i < bytes.length; i++) {
    hex2 += hexes[bytes[i]];
  }
  return hex2;
}
function asciiToBase16(ch) {
  return ch >= 48 && ch <= 57 ? ch - 48 : ch >= 65 && ch <= 70 ? ch - (65 - 10) : ch >= 97 && ch <= 102 ? ch - (97 - 10) : void 0;
}
function hexToBytes(hex2) {
  if (typeof hex2 !== "string")
    throw new TypeError("hex string expected, got " + typeof hex2);
  if (hasHexBuiltin) {
    try {
      return Uint8Array.fromHex(hex2);
    } catch (error) {
      if (error instanceof SyntaxError)
        throw new RangeError(error.message);
      throw error;
    }
  }
  const hl = hex2.length;
  const al = hl / 2;
  if (hl % 2)
    throw new RangeError("hex string expected, got unpadded hex of length " + hl);
  const array = new Uint8Array(al);
  for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
    const n1 = asciiToBase16(hex2.charCodeAt(hi));
    const n2 = asciiToBase16(hex2.charCodeAt(hi + 1));
    if (n1 === void 0 || n2 === void 0) {
      const char = hex2[hi] + hex2[hi + 1];
      throw new RangeError('hex string expected, got non-hex character "' + char + '" at index ' + hi);
    }
    array[ai] = n1 * 16 + n2;
  }
  return array;
}
function concatBytes(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
function checkOpts(defaults, opts2, title = "opts") {
  aopts(defaults, "defaults");
  if (opts2 !== void 0)
    aopts(opts2, title);
  const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts2);
  return merged;
}
function createHasher(hashCons, info = {}) {
  if (typeof hashCons !== "function")
    throw new TypeError('"hashCons" expected function, got type=' + typeof hashCons);
  info = checkOpts({}, info, "info");
  const hashC = (msg, opts2) => hashCons(opts2).update(msg).digest();
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts2) => hashCons(opts2);
  Object.assign(hashC, info);
  return Object.freeze(hashC);
}
function randomBytes2(bytesLength = 32) {
  anumber(bytesLength, "bytesLength");
  const cr = typeof globalThis === "object" ? globalThis.crypto : null;
  if (typeof cr?.getRandomValues !== "function")
    throw new Error("crypto.getRandomValues must be defined");
  if (bytesLength > 65536)
    throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
  return cr.getRandomValues(new Uint8Array(bytesLength));
}
var atitle, aobject, aopts, isLE, swap32IfBE, hasHexBuiltin, hexes, oidNist;
var init_utils = __esm({
  "node_modules/@noble/hashes/utils.js"() {
    atitle = (title) => title ? `"${title}" ` : "";
    aobject = (value, label) => {
      if (value === null || typeof value !== "object" || Array.isArray(value))
        throw new TypeError((label === "object" ? "" : `"${label}" `) + "expected object, got type=" + typeof value);
    };
    aopts = (value, label) => {
      aobject(value, label);
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null)
        throw new TypeError(`"${label}" expected plain object`);
      if (Object.hasOwn(value, "__proto__"))
        throw new TypeError(`"${label}.__proto__" is not allowed`);
    };
    isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
    swap32IfBE = isLE ? (u) => u : byteSwap32;
    hasHexBuiltin = /* @__PURE__ */ (() => (
      // @ts-ignore
      typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
    ))();
    hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
    oidNist = (suffix) => ({
      // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
      // Larger suffix values would need base-128 OID encoding and a different length byte.
      oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
    });
  }
});

// node_modules/@noble/hashes/sha3.js
function keccakP(s, rounds = 24) {
  if (!(s instanceof Uint32Array))
    throw new TypeError('"s" expected Uint32Array(50), got type=' + typeof s);
  if (s.length !== 50)
    throw new RangeError('"s" expected Uint32Array(50), got length=' + s.length);
  anumber(rounds, "rounds");
  if (rounds < 1 || rounds > 24)
    throw new Error('"rounds" expected integer 1..24');
  for (let round = 24 - rounds; round < 24; round++) {
    for (let x = 0; x < 10; x++)
      B[x] = s[x] ^ s[x + 10] ^ s[x + 20] ^ s[x + 30] ^ s[x + 40];
    for (let x = 0; x < 10; x += 2) {
      const idx1 = (x + 8) % 10;
      const idx0 = (x + 2) % 10;
      const B0 = B[idx0];
      const B1 = B[idx0 + 1];
      const Th = rotlH(B0, B1, 1) ^ B[idx1];
      const Tl = rotlL(B0, B1, 1) ^ B[idx1 + 1];
      for (let y = 0; y < 50; y += 10) {
        s[x + y] ^= Th;
        s[x + y + 1] ^= Tl;
      }
    }
    let curH = s[2];
    let curL = s[3];
    for (let t = 0; t < 24; t++) {
      const shift = SHA3_ROTL[t];
      const Th = rotlH(curH, curL, shift);
      const Tl = rotlL(curH, curL, shift);
      const PI = SHA3_PI[t];
      curH = s[PI];
      curL = s[PI + 1];
      s[PI] = Th;
      s[PI + 1] = Tl;
    }
    for (let y = 0; y < 50; y += 10) {
      const b0 = s[y], b1 = s[y + 1], b2 = s[y + 2], b3 = s[y + 3];
      s[y] ^= ~s[y + 2] & s[y + 4];
      s[y + 1] ^= ~s[y + 3] & s[y + 5];
      s[y + 2] ^= ~s[y + 4] & s[y + 6];
      s[y + 3] ^= ~s[y + 5] & s[y + 7];
      s[y + 4] ^= ~s[y + 6] & s[y + 8];
      s[y + 5] ^= ~s[y + 7] & s[y + 9];
      s[y + 6] ^= ~s[y + 8] & b0;
      s[y + 7] ^= ~s[y + 9] & b1;
      s[y + 8] ^= ~b0 & b2;
      s[y + 9] ^= ~b1 & b3;
    }
    s[0] ^= SHA3_IOTA_H[round];
    s[1] ^= SHA3_IOTA_L[round];
  }
  clean(B);
}
var _0n, _1n, _2n, _7n, _256n, _0x71n, SHA3_PI, SHA3_ROTL, _SHA3_IOTA, IOTAS, SHA3_IOTA_H, SHA3_IOTA_L, rotlSH, rotlSL, rotlBH, rotlBL, rotlH, rotlL, B, Keccak, genKeccak, sha3_256, sha3_512, genShake, shake128, shake256;
var init_sha3 = __esm({
  "node_modules/@noble/hashes/sha3.js"() {
    init_u64();
    init_utils();
    _0n = BigInt(0);
    _1n = BigInt(1);
    _2n = BigInt(2);
    _7n = BigInt(7);
    _256n = BigInt(256);
    _0x71n = BigInt(113);
    SHA3_PI = [];
    SHA3_ROTL = [];
    _SHA3_IOTA = [];
    for (let round = 0, R = _1n, x = 1, y = 0; round < 24; round++) {
      [x, y] = [y, (2 * x + 3 * y) % 5];
      SHA3_PI.push(2 * (5 * y + x));
      SHA3_ROTL.push((round + 1) * (round + 2) / 2 % 64);
      let t = _0n;
      for (let j = 0; j < 7; j++) {
        R = (R << _1n ^ (R >> _7n) * _0x71n) % _256n;
        if (R & _2n)
          t ^= _1n << (_1n << BigInt(j)) - _1n;
      }
      _SHA3_IOTA.push(t);
    }
    IOTAS = split(_SHA3_IOTA, true);
    SHA3_IOTA_H = IOTAS[0];
    SHA3_IOTA_L = IOTAS[1];
    rotlSH = (h, l, s) => h << s | l >>> 32 - s;
    rotlSL = (h, l, s) => l << s | h >>> 32 - s;
    rotlBH = (h, l, s) => l << s - 32 | h >>> 64 - s;
    rotlBL = (h, l, s) => h << s - 32 | l >>> 64 - s;
    rotlH = (h, l, s) => s > 32 ? rotlBH(h, l, s) : rotlSH(h, l, s);
    rotlL = (h, l, s) => s > 32 ? rotlBL(h, l, s) : rotlSL(h, l, s);
    B = new Uint32Array(5 * 2);
    Keccak = class _Keccak {
      state;
      pos = 0;
      posOut = 0;
      finished = false;
      state32;
      destroyed = false;
      blockLen;
      suffix;
      outputLen;
      canXOF;
      enableXOF = false;
      rounds;
      // NOTE: we accept arguments in bytes instead of bits here.
      constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
        anumber(blockLen, "blockLen");
        anumber(suffix, "suffix");
        anumber(rounds, "rounds");
        abool(enableXOF, "enableXOF");
        this.blockLen = blockLen;
        this.suffix = suffix;
        this.outputLen = outputLen;
        this.enableXOF = enableXOF;
        this.canXOF = enableXOF;
        this.rounds = rounds;
        anumber(outputLen, "outputLen");
        if (!(0 < blockLen && blockLen < 200))
          throw new Error('"blockLen" must be 1..199');
        this.state = new Uint8Array(200);
        this.state32 = u32(this.state);
      }
      clone() {
        return this._cloneInto();
      }
      keccak() {
        swap32IfBE(this.state32);
        keccakP(this.state32, this.rounds);
        swap32IfBE(this.state32);
        this.posOut = 0;
        this.pos = 0;
      }
      update(data) {
        aexists(this);
        abytes(data);
        const { blockLen, state, state32 } = this;
        const len = data.length;
        const canUseU32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
        const blockLen32 = blockLen / 4;
        const data32 = canUseU32 && len >= blockLen ? u32(data) : void 0;
        for (let pos2 = 0; pos2 < len; ) {
          if (data32 !== void 0 && this.pos === 0 && pos2 % 4 === 0 && len - pos2 >= blockLen) {
            for (let i = 0, o2 = pos2 / 4; i < blockLen32; i++)
              state32[i] ^= data32[o2 + i];
            pos2 += blockLen;
            this.pos = blockLen;
            this.keccak();
            continue;
          }
          const take = Math.min(blockLen - this.pos, len - pos2);
          for (let i = 0; i < take; i++)
            state[this.pos++] ^= data[pos2++];
          if (this.pos === blockLen)
            this.keccak();
        }
        return this;
      }
      finish() {
        if (this.finished)
          return;
        this.finished = true;
        const { state, suffix, pos: pos2, blockLen } = this;
        state[pos2] ^= suffix;
        if ((suffix & 128) !== 0 && pos2 === blockLen - 1)
          this.keccak();
        state[blockLen - 1] ^= 128;
        this.keccak();
      }
      writeInto(out) {
        aexists(this, false);
        abytes(out);
        this.finish();
        const bufferOut = this.state;
        const { blockLen } = this;
        for (let pos2 = 0, len = out.length; pos2 < len; ) {
          if (this.posOut >= blockLen)
            this.keccak();
          const take = Math.min(blockLen - this.posOut, len - pos2);
          out.set(bufferOut.subarray(this.posOut, this.posOut + take), pos2);
          this.posOut += take;
          pos2 += take;
        }
        return out;
      }
      xofInto(out) {
        if (!this.enableXOF)
          throw new Error("XOF is not enabled");
        return this.writeInto(out);
      }
      xof(bytes) {
        anumber(bytes);
        return this.xofInto(new Uint8Array(bytes));
      }
      digestInto(out) {
        aoutput(out, this);
        if (this.finished)
          throw new Error("digest() was already called");
        this.writeInto(out.length === this.outputLen ? out : out.subarray(0, this.outputLen));
        this.destroy();
      }
      digest() {
        const out = new Uint8Array(this.outputLen);
        this.digestInto(out);
        return out;
      }
      destroy() {
        this.destroyed = true;
        clean(this.state);
      }
      _cloneInto(to) {
        const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
        to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
        to.blockLen = blockLen;
        to.state32.set(this.state32);
        to.pos = this.pos;
        to.posOut = this.posOut;
        to.finished = this.finished;
        to.rounds = rounds;
        to.suffix = suffix;
        to.outputLen = outputLen;
        to.enableXOF = enableXOF;
        to.canXOF = this.canXOF;
        to.destroyed = this.destroyed;
        return to;
      }
    };
    genKeccak = (suffix, blockLen, outputLen, info = {}) => createHasher(() => new Keccak(blockLen, suffix, outputLen), info);
    sha3_256 = /* @__PURE__ */ genKeccak(
      6,
      136,
      32,
      /* @__PURE__ */ oidNist(8)
    );
    sha3_512 = /* @__PURE__ */ genKeccak(
      6,
      72,
      64,
      /* @__PURE__ */ oidNist(10)
    );
    genShake = (suffix, blockLen, outputLen, info = {}) => createHasher((opts2 = {}) => {
      opts2 = checkOpts({}, opts2);
      return new Keccak(blockLen, suffix, opts2.dkLen === void 0 ? outputLen : opts2.dkLen, true);
    }, info);
    shake128 = /* @__PURE__ */ genShake(31, 168, 16, /* @__PURE__ */ oidNist(11));
    shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));
  }
});

// node_modules/@noble/curves/utils.js
function aobject2(value, title = "object") {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
  return value;
}
function abool2(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle2(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abignumber(n) {
  if (typeof n === "bigint") {
    if (!isPosBig(n))
      throw new RangeError("positive bigint expected, got " + n);
  } else
    anumber2(n);
  return n;
}
function hexToNumber(hex2) {
  if (typeof hex2 !== "string")
    throw new TypeError("hex string expected, got " + typeof hex2);
  return hex2 === "" ? _0n2 : BigInt("0x" + hex2);
}
function bytesToNumberBE(bytes) {
  return hexToNumber(bytesToHex(bytes));
}
function numberToBytesBE(n, len) {
  anumber(len);
  if (len === 0)
    throw new Error("zero output length is invalid");
  n = abignumber(n);
  const expectedLen = len * 2;
  const hex2 = n.toString(16);
  if (hex2.length > expectedLen)
    throw new RangeError("number is too large");
  return hexToBytes(hex2.padStart(expectedLen, "0"));
}
function isPosBig(n) {
  return typeof n === "bigint" && _0n2 <= n;
}
function validateObject(object, fields = {}, optFields = {}, title = "object") {
  aobject2(object, title);
  aobject2(fields, "fields");
  aobject2(optFields, "optFields");
  function checkField(fieldName, expectedType, isOpt) {
    const label = title === "object" ? `param "${String(fieldName)}"` : `"${title}.${String(fieldName)}"`;
    const val = object[fieldName];
    if (!Object.hasOwn(object, fieldName) && (isOpt ? val !== void 0 : expectedType !== "function")) {
      throw new TypeError(`${label} is invalid: expected own property`);
    }
    if (isOpt && val === void 0)
      return;
    const current = typeof val;
    if (current !== expectedType || val === null)
      throw new TypeError(`${label} is invalid: expected ${expectedType}, got ${current}`);
  }
  const iter = (f, isOpt) => Object.entries(f).forEach(([k, v]) => checkField(k, v, isOpt));
  iter(fields, false);
  iter(optFields, true);
}
var anumber2, _0n2, atitle2;
var init_utils2 = __esm({
  "node_modules/@noble/curves/utils.js"() {
    init_utils();
    anumber2 = anumber;
    _0n2 = /* @__PURE__ */ BigInt(0);
    atitle2 = (title) => title ? `"${title}" ` : "";
  }
});

// node_modules/@noble/curves/abstract/fft.js
function checkU32(n, title = "n") {
  if (typeof n !== "number")
    throw new TypeError(`wrong u32 integer "${title}": expected number, got type=${typeof n}`);
  if (!Number.isSafeInteger(n) || n < 0 || n > 4294967295)
    throw new RangeError(`wrong u32 integer "${title}": expected 0..4294967295, got ${n}`);
  return n;
}
function isPowerOfTwo(x) {
  checkU32(x, "x");
  return (x & x - 1) === 0 && x !== 0;
}
function reverseBits(n, bits) {
  checkU32(n);
  if (typeof bits !== "number")
    throw new TypeError('"bits" expected number, got type=' + typeof bits);
  if (!Number.isSafeInteger(bits) || bits < 0 || bits > 32)
    throw new Error(`expected integer 0 <= bits <= 32, got ${bits}`);
  let reversed = 0;
  for (let i = 0; i < bits; i++, n >>>= 1)
    reversed = reversed << 1 | n & 1;
  return reversed >>> 0;
}
function log2(n) {
  checkU32(n);
  return 31 - Math.clz32(n);
}
function bitReversalInplace(values) {
  if (!values || typeof values !== "object" || typeof values.length !== "number")
    throw new TypeError('"values" expected array-like, got type=' + typeof values);
  const n = values.length;
  if (!isPowerOfTwo(n))
    throw new Error("expected positive power-of-two length, got " + n);
  const bits = log2(n);
  for (let i = 0; i < n; i++) {
    const j = reverseBits(i, bits);
    if (i < j) {
      const tmp = values[i];
      values[i] = values[j];
      values[j] = tmp;
    }
  }
  return values;
}
var FFTCore;
var init_fft = __esm({
  "node_modules/@noble/curves/abstract/fft.js"() {
    init_utils2();
    FFTCore = (F3, coreOpts) => {
      validateObject(coreOpts, { N: "number", roots: "object", dit: "boolean" }, { invertButterflies: "boolean", skipStages: "number", brp: "boolean" }, "coreOpts");
      const { N: N3, roots, dit, invertButterflies = false, skipStages = 0, brp = true } = coreOpts;
      checkU32(N3, "coreOpts.N");
      const bits = log2(N3);
      if (!isPowerOfTwo(N3))
        throw new Error("FFT: Polynomial size should be power of two");
      checkU32(skipStages, "coreOpts.skipStages");
      const maxSkipStages = bits === 0 ? 0 : bits - 1;
      if (skipStages > maxSkipStages)
        throw new Error(`FFT: wrong skipStages: expected 0 <= skipStages <= ${maxSkipStages}`);
      if (roots.length !== N3)
        throw new Error(`FFT: wrong roots length: expected ${N3}, got ${roots.length}`);
      const isDit = dit !== invertButterflies;
      return (values) => {
        if (values.length !== N3)
          throw new Error("FFT: wrong Polynomial length");
        if (dit && brp)
          bitReversalInplace(values);
        for (let i = 0, g = 1; i < bits - skipStages; i++) {
          const s = dit ? i + 1 + skipStages : bits - i;
          const m = 1 << s;
          const m2 = m >> 1;
          const stride = N3 >> s;
          for (let k = 0; k < N3; k += m) {
            for (let j = 0, grp = g++; j < m2; j++) {
              const rootPos = invertButterflies ? dit ? N3 - grp : grp : j * stride;
              const i0 = k + j;
              const i1 = k + j + m2;
              const omega = roots[rootPos];
              const b = values[i1];
              const a = values[i0];
              if (isDit) {
                const t = F3.mul(b, omega);
                values[i0] = F3.add(a, t);
                values[i1] = F3.sub(a, t);
              } else if (invertButterflies) {
                values[i0] = F3.add(b, a);
                values[i1] = F3.mul(F3.sub(b, a), omega);
              } else {
                values[i0] = F3.add(a, b);
                values[i1] = F3.mul(F3.sub(a, b), omega);
              }
            }
          }
        }
        if (!dit && brp)
          bitReversalInplace(values);
        return values;
      };
    };
  }
});

// node_modules/@noble/post-quantum/utils.js
function aarray2(item, title, inner = () => {
}) {
  if (!Array.isArray(item))
    throw new TypeError(`"${title}" expected array, got type=${typeof item}`);
  for (let i = 0; i < item.length; i++)
    inner(item[i], `${title}[${i}]`);
  return item;
}
function aobject3(value, title = "object") {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
  return value;
}
function equalBytes(a, b) {
  a = abytes(a);
  b = abytes(b);
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes(bytes) {
  return new Uint8Array(abytes(bytes));
}
function validateOpts(opts2) {
  if (isBytes(opts2))
    throw new TypeError('"opts" expected object, got Uint8Array');
  aobject3(opts2, "opts");
  const proto = Object.getPrototypeOf(opts2);
  if (proto !== null && proto !== Object.prototype)
    throw new TypeError('"opts" expected a plain object');
}
function checkOptKeys(opts2, allowed) {
  validateOpts(opts2);
  const normalized = Object.assign(/* @__PURE__ */ Object.create(null), opts2);
  for (const [k, v] of Object.entries(normalized)) {
    if (v === void 0)
      continue;
    if (!allowed.includes(k))
      throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(", "));
  }
  return Object.freeze(normalized);
}
function validateVerOpts(opts2, allowed = VER_OPT_KEYS) {
  const normalized = checkOptKeys(opts2, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  return normalized;
}
function validateSigOpts(opts2, allowed = SIG_OPT_KEYS) {
  const normalized = checkOptKeys(opts2, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  if (normalized.extraEntropy !== false && normalized.extraEntropy !== void 0)
    abytes(normalized.extraEntropy, void 0, "opts.extraEntropy");
  return normalized;
}
function splitCoder(label, ...lengths) {
  const getLength = (c2) => typeof c2 === "number" ? c2 : c2.bytesLen;
  const bytesLen = lengths.reduce((sum, a) => sum + getLength(a), 0);
  return {
    bytesLen,
    encode: (bufs) => {
      const res = new Uint8Array(bytesLen);
      for (let i = 0, pos2 = 0; i < lengths.length; i++) {
        const c2 = lengths[i];
        const l = getLength(c2);
        const b = typeof c2 === "number" ? bufs[i] : c2.encode(bufs[i]);
        abytes(b, l, label);
        res.set(b, pos2);
        if (typeof c2 !== "number")
          b.fill(0);
        pos2 += l;
      }
      return res;
    },
    decode: (buf) => {
      abytes(buf, bytesLen, label);
      const res = [];
      for (const c2 of lengths) {
        const l = getLength(c2);
        const b = buf.subarray(0, l);
        res.push(typeof c2 === "number" ? b : c2.decode(b));
        buf = buf.subarray(l);
      }
      return res;
    }
  };
}
function vecCoder(c2, vecLen) {
  const coder = c2;
  const bytesLen = vecLen * coder.bytesLen;
  return {
    bytesLen,
    encode: (u) => {
      const uArr = aarray2(u, "u");
      if (uArr.length !== vecLen)
        throw new RangeError(`vecCoder.encode: wrong length=${uArr.length}. Expected: ${vecLen}`);
      const res = new Uint8Array(bytesLen);
      for (let i = 0, pos2 = 0; i < uArr.length; i++) {
        const b = coder.encode(uArr[i]);
        res.set(b, pos2);
        b.fill(0);
        pos2 += b.length;
      }
      return res;
    },
    decode: (a) => {
      abytes(a, bytesLen);
      const r = [];
      for (let i = 0; i < a.length; i += coder.bytesLen)
        r.push(coder.decode(a.subarray(i, i + coder.bytesLen)));
      return r;
    }
  };
}
function cleanBytes(...list) {
  for (const t of list) {
    if (Array.isArray(t))
      for (const b of t)
        b.fill(0);
    else
      t.fill(0);
  }
}
function getMask(bits) {
  anumber(bits, "bits");
  if (bits > 32)
    throw new RangeError('"bits" expected <= 32, got ' + bits);
  return bits === 32 ? 4294967295 : ~(-1 << bits) >>> 0;
}
function getMessage(msg, ctx = EMPTY) {
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg);
}
function checkHash(hash, requiredStrength = 0) {
  if (typeof hash !== "function" || typeof hash.create !== "function")
    throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
  ahash(hash);
  anumber(requiredStrength, "requiredStrength");
  const oid = hash.oid;
  abytes(oid, void 0, "hash.oid");
  if (!equalBytes(oid.subarray(0, 10), oidNistP))
    throw new Error('"hash.oid" is invalid: expected NIST hash');
  const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex(oid)];
  if (xofLen !== void 0 && hash.outputLen !== xofLen) {
    throw new Error("Pre-hash XOF output length must be " + xofLen + " bytes for this OID, got: " + hash.outputLen);
  }
  const collisionResistance = hash.outputLen * 8 / 2;
  if (requiredStrength > collisionResistance) {
    throw new Error("Pre-hash security strength too low: " + collisionResistance + ", required: " + requiredStrength);
  }
}
function getMessagePrehash(hash, msg, ctx = EMPTY) {
  checkHash(hash);
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  const hashed = hash(msg);
  return concatBytes(new Uint8Array([1, ctx.length]), ctx, hash.oid, hashed);
}
var abytesDoc, randomBytes3, VER_OPT_KEYS, SIG_OPT_KEYS, EMPTY, oidNistP, XOF_OID_OUTPUT_LEN;
var init_utils3 = __esm({
  "node_modules/@noble/post-quantum/utils.js"() {
    init_utils();
    abytesDoc = abytes;
    randomBytes3 = randomBytes2;
    VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([
      "context"
    ]);
    SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
      "context",
      "extraEntropy"
    ]);
    EMPTY = /* @__PURE__ */ Uint8Array.of();
    oidNistP = /* @__PURE__ */ Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2]);
    XOF_OID_OUTPUT_LEN = /* @__PURE__ */ (() => ({
      "060960864801650304020b": 32,
      // id-shake128, SHAKE128(M, 256)
      "060960864801650304020c": 64
      // id-shake256, SHAKE256(M, 512)
    }))();
  }
});

// node_modules/@noble/post-quantum/_crystals.js
var genCrystals, createXofShake, XOF128, XOF256;
var init_crystals = __esm({
  "node_modules/@noble/post-quantum/_crystals.js"() {
    init_fft();
    init_sha3();
    init_utils3();
    genCrystals = (opts2) => {
      const { newPoly: newPoly2, N: N3, Q: Q3, F: F3, ROOT_OF_UNITY: ROOT_OF_UNITY3, brvBits, isKyber } = opts2;
      const mod = (a, modulo = Q3) => {
        const result = a % modulo | 0;
        return (result >= 0 ? result | 0 : modulo + result | 0) | 0;
      };
      const smod = (a, modulo = Q3) => {
        const r = mod(a, modulo) | 0;
        return (r > modulo >> 1 ? r - modulo | 0 : r) | 0;
      };
      function getZettas() {
        const out = newPoly2(N3);
        for (let i = 0; i < N3; i++) {
          const b = reverseBits(i, brvBits);
          const p = BigInt(ROOT_OF_UNITY3) ** BigInt(b) % BigInt(Q3);
          out[i] = Number(p) | 0;
        }
        return out;
      }
      const nttZetas = getZettas();
      const inv = (_a) => {
        throw new Error("not implemented");
      };
      const field = isKyber ? {
        add: (a, b) => {
          const r = a + b | 0;
          return r >= Q3 ? r - Q3 | 0 : r;
        },
        sub: (a, b) => {
          const r = a - b | 0;
          return r < 0 ? r + Q3 | 0 : r;
        },
        mul: (a, b) => mod((a | 0) * (b | 0)) | 0,
        inv
      } : {
        add: (a, b) => mod((a | 0) + (b | 0)) | 0,
        sub: (a, b) => mod((a | 0) - (b | 0)) | 0,
        mul: (a, b) => mod((a | 0) * (b | 0)) | 0,
        inv
      };
      const nttOpts = {
        N: N3,
        roots: nttZetas,
        invertButterflies: true,
        skipStages: isKyber ? 1 : 0,
        brp: false
      };
      const dif = FFTCore(field, { dit: false, ...nttOpts });
      const dit = FFTCore(field, { dit: true, ...nttOpts });
      const NTT = {
        encode: (r) => {
          return dif(r);
        },
        decode: (r) => {
          dit(r);
          for (let i = 0; i < r.length; i++)
            r[i] = mod(F3 * r[i]);
          return r;
        }
      };
      const bitsCoder = (d, c2) => {
        for (let i = 0, bufLen = 0; i < N3; i++) {
          bufLen += d;
          if (bufLen > 32)
            getMask(bufLen);
          bufLen %= 8;
        }
        const mask = getMask(d);
        const bytesLen = d * (N3 / 8);
        return {
          bytesLen,
          encode: (poly_) => {
            const poly = poly_;
            const r = new Uint8Array(bytesLen);
            for (let i = 0, buf = 0, bufLen = 0, pos2 = 0; i < poly.length; i++) {
              buf |= (c2.encode(poly[i]) & mask) << bufLen;
              bufLen += d;
              for (; bufLen >= 8; bufLen -= 8, buf >>= 8)
                r[pos2++] = buf & 255;
            }
            return r;
          },
          decode: (bytes) => {
            const r = newPoly2(N3);
            for (let i = 0, buf = 0, bufLen = 0, pos2 = 0; i < bytes.length; i++) {
              buf |= bytes[i] << bufLen;
              bufLen += 8;
              for (; bufLen >= d; bufLen -= d, buf >>= d)
                r[pos2++] = c2.decode(buf & mask);
            }
            return r;
          }
        };
      };
      return {
        mod,
        smod,
        nttZetas,
        NTT: {
          encode: (r) => NTT.encode(r),
          decode: (r) => NTT.decode(r)
        },
        bitsCoder
      };
    };
    createXofShake = (shake) => (seed, blockLen) => {
      if (!blockLen)
        blockLen = shake.blockLen;
      const _seed = new Uint8Array(seed.length + 2);
      _seed.set(seed);
      const seedLen = seed.length;
      const buf = new Uint8Array(blockLen);
      let h = shake.create({});
      let calls = 0;
      let xofs = 0;
      return {
        stats: () => ({ calls, xofs }),
        get: (x, y) => {
          _seed[seedLen + 0] = x;
          _seed[seedLen + 1] = y;
          h.destroy();
          h = shake.create({}).update(_seed);
          calls++;
          return () => {
            xofs++;
            return h.xofInto(buf);
          };
        },
        clean: () => {
          h.destroy();
          cleanBytes(buf, _seed);
        }
      };
    };
    XOF128 = /* @__PURE__ */ createXofShake(shake128);
    XOF256 = /* @__PURE__ */ createXofShake(shake256);
  }
});

// node_modules/@noble/post-quantum/ml-kem.js
function polyAdd(a_, b_) {
  const a = a_;
  const b = b_;
  for (let i = 0; i < N; i++) {
    const r = a[i] + b[i];
    a[i] = r >= Q ? r - Q : r;
  }
}
function polySub(a_, b_) {
  const a = a_;
  const b = b_;
  for (let i = 0; i < N; i++) {
    const r = a[i] - b[i];
    a[i] = r < 0 ? r + Q : r;
  }
}
function BaseCaseMultiply(a0, a1, b0, b1, zeta) {
  const c0 = crystals.mod(crystals.mod(a1 * b1) * zeta + a0 * b0);
  const c1 = crystals.mod(a0 * b1 + a1 * b0);
  return { c0, c1 };
}
function MultiplyNTTs(f_, g_) {
  const f = f_;
  const g = g_;
  for (let i = 0; i < N / 2; i++) {
    let z = crystals.nttZetas[64 + (i >> 1)];
    if (i & 1)
      z = -z;
    const { c0, c1 } = BaseCaseMultiply(f[2 * i + 0], f[2 * i + 1], g[2 * i + 0], g[2 * i + 1], z);
    f[2 * i + 0] = c0;
    f[2 * i + 1] = c1;
  }
  return f;
}
function SampleNTT(xof_) {
  const xof = xof_;
  const r = new Uint16Array(N);
  for (let j = 0; j < N; ) {
    const b = xof();
    if (b.length % 3)
      throw new Error("SampleNTT: unaligned block");
    for (let i = 0; j < N && i + 3 <= b.length; i += 3) {
      const d1 = (b[i + 0] >> 0 | b[i + 1] << 8) & 4095;
      const d2 = (b[i + 1] >> 4 | b[i + 2] << 4) & 4095;
      if (d1 < Q)
        r[j++] = d1;
      if (j < N && d2 < Q)
        r[j++] = d2;
    }
  }
  return r;
}
function sampleCBD(PRF_, seed, nonce, eta) {
  const PRF = PRF_;
  return sampleCBDBytes(PRF(eta * N / 4, seed, nonce), eta);
}
function createKyber(opts2) {
  const rawOpts = opts2;
  const KPKE = genKPKE(rawOpts);
  const { HASH256, HASH512, KDF } = rawOpts;
  const { secretCoder: KPKESecretCoder, lengths } = KPKE;
  const secretCoder = splitCoder("secretKey", lengths.secretKey, lengths.publicKey, 32, 32);
  const msgLen = 32;
  const seedLen = 64;
  const validateModulus = (publicKey, fn) => {
    const eke = publicKey.subarray(0, 384 * rawOpts.K);
    const ek = KPKESecretCoder.encode(KPKESecretCoder.decode(copyBytes(eke)));
    const ok = equalBytes(ek, eke);
    cleanBytes(ek);
    if (!ok)
      throw new Error(`ML-KEM.${fn}: wrong publicKey modulus`);
  };
  const kemLengths = Object.freeze({
    ...lengths,
    seed: 64,
    msg: msgLen,
    msgRand: msgLen,
    secretKey: secretCoder.bytesLen
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-kem" }),
    lengths: kemLengths,
    keygen: (seed) => {
      const ownSeed = seed === void 0;
      const s = ownSeed ? randomBytes3(seedLen) : seed;
      let sk;
      let publicKeyHash;
      try {
        abytesDoc(s, seedLen, "seed");
        const keys = KPKE.keygen(s.subarray(0, 32));
        const publicKey = keys.publicKey;
        sk = keys.secretKey;
        publicKeyHash = HASH256(publicKey);
        const secretKey = secretCoder.encode([sk, publicKey, publicKeyHash, s.subarray(32)]);
        return {
          publicKey,
          secretKey
        };
      } finally {
        if (sk !== void 0)
          cleanBytes(sk);
        if (publicKeyHash !== void 0)
          cleanBytes(publicKeyHash);
        if (ownSeed)
          cleanBytes(s);
      }
    },
    getPublicKey: (secretKey) => {
      const [_sk, publicKey, _publicKeyHash, _z] = secretCoder.decode(secretKey);
      return Uint8Array.from(publicKey);
    },
    encapsulate: (publicKey, msg) => {
      const ownMsg = msg === void 0;
      const m = ownMsg ? randomBytes3(msgLen) : msg;
      let kr;
      try {
        abytesDoc(publicKey, lengths.publicKey, "publicKey");
        abytesDoc(m, msgLen, "message");
        validateModulus(publicKey, "encapsulate");
        kr = HASH512.create().update(m).update(HASH256(publicKey)).digest();
        const cipherText = KPKE.encrypt(publicKey, m, kr.subarray(32, 64));
        return {
          cipherText,
          sharedSecret: kr.subarray(0, 32)
        };
      } finally {
        if (kr !== void 0)
          cleanBytes(kr.subarray(32));
        if (ownMsg)
          cleanBytes(m);
      }
    },
    decapsulate: (cipherText, secretKey) => {
      abytesDoc(secretKey, secretCoder.bytesLen, "secretKey");
      abytesDoc(cipherText, lengths.cipherText, "cipherText");
      const k768 = secretCoder.bytesLen - 96;
      const start = k768 + 32;
      const test = HASH256(secretKey.subarray(k768 / 2, start));
      if (!equalBytes(test, secretKey.subarray(start, start + 32)))
        throw new Error("invalid secretKey: hash check failed");
      const [sk, publicKey, publicKeyHash, z] = secretCoder.decode(secretKey);
      const msg = KPKE.decrypt(cipherText, sk);
      const kr = HASH512.create().update(msg).update(publicKeyHash).digest();
      const Khat = kr.subarray(0, 32);
      const cipherText2 = KPKE.encrypt(publicKey, msg, kr.subarray(32, 64));
      const isValid = equalBytes(cipherText, cipherText2);
      const Kbar = KDF.create({ dkLen: 32 }).update(z).update(cipherText).digest();
      cleanBytes(msg, cipherText2, kr.subarray(32), !isValid ? Khat : Kbar);
      return isValid ? Khat : Kbar;
    },
    /**
     * Experimental prototype: pre-expand a public key so repeated encapsulate/decapsulate
     * against the same key skip re-validation, H(ek), t̂ decoding and the K² SampleNTT
     * XOF expansions of Â. Only public data is cached; see {@link KEMPrepared}.
     */
    prepare: (publicKey) => {
      abytesDoc(publicKey, lengths.publicKey, "publicKey");
      validateModulus(publicKey, "prepare");
      const ek = copyBytes(publicKey);
      const publicKeyHash = HASH256(ek);
      const cached = KPKE.prepare(ek);
      return Object.freeze({
        publicKey: ek,
        encapsulate: (msg) => {
          const ownMsg = msg === void 0;
          const m = ownMsg ? randomBytes3(msgLen) : msg;
          let kr;
          try {
            abytesDoc(m, msgLen, "message");
            kr = HASH512.create().update(m).update(publicKeyHash).digest();
            const cipherText = cached.encrypt(m, kr.subarray(32, 64));
            return {
              cipherText,
              sharedSecret: kr.subarray(0, 32)
            };
          } finally {
            if (kr !== void 0)
              cleanBytes(kr.subarray(32));
            if (ownMsg)
              cleanBytes(m);
          }
        },
        decapsulate: (cipherText, secretKey) => {
          abytesDoc(secretKey, secretCoder.bytesLen, "secretKey");
          abytesDoc(cipherText, lengths.cipherText, "cipherText");
          const [sk, ekEmbedded, storedHash, z] = secretCoder.decode(secretKey);
          if (!equalBytes(ekEmbedded, ek) || !equalBytes(storedHash, publicKeyHash))
            throw new Error("ML-KEM.decapsulate: secretKey does not match prepared publicKey");
          const msg = KPKE.decrypt(cipherText, sk);
          const kr = HASH512.create().update(msg).update(publicKeyHash).digest();
          const Khat = kr.subarray(0, 32);
          const cipherText2 = cached.encrypt(msg, kr.subarray(32, 64));
          const isValid = equalBytes(cipherText, cipherText2);
          const Kbar = KDF.create({ dkLen: 32 }).update(z).update(cipherText).digest();
          cleanBytes(msg, cipherText2, kr.subarray(32), !isValid ? Khat : Kbar);
          return isValid ? Khat : Kbar;
        },
        clean: cached.clean
      });
    }
  });
}
function shakePRF(dkLen, key, nonce) {
  return shake256.create({ dkLen }).update(key).update(new Uint8Array([nonce])).digest();
}
var N, Q, F, ROOT_OF_UNITY, crystals, PARAMS, compress, byteCoder, polyCoder, sampleCBDBytes, genKPKE, opts, mk, ml_kem512, ml_kem768, ml_kem1024;
var init_ml_kem = __esm({
  "node_modules/@noble/post-quantum/ml-kem.js"() {
    init_sha3();
    init_utils();
    init_crystals();
    init_utils3();
    N = 256;
    Q = 3329;
    F = 3303;
    ROOT_OF_UNITY = 17;
    crystals = /* @__PURE__ */ genCrystals({
      N,
      Q,
      F,
      ROOT_OF_UNITY,
      newPoly: (n) => new Uint16Array(n),
      brvBits: 7,
      isKyber: true
    });
    PARAMS = /* @__PURE__ */ (() => Object.freeze({
      512: Object.freeze({ N, Q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
      768: Object.freeze({ N, Q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
      1024: Object.freeze({ N, Q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 })
    }))();
    compress = (d) => {
      if (d >= 12)
        return { encode: (i) => i, decode: (i) => i >= Q ? i - Q : i };
      const a = 2 ** (d - 1);
      return {
        // This only matches standalone Compress_d after bitsCoder masks the result into Z_(2^d).
        encode: (i) => ((i << d) + Q / 2) / Q,
        // const decompress = (i: number) => round((Q / 2 ** d) * i);
        decode: (i) => i * Q + a >>> d
      };
    };
    byteCoder = (d) => crystals.bitsCoder(d, d === 12 ? { encode: (i) => i, decode: (i) => i >= Q ? i - Q : i } : { encode: (i) => i, decode: (i) => i });
    polyCoder = (d) => d === 12 ? byteCoder(12) : crystals.bitsCoder(d, compress(d));
    sampleCBDBytes = (buf, eta) => {
      const r = new Uint16Array(N);
      const b32 = u32(buf);
      swap32IfBE(b32);
      let len = 0;
      for (let i = 0, p = 0, bb = 0, t0 = 0; i < b32.length; i++) {
        let b = b32[i];
        for (let j = 0; j < 32; j++) {
          bb += b & 1;
          b >>= 1;
          len += 1;
          if (len === eta) {
            t0 = bb;
            bb = 0;
          } else if (len === 2 * eta) {
            r[p++] = crystals.mod(t0 - bb);
            bb = 0;
            len = 0;
          }
        }
      }
      swap32IfBE(b32);
      if (len)
        throw new Error(`sampleCBD: leftover bits: ${len}`);
      return r;
    };
    genKPKE = (opts_) => {
      const opts2 = opts_;
      const { K, PRF, XOF, HASH512, ETA1, ETA2, du, dv } = opts2;
      const poly1 = polyCoder(1);
      const polyV = polyCoder(dv);
      const polyU = polyCoder(du);
      const publicCoder = splitCoder("publicKey", vecCoder(polyCoder(12), K), 32);
      const secretCoder = vecCoder(polyCoder(12), K);
      const cipherCoder = splitCoder("ciphertext", vecCoder(polyU, K), polyV);
      const seedCoder = splitCoder("seed", 32, 32);
      const encryptCore = (tHat, getA, msg, seed) => {
        const rHat = [];
        for (let i = 0; i < K; i++)
          rHat.push(crystals.NTT.encode(sampleCBD(PRF, seed, i, ETA1)));
        const tmp2 = new Uint16Array(N);
        const u = [];
        for (let i = 0; i < K; i++) {
          const e1 = sampleCBD(PRF, seed, K + i, ETA2);
          const tmp = new Uint16Array(N);
          for (let j = 0; j < K; j++) {
            const aij = getA(i, j);
            polyAdd(tmp, MultiplyNTTs(aij, rHat[j]));
          }
          polyAdd(e1, crystals.NTT.decode(tmp));
          u.push(e1);
          polyAdd(tmp2, MultiplyNTTs(tHat[i], rHat[i]));
          cleanBytes(tmp);
        }
        const e2 = sampleCBD(PRF, seed, 2 * K, ETA2);
        polyAdd(e2, crystals.NTT.decode(tmp2));
        const v = poly1.decode(msg);
        polyAdd(v, e2);
        cleanBytes(tHat, rHat, tmp2, e2);
        return cipherCoder.encode([u, v]);
      };
      return {
        secretCoder,
        lengths: {
          secretKey: secretCoder.bytesLen,
          publicKey: publicCoder.bytesLen,
          cipherText: cipherCoder.bytesLen
        },
        keygen: (seed) => {
          abytesDoc(seed, 32, "seed");
          const seedDst = new Uint8Array(33);
          seedDst.set(seed);
          seedDst[32] = K;
          const seedHash = HASH512(seedDst);
          const [rho, sigma] = seedCoder.decode(seedHash);
          const sHat = [];
          const tHat = [];
          for (let i = 0; i < K; i++)
            sHat.push(crystals.NTT.encode(sampleCBD(PRF, sigma, i, ETA1)));
          const x = XOF(rho);
          for (let i = 0; i < K; i++) {
            const e = crystals.NTT.encode(sampleCBD(PRF, sigma, K + i, ETA1));
            for (let j = 0; j < K; j++) {
              const aji = SampleNTT(x.get(j, i));
              polyAdd(e, MultiplyNTTs(aji, sHat[j]));
            }
            tHat.push(e);
          }
          x.clean();
          const res = {
            publicKey: publicCoder.encode([tHat, rho]),
            secretKey: secretCoder.encode(sHat)
          };
          cleanBytes(rho, sigma, sHat, tHat, seedDst, seedHash);
          return res;
        },
        encrypt: (publicKey, msg, seed) => {
          const [tHat, rho] = publicCoder.decode(publicKey);
          const x = XOF(rho);
          const res = encryptCore(tHat, (i, j) => SampleNTT(x.get(i, j)), msg, seed);
          x.clean();
          return res;
        },
        // Expands the full Â matrix (public data derived from rho) once, so repeated encryptions
        // against the same ek skip the K² SampleNTT XOF expansions. Cached polys are copied per
        // call because encryptCore mutates its inputs in place.
        prepare: (publicKey) => {
          const [tHat, rho] = publicCoder.decode(publicKey);
          const x = XOF(rho);
          const A = [];
          for (let i = 0; i < K; i++)
            for (let j = 0; j < K; j++)
              A.push(SampleNTT(x.get(i, j)));
          x.clean();
          return {
            encrypt: (msg, seed) => encryptCore(tHat.map((p) => p.slice()), (i, j) => A[i * K + j].slice(), msg, seed),
            clean: () => cleanBytes(tHat, A)
          };
        },
        decrypt: (cipherText, privateKey) => {
          const [u, v] = cipherCoder.decode(cipherText);
          const sk = secretCoder.decode(privateKey);
          const tmp = new Uint16Array(N);
          for (let i = 0; i < K; i++)
            polyAdd(tmp, MultiplyNTTs(sk[i], crystals.NTT.encode(u[i])));
          polySub(v, crystals.NTT.decode(tmp));
          const res = poly1.encode(v);
          cleanBytes(tmp, sk, u, v);
          return res;
        }
      };
    };
    opts = /* @__PURE__ */ (() => ({
      HASH256: sha3_256,
      HASH512: sha3_512,
      KDF: shake256,
      XOF: XOF128,
      PRF: shakePRF
    }))();
    mk = (params) => createKyber({
      ...opts,
      ...params
    });
    ml_kem512 = /* @__PURE__ */ (() => mk(PARAMS[512]))();
    ml_kem768 = /* @__PURE__ */ (() => mk(PARAMS[768]))();
    ml_kem1024 = /* @__PURE__ */ (() => mk(PARAMS[1024]))();
  }
});

// node_modules/@noble/post-quantum/ml-dsa.js
function validateInternalOpts(opts2, allowed) {
  const normalized = checkOptKeys(opts2, allowed);
  if (normalized.externalMu !== void 0)
    abool2(normalized.externalMu, "opts.externalMu");
  return normalized;
}
function RejNTTPoly(xof_) {
  const xof = xof_;
  const r = newPoly(N2);
  for (let j = 0; j < N2; ) {
    const b = xof();
    if (b.length % 3)
      throw new Error("RejNTTPoly: unaligned block");
    for (let i = 0; j < N2 && i <= b.length - 3; i += 3) {
      const t = (b[i + 0] | b[i + 1] << 8 | b[i + 2] << 16) & 8388607;
      if (t < Q2)
        r[j++] = t;
    }
  }
  return r;
}
function getDilithium(opts_) {
  const opts2 = opts_;
  const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts2;
  const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, XOF128: XOF1282, XOF256: XOF2562, securityLevel } = opts2;
  if (![2, 4].includes(ETA))
    throw new Error("Wrong ETA");
  if (![1 << 17, 1 << 19].includes(GAMMA1))
    throw new Error("Wrong GAMMA1");
  if (![GAMMA2_1, GAMMA2_2].includes(GAMMA2))
    throw new Error("Wrong GAMMA2");
  const BETA = TAU * ETA;
  const decompose = (r) => {
    const rPlus = crystals2.mod(r);
    const r0 = crystals2.smod(rPlus, 2 * GAMMA2) | 0;
    if (rPlus - r0 === Q2 - 1)
      return { r1: 0 | 0, r0: r0 - 1 | 0 };
    const r1 = Math.floor((rPlus - r0) / (2 * GAMMA2)) | 0;
    return { r1, r0 };
  };
  const HighBits = (r) => decompose(r).r1;
  const LowBits = (r) => decompose(r).r0;
  const MakeHint = (z, r) => {
    const res0 = z <= GAMMA2 || z > Q2 - GAMMA2 || z === Q2 - GAMMA2 && r === 0 ? 0 : 1;
    return res0;
  };
  const HINT_M = Math.floor((Q2 - 1) / (2 * GAMMA2));
  const UseHint = (h, r) => {
    const { r1, r0 } = decompose(r);
    if (h === 1)
      return r0 > 0 ? crystals2.mod(r1 + 1, HINT_M) | 0 : crystals2.mod(r1 - 1, HINT_M) | 0;
    return r1 | 0;
  };
  const Power2Round = (r) => {
    const rPlus = crystals2.mod(r);
    const r0 = crystals2.smod(rPlus, 2 ** D) | 0;
    return { r1: Math.floor((rPlus - r0) / 2 ** D) | 0, r0 };
  };
  const hintCoder = {
    bytesLen: OMEGA + K,
    encode: (h_) => {
      const h = h_;
      if (h === false)
        throw new Error("hint.encode: hint is false");
      const res = new Uint8Array(OMEGA + K);
      for (let i = 0, k = 0; i < K; i++) {
        for (let j = 0; j < N2; j++)
          if (h[i][j] !== 0)
            res[k++] = j;
        res[OMEGA + i] = k;
      }
      return res;
    },
    decode: (buf) => {
      const h = [];
      let k = 0;
      for (let i = 0; i < K; i++) {
        const hi = newPoly(N2);
        if (buf[OMEGA + i] < k || buf[OMEGA + i] > OMEGA)
          return false;
        for (let j = k; j < buf[OMEGA + i]; j++) {
          if (j > k && buf[j] <= buf[j - 1])
            return false;
          hi[buf[j]] = 1;
        }
        k = buf[OMEGA + i];
        h.push(hi);
      }
      for (let j = k; j < OMEGA; j++)
        if (buf[j] !== 0)
          return false;
      return h;
    }
  };
  const ETACoder = polyCoder2(ETA === 2 ? 3 : 4, (i) => ETA - i, (i) => {
    if (!(-ETA <= i && i <= ETA))
      throw new Error(`malformed key s1/s3 ${i} outside of ETA range [${-ETA}, ${ETA}]`);
    return i;
  });
  const T0Coder = polyCoder2(13, (i) => (1 << D - 1) - i);
  const T1Coder = polyCoder2(10);
  const ZCoder = polyCoder2(GAMMA1 === 1 << 17 ? 18 : 20, (i) => crystals2.smod(GAMMA1 - i));
  const W1Coder = polyCoder2(GAMMA2 === GAMMA2_1 ? 6 : 4);
  const W1Vec = vecCoder(W1Coder, K);
  const publicCoder = splitCoder("publicKey", 32, vecCoder(T1Coder, K));
  const secretCoder = splitCoder("secretKey", 32, 32, TR_BYTES, vecCoder(ETACoder, L), vecCoder(ETACoder, K), vecCoder(T0Coder, K));
  const sigCoder = splitCoder("signature", C_TILDE_BYTES, vecCoder(ZCoder, L), hintCoder);
  const CoefFromHalfByte = ETA === 2 ? (n) => n < 15 ? 2 - n % 5 : false : (n) => n < 9 ? 4 - n : false;
  function RejBoundedPoly(xof_) {
    const xof = xof_;
    const r = newPoly(N2);
    for (let j = 0; j < N2; ) {
      const b = xof();
      for (let i = 0; j < N2 && i < b.length; i += 1) {
        const d1 = CoefFromHalfByte(b[i] & 15);
        const d2 = CoefFromHalfByte(b[i] >> 4 & 15);
        if (d1 !== false)
          r[j++] = d1;
        if (j < N2 && d2 !== false)
          r[j++] = d2;
      }
    }
    return r;
  }
  const SampleInBall = (seed) => {
    const pre = newPoly(N2);
    const s = shake256.create({}).update(seed);
    const buf = new Uint8Array(shake256.blockLen);
    s.xofInto(buf);
    const masks = buf.slice(0, 8);
    for (let i = N2 - TAU, pos2 = 8, maskPos = 0, maskBit = 0; i < N2; i++) {
      let b = i + 1;
      for (; b > i; ) {
        b = buf[pos2++];
        if (pos2 < shake256.blockLen)
          continue;
        s.xofInto(buf);
        pos2 = 0;
      }
      pre[i] = pre[b];
      pre[b] = 1 - ((masks[maskPos] >> maskBit++ & 1) << 1);
      if (maskBit >= 8) {
        maskPos++;
        maskBit = 0;
      }
    }
    return pre;
  };
  const polyPowerRound = (p_) => {
    const p = p_;
    const res0 = newPoly(N2);
    const res1 = newPoly(N2);
    for (let i = 0; i < p.length; i++) {
      const { r0, r1 } = Power2Round(p[i]);
      res0[i] = r0;
      res1[i] = r1;
    }
    return { r0: res0, r1: res1 };
  };
  const polyUseHint = (u_, h_) => {
    const u = u_;
    const h = h_;
    for (let i = 0; i < N2; i++)
      u[i] = UseHint(h[i], u[i]);
    return u;
  };
  const polyMakeHint = (a_, b_) => {
    const a = a_;
    const b = b_;
    const v = newPoly(N2);
    let cnt = 0;
    for (let i = 0; i < N2; i++) {
      const h = MakeHint(a[i], b[i]);
      v[i] = h;
      cnt += h;
    }
    return { v, cnt };
  };
  const signRandBytes = 32;
  const seedCoder = splitCoder("seed", 32, 64, 32);
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-ml-dsa" }),
    lengths: Object.freeze({
      secretKey: secretCoder.bytesLen,
      publicKey: publicCoder.bytesLen,
      seed: 32,
      signature: sigCoder.bytesLen,
      signRand: signRandBytes
    }),
    keygen: (seed) => {
      const seedDst = new Uint8Array(32 + 2);
      const randSeed = seed === void 0;
      if (randSeed)
        seed = randomBytes3(32);
      abytesDoc(seed, 32, "seed");
      seedDst.set(seed);
      if (randSeed)
        cleanBytes(seed);
      seedDst[32] = K;
      seedDst[33] = L;
      const [rho, rhoPrime, K_] = seedCoder.decode(shake256(seedDst, { dkLen: seedCoder.bytesLen }));
      const xofPrime = XOF2562(rhoPrime);
      const s1 = [];
      for (let i = 0; i < L; i++)
        s1.push(RejBoundedPoly(xofPrime.get(i & 255, i >> 8 & 255)));
      const s2 = [];
      for (let i = L; i < L + K; i++)
        s2.push(RejBoundedPoly(xofPrime.get(i & 255, i >> 8 & 255)));
      const s1Hat = s1.map((i) => crystals2.NTT.encode(i.slice()));
      const t0 = [];
      const t1 = [];
      const xof = XOF1282(rho);
      const t = newPoly(N2);
      for (let i = 0; i < K; i++) {
        cleanBytes(t);
        for (let j = 0; j < L; j++) {
          const aij = RejNTTPoly(xof.get(j, i));
          polyAdd2(t, MultiplyNTTs2(aij, s1Hat[j]));
        }
        crystals2.NTT.decode(t);
        const { r0, r1 } = polyPowerRound(polyAdd2(t, s2[i]));
        t0.push(r0);
        t1.push(r1);
      }
      const publicKey = publicCoder.encode([rho, t1]);
      const tr = shake256(publicKey, { dkLen: TR_BYTES });
      const secretKey = secretCoder.encode([rho, K_, tr, s1, s2, t0]);
      xof.clean();
      xofPrime.clean();
      cleanBytes(rho, rhoPrime, K_, s1, s2, s1Hat, t, t0, t1, tr, seedDst);
      return {
        publicKey,
        secretKey
      };
    },
    getPublicKey: (secretKey) => {
      const [rho, _K, _tr, s1, s2, _t0] = secretCoder.decode(secretKey);
      const xof = XOF1282(rho);
      const s1Hat = s1.map((p) => crystals2.NTT.encode(p.slice()));
      const t1 = [];
      const tmp = newPoly(N2);
      for (let i = 0; i < K; i++) {
        tmp.fill(0);
        for (let j = 0; j < L; j++) {
          const aij = RejNTTPoly(xof.get(j, i));
          polyAdd2(tmp, MultiplyNTTs2(aij, s1Hat[j]));
        }
        crystals2.NTT.decode(tmp);
        polyAdd2(tmp, s2[i]);
        const { r1 } = polyPowerRound(tmp);
        t1.push(r1);
      }
      xof.clean();
      cleanBytes(tmp, s1Hat, _t0, s1, s2);
      return publicCoder.encode([rho, t1]);
    },
    // NOTE: random is optional.
    sign: (msg, secretKey, opts3 = {}) => {
      opts3 = validateSigOpts(opts3, INTERNAL_SIG_OPT_KEYS);
      opts3 = validateInternalOpts(opts3, INTERNAL_SIG_OPT_KEYS);
      const { extraEntropy: random, externalMu = false } = opts3;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      const ownRnd = random === false || random === void 0;
      const rnd = random === false ? new Uint8Array(32) : random === void 0 ? randomBytes3(signRandBytes) : random;
      abytesDoc(rnd, 32, "extraEntropy");
      const decoded = (() => {
        try {
          return secretCoder.decode(secretKey);
        } catch (error) {
          if (ownRnd)
            cleanBytes(rnd);
          throw error;
        }
      })();
      const [rho, _K, tr, s1, s2, t0] = decoded;
      const A = [];
      const xof = XOF1282(rho);
      for (let i = 0; i < K; i++) {
        const pv = [];
        for (let j = 0; j < L; j++)
          pv.push(RejNTTPoly(xof.get(j, i)));
        A.push(pv);
      }
      xof.clean();
      for (let i = 0; i < L; i++)
        crystals2.NTT.encode(s1[i]);
      for (let i = 0; i < K; i++) {
        crystals2.NTT.encode(s2[i]);
        crystals2.NTT.encode(t0[i]);
      }
      const mu = externalMu ? msg : (
        // 6: µ ← H(tr||M, 512)
        //    ▷ Compute message representative µ
        shake256.create({ dkLen: CRH_BYTES }).update(tr).update(msg).digest()
      );
      const rhoprime = shake256.create({ dkLen: CRH_BYTES }).update(_K).update(rnd).update(mu).digest();
      if (ownRnd)
        cleanBytes(rnd);
      abytesDoc(rhoprime, CRH_BYTES);
      const x256 = XOF2562(rhoprime, ZCoder.bytesLen);
      main_loop: for (let kappa = 0; ; ) {
        const y = [];
        for (let i = 0; i < L; i++, kappa++)
          y.push(ZCoder.decode(x256.get(kappa & 255, kappa >> 8)()));
        const z = y.map((i) => crystals2.NTT.encode(i.slice()));
        const w = [];
        for (let i = 0; i < K; i++) {
          const wi = newPoly(N2);
          for (let j = 0; j < L; j++)
            polyAdd2(wi, MultiplyNTTs2(A[i][j], z[j]));
          crystals2.NTT.decode(wi);
          w.push(wi);
        }
        const w1 = w.map((j) => j.map(HighBits));
        const cTilde = shake256.create({ dkLen: C_TILDE_BYTES }).update(mu).update(W1Vec.encode(w1)).digest();
        const cHat = crystals2.NTT.encode(SampleInBall(cTilde));
        const cs1 = s1.map((i) => MultiplyNTTs2(i, cHat));
        for (let i = 0; i < L; i++) {
          polyAdd2(crystals2.NTT.decode(cs1[i]), y[i]);
          if (polyChknorm(cs1[i], GAMMA1 - BETA)) {
            cleanBytes(cTilde, cs1, cHat, w1, w, z, y);
            continue main_loop;
          }
        }
        let cnt = 0;
        const h = [];
        for (let i = 0; i < K; i++) {
          const cs2 = crystals2.NTT.decode(MultiplyNTTs2(s2[i], cHat));
          const r0 = polySub2(w[i], cs2).map(LowBits);
          if (polyChknorm(r0, GAMMA2 - BETA)) {
            cleanBytes(cTilde, cs1, cHat, w1, w, z, y, h, cs2, r0);
            continue main_loop;
          }
          const ct0 = crystals2.NTT.decode(MultiplyNTTs2(t0[i], cHat));
          if (polyChknorm(ct0, GAMMA2)) {
            cleanBytes(cTilde, cs1, cHat, w1, w, z, y, h, cs2, r0, ct0);
            continue main_loop;
          }
          polyAdd2(r0, ct0);
          const hint = polyMakeHint(r0, w1[i]);
          h.push(hint.v);
          cnt += hint.cnt;
        }
        if (cnt > OMEGA) {
          cleanBytes(cTilde, cs1, cHat, w1, w, z, y, h);
          continue;
        }
        x256.clean();
        const res = sigCoder.encode([cTilde, cs1, h]);
        cleanBytes(cTilde, cs1, h, cHat, w1, w, z, y, rhoprime, s1, s2, t0, ...A);
        if (!externalMu)
          cleanBytes(mu);
        return res;
      }
      throw new Error("Unreachable code path reached, report this error");
    },
    verify: (sig, msg, publicKey, opts3 = {}) => {
      opts3 = validateInternalOpts(opts3, INTERNAL_VER_OPT_KEYS);
      const { externalMu = false } = opts3;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      const [rho, t1] = publicCoder.decode(publicKey);
      const tr = shake256(publicKey, { dkLen: TR_BYTES });
      if (sig.length !== sigCoder.bytesLen)
        return false;
      const [cTilde, z, h] = sigCoder.decode(sig);
      if (h === false)
        return false;
      for (let i = 0; i < L; i++)
        if (polyChknorm(z[i], GAMMA1 - BETA))
          return false;
      const mu = externalMu ? msg : (
        // 7: µ ← H(tr||M, 512)
        shake256.create({ dkLen: CRH_BYTES }).update(tr).update(msg).digest()
      );
      const c2 = crystals2.NTT.encode(SampleInBall(cTilde));
      const zNtt = z.map((i) => i.slice());
      for (let i = 0; i < L; i++)
        crystals2.NTT.encode(zNtt[i]);
      const wTick1 = [];
      const xof = XOF1282(rho);
      for (let i = 0; i < K; i++) {
        const ct12d = MultiplyNTTs2(crystals2.NTT.encode(polyShiftl(t1[i])), c2);
        const Az = newPoly(N2);
        for (let j = 0; j < L; j++) {
          const aij = RejNTTPoly(xof.get(j, i));
          polyAdd2(Az, MultiplyNTTs2(aij, zNtt[j]));
        }
        const wApprox = crystals2.NTT.decode(polySub2(Az, ct12d));
        wTick1.push(polyUseHint(wApprox, h[i]));
      }
      xof.clean();
      const c22 = shake256.create({ dkLen: C_TILDE_BYTES }).update(mu).update(W1Vec.encode(wTick1)).digest();
      for (const t of h) {
        const sum = t.reduce((acc, i) => acc + i, 0);
        if (!(sum <= OMEGA))
          return false;
      }
      for (const t of z)
        if (polyChknorm(t, GAMMA1 - BETA))
          return false;
      return equalBytes(cTilde, c22);
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-dsa" }),
    internal,
    securityLevel,
    keygen: internal.keygen,
    lengths: internal.lengths,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts3 = {}) => {
      opts3 = validateSigOpts(opts3);
      const M = getMessage(msg, opts3.context);
      const res = internal.sign(M, secretKey, {
        extraEntropy: opts3.extraEntropy,
        externalMu: false
      });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts3 = {}) => {
      opts3 = validateVerOpts(opts3);
      abytesDoc(sig, void 0, "signature");
      return internal.verify(sig, getMessage(msg, opts3.context), publicKey, { externalMu: false });
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashml-dsa" }),
        securityLevel,
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts3 = {}) => {
          opts3 = validateSigOpts(opts3);
          const M = getMessagePrehash(rawHash, msg, opts3.context);
          const res = internal.sign(M, secretKey, {
            extraEntropy: opts3.extraEntropy,
            externalMu: false
          });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts3 = {}) => {
          opts3 = validateVerOpts(opts3);
          abytesDoc(sig, void 0, "signature");
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts3.context), publicKey, {
            externalMu: false
          });
        }
      });
    }
  });
}
var INTERNAL_SIG_OPT_KEYS, INTERNAL_VER_OPT_KEYS, N2, Q2, ROOT_OF_UNITY2, F2, D, GAMMA2_1, GAMMA2_2, PARAMS2, newPoly, crystals2, id, polyCoder2, polyAdd2, polySub2, polyShiftl, polyChknorm, MultiplyNTTs2, ml_dsa44, ml_dsa65, ml_dsa87;
var init_ml_dsa = __esm({
  "node_modules/@noble/post-quantum/ml-dsa.js"() {
    init_utils2();
    init_sha3();
    init_crystals();
    init_utils3();
    INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
      "extraEntropy",
      "externalMu"
    ]);
    INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(["externalMu"]);
    N2 = 256;
    Q2 = 8380417;
    ROOT_OF_UNITY2 = 1753;
    F2 = 8347681;
    D = 13;
    GAMMA2_1 = Math.floor((Q2 - 1) / 88) | 0;
    GAMMA2_2 = Math.floor((Q2 - 1) / 32) | 0;
    PARAMS2 = /* @__PURE__ */ (() => Object.freeze({
      2: Object.freeze({
        K: 4,
        L: 4,
        D,
        GAMMA1: 2 ** 17,
        GAMMA2: GAMMA2_1,
        TAU: 39,
        ETA: 2,
        OMEGA: 80
      }),
      3: Object.freeze({
        K: 6,
        L: 5,
        D,
        GAMMA1: 2 ** 19,
        GAMMA2: GAMMA2_2,
        TAU: 49,
        ETA: 4,
        OMEGA: 55
      }),
      5: Object.freeze({
        K: 8,
        L: 7,
        D,
        GAMMA1: 2 ** 19,
        GAMMA2: GAMMA2_2,
        TAU: 60,
        ETA: 2,
        OMEGA: 75
      })
    }))();
    newPoly = (n) => new Int32Array(n);
    crystals2 = /* @__PURE__ */ genCrystals({
      N: N2,
      Q: Q2,
      F: F2,
      ROOT_OF_UNITY: ROOT_OF_UNITY2,
      newPoly,
      isKyber: false,
      brvBits: 8
    });
    id = (n) => n;
    polyCoder2 = (d, compress2 = id, verify2 = id) => crystals2.bitsCoder(d, {
      encode: (i) => compress2(verify2(i)),
      decode: (i) => verify2(compress2(i))
    });
    polyAdd2 = (a_, b_) => {
      const a = a_;
      const b = b_;
      for (let i = 0; i < a.length; i++)
        a[i] = crystals2.mod(a[i] + b[i]);
      return a;
    };
    polySub2 = (a_, b_) => {
      const a = a_;
      const b = b_;
      for (let i = 0; i < a.length; i++)
        a[i] = crystals2.mod(a[i] - b[i]);
      return a;
    };
    polyShiftl = (p_) => {
      const p = p_;
      for (let i = 0; i < N2; i++)
        p[i] <<= D;
      return p;
    };
    polyChknorm = (p_, B2) => {
      const p = p_;
      for (let i = 0; i < N2; i++)
        if (Math.abs(crystals2.smod(p[i])) >= B2)
          return true;
      return false;
    };
    MultiplyNTTs2 = (a_, b_) => {
      const a = a_;
      const b = b_;
      const c2 = newPoly(N2);
      for (let i = 0; i < a.length; i++)
        c2[i] = crystals2.mod(a[i] * b[i]);
      return c2;
    };
    ml_dsa44 = /* @__PURE__ */ (() => getDilithium({
      ...PARAMS2[2],
      CRH_BYTES: 64,
      TR_BYTES: 64,
      C_TILDE_BYTES: 32,
      XOF128,
      XOF256,
      securityLevel: 128
    }))();
    ml_dsa65 = /* @__PURE__ */ (() => getDilithium({
      ...PARAMS2[3],
      CRH_BYTES: 64,
      TR_BYTES: 64,
      C_TILDE_BYTES: 48,
      XOF128,
      XOF256,
      securityLevel: 192
    }))();
    ml_dsa87 = /* @__PURE__ */ (() => getDilithium({
      ...PARAMS2[5],
      CRH_BYTES: 64,
      TR_BYTES: 64,
      C_TILDE_BYTES: 64,
      XOF128,
      XOF256,
      securityLevel: 256
    }))();
  }
});

// node_modules/@noble/hashes/hmac.js
var _HMAC, hmac;
var init_hmac = __esm({
  "node_modules/@noble/hashes/hmac.js"() {
    init_utils();
    _HMAC = class {
      oHash;
      iHash;
      blockLen;
      outputLen;
      canXOF = false;
      finished = false;
      destroyed = false;
      constructor(hash, key) {
        ahash(hash);
        abytes(key, void 0, "key");
        this.iHash = hash.create();
        if (typeof this.iHash.update !== "function")
          throw new Error("expected Hash instance");
        this.blockLen = this.iHash.blockLen;
        this.outputLen = this.iHash.outputLen;
        const blockLen = this.blockLen;
        const pad = new Uint8Array(blockLen);
        pad.set(key.length > blockLen ? hash.create().update(key).digest() : key);
        for (let i = 0; i < pad.length; i++)
          pad[i] ^= 54;
        this.iHash.update(pad);
        this.oHash = hash.create();
        for (let i = 0; i < pad.length; i++)
          pad[i] ^= 54 ^ 92;
        this.oHash.update(pad);
        clean(pad);
      }
      update(buf) {
        aexists(this);
        this.iHash.update(buf);
        return this;
      }
      digestInto(out) {
        aexists(this);
        aoutput(out, this);
        this.finished = true;
        const buf = out.subarray(0, this.outputLen);
        this.iHash.digestInto(buf);
        this.oHash.update(buf);
        this.oHash.digestInto(buf);
        this.destroy();
      }
      digest() {
        const out = new Uint8Array(this.oHash.outputLen);
        this.digestInto(out);
        return out;
      }
      _cloneInto(to) {
        to ||= Object.create(Object.getPrototypeOf(this), {});
        const { oHash, iHash, finished, destroyed, blockLen, outputLen, canXOF } = this;
        to = to;
        to.finished = finished;
        to.destroyed = destroyed;
        to.blockLen = blockLen;
        to.outputLen = outputLen;
        to.canXOF = canXOF;
        to.oHash = oHash._cloneInto(to.oHash);
        to.iHash = iHash._cloneInto(to.iHash);
        return to;
      }
      clone() {
        return this._cloneInto();
      }
      destroy() {
        this.destroyed = true;
        this.oHash.destroy();
        this.iHash.destroy();
      }
    };
    hmac = /* @__PURE__ */ (() => {
      const hmac_ = ((hash, key, message) => new _HMAC(hash, key).update(message).digest());
      hmac_.create = (hash, key) => new _HMAC(hash, key);
      return hmac_;
    })();
  }
});

// node_modules/@noble/hashes/_md.js
function Chi(a, b, c2) {
  return a & b ^ ~a & c2;
}
function Maj(a, b, c2) {
  return a & b ^ a & c2 ^ b & c2;
}
var HashMD, SHA256_IV, SHA512_IV;
var init_md = __esm({
  "node_modules/@noble/hashes/_md.js"() {
    init_u64();
    init_utils();
    HashMD = class {
      blockLen;
      outputLen;
      canXOF = false;
      padOffset;
      isLE;
      // For partial updates less than block size
      buffer;
      view;
      finished = false;
      length = 0;
      pos = 0;
      destroyed = false;
      constructor(blockLen, outputLen, padOffset, isLE2) {
        this.blockLen = blockLen;
        this.outputLen = outputLen;
        this.padOffset = padOffset;
        this.isLE = isLE2;
        this.buffer = new Uint8Array(blockLen);
        this.view = createView(this.buffer);
      }
      update(data) {
        aexists(this);
        abytes(data);
        const { view, buffer, blockLen } = this;
        const len = data.length;
        let processed = false;
        for (let pos2 = 0; pos2 < len; ) {
          const take = Math.min(blockLen - this.pos, len - pos2);
          if (take === blockLen) {
            const dataView = createView(data);
            for (; blockLen <= len - pos2; pos2 += blockLen)
              this.process(dataView, pos2);
            processed = true;
            continue;
          }
          buffer.set(pos2 === 0 && take === len ? data : data.subarray(pos2, pos2 + take), this.pos);
          this.pos += take;
          pos2 += take;
          if (this.pos === blockLen) {
            this.process(view, 0);
            this.pos = 0;
            processed = true;
          }
        }
        this.length += data.length;
        if (processed)
          this.roundClean();
        return this;
      }
      digestInto(out) {
        aexists(this);
        aoutput(out, this);
        this.finished = true;
        const { buffer, view, blockLen, isLE: isLE2 } = this;
        let { pos: pos2 } = this;
        buffer[pos2++] = 128;
        buffer.fill(0, pos2);
        if (this.padOffset > blockLen - pos2) {
          this.process(view, 0);
          buffer.fill(0);
        }
        setU64FromNum(view, blockLen - 8, this.length * 8, isLE2);
        this.process(view, 0);
        this.roundClean();
        const oview = out === buffer ? view : createView(out);
        const len = this.outputLen;
        const outLen = len / 4;
        const state = this.get();
        if (len % 4 || outLen > state.length)
          throw new Error("invalid outputLen");
        for (let i = 0; i < outLen; i++)
          oview.setUint32(4 * i, state[i], isLE2);
      }
      digest() {
        const { buffer, outputLen } = this;
        this.digestInto(buffer);
        const res = buffer.slice(0, outputLen);
        this.destroy();
        return res;
      }
      _cloneIntoMeta(to) {
        const { buffer, length, finished, destroyed, pos: pos2 } = this;
        to.destroyed = destroyed;
        to.finished = finished;
        to.length = length;
        to.pos = pos2;
        if (pos2)
          to.buffer.set(buffer);
        return to;
      }
      clone() {
        return this._cloneInto();
      }
    };
    SHA256_IV = /* @__PURE__ */ Uint32Array.from([
      1779033703,
      3144134277,
      1013904242,
      2773480762,
      1359893119,
      2600822924,
      528734635,
      1541459225
    ]);
    SHA512_IV = /* @__PURE__ */ Uint32Array.from([
      1779033703,
      4089235720,
      3144134277,
      2227873595,
      1013904242,
      4271175723,
      2773480762,
      1595750129,
      1359893119,
      2917565137,
      2600822924,
      725511199,
      528734635,
      4215389547,
      1541459225,
      327033209
    ]);
  }
});

// node_modules/@noble/hashes/sha2.js
var SHA256_K, SHA256_W, SHA2_32B, _SHA256, K512, SHA512_Kh, SHA512_Kl, SHA512_W_H, SHA512_W_L, SHA2_64B, _SHA512, sha256, sha512;
var init_sha2 = __esm({
  "node_modules/@noble/hashes/sha2.js"() {
    init_md();
    init_u64();
    init_utils();
    SHA256_K = /* @__PURE__ */ Uint32Array.from([
      1116352408,
      1899447441,
      3049323471,
      3921009573,
      961987163,
      1508970993,
      2453635748,
      2870763221,
      3624381080,
      310598401,
      607225278,
      1426881987,
      1925078388,
      2162078206,
      2614888103,
      3248222580,
      3835390401,
      4022224774,
      264347078,
      604807628,
      770255983,
      1249150122,
      1555081692,
      1996064986,
      2554220882,
      2821834349,
      2952996808,
      3210313671,
      3336571891,
      3584528711,
      113926993,
      338241895,
      666307205,
      773529912,
      1294757372,
      1396182291,
      1695183700,
      1986661051,
      2177026350,
      2456956037,
      2730485921,
      2820302411,
      3259730800,
      3345764771,
      3516065817,
      3600352804,
      4094571909,
      275423344,
      430227734,
      506948616,
      659060556,
      883997877,
      958139571,
      1322822218,
      1537002063,
      1747873779,
      1955562222,
      2024104815,
      2227730452,
      2361852424,
      2428436474,
      2756734187,
      3204031479,
      3329325298
    ]);
    SHA256_W = /* @__PURE__ */ new Uint32Array(64);
    SHA2_32B = class extends HashMD {
      // We cannot use array here since array allows indexing by variable
      // which means optimizer/compiler cannot use registers.
      // Numeric initializers matter: starting the fields as `undefined` changes
      // V8's field representation and makes sha256 3x slower (measured).
      A = 0;
      B = 0;
      C = 0;
      D = 0;
      E = 0;
      F = 0;
      G = 0;
      H = 0;
      constructor(outputLen, IV) {
        super(64, outputLen, 8, false);
        this.A = IV[0] | 0;
        this.B = IV[1] | 0;
        this.C = IV[2] | 0;
        this.D = IV[3] | 0;
        this.E = IV[4] | 0;
        this.F = IV[5] | 0;
        this.G = IV[6] | 0;
        this.H = IV[7] | 0;
      }
      get() {
        const { A, B: B2, C, D: D2, E, F: F3, G, H } = this;
        return [A, B2, C, D2, E, F3, G, H];
      }
      // prettier-ignore
      set(A, B2, C, D2, E, F3, G, H) {
        this.A = A | 0;
        this.B = B2 | 0;
        this.C = C | 0;
        this.D = D2 | 0;
        this.E = E | 0;
        this.F = F3 | 0;
        this.G = G | 0;
        this.H = H | 0;
      }
      _cloneInto(to) {
        (to ||= new this.constructor()).set(...this.get());
        return this._cloneIntoMeta(to);
      }
      process(view, offset) {
        for (let i = 0; i < 16; i++, offset += 4)
          SHA256_W[i] = view.getUint32(offset, false);
        for (let i = 16; i < 64; i++) {
          const W15 = SHA256_W[i - 15];
          const W2 = SHA256_W[i - 2];
          const s0 = rotr(W15, 7) ^ rotr(W15, 18) ^ W15 >>> 3;
          const s1 = rotr(W2, 17) ^ rotr(W2, 19) ^ W2 >>> 10;
          SHA256_W[i] = s1 + SHA256_W[i - 7] + s0 + SHA256_W[i - 16] | 0;
        }
        let { A, B: B2, C, D: D2, E, F: F3, G, H } = this;
        for (let i = 0; i < 64; i++) {
          const sigma1 = rotr(E, 6) ^ rotr(E, 11) ^ rotr(E, 25);
          const T1 = H + sigma1 + Chi(E, F3, G) + SHA256_K[i] + SHA256_W[i] | 0;
          const sigma0 = rotr(A, 2) ^ rotr(A, 13) ^ rotr(A, 22);
          const T2 = sigma0 + Maj(A, B2, C) | 0;
          H = G;
          G = F3;
          F3 = E;
          E = D2 + T1 | 0;
          D2 = C;
          C = B2;
          B2 = A;
          A = T1 + T2 | 0;
        }
        A = A + this.A | 0;
        B2 = B2 + this.B | 0;
        C = C + this.C | 0;
        D2 = D2 + this.D | 0;
        E = E + this.E | 0;
        F3 = F3 + this.F | 0;
        G = G + this.G | 0;
        H = H + this.H | 0;
        this.set(A, B2, C, D2, E, F3, G, H);
      }
      roundClean() {
        clean(SHA256_W);
      }
      destroy() {
        this.destroyed = true;
        this.set(0, 0, 0, 0, 0, 0, 0, 0);
        clean(this.buffer);
      }
    };
    _SHA256 = class extends SHA2_32B {
      constructor() {
        super(32, SHA256_IV);
      }
    };
    K512 = /* @__PURE__ */ (() => split([
      "0x428a2f98d728ae22",
      "0x7137449123ef65cd",
      "0xb5c0fbcfec4d3b2f",
      "0xe9b5dba58189dbbc",
      "0x3956c25bf348b538",
      "0x59f111f1b605d019",
      "0x923f82a4af194f9b",
      "0xab1c5ed5da6d8118",
      "0xd807aa98a3030242",
      "0x12835b0145706fbe",
      "0x243185be4ee4b28c",
      "0x550c7dc3d5ffb4e2",
      "0x72be5d74f27b896f",
      "0x80deb1fe3b1696b1",
      "0x9bdc06a725c71235",
      "0xc19bf174cf692694",
      "0xe49b69c19ef14ad2",
      "0xefbe4786384f25e3",
      "0x0fc19dc68b8cd5b5",
      "0x240ca1cc77ac9c65",
      "0x2de92c6f592b0275",
      "0x4a7484aa6ea6e483",
      "0x5cb0a9dcbd41fbd4",
      "0x76f988da831153b5",
      "0x983e5152ee66dfab",
      "0xa831c66d2db43210",
      "0xb00327c898fb213f",
      "0xbf597fc7beef0ee4",
      "0xc6e00bf33da88fc2",
      "0xd5a79147930aa725",
      "0x06ca6351e003826f",
      "0x142929670a0e6e70",
      "0x27b70a8546d22ffc",
      "0x2e1b21385c26c926",
      "0x4d2c6dfc5ac42aed",
      "0x53380d139d95b3df",
      "0x650a73548baf63de",
      "0x766a0abb3c77b2a8",
      "0x81c2c92e47edaee6",
      "0x92722c851482353b",
      "0xa2bfe8a14cf10364",
      "0xa81a664bbc423001",
      "0xc24b8b70d0f89791",
      "0xc76c51a30654be30",
      "0xd192e819d6ef5218",
      "0xd69906245565a910",
      "0xf40e35855771202a",
      "0x106aa07032bbd1b8",
      "0x19a4c116b8d2d0c8",
      "0x1e376c085141ab53",
      "0x2748774cdf8eeb99",
      "0x34b0bcb5e19b48a8",
      "0x391c0cb3c5c95a63",
      "0x4ed8aa4ae3418acb",
      "0x5b9cca4f7763e373",
      "0x682e6ff3d6b2b8a3",
      "0x748f82ee5defb2fc",
      "0x78a5636f43172f60",
      "0x84c87814a1f0ab72",
      "0x8cc702081a6439ec",
      "0x90befffa23631e28",
      "0xa4506cebde82bde9",
      "0xbef9a3f7b2c67915",
      "0xc67178f2e372532b",
      "0xca273eceea26619c",
      "0xd186b8c721c0c207",
      "0xeada7dd6cde0eb1e",
      "0xf57d4f7fee6ed178",
      "0x06f067aa72176fba",
      "0x0a637dc5a2c898a6",
      "0x113f9804bef90dae",
      "0x1b710b35131c471b",
      "0x28db77f523047d84",
      "0x32caab7b40c72493",
      "0x3c9ebe0a15c9bebc",
      "0x431d67c49c100d4c",
      "0x4cc5d4becb3e42b6",
      "0x597f299cfc657e2a",
      "0x5fcb6fab3ad6faec",
      "0x6c44198c4a475817"
    ].map((n) => BigInt(n))))();
    SHA512_Kh = /* @__PURE__ */ (() => K512[0])();
    SHA512_Kl = /* @__PURE__ */ (() => K512[1])();
    SHA512_W_H = /* @__PURE__ */ new Uint32Array(80);
    SHA512_W_L = /* @__PURE__ */ new Uint32Array(80);
    SHA2_64B = class extends HashMD {
      // We cannot use array here since array allows indexing by variable
      // which means optimizer/compiler cannot use registers.
      // h -- high 32 bits, l -- low 32 bits
      // Numeric initializers matter: starting the fields as `undefined` changes
      // V8's field representation and slows hashing down (measured on sha256).
      Ah = 0;
      Al = 0;
      Bh = 0;
      Bl = 0;
      Ch = 0;
      Cl = 0;
      Dh = 0;
      Dl = 0;
      Eh = 0;
      El = 0;
      Fh = 0;
      Fl = 0;
      Gh = 0;
      Gl = 0;
      Hh = 0;
      Hl = 0;
      constructor(outputLen, IV) {
        super(128, outputLen, 16, false);
        this.Ah = IV[0] | 0;
        this.Al = IV[1] | 0;
        this.Bh = IV[2] | 0;
        this.Bl = IV[3] | 0;
        this.Ch = IV[4] | 0;
        this.Cl = IV[5] | 0;
        this.Dh = IV[6] | 0;
        this.Dl = IV[7] | 0;
        this.Eh = IV[8] | 0;
        this.El = IV[9] | 0;
        this.Fh = IV[10] | 0;
        this.Fl = IV[11] | 0;
        this.Gh = IV[12] | 0;
        this.Gl = IV[13] | 0;
        this.Hh = IV[14] | 0;
        this.Hl = IV[15] | 0;
      }
      // prettier-ignore
      get() {
        const { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
        return [Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl];
      }
      // prettier-ignore
      set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl) {
        this.Ah = Ah | 0;
        this.Al = Al | 0;
        this.Bh = Bh | 0;
        this.Bl = Bl | 0;
        this.Ch = Ch | 0;
        this.Cl = Cl | 0;
        this.Dh = Dh | 0;
        this.Dl = Dl | 0;
        this.Eh = Eh | 0;
        this.El = El | 0;
        this.Fh = Fh | 0;
        this.Fl = Fl | 0;
        this.Gh = Gh | 0;
        this.Gl = Gl | 0;
        this.Hh = Hh | 0;
        this.Hl = Hl | 0;
      }
      _cloneInto(to) {
        (to ||= new this.constructor()).set(...this.get());
        return this._cloneIntoMeta(to);
      }
      process(view, offset) {
        for (let i = 0; i < 16; i++, offset += 4) {
          SHA512_W_H[i] = view.getUint32(offset);
          SHA512_W_L[i] = view.getUint32(offset += 4);
        }
        for (let i = 16; i < 80; i++) {
          const W15h = SHA512_W_H[i - 15] | 0;
          const W15l = SHA512_W_L[i - 15] | 0;
          const s0h = rotrSH(W15h, W15l, 1) ^ rotrSH(W15h, W15l, 8) ^ shrSH(W15h, W15l, 7);
          const s0l = rotrSL(W15h, W15l, 1) ^ rotrSL(W15h, W15l, 8) ^ shrSL(W15h, W15l, 7);
          const W2h = SHA512_W_H[i - 2] | 0;
          const W2l = SHA512_W_L[i - 2] | 0;
          const s1h = rotrSH(W2h, W2l, 19) ^ rotrBH(W2h, W2l, 61) ^ shrSH(W2h, W2l, 6);
          const s1l = rotrSL(W2h, W2l, 19) ^ rotrBL(W2h, W2l, 61) ^ shrSL(W2h, W2l, 6);
          const SUMl = add4L(s0l, s1l, SHA512_W_L[i - 7], SHA512_W_L[i - 16]);
          const SUMh = add4H(SUMl, s0h, s1h, SHA512_W_H[i - 7], SHA512_W_H[i - 16]);
          SHA512_W_H[i] = SUMh | 0;
          SHA512_W_L[i] = SUMl | 0;
        }
        let { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
        for (let i = 0; i < 80; i++) {
          const sigma1h = rotrSH(Eh, El, 14) ^ rotrSH(Eh, El, 18) ^ rotrBH(Eh, El, 41);
          const sigma1l = rotrSL(Eh, El, 14) ^ rotrSL(Eh, El, 18) ^ rotrBL(Eh, El, 41);
          const CHIh = Eh & Fh ^ ~Eh & Gh;
          const CHIl = El & Fl ^ ~El & Gl;
          const T1ll = add5L(Hl, sigma1l, CHIl, SHA512_Kl[i], SHA512_W_L[i]);
          const T1h = add5H(T1ll, Hh, sigma1h, CHIh, SHA512_Kh[i], SHA512_W_H[i]);
          const T1l = T1ll | 0;
          const sigma0h = rotrSH(Ah, Al, 28) ^ rotrBH(Ah, Al, 34) ^ rotrBH(Ah, Al, 39);
          const sigma0l = rotrSL(Ah, Al, 28) ^ rotrBL(Ah, Al, 34) ^ rotrBL(Ah, Al, 39);
          const MAJh = Ah & Bh ^ Ah & Ch ^ Bh & Ch;
          const MAJl = Al & Bl ^ Al & Cl ^ Bl & Cl;
          Hh = Gh | 0;
          Hl = Gl | 0;
          Gh = Fh | 0;
          Gl = Fl | 0;
          Fh = Eh | 0;
          Fl = El | 0;
          ({ h: Eh, l: El } = add(Dh | 0, Dl | 0, T1h | 0, T1l | 0));
          Dh = Ch | 0;
          Dl = Cl | 0;
          Ch = Bh | 0;
          Cl = Bl | 0;
          Bh = Ah | 0;
          Bl = Al | 0;
          const All = add3L(T1l, sigma0l, MAJl);
          Ah = add3H(All, T1h, sigma0h, MAJh);
          Al = All | 0;
        }
        ({ h: Ah, l: Al } = add(this.Ah | 0, this.Al | 0, Ah | 0, Al | 0));
        ({ h: Bh, l: Bl } = add(this.Bh | 0, this.Bl | 0, Bh | 0, Bl | 0));
        ({ h: Ch, l: Cl } = add(this.Ch | 0, this.Cl | 0, Ch | 0, Cl | 0));
        ({ h: Dh, l: Dl } = add(this.Dh | 0, this.Dl | 0, Dh | 0, Dl | 0));
        ({ h: Eh, l: El } = add(this.Eh | 0, this.El | 0, Eh | 0, El | 0));
        ({ h: Fh, l: Fl } = add(this.Fh | 0, this.Fl | 0, Fh | 0, Fl | 0));
        ({ h: Gh, l: Gl } = add(this.Gh | 0, this.Gl | 0, Gh | 0, Gl | 0));
        ({ h: Hh, l: Hl } = add(this.Hh | 0, this.Hl | 0, Hh | 0, Hl | 0));
        this.set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl);
      }
      roundClean() {
        clean(SHA512_W_H, SHA512_W_L);
      }
      destroy() {
        this.destroyed = true;
        clean(this.buffer);
        this.set(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
      }
    };
    _SHA512 = class extends SHA2_64B {
      constructor() {
        super(64, SHA512_IV);
      }
    };
    sha256 = /* @__PURE__ */ createHasher(
      () => new _SHA256(),
      /* @__PURE__ */ oidNist(1)
    );
    sha512 = /* @__PURE__ */ createHasher(
      () => new _SHA512(),
      /* @__PURE__ */ oidNist(3)
    );
  }
});

// node_modules/@noble/post-quantum/slh-dsa.js
function getMaskBig(bits) {
  return (_1n2 << BigInt(bits)) - _1n2;
}
function gen(opts2, hashOpts_) {
  const hashOpts = hashOpts_;
  const { N: N3, W, H, D: D2, K, A, securityLevel } = opts2;
  const getContext = hashOpts.getContext(opts2);
  if (W !== 16)
    throw new Error("Unsupported Winternitz parameter");
  const WOTS_LOGW = 4;
  const WOTS_LEN1 = Math.floor(8 * N3 / WOTS_LOGW);
  const WOTS_LEN2 = N3 <= 8 ? 2 : N3 <= 136 ? 3 : 4;
  const TREE_HEIGHT = Math.floor(H / D2);
  const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;
  let ADDR_BYTES = 22;
  let OFFSET_LAYER = 0;
  let OFFSET_TREE = 1;
  let OFFSET_TYPE = 9;
  let OFFSET_KP_ADDR2 = 12;
  let OFFSET_KP_ADDR1 = 13;
  let OFFSET_CHAIN_ADDR = 17;
  let OFFSET_TREE_INDEX = 18;
  let OFFSET_HASH_ADDR = 21;
  if (!hashOpts.isCompressed) {
    ADDR_BYTES = 32;
    OFFSET_LAYER += 3;
    OFFSET_TREE += 7;
    OFFSET_TYPE += 10;
    OFFSET_KP_ADDR2 += 10;
    OFFSET_KP_ADDR1 += 10;
    OFFSET_CHAIN_ADDR += 10;
    OFFSET_TREE_INDEX += 10;
    OFFSET_HASH_ADDR += 10;
  }
  const setAddr = (opts3, addr = new Uint8Array(ADDR_BYTES)) => {
    const type = Object.hasOwn(opts3, "type") ? opts3.type : void 0;
    const height = Object.hasOwn(opts3, "height") ? opts3.height : void 0;
    const tree = Object.hasOwn(opts3, "tree") ? opts3.tree : void 0;
    const layer = Object.hasOwn(opts3, "layer") ? opts3.layer : void 0;
    const index = Object.hasOwn(opts3, "index") ? opts3.index : void 0;
    const chain = Object.hasOwn(opts3, "chain") ? opts3.chain : void 0;
    const hash = Object.hasOwn(opts3, "hash") ? opts3.hash : void 0;
    const keypair = Object.hasOwn(opts3, "keypair") ? opts3.keypair : void 0;
    const subtreeAddr = Object.hasOwn(opts3, "subtreeAddr") ? opts3.subtreeAddr : void 0;
    const keypairAddr = Object.hasOwn(opts3, "keypairAddr") ? opts3.keypairAddr : void 0;
    if (height !== void 0)
      addr[OFFSET_CHAIN_ADDR] = height;
    if (layer !== void 0)
      addr[OFFSET_LAYER] = layer;
    if (type !== void 0)
      addr[OFFSET_TYPE] = type;
    if (chain !== void 0)
      addr[OFFSET_CHAIN_ADDR] = chain;
    if (hash !== void 0)
      addr[OFFSET_HASH_ADDR] = hash;
    if (index !== void 0) {
      addr[OFFSET_TREE_INDEX + 0] = index >>> 24;
      addr[OFFSET_TREE_INDEX + 1] = index >>> 16;
      addr[OFFSET_TREE_INDEX + 2] = index >>> 8;
      addr[OFFSET_TREE_INDEX + 3] = index;
    }
    if (subtreeAddr)
      addr.set(subtreeAddr.subarray(0, OFFSET_TREE + 8));
    if (tree !== void 0) {
      let t = tree;
      for (let i = 7; i >= 0; i--, t >>= _8n)
        addr[OFFSET_TREE + i] = Number(t & _0xffn);
    }
    if (keypair !== void 0) {
      addr[OFFSET_KP_ADDR1] = keypair;
      if (TREE_HEIGHT > 8)
        addr[OFFSET_KP_ADDR2] = keypair >>> 8;
    }
    if (keypairAddr) {
      addr.set(keypairAddr.subarray(0, OFFSET_TREE + 8));
      addr[OFFSET_KP_ADDR1] = keypairAddr[OFFSET_KP_ADDR1];
      if (TREE_HEIGHT > 8)
        addr[OFFSET_KP_ADDR2] = keypairAddr[OFFSET_KP_ADDR2];
    }
    return addr;
  };
  const chainCoder = base2b(WOTS_LEN2, WOTS_LOGW);
  const chainLengths = (msg) => {
    const W1 = base2b(WOTS_LEN1, WOTS_LOGW)(msg);
    let csum = 0;
    for (let i = 0; i < W1.length; i++)
      csum += W - 1 - W1[i];
    csum <<= (8 - WOTS_LEN2 * WOTS_LOGW % 8) % 8;
    const W2 = chainCoder(numberToBytesBE(csum, Math.ceil(WOTS_LEN2 * WOTS_LOGW / 8)));
    const lengths = new Uint32Array(WOTS_LEN);
    lengths.set(W1);
    lengths.set(W2, W1.length);
    return lengths;
  };
  const messageToIndices = base2b(K, A);
  const TREE_BITS = TREE_HEIGHT * (D2 - 1);
  const LEAF_BITS = TREE_HEIGHT;
  const hashMsgCoder = splitCoder("hashedMessage", Math.ceil(A * K / 8), Math.ceil(TREE_BITS / 8), Math.ceil(TREE_HEIGHT / 8));
  const hashMessage = (R, pkSeed, msg, context) => {
    const rawContext = context;
    const digest = rawContext.Hmsg(R, pkSeed, msg, hashMsgCoder.bytesLen);
    const [md, tmpIdxTree, tmpIdxLeaf] = hashMsgCoder.decode(digest);
    const tree = bytesToNumberBE(tmpIdxTree) & getMaskBig(TREE_BITS);
    const leafIdx = Number(bytesToNumberBE(tmpIdxLeaf)) & getMask(LEAF_BITS);
    return { tree, leafIdx, md };
  };
  const treehash = (height, fn) => function treehash_i(context, leafIdx, idxOffset, treeAddr, info) {
    const rawContext = context;
    const leafFn = fn;
    const maxIdx = (1 << height) - 1;
    const stack = new Uint8Array(height * N3);
    const authPath = new Uint8Array(height * N3);
    const current = new Uint8Array(2 * N3);
    const cur0 = current.subarray(0, N3);
    const cur1 = current.subarray(N3);
    for (let idx = 0; ; idx++) {
      const addrOffset = idx + idxOffset;
      cur1.set(leafFn(leafIdx, addrOffset, rawContext, info));
      let h = 0;
      for (let i = idx, o2 = idxOffset, l = leafIdx; ; h++, i >>>= 1, l >>>= 1, o2 >>>= 1) {
        if (h === height)
          return { root: cur1, authPath };
        if ((i ^ l) === 1)
          authPath.subarray(h * N3).set(cur1);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        setAddr({ height: h + 1, index: (i >> 1) + (o2 >> 1) }, treeAddr);
        cur0.set(stack.subarray(h * N3).subarray(0, N3));
        cur1.set(rawContext.thashN(2, current, treeAddr));
      }
      stack.subarray(h * N3).set(cur1);
    }
    throw new Error("Unreachable code path reached, report this error");
  };
  const wotsTreehash = treehash(TREE_HEIGHT, (leafIdx, addrOffset, context, info) => {
    const rawContext = context;
    const wotsPk = new Uint8Array(WOTS_LEN * N3);
    const wotsKmask = addrOffset === leafIdx ? 0 : ~0 >>> 0;
    setAddr({ keypair: addrOffset }, info.leafAddr);
    setAddr({ keypair: addrOffset }, info.pkAddr);
    for (let i = 0; i < WOTS_LEN; i++) {
      const wotsK = info.wotsSteps[i] | wotsKmask;
      const pk = wotsPk.subarray(i * N3, (i + 1) * N3);
      setAddr({ chain: i, hash: 0, type: AddressType.WOTSPRF }, info.leafAddr);
      pk.set(rawContext.PRFaddr(info.leafAddr));
      setAddr({ type: AddressType.WOTS }, info.leafAddr);
      for (let k = 0; ; k++) {
        if (k === wotsK)
          info.wotsSig.subarray(i * N3).set(pk);
        if (k === W - 1)
          break;
        setAddr({ hash: k }, info.leafAddr);
        pk.set(rawContext.thash1(pk, info.leafAddr));
      }
    }
    return rawContext.thashN(WOTS_LEN, wotsPk, info.pkAddr);
  });
  const forsTreehash = treehash(A, (_, addrOffset, context, forsLeafAddr) => {
    const rawContext = context;
    setAddr({ type: AddressType.FORSPRF, index: addrOffset }, forsLeafAddr);
    const prf = rawContext.PRFaddr(forsLeafAddr);
    setAddr({ type: AddressType.FORSTREE }, forsLeafAddr);
    return rawContext.thash1(prf, forsLeafAddr);
  });
  const merkleSign = (context, wotsAddr, treeAddr, leafIdx, prevRoot = new Uint8Array(N3)) => {
    setAddr({ type: AddressType.HASHTREE }, treeAddr);
    const info = {
      wotsSig: new Uint8Array(wotsCoder.bytesLen),
      wotsSteps: chainLengths(prevRoot),
      leafAddr: setAddr({ subtreeAddr: wotsAddr }),
      pkAddr: setAddr({ type: AddressType.WOTSPK, subtreeAddr: wotsAddr })
    };
    const { root, authPath } = wotsTreehash(context, leafIdx, 0, treeAddr, info);
    return {
      root,
      sigWots: info.wotsSig.subarray(0, WOTS_LEN * N3),
      sigAuth: authPath
    };
  };
  const computeRoot = (leaf, leafIdx, idxOffset, authPath, treeHeight, context, addr) => {
    const rawContext = context;
    const buffer = new Uint8Array(2 * N3);
    const b0 = buffer.subarray(0, N3);
    const b1 = buffer.subarray(N3, 2 * N3);
    if ((leafIdx & 1) !== 0) {
      b1.set(leaf.subarray(0, N3));
      b0.set(authPath.subarray(0, N3));
    } else {
      b0.set(leaf.subarray(0, N3));
      b1.set(authPath.subarray(0, N3));
    }
    leafIdx >>>= 1;
    idxOffset >>>= 1;
    for (let i = 0; i < treeHeight - 1; i++, leafIdx >>= 1, idxOffset >>= 1) {
      setAddr({ height: i + 1, index: leafIdx + idxOffset }, addr);
      const a = authPath.subarray((i + 1) * N3, (i + 2) * N3);
      if ((leafIdx & 1) !== 0) {
        b1.set(rawContext.thashN(2, buffer, addr));
        b0.set(a);
      } else {
        buffer.set(rawContext.thashN(2, buffer, addr));
        b1.set(a);
      }
    }
    setAddr({ height: treeHeight, index: leafIdx + idxOffset }, addr);
    return rawContext.thashN(2, buffer, addr);
  };
  const seedCoder = splitCoder("seed", N3, N3, N3);
  const publicCoder = splitCoder("publicKey", N3, N3);
  const secretCoder = splitCoder("secretKey", N3, N3, publicCoder.bytesLen);
  const forsCoder = vecCoder(splitCoder("fors", N3, N3 * A), K);
  const wotsCoder = vecCoder(splitCoder("wots", WOTS_LEN * N3, TREE_HEIGHT * N3), D2);
  const sigCoder = splitCoder("signature", N3, forsCoder, wotsCoder);
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-slh-dsa" }),
    lengths: Object.freeze({
      publicKey: publicCoder.bytesLen,
      secretKey: secretCoder.bytesLen,
      signature: sigCoder.bytesLen,
      seed: seedCoder.bytesLen,
      signRand: N3
    }),
    keygen(seed) {
      if (seed !== void 0)
        abytesDoc(seed, seedCoder.bytesLen, "seed");
      seed = seed === void 0 ? randomBytes3(seedCoder.bytesLen) : copyBytes(seed);
      const [secretSeed, secretPRF, publicSeed] = seedCoder.decode(seed);
      const context = getContext(publicSeed, secretSeed);
      const topTreeAddr = setAddr({ layer: D2 - 1 });
      const wotsAddr = setAddr({ layer: D2 - 1 });
      const { root } = merkleSign(context, wotsAddr, topTreeAddr, ~0 >>> 0);
      const publicKey = publicCoder.encode([publicSeed, root]);
      const secretKey = secretCoder.encode([secretSeed, secretPRF, publicKey]);
      context.clean();
      cleanBytes(secretSeed, secretPRF, root, wotsAddr, topTreeAddr);
      return {
        publicKey,
        secretKey
      };
    },
    getPublicKey: (secretKey) => {
      const [_skSeed, _skPRF, pk] = secretCoder.decode(secretKey);
      return Uint8Array.from(pk);
    },
    sign: (msg, sk, opts3 = {}) => {
      opts3 = validateSigOpts(opts3, INTERNAL_SIG_OPT_KEYS2);
      let { extraEntropy: random } = opts3;
      const [skSeed, skPRF, pk] = secretCoder.decode(sk);
      const [pkSeed, _] = publicCoder.decode(pk);
      if (random === false)
        random = copyBytes(pkSeed);
      else if (random === void 0)
        random = randomBytes3(N3);
      else
        random = copyBytes(random);
      abytesDoc(random, N3);
      const context = getContext(pkSeed, skSeed);
      const R = context.PRFmsg(skPRF, random, msg);
      let { tree, leafIdx, md } = hashMessage(R, pk, msg, context);
      const wotsAddr = setAddr({
        type: AddressType.WOTS,
        tree,
        keypair: leafIdx
      });
      const roots = [];
      const forsLeaf = setAddr({ keypairAddr: wotsAddr });
      const forsTreeAddr = setAddr({ keypairAddr: wotsAddr });
      const indices = messageToIndices(md);
      const fors = [];
      for (let i = 0; i < indices.length; i++) {
        const idxOffset = i << A;
        setAddr({
          type: AddressType.FORSPRF,
          height: 0,
          index: indices[i] + idxOffset
        }, forsTreeAddr);
        const prf = copyBytes(context.PRFaddr(forsTreeAddr));
        setAddr({ type: AddressType.FORSTREE }, forsTreeAddr);
        const { root: root2, authPath } = forsTreehash(context, indices[i], idxOffset, forsTreeAddr, forsLeaf);
        roots.push(root2);
        fors.push([prf, authPath]);
      }
      const forsPkAddr = setAddr({
        type: AddressType.FORSPK,
        keypairAddr: wotsAddr
      });
      const root = copyBytes(context.thashN(K, concatBytes(...roots), forsPkAddr));
      const treeAddr = setAddr({ type: AddressType.HASHTREE });
      const wots = [];
      for (let i = 0; i < D2; i++, tree >>= BigInt(TREE_HEIGHT)) {
        setAddr({ tree, layer: i }, treeAddr);
        setAddr({ subtreeAddr: treeAddr, keypair: leafIdx }, wotsAddr);
        const { sigWots, sigAuth, root: r } = merkleSign(context, wotsAddr, treeAddr, leafIdx, root);
        root.set(r);
        cleanBytes(r);
        wots.push([sigWots, sigAuth]);
        leafIdx = Number(tree & getMaskBig(TREE_HEIGHT));
      }
      context.clean();
      const SIG = sigCoder.encode([R, fors, wots]);
      cleanBytes(R, random, treeAddr, wotsAddr, forsLeaf, forsTreeAddr, indices, roots);
      return SIG;
    },
    verify: (sig, msg, publicKey, opts3 = {}) => {
      validateVerOpts(opts3, INTERNAL_VER_OPT_KEYS2);
      const [pkSeed, pubRoot] = publicCoder.decode(publicKey);
      const pk = publicKey;
      abytesDoc(sig, void 0, "signature");
      if (sig.length !== sigCoder.bytesLen)
        return false;
      const [random, forsVec, wotsVec] = sigCoder.decode(sig);
      const context = getContext(pkSeed);
      let { tree, leafIdx, md } = hashMessage(random, pk, msg, context);
      const wotsAddr = setAddr({
        type: AddressType.WOTS,
        tree,
        keypair: leafIdx
      });
      const roots = [];
      const forsTreeAddr = setAddr({
        type: AddressType.FORSTREE,
        keypairAddr: wotsAddr
      });
      const indices = messageToIndices(md);
      for (let i = 0; i < forsVec.length; i++) {
        const [prf, authPath] = forsVec[i];
        const idxOffset = i << A;
        setAddr({ height: 0, index: indices[i] + idxOffset }, forsTreeAddr);
        const leaf = context.thash1(prf, forsTreeAddr);
        roots.push(copyBytes(computeRoot(leaf, indices[i], idxOffset, authPath, A, context, forsTreeAddr)));
      }
      const forsPkAddr = setAddr({
        type: AddressType.FORSPK,
        keypairAddr: wotsAddr
      });
      let root = copyBytes(context.thashN(K, concatBytes(...roots), forsPkAddr));
      const treeAddr = setAddr({ type: AddressType.HASHTREE });
      const wotsPkAddr = setAddr({ type: AddressType.WOTSPK });
      const wotsPk = new Uint8Array(WOTS_LEN * N3);
      for (let i = 0; i < wotsVec.length; i++, tree >>= BigInt(TREE_HEIGHT)) {
        const [wots, sigAuth] = wotsVec[i];
        setAddr({ tree, layer: i }, treeAddr);
        setAddr({ subtreeAddr: treeAddr, keypair: leafIdx }, wotsAddr);
        setAddr({ keypairAddr: wotsAddr }, wotsPkAddr);
        const lengths = chainLengths(root);
        for (let i2 = 0; i2 < WOTS_LEN; i2++) {
          setAddr({ chain: i2 }, wotsAddr);
          const steps = W - 1 - lengths[i2];
          const start = lengths[i2];
          const out = wotsPk.subarray(i2 * N3);
          out.set(wots.subarray(i2 * N3, (i2 + 1) * N3));
          for (let j = start; j < start + steps && j < W; j++) {
            setAddr({ hash: j }, wotsAddr);
            out.set(context.thash1(out, wotsAddr));
          }
        }
        const leaf = context.thashN(WOTS_LEN, wotsPk, wotsPkAddr);
        root = copyBytes(computeRoot(leaf, leafIdx, 0, sigAuth, TREE_HEIGHT, context, treeAddr));
        leafIdx = Number(tree & getMaskBig(TREE_HEIGHT));
      }
      return equalBytes(root, pubRoot);
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "slh-dsa" }),
    internal,
    securityLevel,
    lengths: internal.lengths,
    keygen: internal.keygen,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts3 = {}) => {
      opts3 = validateSigOpts(opts3);
      const M = getMessage(msg, opts3.context);
      const res = internal.sign(M, secretKey, { extraEntropy: opts3.extraEntropy });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts3 = {}) => {
      opts3 = validateVerOpts(opts3);
      return internal.verify(sig, getMessage(msg, opts3.context), publicKey);
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashslh-dsa" }),
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts3 = {}) => {
          opts3 = validateSigOpts(opts3);
          const M = getMessagePrehash(rawHash, msg, opts3.context);
          const res = internal.sign(M, secretKey, { extraEntropy: opts3.extraEntropy });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts3 = {}) => {
          opts3 = validateVerOpts(opts3);
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts3.context), publicKey);
        }
      });
    }
  });
}
var INTERNAL_SIG_OPT_KEYS2, INTERNAL_VER_OPT_KEYS2, PARAMS3, AddressType, base2b, _1n2, _8n, _0xffn, genShake2, SHAKE_SIMPLE, slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f, slh_dsa_shake_192s, slh_dsa_shake_256f, slh_dsa_shake_256s, genSha, SHA256_SIMPLE, SHA512_SIMPLE, slh_dsa_sha2_128f, slh_dsa_sha2_128s, slh_dsa_sha2_192f, slh_dsa_sha2_192s, slh_dsa_sha2_256f, slh_dsa_sha2_256s;
var init_slh_dsa = __esm({
  "node_modules/@noble/post-quantum/slh-dsa.js"() {
    init_hmac();
    init_utils2();
    init_sha2();
    init_sha3();
    init_utils();
    init_utils3();
    INTERNAL_SIG_OPT_KEYS2 = /* @__PURE__ */ Object.freeze(["extraEntropy"]);
    INTERNAL_VER_OPT_KEYS2 = /* @__PURE__ */ Object.freeze([]);
    PARAMS3 = /* @__PURE__ */ (() => Object.freeze({
      "128f": Object.freeze({ W: 16, N: 16, H: 66, D: 22, K: 33, A: 6, securityLevel: 128 }),
      "128s": Object.freeze({ W: 16, N: 16, H: 63, D: 7, K: 14, A: 12, securityLevel: 128 }),
      "192f": Object.freeze({ W: 16, N: 24, H: 66, D: 22, K: 33, A: 8, securityLevel: 192 }),
      "192s": Object.freeze({ W: 16, N: 24, H: 63, D: 7, K: 17, A: 14, securityLevel: 192 }),
      "256f": Object.freeze({ W: 16, N: 32, H: 68, D: 17, K: 35, A: 9, securityLevel: 256 }),
      "256s": Object.freeze({ W: 16, N: 32, H: 64, D: 8, K: 22, A: 14, securityLevel: 256 })
    }))();
    AddressType = {
      WOTS: 0,
      WOTSPK: 1,
      HASHTREE: 2,
      FORSTREE: 3,
      FORSPK: 4,
      WOTSPRF: 5,
      FORSPRF: 6
    };
    base2b = (outLen, b) => {
      const mask = getMask(b);
      return (bytes) => {
        const baseB = new Uint32Array(outLen);
        for (let out = 0, pos2 = 0, bits = 0, total = 0; out < outLen; out++) {
          while (bits < b) {
            total = total << 8 | bytes[pos2++];
            bits += 8;
          }
          bits -= b;
          baseB[out] = total >>> bits & mask;
        }
        return baseB;
      };
    };
    _1n2 = /* @__PURE__ */ BigInt(1);
    _8n = /* @__PURE__ */ BigInt(8);
    _0xffn = /* @__PURE__ */ BigInt(255);
    genShake2 = () => (opts2) => (pubSeed, skSeed) => {
      const { N: N3 } = opts2;
      const stats = { prf: 0, thash: 0, hmsg: 0, gen_message_random: 0 };
      const h0 = shake256.create({}).update(pubSeed);
      const h0tmp = h0.clone();
      const thashOut = new Uint8Array(N3);
      const prfOut = new Uint8Array(N3);
      const thash = (blocks, input, addr) => {
        stats.thash++;
        const len = blocks * N3;
        h0._cloneInto(h0tmp).update(addr).update(input.length === len ? input : input.subarray(0, len)).xofInto(thashOut);
        return thashOut;
      };
      return {
        PRFaddr: (addr) => {
          if (!skSeed)
            throw new Error("no sk seed");
          stats.prf++;
          h0._cloneInto(h0tmp).update(addr).update(skSeed).xofInto(prfOut);
          return prfOut;
        },
        PRFmsg: (skPRF, random, msg) => {
          stats.gen_message_random++;
          return shake256.create({}).update(skPRF).update(random).update(msg).digest().subarray(0, N3);
        },
        Hmsg: (R, pk, m, outLen) => {
          stats.hmsg++;
          return shake256.create({}).update(R.subarray(0, N3)).update(pk).update(m).xof(outLen);
        },
        thash1: thash.bind(null, 1),
        thashN: thash,
        clean: () => {
          h0.destroy();
          h0tmp.destroy();
          cleanBytes(thashOut, prfOut);
        }
      };
    };
    SHAKE_SIMPLE = /* @__PURE__ */ (() => ({ isCompressed: false, getContext: genShake2() }))();
    slh_dsa_shake_128f = /* @__PURE__ */ (() => gen(PARAMS3["128f"], SHAKE_SIMPLE))();
    slh_dsa_shake_128s = /* @__PURE__ */ (() => gen(PARAMS3["128s"], SHAKE_SIMPLE))();
    slh_dsa_shake_192f = /* @__PURE__ */ (() => gen(PARAMS3["192f"], SHAKE_SIMPLE))();
    slh_dsa_shake_192s = /* @__PURE__ */ (() => gen(PARAMS3["192s"], SHAKE_SIMPLE))();
    slh_dsa_shake_256f = /* @__PURE__ */ (() => gen(PARAMS3["256f"], SHAKE_SIMPLE))();
    slh_dsa_shake_256s = /* @__PURE__ */ (() => gen(PARAMS3["256s"], SHAKE_SIMPLE))();
    genSha = (h0, h1) => (opts2) => (pub_seed, sk_seed) => {
      const { N: N3 } = opts2;
      const stats = { prf: 0, thash: 0, hmsg: 0, gen_message_random: 0, mgf1: 0 };
      const counterB = new Uint8Array(4);
      const counterV = createView(counterB);
      const h0ps = h0.create().update(pub_seed).update(new Uint8Array(h0.blockLen - N3));
      const h1ps = h1.create().update(pub_seed).update(new Uint8Array(h1.blockLen - N3));
      const h0tmp = h0ps.clone();
      const h1tmp = h1ps.clone();
      const h0out = new Uint8Array(h0.outputLen);
      const h1out = new Uint8Array(h1.outputLen);
      const prfOut = new Uint8Array(h0.outputLen);
      const h0outN = h0out.subarray(0, N3);
      const h1outN = h1out.subarray(0, N3);
      const prfOutN = prfOut.subarray(0, N3);
      function mgf1(seed, length, hash) {
        stats.mgf1++;
        const out = new Uint8Array(Math.ceil(length / hash.outputLen) * hash.outputLen);
        if (length > 2 ** 32)
          throw new Error("mask too long");
        for (let counter = 0, o2 = out; o2.length; counter++) {
          counterV.setUint32(0, counter, false);
          hash.create().update(seed).update(counterB).digestInto(o2);
          o2 = o2.subarray(hash.outputLen);
        }
        cleanBytes(out.subarray(length));
        return out.subarray(0, length);
      }
      const thash = (h, hTmp, out, outN) => (blocks, input, addr) => {
        stats.thash++;
        const len = blocks * N3;
        h._cloneInto(hTmp).update(addr).update(input.length === len ? input : input.subarray(0, len)).digestInto(out);
        return outN;
      };
      return {
        PRFaddr: (addr) => {
          if (!sk_seed)
            throw new Error("No sk seed");
          stats.prf++;
          h0ps._cloneInto(h0tmp).update(addr).update(sk_seed).digestInto(prfOut);
          return prfOutN;
        },
        PRFmsg: (skPRF, random, msg) => {
          stats.gen_message_random++;
          return hmac.create(h1, skPRF).update(random).update(msg).digest().subarray(0, N3);
        },
        Hmsg: (R, pk, m, outLen) => {
          stats.hmsg++;
          const seed = concatBytes(R.subarray(0, N3), pk.subarray(0, N3), h1.create().update(R.subarray(0, N3)).update(pk).update(m).digest());
          return mgf1(seed, outLen, h1);
        },
        thash1: thash(h0ps, h0tmp, h0out, h0outN).bind(null, 1),
        thashN: thash(h1ps, h1tmp, h1out, h1outN),
        clean: () => {
          h0ps.destroy();
          h1ps.destroy();
          h0tmp.destroy();
          h1tmp.destroy();
          cleanBytes(h0out, h1out, prfOut);
        }
      };
    };
    SHA256_SIMPLE = /* @__PURE__ */ (() => ({
      isCompressed: true,
      getContext: genSha(sha256, sha256)
    }))();
    SHA512_SIMPLE = /* @__PURE__ */ (() => ({
      isCompressed: true,
      getContext: genSha(sha256, sha512)
    }))();
    slh_dsa_sha2_128f = /* @__PURE__ */ (() => gen(PARAMS3["128f"], SHA256_SIMPLE))();
    slh_dsa_sha2_128s = /* @__PURE__ */ (() => gen(PARAMS3["128s"], SHA256_SIMPLE))();
    slh_dsa_sha2_192f = /* @__PURE__ */ (() => gen(PARAMS3["192f"], SHA512_SIMPLE))();
    slh_dsa_sha2_192s = /* @__PURE__ */ (() => gen(PARAMS3["192s"], SHA512_SIMPLE))();
    slh_dsa_sha2_256f = /* @__PURE__ */ (() => gen(PARAMS3["256f"], SHA512_SIMPLE))();
    slh_dsa_sha2_256s = /* @__PURE__ */ (() => gen(PARAMS3["256s"], SHA512_SIMPLE))();
  }
});

// packages/quantum-shield/src/pqc/noble.ts
function rand(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}
var KEM, DSA, SLH, slhSeedLen, nobleProvider;
var init_noble = __esm({
  "packages/quantum-shield/src/pqc/noble.ts"() {
    "use strict";
    init_ml_kem();
    init_ml_dsa();
    init_slh_dsa();
    init_types2();
    KEM = { "ML-KEM-512": ml_kem512, "ML-KEM-768": ml_kem768, "ML-KEM-1024": ml_kem1024 };
    DSA = { "ML-DSA-44": ml_dsa44, "ML-DSA-65": ml_dsa65, "ML-DSA-87": ml_dsa87 };
    SLH = {
      "SLH-DSA-SHA2-128s": slh_dsa_sha2_128s,
      "SLH-DSA-SHA2-128f": slh_dsa_sha2_128f,
      "SLH-DSA-SHA2-192s": slh_dsa_sha2_192s,
      "SLH-DSA-SHA2-192f": slh_dsa_sha2_192f,
      "SLH-DSA-SHA2-256s": slh_dsa_sha2_256s,
      "SLH-DSA-SHA2-256f": slh_dsa_sha2_256f,
      "SLH-DSA-SHAKE-128s": slh_dsa_shake_128s,
      "SLH-DSA-SHAKE-128f": slh_dsa_shake_128f,
      "SLH-DSA-SHAKE-192s": slh_dsa_shake_192s,
      "SLH-DSA-SHAKE-192f": slh_dsa_shake_192f,
      "SLH-DSA-SHAKE-256s": slh_dsa_shake_256s,
      "SLH-DSA-SHAKE-256f": slh_dsa_shake_256f
    };
    slhSeedLen = (a) => SLH[a].lengths.seed;
    nobleProvider = {
      id: "noble",
      label: "@noble/post-quantum 0.7.1 (pure JavaScript)",
      assurance: "Self-audited by its maintainer, not independently audited; no constant-time guarantee. Verified here against NIST ACVP vectors and cross-checked with OpenSSL 3.5.",
      keygen(alg, seed) {
        if (isKem(alg)) {
          const s = seed ?? rand(64);
          if (s.length !== 64) throw new PqcError("ML-KEM seed must be 64 bytes (d || z)");
          const k = KEM[alg].keygen(s);
          return { alg, publicKey: k.publicKey, privateKey: s.slice() };
        }
        if (isMlDsa(alg)) {
          const s = seed ?? rand(32);
          if (s.length !== 32) throw new PqcError("ML-DSA seed must be 32 bytes");
          const k = DSA[alg].keygen(s);
          return { alg, publicKey: k.publicKey, privateKey: s.slice() };
        }
        if (isSlh(alg)) {
          const s = seed ?? rand(slhSeedLen(alg));
          const k = SLH[alg].keygen(s);
          return { alg, publicKey: k.publicKey, privateKey: k.secretKey };
        }
        throw new PqcError(`unsupported algorithm ${alg}`);
      },
      encapsulate(alg, publicKey) {
        const r = KEM[alg].encapsulate(publicKey);
        return { sharedSecret: r.sharedSecret, ciphertext: r.cipherText };
      },
      decapsulate(alg, privateKey, ciphertext) {
        if (privateKey.length !== 64) throw new PqcError("ML-KEM private key must be the 64-byte seed");
        const dk = KEM[alg].keygen(privateKey).secretKey;
        return KEM[alg].decapsulate(ciphertext, dk);
      },
      sign(alg, privateKey, message, context) {
        checkContext(context);
        const opts2 = context && context.length ? { context } : {};
        if (isMlDsa(alg)) return DSA[alg].sign(message, DSA[alg].keygen(privateKey).secretKey, opts2);
        if (isSlh(alg)) return SLH[alg].sign(message, privateKey, opts2);
        throw new PqcError(`${alg} is not a signature algorithm`);
      },
      verify(alg, publicKey, message, signature, context) {
        checkContext(context);
        const opts2 = context && context.length ? { context } : {};
        try {
          if (isMlDsa(alg)) return DSA[alg].verify(signature, message, publicKey, opts2);
          if (isSlh(alg)) return SLH[alg].verify(signature, message, publicKey, opts2);
        } catch {
          return false;
        }
        throw new PqcError(`${alg} is not a signature algorithm`);
      }
    };
  }
});

// packages/quantum-shield/src/node/tls-probe.ts
import * as net from "node:net";
import { generateKeyPairSync as generateKeyPairSync2, randomBytes as randomBytes4 } from "node:crypto";
function mlkem768PublicKey() {
  if (kemCache && Date.now() - kemCache.at < 6e5) return kemCache.ek;
  const provider = nativeSupport().ok ? nativeProvider : nobleProvider;
  const ek = provider.keygen("ML-KEM-768").publicKey;
  kemCache = { ek, at: Date.now() };
  return ek;
}
function x25519PublicKey() {
  const { publicKey } = generateKeyPairSync2("x25519");
  const jwk = publicKey.export({ format: "jwk" });
  return Buffer.from(jwk.x, "base64url");
}
function keyShareFor(group) {
  if (group === GROUP.x25519) return x25519PublicKey();
  if (group === GROUP.X25519MLKEM768) return Buffer.concat([Buffer.from(mlkem768PublicKey()), x25519PublicKey()]);
  throw new Error(`no key share generator for group 0x${group.toString(16)}`);
}
function buildClientHello(o2) {
  const exts = [];
  if (o2.serverName && !net.isIP(o2.serverName)) {
    const name = Buffer.from(o2.serverName, "ascii");
    exts.push(ext(0, vec16(Buffer.concat([Buffer.from([0]), vec16(name)]))));
  }
  exts.push(ext(10, vec16(Buffer.concat(o2.groups.map(u16)))));
  exts.push(ext(11, vec8(Buffer.from([0]))));
  exts.push(ext(13, vec16(Buffer.concat(SIG_ALGS.map(u16)))));
  exts.push(ext(43, vec8(Buffer.concat([u16(772), ...o2.allowTls12 ? [u16(771)] : []]))));
  exts.push(ext(45, vec8(Buffer.from([1]))));
  const shares = Buffer.concat(o2.shares.map((g) => Buffer.concat([u16(g), vec16(keyShareFor(g))])));
  exts.push(ext(51, vec16(shares)));
  const ciphers = [...CIPHERS_13, ...o2.allowTls12 ? CIPHERS_12 : []];
  const body = Buffer.concat([
    u16(771),
    randomBytes4(32),
    vec8(randomBytes4(32)),
    // legacy_session_id (middlebox compatibility)
    vec16(Buffer.concat(ciphers.map(u16))),
    vec8(Buffer.from([0])),
    // compression: null
    vec16(Buffer.concat(exts))
  ]);
  const hs = Buffer.concat([Buffer.from([1]), u24(body.length), body]);
  return Buffer.concat([Buffer.from([22, 3, 1]), u16(hs.length), hs]);
}
function parseServerFlight(buf) {
  let p = 0;
  let hsBuf = Buffer.alloc(0);
  while (p + 5 <= buf.length) {
    const type = buf[p];
    const len = buf.readUInt16BE(p + 3);
    if (len > 18432) throw new ProbeParseError("record too long");
    if (p + 5 + len > buf.length) return null;
    const frag = buf.subarray(p + 5, p + 5 + len);
    p += 5 + len;
    if (type === 21) {
      if (frag.length < 2) throw new ProbeParseError("short alert");
      return { kind: "alert", level: frag[0], description: frag[1] };
    }
    if (type !== 22) {
      if (type === 20) continue;
      throw new ProbeParseError(`unexpected record type ${type}`);
    }
    hsBuf = Buffer.concat([hsBuf, frag]);
    if (hsBuf.length < 4) continue;
    const msgType = hsBuf[0];
    const msgLen = hsBuf.readUIntBE(1, 3);
    if (hsBuf.length < 4 + msgLen) continue;
    if (msgType !== 2) throw new ProbeParseError(`expected ServerHello, got handshake type ${msgType}`);
    return parseServerHello(hsBuf.subarray(4, 4 + msgLen));
  }
  return null;
}
function parseServerHello(b) {
  let p = 0;
  const need = (n) => {
    if (p + n > b.length) throw new ProbeParseError("truncated ServerHello");
  };
  need(2 + 32 + 1);
  const legacyVersion = b.readUInt16BE(p);
  p += 2;
  const random = b.subarray(p, p + 32);
  p += 32;
  const sidLen = b[p++];
  need(sidLen + 3);
  p += sidLen;
  const cipher = b.readUInt16BE(p);
  p += 2;
  p += 1;
  let version = legacyVersion;
  let group = null;
  const isHrr = random.equals(HRR_RANDOM);
  if (p + 2 <= b.length) {
    const extLen = b.readUInt16BE(p);
    p += 2;
    const end = p + extLen;
    if (end > b.length) throw new ProbeParseError("truncated extensions");
    while (p + 4 <= end) {
      const t = b.readUInt16BE(p);
      const l = b.readUInt16BE(p + 2);
      const d = b.subarray(p + 4, p + 4 + l);
      if (p + 4 + l > end) throw new ProbeParseError("truncated extension");
      p += 4 + l;
      if (t === 43 && d.length >= 2) version = d.readUInt16BE(0);
      if (t === 51 && d.length >= 2) group = d.readUInt16BE(0);
    }
  }
  if (isHrr) return { kind: "hello-retry", group, cipher };
  return { kind: "server-hello", version, group, cipher };
}
function sendProbe(t, hello) {
  const timeout = t.timeoutMs ?? 8e3;
  return new Promise((resolve3) => {
    let done = false;
    let buf = Buffer.alloc(0);
    const finish2 = (o2) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      sock.destroy();
      resolve3(o2);
    };
    const sock = net.connect({ host: t.ip, port: t.port });
    const timer = setTimeout(() => finish2({ kind: "error", message: `timeout after ${timeout} ms` }), timeout);
    sock.on("connect", () => {
      try {
        sock.write(buildClientHello({ ...hello, serverName: t.serverName }));
      } catch (e) {
        finish2({ kind: "error", message: e.message });
      }
    });
    sock.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length > 65536) return finish2({ kind: "error", message: "server sent too much data before ServerHello" });
      try {
        const r = parseServerFlight(buf);
        if (r) finish2(r);
      } catch (e) {
        finish2({ kind: "error", message: e.message });
      }
    });
    sock.on("error", (e) => finish2({ kind: "error", message: e.code ?? e.message }));
    sock.on("close", () => finish2({ kind: "error", message: "connection closed before ServerHello" }));
  });
}
async function probePreferred(t) {
  const groups = [GROUP.X25519MLKEM768, GROUP.SecP256r1MLKEM768, GROUP.SecP384r1MLKEM1024, GROUP.x25519, GROUP.secp256r1, GROUP.secp384r1];
  const start = Date.now();
  const outcome = await sendProbe(t, { groups, shares: [GROUP.X25519MLKEM768, GROUP.x25519], allowTls12: true });
  return { offered: groups.map((g) => groupName(g)), keyShare: "X25519MLKEM768 + x25519", outcome, ms: Date.now() - start };
}
async function probePqOnly(t) {
  const groups = [GROUP.X25519MLKEM768, GROUP.SecP256r1MLKEM768, GROUP.SecP384r1MLKEM1024];
  const start = Date.now();
  const outcome = await sendProbe(t, { groups, shares: [GROUP.X25519MLKEM768] });
  return { offered: groups.map((g) => groupName(g)), keyShare: "X25519MLKEM768", outcome, ms: Date.now() - start };
}
var GROUP, HRR_RANDOM, u16, u24, vec16, vec8, ext, kemCache, SIG_ALGS, CIPHERS_13, CIPHERS_12, ProbeParseError, groupName;
var init_tls_probe = __esm({
  "packages/quantum-shield/src/node/tls-probe.ts"() {
    "use strict";
    init_catalog();
    init_native();
    init_noble();
    GROUP = {
      secp256r1: 23,
      secp384r1: 24,
      x25519: 29,
      SecP256r1MLKEM768: 4587,
      X25519MLKEM768: 4588,
      SecP384r1MLKEM1024: 4589
    };
    HRR_RANDOM = Buffer.from("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c", "hex");
    u16 = (n) => Buffer.from([n >> 8 & 255, n & 255]);
    u24 = (n) => Buffer.from([n >> 16 & 255, n >> 8 & 255, n & 255]);
    vec16 = (b) => Buffer.concat([u16(b.length), b]);
    vec8 = (b) => Buffer.concat([Buffer.from([b.length]), b]);
    ext = (type, body) => Buffer.concat([u16(type), vec16(body)]);
    kemCache = null;
    SIG_ALGS = [1027, 1283, 1539, 2052, 2053, 2054, 2055, 2056, 1025, 1281, 1537, 2308, 2309, 2310];
    CIPHERS_13 = [4865, 4866, 4867];
    CIPHERS_12 = [49195, 49199, 49196, 49200, 52393, 52392];
    ProbeParseError = class extends Error {
    };
    groupName = (g) => g === null ? null : TLS_GROUPS[g]?.name ?? `0x${g.toString(16).padStart(4, "0")}`;
  }
});

// packages/quantum-shield/src/node/tls-scan.ts
import * as tls from "node:tls";
import * as https from "node:https";
import { X509Certificate } from "node:crypto";
function handshake(t, opts2, timeoutMs, keep = false) {
  return new Promise((resolve3) => {
    let settled = false;
    let sock;
    try {
      sock = tls.connect({
        host: t.ip,
        port: t.port,
        servername: tlsServername(t.host),
        rejectUnauthorized: false,
        ALPNProtocols: ["h2", "http/1.1"],
        ...opts2
      });
    } catch (e) {
      return resolve3({ ok: false, error: `LOCAL_UNSUPPORTED: ${e.message}` });
    }
    const done = (r) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (!keep || !r.ok) sock.destroy();
      resolve3(r);
    };
    const timer = setTimeout(() => done({ ok: false, error: `timeout after ${timeoutMs} ms` }), timeoutMs);
    sock.once("secureConnect", () => done({ ok: true, socket: sock }));
    sock.once("error", (e) => done({ ok: false, error: e.code ?? e.message }));
    sock.once("close", () => done({ ok: false, error: "closed" }));
  });
}
function classify(r) {
  if (r.ok) return true;
  const e = r.error ?? "";
  if (/^LOCAL_UNSUPPORTED|NO_CIPHERS_AVAILABLE|NO_PROTOCOLS_AVAILABLE|ERR_SSL_NO_SUITABLE/i.test(e) && !/ALERT/i.test(e)) return null;
  if (/timeout|ECONNREFUSED|ECONNRESET|EHOSTUNREACH|ENETUNREACH|closed/i.test(e)) return e === "closed" || /ECONNRESET/.test(e) ? false : null;
  return false;
}
function certChain(sock) {
  const out = [];
  let c2 = sock.getPeerCertificate(true);
  const seen = /* @__PURE__ */ new Set();
  while (c2 && c2.raw && !seen.has(c2.fingerprint256)) {
    seen.add(c2.fingerprint256);
    try {
      const info = parseCertificate(new Uint8Array(c2.raw));
      out.push({ ...info, daysRemaining: Math.floor((Date.parse(info.notAfter) - Date.now()) / 864e5) });
    } catch (e) {
      throw new Error(`could not parse certificate: ${e.message}`);
    }
    if (c2.issuerCertificate === c2) break;
    c2 = c2.issuerCertificate;
    if (out.length > 8) break;
  }
  return out;
}
function hsts(t, timeoutMs) {
  return new Promise((resolve3) => {
    const req2 = https.request(
      {
        method: "HEAD",
        host: t.ip,
        port: t.port,
        path: "/",
        servername: tlsServername(t.host),
        headers: { host: t.port === 443 ? t.host : `${t.host}:${t.port}`, "user-agent": "PROJECT486-QuantumShield/0.1 (+https://project486.org/shield)" },
        rejectUnauthorized: false,
        timeout: timeoutMs
      },
      (res) => {
        const h = String(res.headers["strict-transport-security"] ?? "");
        const m = h.match(/max-age\s*=\s*"?(\d+)/i);
        res.resume();
        resolve3({ present: !!h, maxAge: m ? Number(m[1]) : null, includeSubDomains: /includesubdomains/i.test(h), status: res.statusCode ?? null });
      }
    );
    req2.on("timeout", () => req2.destroy(new Error("timeout")));
    req2.on("error", () => resolve3(null));
    req2.end();
  });
}
async function scanTls(input, o2 = {}) {
  const started = Date.now();
  const timeoutMs = o2.timeoutMs ?? 8e3;
  const target = await resolveTarget(parseTarget(input), { allowPrivate: !!o2.allowPrivate, allowedPorts: o2.allowedPorts });
  const errors = [];
  const data = {
    target: input,
    host: target.host,
    port: target.port,
    ip: target.ip,
    scannedAt: (/* @__PURE__ */ new Date()).toISOString(),
    durationMs: 0,
    negotiated: null,
    versions: { "TLSv1.3": null, "TLSv1.2": null, "TLSv1.1": null, TLSv1: null },
    rsaKeyTransport: null,
    tripleDes: null,
    pqPreferred: null,
    pqOnly: null,
    certificates: [],
    trusted: null,
    trustError: null,
    hostnameMatch: null,
    hsts: null,
    errors
  };
  const main2 = await handshake(target, {}, timeoutMs, true);
  if (!main2.ok || !main2.socket) {
    errors.push(`TLS handshake failed: ${main2.error}`);
  } else {
    const s = main2.socket;
    const eph = s.getEphemeralKeyInfo();
    const cipher = s.getCipher();
    data.negotiated = { protocol: s.getProtocol(), cipher: cipher?.standardName ?? cipher?.name ?? null, group: eph?.name ?? null, groupBits: eph?.size ?? null };
    data.trusted = s.authorized;
    data.trustError = s.authorized ? null : String(s.authorizationError ?? "unknown");
    try {
      data.certificates = certChain(s);
      const leafRaw = s.getPeerCertificate(false)?.raw;
      if (leafRaw) data.hostnameMatch = new X509Certificate(leafRaw).checkHost(target.host) !== void 0;
    } catch (e) {
      errors.push(e.message);
    }
    s.destroy();
  }
  const probeTarget = { ip: target.ip, port: target.port, serverName: tlsServername(target.host), timeoutMs };
  [data.pqPreferred, data.pqOnly] = await Promise.all([probePreferred(probeTarget), probePqOnly(probeTarget)]);
  if (!o2.quick) {
    const v = async (ver, ciphers) => classify(await handshake(target, { minVersion: ver, maxVersion: ver, ...ciphers ? { ciphers } : {} }, timeoutMs));
    const [v13, v12, v11, v10, rsaKx, des3] = await Promise.all([
      v("TLSv1.3"),
      v("TLSv1.2"),
      v("TLSv1.1", "DEFAULT:@SECLEVEL=0"),
      v("TLSv1", "DEFAULT:@SECLEVEL=0"),
      // static RSA key transport: no ECDHE/DHE suites offered
      classify(await handshake(target, { minVersion: "TLSv1.2", maxVersion: "TLSv1.2", ciphers: "kRSA:!aNULL:@SECLEVEL=0" }, timeoutMs)),
      classify(await handshake(target, { maxVersion: "TLSv1.2", ciphers: "3DES:@SECLEVEL=0" }, timeoutMs))
    ]);
    data.versions = { "TLSv1.3": v13, "TLSv1.2": v12, "TLSv1.1": v11, TLSv1: v10 };
    data.rsaKeyTransport = rsaKx;
    data.tripleDes = des3;
  } else if (data.negotiated?.protocol) {
    data.versions[data.negotiated.protocol] = true;
  }
  if (o2.http !== false && data.negotiated) data.hsts = await hsts(target, timeoutMs);
  data.durationMs = Date.now() - started;
  return data;
}
var tlsServername;
var init_tls_scan = __esm({
  "packages/quantum-shield/src/node/tls-scan.ts"() {
    "use strict";
    init_asn1();
    init_net_guard();
    init_tls_probe();
    tlsServername = (host) => /^[\d.]+$/.test(host) || host.includes(":") ? void 0 : host;
  }
});

// packages/quantum-shield/src/node/ssh-scan.ts
import * as net2 from "node:net";
function parseKexInit(payload) {
  if (payload[0] !== 20) throw new Error(`expected SSH_MSG_KEXINIT, got ${payload[0]}`);
  let p = 17;
  const lists = [];
  for (let i = 0; i < 10; i++) {
    if (p + 4 > payload.length) throw new Error("truncated KEXINIT");
    const n = payload.readUInt32BE(p);
    p += 4;
    if (p + n > payload.length || n > 65536) throw new Error("bad name-list");
    lists.push(payload.subarray(p, p + n).toString("ascii").split(",").filter(Boolean));
    p += n;
  }
  return { kex: lists[0].filter((k) => !/^ext-info-|^kex-strict-/.test(k)), hostKey: lists[1], ciphers: lists[2], macs: lists[4] };
}
async function scanSsh(input, o2 = {}) {
  const t = await resolveTarget(parseTarget(input, 22), { allowPrivate: !!o2.allowPrivate });
  const timeout = o2.timeoutMs ?? 8e3;
  const base = { host: t.host, port: t.port, ip: t.ip, scannedAt: (/* @__PURE__ */ new Date()).toISOString(), banner: null, kex: [], hostKey: [], ciphers: [], macs: [], error: null };
  return new Promise((resolve3) => {
    let buf = Buffer.alloc(0);
    let banner = null;
    let done = false;
    const sock = net2.connect({ host: t.ip, port: t.port });
    const finish2 = (r) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      sock.destroy();
      resolve3({ ...base, banner, ...r });
    };
    const timer = setTimeout(() => finish2({ error: `timeout after ${timeout} ms` }), timeout);
    sock.on("connect", () => sock.write("SSH-2.0-PROJECT486_QuantumShield_0.1\r\n"));
    sock.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length > 262144) return finish2({ error: "too much data" });
      if (banner === null) {
        let nl;
        while ((nl = buf.indexOf(10)) >= 0) {
          const line = buf.subarray(0, nl).toString("latin1").replace(/\r$/, "");
          buf = buf.subarray(nl + 1);
          if (line.startsWith("SSH-")) {
            banner = line.slice(0, 255);
            if (!/^SSH-(2\.0|1\.99)-/.test(banner)) return finish2({ error: `unsupported protocol: ${banner}` });
            break;
          }
        }
        if (banner === null) return;
      }
      if (buf.length < 5) return;
      const len = buf.readUInt32BE(0);
      if (len > 35e3) return finish2({ error: "bad packet length" });
      if (buf.length < 4 + len) return;
      const pad = buf[4];
      const payload = buf.subarray(5, 4 + len - pad);
      try {
        finish2(parseKexInit(payload));
      } catch (e) {
        finish2({ error: e.message });
      }
    });
    sock.on("error", (e) => finish2({ error: e.code ?? e.message }));
    sock.on("close", () => finish2({ error: "connection closed" }));
  });
}
var init_ssh_scan = __esm({
  "packages/quantum-shield/src/node/ssh-scan.ts"() {
    "use strict";
    init_net_guard();
  }
});

// packages/quantum-shield/src/node/fs-walk.ts
import { promises as fs } from "node:fs";
import * as path from "node:path";
async function readProject(root, o2 = {}) {
  const maxFiles = o2.maxFiles ?? 5e4;
  const abs = await fs.realpath(root);
  const st = await fs.stat(abs);
  if (!st.isDirectory()) {
    return { files: [{ path: path.basename(abs), content: new Uint8Array(await fs.readFile(abs)) }], skipped: 0, truncated: false };
  }
  const files = [];
  let skipped = 0;
  let truncated = false;
  const stack = [""];
  while (stack.length) {
    const rel = stack.pop();
    let entries;
    try {
      entries = await fs.readdir(path.join(abs, rel), { withFileTypes: true });
    } catch {
      skipped++;
      continue;
    }
    for (const e of entries) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) {
        skipped++;
        continue;
      }
      if (e.isDirectory()) {
        if (!IGNORED_DIRS.has(e.name)) stack.push(r);
        continue;
      }
      if (!e.isFile()) continue;
      if (shouldSkipPath(r) && !/\.(der|cer|crt)$/i.test(r)) {
        skipped++;
        continue;
      }
      if (files.length >= maxFiles) {
        truncated = true;
        continue;
      }
      try {
        const s = await fs.stat(path.join(abs, r));
        if (s.size > MAX_FILE_BYTES) {
          skipped++;
          continue;
        }
        files.push({ path: r, content: new Uint8Array(await fs.readFile(path.join(abs, r))) });
      } catch {
        skipped++;
      }
    }
  }
  files.sort((a, b) => a.path.localeCompare(b.path));
  return { files, skipped, truncated };
}
var init_fs_walk = __esm({
  "packages/quantum-shield/src/node/fs-walk.ts"() {
    "use strict";
    init_code();
  }
});

// packages/quantum-shield/src/node/apply.ts
import { promises as fs2, constants as FS } from "node:fs";
import * as path2 from "node:path";
import { createHash, randomBytes as randomBytes5 } from "node:crypto";
import { spawnSync } from "node:child_process";
async function safePath(root, rel) {
  if (path2.isAbsolute(rel) || rel.split(/[\\/]/).includes("..")) throw new ApplyError(`refusing path outside the project: ${rel}`);
  const p = path2.join(root, rel);
  const real = await fs2.realpath(p).catch(() => {
    throw new ApplyError(`file not found: ${rel}`);
  });
  if (real !== root && !real.startsWith(root + path2.sep)) throw new ApplyError(`refusing symlink that points outside the project: ${rel}`);
  const st = await fs2.lstat(p);
  if (st.isSymbolicLink()) throw new ApplyError(`refusing to modify a symlink: ${rel}`);
  return p;
}
async function atomicWrite(file, data, mode) {
  const tmp = path2.join(path2.dirname(file), `.${path2.basename(file)}.qs-${randomBytes5(4).toString("hex")}`);
  await fs2.writeFile(tmp, data, { mode, flag: "wx" });
  try {
    await fs2.rename(tmp, file);
  } catch (e) {
    await fs2.unlink(tmp).catch(() => void 0);
    throw e;
  }
}
function which(bin) {
  const r = spawnSync(process.platform === "win32" ? "where" : "which", [bin], { encoding: "utf8" });
  return r.status === 0 ? r.stdout.split(/\r?\n/)[0].trim() || null : null;
}
function validateFile(kind, file, content2, custom) {
  const run = (cmd, args) => {
    const r = spawnSync(cmd, args, { encoding: "utf8", timeout: 3e4 });
    const output = `${r.stdout ?? ""}${r.stderr ?? ""}`.trim().slice(0, 4e3) || (r.error ? String(r.error.message) : "");
    return { file, validator: custom ? "custom" : kind, status: r.status === 0 ? "passed" : "failed", command: [cmd, ...args].join(" "), output };
  };
  if (custom) {
    const parts = custom.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) ?? [];
    if (!parts.length) return { file, validator: "custom", status: "failed", output: "empty validation command" };
    const args = parts.slice(1).map((a) => a.replace(/^["']|["']$/g, "").replace(/\{file\}/g, file));
    return run(parts[0].replace(/^["']|["']$/g, ""), args);
  }
  switch (kind) {
    case "sshd": {
      const bin = which("sshd") ?? (["/usr/sbin/sshd", "/usr/local/sbin/sshd"].find((p) => spawnSync("test", ["-x", p]).status === 0) ?? null);
      return bin ? run(bin, ["-t", "-f", file]) : { file, validator: kind, status: "skipped", output: "sshd not found on this machine; run `sshd -t` on the server before reloading." };
    }
    case "nginx": {
      const bin = which("nginx") ?? (spawnSync("test", ["-x", "/usr/sbin/nginx"]).status === 0 ? "/usr/sbin/nginx" : null);
      if (!bin) return { file, validator: kind, status: "skipped", output: "nginx not found on this machine; run `nginx -t` on the server before reloading." };
      if (!/^\s*events\s*\{/m.test(content2)) return { file, validator: kind, status: "skipped", output: "File is an include (no events block) and cannot be tested on its own; run `nginx -t` on the server before reloading." };
      return run(bin, ["-t", "-q", "-c", file]);
    }
    case "haproxy": {
      const bin = which("haproxy");
      return bin ? run(bin, ["-c", "-q", "-f", file]) : { file, validator: kind, status: "skipped", output: "haproxy not found on this machine; run `haproxy -c -f <file>` on the server before reloading." };
    }
    case "apache": {
      const bin = which("apache2ctl") ?? which("apachectl") ?? which("httpd");
      if (!bin) return { file, validator: kind, status: "skipped", output: "apachectl not found; run `apachectl configtest` on the server." };
      if (!/^\s*(ServerRoot|Listen)\b/m.test(content2)) return { file, validator: kind, status: "skipped", output: "File is not a full server config and cannot be tested alone; run `apachectl configtest` on the server." };
      return run(bin, ["-t", "-f", file]);
    }
    default:
      return { file, validator: kind, status: "skipped", output: "No automatic validator for this file type." };
  }
}
async function applyFixes(rootIn, proposals, o2 = {}) {
  const root = await fs2.realpath(rootIn);
  const result = { ok: false, backupId: null, applied: [], validation: [], rolledBack: false };
  if (!proposals.length) return { ...result, ok: true };
  const seenFiles = /* @__PURE__ */ new Set();
  const plan = [];
  for (const p of proposals) {
    if (seenFiles.has(p.file)) throw new ApplyError(`two proposals for the same file: ${p.file}`);
    seenFiles.add(p.file);
    const abs = await safePath(root, p.file);
    const before = await fs2.readFile(abs);
    if (sha(before) !== p.baseSha256) throw new ApplyError(`${p.file} changed since the fix was reviewed (sha256 mismatch). Re-run the scan and review again.`);
    await fs2.access(abs, FS.W_OK).catch(() => {
      throw new ApplyError(`no write permission for ${p.file}`);
    });
    plan.push({ p, abs, before, mode: (await fs2.stat(abs)).mode & 4095 });
  }
  const id2 = `${(/* @__PURE__ */ new Date()).toISOString().replace(/[-:]/g, "").replace(/\..+/, "")}-${randomBytes5(3).toString("hex")}`;
  const bdir = path2.join(root, BACKUP_DIR, id2);
  await fs2.mkdir(path2.join(bdir, "files"), { recursive: true, mode: 448 });
  const manifest = { id: id2, createdAt: (/* @__PURE__ */ new Date()).toISOString(), tool: `${TOOL.name} ${TOOL.version}`, root, files: [], reason: o2.reason };
  for (const { p, before, mode } of plan) {
    const backupPath = path2.join("files", p.file);
    await fs2.mkdir(path2.join(bdir, path2.dirname(backupPath)), { recursive: true, mode: 448 });
    await fs2.writeFile(path2.join(bdir, backupPath), before, { mode: 384 });
    manifest.files.push({ file: p.file, fixId: p.id, sha256Before: sha(before), sha256After: sha(p.after), mode, backupPath });
  }
  await fs2.writeFile(path2.join(bdir, "manifest.json"), JSON.stringify(manifest, null, 2), { mode: 384 });
  result.backupId = id2;
  const restoreAll = async (reason) => {
    for (const { abs, before, mode } of plan) await atomicWrite(abs, before, mode);
    result.rolledBack = true;
    manifest.rolledBackAt = (/* @__PURE__ */ new Date()).toISOString();
    manifest.reason = `${o2.reason ? o2.reason + "; " : ""}automatic rollback: ${reason}`;
    await fs2.writeFile(path2.join(bdir, "manifest.json"), JSON.stringify(manifest, null, 2), { mode: 384 });
  };
  try {
    for (const { p, abs, mode } of plan) {
      await atomicWrite(abs, p.after, mode);
      const now = await fs2.readFile(abs);
      if (sha(now) !== sha(p.after)) throw new ApplyError(`write verification failed for ${p.file}`);
      result.applied.push({ file: p.file, sha256Before: p.baseSha256, sha256After: sha(now), mode });
    }
    if (o2.validate !== false) {
      for (const { p, abs } of plan) {
        if (p.validator === "none" && !o2.validateCmd) continue;
        result.validation.push(validateFile(p.validator, abs, p.after, o2.validateCmd));
      }
      const failed = result.validation.filter((v) => v.status === "failed");
      if (failed.length) {
        await restoreAll(`validation failed for ${failed.map((f) => path2.relative(root, f.file)).join(", ")}`);
        result.error = `Validation failed \u2014 all changes were rolled back.
${failed.map((f) => `${f.command}
${f.output}`).join("\n")}`;
        return result;
      }
    }
  } catch (e) {
    await restoreAll(e.message);
    result.error = `${e.message} \u2014 all changes were rolled back.`;
    return result;
  }
  result.ok = true;
  return result;
}
async function listBackups(rootIn) {
  const root = await fs2.realpath(rootIn);
  const dir = path2.join(root, BACKUP_DIR);
  const ids = await fs2.readdir(dir).catch(() => []);
  const out = [];
  for (const id2 of ids.sort()) {
    try {
      out.push(JSON.parse(await fs2.readFile(path2.join(dir, id2, "manifest.json"), "utf8")));
    } catch {
    }
  }
  return out;
}
async function rollback(rootIn, id2, o2 = {}) {
  const root = await fs2.realpath(rootIn);
  if (!/^[0-9TZ]+-[0-9a-f]{6}$/.test(id2)) throw new ApplyError(`invalid backup id ${id2}`);
  const bdir = path2.join(root, BACKUP_DIR, id2);
  const manifest = JSON.parse(await fs2.readFile(path2.join(bdir, "manifest.json"), "utf8"));
  if (manifest.rolledBackAt && !o2.force) throw new ApplyError(`backup ${id2} was already rolled back at ${manifest.rolledBackAt}`);
  const items = [];
  for (const f of manifest.files) {
    const abs = await safePath(root, f.file);
    const data = await fs2.readFile(path2.join(bdir, f.backupPath));
    if (sha(data) !== f.sha256Before) throw new ApplyError(`backup copy of ${f.file} is corrupted (sha256 mismatch)`);
    const cur = sha(await fs2.readFile(abs));
    if (cur !== f.sha256After && cur !== f.sha256Before && !o2.force) throw new ApplyError(`${f.file} was modified after the fix was applied; refusing to overwrite (use --force to restore anyway)`);
    items.push({ abs, data, f });
  }
  const restored = [];
  for (const { abs, data, f } of items) {
    await atomicWrite(abs, data, f.mode);
    if (sha(await fs2.readFile(abs)) !== f.sha256Before) throw new ApplyError(`restore verification failed for ${f.file}`);
    restored.push(f.file);
  }
  manifest.rolledBackAt = (/* @__PURE__ */ new Date()).toISOString();
  await fs2.writeFile(path2.join(bdir, "manifest.json"), JSON.stringify(manifest, null, 2), { mode: 384 });
  return { restored, manifest };
}
var sha, BACKUP_DIR, ApplyError;
var init_apply = __esm({
  "packages/quantum-shield/src/node/apply.ts"() {
    "use strict";
    init_types();
    sha = (b) => createHash("sha256").update(b).digest("hex");
    BACKUP_DIR = ".quantum-shield/backups";
    ApplyError = class extends Error {
      constructor() {
        super(...arguments);
        this.name = "ApplyError";
      }
    };
  }
});

// packages/quantum-shield/src/selftest-vectors.json
var selftest_vectors_default;
var init_selftest_vectors = __esm({
  "packages/quantum-shield/src/selftest-vectors.json"() {
    selftest_vectors_default = { mlkemKeyGen: [{ alg: "ML-KEM-512", d: "65C47C5081A788044013AEBD3F969BB255F31333E028C5EA76AEB049BA086A67", z: "F79E9F443EA5C7A8E687AB79CF36AC521F40B777BB09730508BAF649506E8CEC", ek: "4D950824EA67CEF08856F0172EAC026E02C713B476CDD768FF07C838F36A65C850B0A5AF11A635880098EF3C41625A995B086752742A2274805340BAC5336F1645BA7AEB55ED1231089B5D5FE2C39A208BFA1BCEB8FC8D24637C784AA0318AC791256831C10437CC9A3998127634CE6B5BBB20A57DA196AAB70448E31028F76882A36C5C3D19476575524D8A742BA8357E3128CD11C4A150897B143C21697C4DCA870EA34B2A5A79190317B9818FCBD635680B09AAA849E904164A116F7A006A6BF309BB6A44F402A8BC42A4EA77594BE7931016B3BFDB4F9AACAE37D375150C72CCB2CD06D4788DA0A59EB04D87382488F73D49180D0ABB5641B209CC6C7F3A915DA1B0B88D4726B7102D82A530E1A57F92FA470515342B20812133199F11046274CC4ED3B675C25FEAC716A2499E7CF5B90CF538D0B833D91C7361174FC6EB6F950631DB04456219A7335B85978C9DEBB324F2E08899F96C23C480440B63FBE4CCF897595D384018719EC2281E8141A1AF188F0D9C3F0A005DB06A570BB777DDD71172255A1D83A0FEC852E8B27332B887800C24DF5B06ECEC155BD6CF52334B7BA9233E0A03C82BC3F634944F1739C800AEB2F6CA47B1004856CD87D75CB1CAC24F91919F46AEB21CC6F5678CA143CD04F98BD66816E102A76A80359EA5CA525B26D3B05BE76B5F3045138F5105D84B87CA032AD136A04E416005114E992A938348143258CC29160A8903AA12A42E3439338D65055C713E363B54DD870412574DFD990D4136A6A9FB3B0A998F5A0623D7715B913905AE83AF143126F4D6A3C7B79BF7D4B8FF641859455CA8528F6B533B92B17027D806D59CC3E8F0B939B81662C115B8772481F616764619425466E97207030143DD822C643C2D78CC1463283FAF5065ECB8BCF0D796F21451ABB56E11C2414F253242984F3A0210BEB04AEF113735D426F78B924D108692043C1A53C9E562A2AD4990F99B9CEE6049021C4862E573BB615CDBE1C5DC45CDF5A41459AA333089606F0CC985092BFFB3907D2497430481AE1CB6F18B188E9AA8781860E3A6B8623220730C42D63C4FBA591AC544D2C1952550080AB3B1AE8CE7C2FD77C772E608ADBDED1FC63680DA45CEC9" }, { alg: "ML-KEM-768", d: "662F991D44C84D2580DD89393968EC2DDD33B905195C3596EC5293CD714F78CB", z: "C843F5583D31B7593C28859DA3A127764D124352B6A7CC5B87D74FFC22894E05", ek: "7CA3A46E7B9AC463825E3C21A1D15A8044536999C8150218A945C7E9E3B8FE5BA8C55946BE5B3AA071B80B362907738258436ECF311139A4906AF6A1BD304B9CC34C45191D877642DF538DC1048D0909A7A7006C48684881B255FA5C3345288E1D2B66E2432D4BEC25732222B4944B5C0270B5009476366C3390A920300104C6BB6C19BCB8893EDBE90958FB8390EB7831007936C0378B619DC057BB8D8A69C0C6340B2101EDF26EEF0987106CB5F0B68341780C6BF605A6922CF5116283E838E4121CCF01CFB6E89E9F1C72B43CC193E89CD715C06D34CD9E0135835132D064A09D016D9D18BAE629CC66CA8F7452A62DD52DE78960499A3D49F1B202A529C2C731041996AF9882679955DDA014733A05D294B26350348FD622C6174EC576630E37403D068C77542870D8777B247811D99FF9B16C34AA1506DB88CE25CDE10561ABA87C74649157173441D565E097157CBB8C87174DC8979DF99A4092D6A8A32C86FB0C53806330DDB719D590C7B62380F992027728A691597C093B423A601F077040B94626BB362FDB0319E77A2086638487273BC733AE81AA87F7961D7485181C08A8E24C1F3180BD2C0A14CBA47EA31B728C23887847BB8B0A2015D1B93DAC436CA925FFD49EBEBBC9F8C18CDA35784A37A018F68FE4B51479B51EB5A1A9EB030BFA1124972746193B27BF3A9A937C3D9BD8727333C4BE70B5FF9838F9AB5FB23ABA54B3AC3A6A3965CC8208614A57116E61439F25265AD0023E38F8C8568C5D24C372F649506351AAB814028A82016A2C8FBC8C018DFB0CC8703A18D8238A43A58D68A82B5489A5031A84C5AAD81BB6386435C8255041DB2DF1C891133434C7D09BD276B773A436AA548D4815665F388D65F15426D76FDAA454D675B634D253CB7BC18292717A4720E0FB221231A65AE01B6D311E9332C1DF98A6B96C85191753374721135B04D9A65B5F3C35F432235C25CC4F59502DEB322378B5AB6733BC581478D00B3FC06FE3E47AAE48CE12F02495D82A9C115B0E1291354A074B9232D72B2AA886C082B08C93955559AC28354470B71251F74644F36683A0384ABD317FC95A4412D52C56613E3125B7A5A89CEECAB59CD480E2D7A15C1273B259156D461BBA1A17B2AC30C6A7A97ABAA7F0C51908559A10430766712185683541B769E6739BA0B56606266E64A31A94995A02B75A39B0AB8A5A51E718978EF28989A85F49C2AAE3877389E34346E1220E463437A62E2DF879C529315E31AFA85C788928109A13A30FFB7BD29C5D89F67B878946EF39AC4191550A52B75013150E5349229805273A85D404246CC7397194516BB13362029D422A522E237C6776ACA512B489408EA9D8B71BA00903A08EB4B548F75B1524CB4D6219799533AF29A6ADBBA33EC07C7056539D3B135695C51AF7182F80CA6B6DE922D2B2C5FFB34C2DA5AADAAAB6A4DCB34125AF5F186828D35F5CCAB6D793A6AA355F9F3351074771BE70BFCB07371E2316BA411170344F8C9BB861D754FD61B5FA198F35ECB33DA58B3D231D602BC6D3A50E0DB380F134513E2CB66655616914870A6C7B7A357F6F6B73DC8C208BAB99057B1EB7EB6F00D57813C34ACC88B4A353B8308CC2790C4FC6C1338D98A84C6295B0E93DFF4E20E74771130BD4BE793164992E1B51E46C07" }, { alg: "ML-KEM-1024", d: "7C8871D318C2C067887104C7E51C86D10F91CE1EBBFDC1C05584468E878D1114", z: "EF0634E59C78932B723A17FD4053A08B61CEAA9ABEF3B2B16E0D4BABEE33A2A0", ek: "64A181A66902D2E288FB985F3EB5B22951977F1C2D220B07BCF94488AAC1D3EA95A1E8983E8946263C09F9531997E555399952B5128C53DC68AE216F9348CA4329380A1CC03936154437597BE08247BB991DF9B5295278880CBD1ECB35BAF62369DC751EE173E6526DFB0B62B431BC753C2FF92153F7035CAD3026F2EA3AF4B675FFF5A13B1665C7477CCB9407AD18C7ED840A2A6B49BF64556ED18F23EA1014D5C36EEBC340A4CCE5E40C5AABAFA7B33E4277688D96641717296E880E34805EA25B05E4D4B2C2A0112E3C5B1CA00D27D54EF5910CAEE6979CE4C0C1B7116500C5F840308A85172E27099C4AA153D522CCC757DD3908930C9F11847F071741B39C825AD37699C862FF050F5A5A28DC2B93A1D669112B8CE9BA3212DA803329B5644710FBF9867CC32959625B34470780FCA777622578043666C60E5E22842396C680628794453431FB14A5E89303663FEE8789D4B61EA153A33E69B0C3DC4D3F067D995983AF474DCE208E1674C4F2B2CA58050A2C9057D4EAA650A1C445583DC4267A1F271AD00BA4B3C672C6B23DAAB51225C6B3DAA1664629672F5CA2B289B864104067B18384E11E28609FCE633E93E0912358ACEAE1CFD172C05633A4E6508316D94C852A35AA89128C280026F662643A0A832089B5A506FE697FAD63747E13AEA5B92EDD029F65F05B4615BA271C62C53534FF90C87A8B418C037349D295C6791D6AD6BAAEE106D9D862A3B64F017243DE805A96A59A26579AA88307586315A3E153403AC99FAB0CDDB5BCD4BA306E7806F2AC5C168483E19C1EC8A78E8FE88F05175BDFA7A9A2BC01460C9879A3C4CE8141B5796FCFF2C9A7C9806638ABAF3B5CA8963A75706B6E40C214E79B67C9CDDBC15C6FB61FA154C75E9798E1B5A332F1509F329EBB722DD43B97F64994A519BC4F11A625A13D7CC56473252295C7A9F78CC0FBD2C9C9F0C0927812B7B318A1F622F2872591A0CEEC73048850376ADB3E85F01F460136C53A8FC8D35909995BFB265974E697DA7C3E763733D7679128778ACA086BB7B82165D57F3C6A9C8A9B9D144A78A39C9EFBF341F6648F824999E7B200FAF21B0D5A1DDA59C9DF5A0139D4494953B60BEC897115A86A54B17C197380C5427692AA822957B2EA5C1F666508AA7963120811977481FCB21BEA9C59B9CCA2FCA9F58C0832F844A9D145684608C56485501434EB4B824C424298458691F0A713F6C4F6A55C9BF4B450C778A57748CCD05888237376E423A3B9CD8BEC7B5AB4381E6C39891628BF7248B7EA4BACAB95B50C7BFAE6573D5ACED3B62308A268FE773882E8860380110CC25EF441B292993A3C74B6C85B996691C7600611FB6C49051324D6BA549B530CB17874A9445776535C9987B35302B84E3607FA68A68ED36A7954172FB9B4E36195AE530EDC2BC8FA9154D3285040237A7E53BFEFE412BE2843200A6BCD47B7DFE565092612A9BC24438206BF6AA7C83825D9BA8D75F54FA30A792C341197F43D8AC09CC4C2C79E09871CF7C95207A0BAD965269466F0502E60B044D7240E85D6BEE03864A07A00DE919E639938840B15A18C997AB1B815F67566329F177805453A41D721B7006923EFAB1B77E574C353B309618FEB576A6CE2B5ADFC1E5790BF05BA1B9D02479ACB8E4EDCA73F13319B4BB22AEA8DC9E029BC55C2E438CE87C1B5C15B9E567A365C1961FE7911A42855CD1944B92C5A1E37B3DE37B9CA2887684A33B01243DB435C02B83D789B20FE733833117A62483F7C967969465B4E94B6DBD0AC392BAFB1A931348931F77AB3171C43AE175AE26C8B86BA9FCBCA49A89C1DB409AE8A95251DF19F3DC0B695C05E19F745CAA58E5AF75683A00AA780ADA1E5894654ABE5DB2C109C0A32F5029D6195D4356A3E26B01CE7A9F1A7618C9B94337218B5BA8A543A1B2AF510841700E6A9BE31BB150BEBA84517C48BA96D233A161E414F21A4AEB3044A4ED36618A62FB4766957141AAEC0093F056283C8BFB0FA98EB01AC27BA01129C40121B97DD9C44D1A203319162621186CB719A71B8ADA67B2FD7F546067C211D1A8577BC9B771581B374944A3B184A5739E762BD7213C9F9368617F77E926CABC4E4188809396EB78034BA9546591B7EBA61D4432F58B49B32439757390FDC19903E5826E72743A43A64295C7AFA9AE72006FB3B5DA6922A91A8219E414EF42F6B86070A28F416" }], mlkemDecap: [{ alg: "ML-KEM-512", dk: "6F08B585E8808060CF0D6BBC6351054B549FE7D79E6E5B8F84C401D279067F1256B592615DF3AB79716105C339B98415461193B456A911C14B8805B87C32629118197AA1BAA3497475923B54F137EDC506029090015AA6DC408EA3E9444D3429B642CCC84178756C1811D35D2D63C43A121B43B586C2584ED0480191232F75518687C892A4F748AA4B42A066CA8B731D70A51E26441D32D0295F18C3B423C22215024E57458BD3913525BFD5D0CDAD772C672BC2EE1C673BDBAEA9FC4EA9A9B5FE0796782A8A4F5754C6F62BC68281D409B2F0CBC01D2601216CAC9D67BD303501176720BC3638ED938135E1123E983CF26A2089BB2104C144DA7686D5E222EA83298E9734D2C82DBC8B14FCE475165B9050F592635828F9F62BB883977DEC0B386C412AEA67E4047C55BCAC34148741FB5293BB6C72D88398638FAA91850072146CD18AFCA8B09792BA5167A7C7CAA062CB9D6441897654B5F8E35DB2D3B69422BDED813F0DC15FB0F9233D7BA8F46194703909DA5B56CA883F6508356F7A1C69646F9C6B93EFCB78E64B89282B58B440031C626199F340D348847AC9870C553F643620959A35E86812EB44B284E31766A4766C8890C5EB2441DB223382780B0336A9723EC2387EC3E32072A00D6853306CF4284FD3A1490AB91A32263E0881B071C212AA3A6880BF29A4897DC3C3304A0B8D261A67A26A04333B34C13E5FF65463E70FB1C69719C65B1E683638832C70559163F55E36C93C07A53634261C2D64A458447E202876CE6216C1C10F9922310B7402C0307B4A23356A038BED3677C0C158834B37D873BFE2C6596EA36FECA99C79F072419921A2DA8148C6CB9439A477CACFF8641051BCB5E5A2A0F703910B7A1EF2879415D37ABEA53D5089990B33284F06C8D08730B840538E8148B8576E962462CC6C4A812965D1AB37C4CA9B158850D0B2C6EBBBC703354748F81DC5575AE2D517098B76E926AE78A1B9CDB5079A4849F5F018484555A1D9C8794B4DFE98C4365C2B42D42A844582072C0B9CA51DBD48A70437B328CB1B5A02C1E8A625EAA50A4FA2C833A43E74A5932702C3109A99EFD3128F329725F5B38E4CBF79C0558846AD40163E3F136776D3977D4A9BB6848451B887053698EB417A96C7A69ECB28A79BB10DA42A67D97D304857F9CB6077878266F49441570E357126DCF14E986BC657649B10CA16EF831A6E59868A08CA1A54476BB9CEFA6760A246292AAC60FC5866048BB8338969F0909A00E769521272BF49B00D2A2CE393731577BDD83B51DA993220518B6F697730F21FF4267D35AA6AD9D712A310008924C4109632D316CC7F9196439A1EF531507774991CAA6BCB791F6D111EA2789B8C46981EB55D4177B81DCBB0E6EA6A34C692FA674142E81F337A004BC0536F36743D7659A71C97067B5EBEB289AB5A0E2256C60B1ACB82C33176697BF989C962F507EFA77F5BF46DABA2B2848455050C577D474E8F33B499A2BECDA044ACAB8A14C5C7E5512E74CC95AC8C8F999CAF06709FF9D8A082488A9CF0B7C058BA07841161182532C9C8861421E5952F4F3511ACA5B90ECAB882557CD9A81F0A20102C4CAEB561A0FAB46E1A211E8FE52C1D459FB53C835575B79362540AAB0CC674586A956CAA8C92FE38024D4B2999365C6778167CE9B53559442ED4B83CE4C9AC8936E6ECCC96EC481805954DD8676349C747D93F85D3999A26412194600326B47BA4950943B523514BB25809CBCC02B239C4543C5513FA76B1783BFA01A66102748C7284F9841A275B8EA9FBCB83EB7E47955B0D358C4E2BC87784336AE56919CB2F4B5B6DA6D572FC39AE0D3BB0926BBA1EFAB07312C51F8CADFA1A1422DC202414A7374B10900715F7D372B7175411D7C13F963E32E55308C9A57C21B2CBE6A2504BB2196058EE968856296B35997BE3FAB824542A0F62B58A7A5B69095DAF3739C332235AB6841E041634347D4D97B83104735DB121AB8208E98C28AEA749A64C10A3F3C60E6B6337337F46646E52B082A2811B4F129693E058A79747D78C1B1141AA12252B7ABC3924F2BE9064BE373A1DC906BD0AE636FE72982AA3C01464995ED93A5F39C624223B182988B0D152ACD726E11A0AF186A07FC78BDF56A63A5129946A3C05E03F8167224899A4FA6489C966CDDB88DB10C51B8E857DF61C75B09F164368841B1A8182D96AB653C363EED48491E7F8407EB03B3DFCD2E7E495BFEC4B3D4F2932822A66DFD0E8F334F2E084A8FDB8932DFC5B21747171DD0846EB8C9455470FFABF35AC1C1812FE13D411632827", c: "2FBCE6D876CDC9BE3EEAFE40C5D533845DB768C7E3F70ADD031993190DFBEE59643C98F62FA10372A3C52172672157D5ACA67FE8131A1416BFDF518657AA623E08DC91570524C67E1845D422CD78B52F910AB23CE47D5A8A4B8A58F5A140A5079BA963A1D558F1A41198FF37B960075733512E14A316DA58E937DC9B97C8619B43A8132C490FB2F8396E35A50DCDA3DB726F6048336CF9899A801BB732805A1BD60F3C7394DB32DC9B9EF355D99BEEF4A1D50B21A89725D902D361F3E6C036544648536067736E47BB47FFF7811C856A7DB51AD21930D61033E61484829BDB130E29C505D94ABBF26C239406EF6984CD0A16743FE12298A5C58ABE761A4D3D2F1D93EB9D5211B881531AF15F6C19E02DC25C289548CF8E6D74047B011A4514CD623C89809AF46812C1A91F70FCBD3B73AC4CFBA5635ACF2BC19913DB813D690339501631DB1E20F5F1D94A3375899F27D2A541629F8333FB4C78499DE81B18FACA664BC9764E22BC242DA580132964FA739EF7EEF130CF52709884AC98311408A5384644E6D164F8CF98352A3361FF5E4B006A0417BD0F2AC7B80B2CFEAAAB2B07808C3BCE13E171C5B78A39C3D2DD61E21556BF275BB717ED1848FF4A9B42E60658DE0C11226D60253B3A8B3342E426C3EAEEAB306DBC7371188B5ADF43AB3DB49575E80F083FC4BAF8079DEB43F35CB175C7135810B56E99C9E8CB0F7E9229B314DF35CBD42E6B914F4C2D0533EC36C1782166E3A6578449A76E37D204DABB914F9EE6A4340F0CC4D0A14501207F381233EEEDF6DE69396DBAC7CE3BEF3D1E20F599CFEDD9033A096AB318C5262D4DC17345BF3D0DBE133ACCB59ED18D5538D1F9CBECDD6D2BBF1C4288D5D84B8ABC17A1529C0F2AAFB1677D767C06C75FADEFE99B8F0CD55B9DF11B1BA7EF1A1D59811AF160B9013A95647B8ADA00A5DAACAF084955BB32E7AF448DC9945C5F6887C792AD1834397902E038C5CD73F8B5FD5AD6AA819E7E4441EA82D9CEAB9FB61F4D66C1403055E6343CACD1AA7701BEB32D7AF17FBCE6EB93F4CED3B51B67AC7887A0D09FC7EE4A51220B6FFA7A0AC8D9", k: "F09D5760C772973A8416EF530725D295ED038CC3A7F5688AFEA8DB20A0DE577B" }, { alg: "ML-KEM-768", dk: "12776FCB35749636668B26CFC7833D6DF343466B50E563BC0BCABD48E153034365F0438001AC92F4085A31679EE414852CD60C75AC8962C089BD4BAEB2190A69CB687F291849503BE8188DEA36B57BE0A0E3948764CC3117B6114362C65B1A46C64155FDE951469A81EE766195D39BB7B82BAEE8083133CB12333FBE64CDEDFA8CB080C857DBA16D307F4D593E795BA855496A8D5C5A4DE382F3AA444C758B3A239681218F8911A7CBD578E6624ED45BCF0C43520960A3254A343B1C38A1063F3DB546A716C6481BCFE66C3C0F061363369869B06EF661B283F421DC937236946011AA10B2E61403081179970A94BA4BE36386EF48A7E879B8CFF938A95993D0E81B3606438190690E2B17EBC463471B1A8B593FCA540E56E22BD1057588F1266948514CD3966B5B4F80832B121729E9E3C989E142D3750E296532E6273AF8E16F286CBE4B129980CA32A6710519FBBD89C318E3043BA79125D8BC0C34E97BEA35B92A28B802A6B07F54535491B5AC1458F088A779750A0F2C1C1745CF865515080B46FA6A71F054C73A538D2F8BCD453496FFEB4F5576383547B20431CDBEC9C0A699B3EFB818B665B0CAC6BA3F9B19FB886EF8037FF9C87725C5980AE5A257F9C7BDC8C418C28ABF50986E1083DCABCFDF855AE58241CCC88253D40F9E6786D3C195D339AF9243017D0739D3526A874B62C6F01F505388284B5E8E3C75527ACD7CBC3FF9E6951CAB307CE307AED14D8A2132620085EA46C48B66266026862EC970468B1673962722B100D13297614B18390B3994C061A0721D53366B6A079641962985091D58B49300BD91E0306A562BC2122B21F7F4CFFA847844F354011BB51E1563999BC50ED8AC19815008960F21563EF4C5C200AB392C10282AD967B43837856C89EB7812BF4A56D63CAAA75252B854CF60482B9575123F617301F78226D642AF06A9D5D73001BAC703E7238EE3AA57949DCFDA0BA7575E14A39CCFA5351617C3DAB9A0464785A8A69D0DCCC479AA5CCDD4A77CCAC909342970E4628EB0BBF69B34FB91A0E2F168293B0E6786648D77A8E34A50BD0162BC59AF7F062CF08AC7F131948B34597D176FF2FC2EB4192498A0381E02A90C133C32CABDAEF6B9BAC8562F69C7CB03CE9F4B18E6AB5CF6F19017465A4A2C4758C96D10927BDD8A4CCA43079DB6CABD87C0EBBA1682B7C4242323FBE46A4E366A495BC1B5F0AA4222C78E78B5C3209F038C9C37858276A3CDCF2952461760790777D5855AB8D4579532AE647A1A39EC038AB1A090B9CE77F530E4974553CA3B2ACB8D489558AF490D6654C77739B6F48857008378F89CC5364B6260F315F3D76E43D03EF322C68D4989DE78096C90A2364166DC6C8A4C98B1E051959C69CA3AAA3953817326E7045DC61F66AB0C419ABDBC444FF6C72C6D3072CA3AA1412205633524D4A3701FC40477009CC82381419151B6B623ED345F17225FBE355B1C70144F971C39D3CA0FE97D74368D1E817F904214361684564C05F32571AE213CAA3577E07248DE758FB9016D7A32908E015E2C8C5A3F07B48AC8389F3B39E2CA54761550B5035216E377F3F634DAB414F48612196266D3427C88E8687BE4410251A42C28749A653E1C577F6808693936C26D4131AE009B95D050841756B1A23A0D4155CC05C5B6041F61B54AE1E58075EC899BC93B7772B9C70A1B61A1B1061BCAE2922898A46BAD93628F01B4CDAABA8BB5258F06A9EF0ABEA0B7857C2A72B3952EC32841033AAAE7930C9766533024BBF554304E93A5209B8D03914283A450FE275EE4BCA7D301628303761A9253BBD40D4AE3ADD4763DE49AA18A16B29840664BB31B1117899FC3564783C348D28A15597F84344BC3D6A3A7B8A71298472ABA9A3E07199814804554273E017FA089B61E575067AB9A78617DD7304450E1A975A4895F904C0D76100E64589152426AABA169B3654A156E2D32A46C6398734706DF68BBA254C295172D69B921645B999E5352F2E260DBDA165BDC290AF998964B97CFB23F7C2CC91E0A098507CCED6B46058C2F111071F9F16226D3648FA3234B2C2A8E97038D5AA3B716189471A95A046D9059239DFAAA1CEBA7C7909FC77641DDB2AE574B1B29F7B9258C0A3D632CFB11B52267BAF4AC6A64608DC84B6ECE9B5E8AF9B3B00C451D29A7B4B5B5B5284F38EA30408255EAD83F23F3A3BA3895E3E59CE5907C9D646339D9804FF883AF588CD5480E37F619BE0064FE83AC707323B37A4F7570C08E074B18669C96DA2E841A960FB435F82853E7745A3406335518353EA13455128A51011717CA9CD9F29E40344DB085437E151FFF72A8C0B70AF866B6CA309E90ABC4D9008939740C163941CAC8AD209269EC9C0C9027C8399C254DF10B3BB625EEDB269B2679F1705AD34BA8B7E8C5C53987A749358FF64F25807F637B4C420A58D71300A9636880D9A35C7B4C9D08AD40691000F570DDB48B9B25C1D6A7872CCA8AFCAA0BAD776127E0CE1DF111FC80C369E2AA57B4AE43CC7FDBEA960980958AF15811F8C0EB8880B7844CDFA16228298E6CEC727988580165203E63A7EF7C83ADE1C9D3FC7753A423882CB6CD6A2C0DB1CB2AF30E93AB7D1A0A336542A97B06A349A37F9A2A1B77B58D40C83D693A15A480B296B606861093DB905C5D960CAE4AAD6E251643292C4430AEAE3A1C56F16A81F9C4EA4AA6CCF58C8490AE6488087EB17ACD71B9C7D4C17276C964E47DD6A74FA33B0B48433E009B3327720DEFF537E800B5C7A09D3A647982237EF71880FD9A8F57D7684CE52F96516A2228847B5837EAD55C6A6671C0240F13508CFCA4B63229872AE2BB77245FA7F20BC7285543E0C2A0CC686BA95BC5F2BAFC604B8533A0992B8FF9C90CC051679FA79D3FC18FB8766B4B6AC8F936AAEBDB6B74D4200A41A1C4649580E5AA7F8B86633642E49B1C14A550C9A7BF8BF2CE0BF03347DA106C970974EC4FDF995A411284F6FA6C51F196F6AB9D4CF3946C7ABAA57873DAF29B1D226E9E51B984B2A9E352441E2CA0C5A2087E703933B4A5B7D728D11CCBED649BC8F52ADE00AFF0E107B836C9C3B8B1A01C1357100FCD57B0CC352B921986EE82C1CC115926B47C3CD2AC45F8536D43AF299C029DB74ADED39E9E0A7759AACD4B656B91402A38313F916960C1BB3774459CD8EB9FD69C3AEF3238D317AAB040C01A56651FF9BE1585878CC00ED5A0BB80B117CE29C94E835C24505F85816693FB03F010ABA77665DC20AFC08B95E10E206378059EFF82B7A593FB892A46429FC1451E29CE010B5DD3F5403B408990522F7CFA4F35E38548D027759EE18343CDD47CF159B2BADD1FC06E776BBB2BB5C433C2296402DEA89F1B050FA8FF01D2D7FF24EFBC7036CC015C5810443353", c: "889E8A918B50D0AC92AB75B86D1C9BB527F8996D6010133907B6A5A7AB4E12BE0EC454F503DFAE5F587FBAB550984CE4D056B8B8D0574BDF9AD1656F8045FA31CBAE0D33C7E2E9FCB98105D6A2DEBD57126873D8EEC5E51F366A8645F2D690E555A8D65EE7657F02E856ADF931F3BEF4DC543B6DF0DD3DBE780E6D59D4E4DA4D06366FC3ABCC92E169B8AF8EC735F457AC199B9564AD77667E32C7B6653E039B2C7B022488C58AAFC6D8920376DC2792E36E18AA28BA68487E9287B883A995A0B12F1D2FEF1E079864E834D2214D422853FB96A7F87CC72298F60F267E6C05076AE67F36493033C457D624E888DF8B7BA6159D682C5012C61DD63C3CF2A04F0CEB5040C5316C4EA0ACC55BBA6A25E4FCE16B546C47FF7050D691C824C4492E9DE6FBF65F38058CB8123B98908A93605B5E624BDD02C983D911E9FA397109998477EC29207DA724101BBC2C240CA1F72246FDCABFBB9491F4EFE64E30693E16AB4516BA1A603FC335FA30B5AEB66D0485AD9C980F3011A3C411319F35F4060ECC3686534DB9C66DAA4F2368920185E63C6A40773902DBF19E1AB57EC3A63B048F744D128B3D90623D619BF3A8FD00FF13ED1B8C26964E5533C4FE38486A9B035735591F4F9AFA9700772BF30320E9F6360150EF71BDCC997CD82084DEBC26E32990512C82D7F65839695F5395A1D25CE543022E65B376DF36759EDA0F81129A6BC1387EA4FE2379B8DA56B6A44D53A859FBD2BAB8DD3BEF50A49A28F1668B053983D727BD744C07E008E9130FB426B9DC9CD34CE9A04CDBDAA5FE0E463575155E2D0342397F97BF1202C3D79264BCDDD0E2922B4ADC6171669CD6F9ED973AC7F42A68FC250E278D6B55F70820921CF3B3C0D4954C0E8781E69F8AF1D351676701946492C205EE65287FD669D4B8924B99AB7C7DA77449BAB7F14015540D9D594026E779B8209F84357099C0198A0056C2D950F1E1902C7D51566368E977BE47B387D35D1A3A75D7D23F434C59C229246A64FF97F55792A37B70827F77226E7FCAEF7AFFCDEC44DCC4C44979DA47BBCB86A26A8B79E7736FC64A0A9F4EA46FECA753E904FA55D55C55E586E2754F83E8A4388758E6E35AB77D0131797450FEAF7D0164FBBA81175CF75486F0F65B7482BE1FDCCFBB8315F319BFE35AF822A9DF460063308C6BDEC6AABDDF07108D4C616865608F994626B110818091E2E0EB69997461AEED4E2D57BCC02093127D1A7320DF9873377F572E7BA23EB5516607C4052168243B80A4FE2F06C1A3915C33ECC4284FF695664E32EF10BA109E84DF495C6615316F1784C75948528129CF54E150A3A2EE67117B126C21B7402526DF2C2D2BDB27F301CC85B138EDE87F28014D6101FAF9689A51F0621A1B6A597C4048D5F4489BF237E0C7126FCD0DF096036D1995EB9B8404AD304B7DC45F36AB8B1AA376F0A8423CDEF848188E4CDD75D5EA219D9B58D93CF6F4E5C275020B7930A86F71807CF624CFD066DD27EB0AA42F7554E8B21BDAA2D02D319DE2A45BD90CE5D1", k: "B7B86CECD1B330E902FA7F1B444D128AD918270B188C8444D84FFA2C0D72B936" }, { alg: "ML-KEM-1024", dk: "68DC00E01A59FC73AB66D1CFB2C89C4829B260BB0DD9765576D70105372A9D52AB4C821AAA81BBBDE567B3DB450AF381EB7C0397B344CAC935EB53025E27A408086B0384CDD2F59F80B38CCE504FBF457F5C9834D3D554DCB3A34EA1A49ACB20F967C4B5858B3C613D7C072F9AC5B7DD024F7386249DC60D2E371DC9C26B6B5C0CAEB2110003B39135C73E853F8280CAC8EC98B7007F1A990A03EB56255B0A16F3AD6971277A1C5C766512EA290BB1813D0463BF480833098310AF0558890860C10A842888C1054A114438CFA5050951D872DD6A2FD5AC221D3CB16AE1774920CC7D06CBC624414F20C7CF11A9326C20ACAC584FA67F69AC1198D41D9B3B326E9CCCE3BA2E8CD3043C6A67EECCA3F65667AA877F3EB2114FE547FCC30351BB9F57095714AB21E6A740A39B7441F73EC70725C8EC689454286415259AD67AE493CB11D71C6EA03E0F5304A33293304661D620164394B123603170315F0A76604B0678999B4616FC1E9A03C265C00B71619E58D6C657F95AA3E9B8B5D8322C10C9D3C387D171A6C51246E840419AC2C1882440E124B518C5A300B38FF62772EF9AA382566CABA322A4C8495E085CD94CCE894053940A780B5B204351A35FF40029B41C7D9A1D53447CA70343854814C0D7CA41466818BA8F6F431E2F984FE0D3279E825DB260BC5693A6DBE59DF716B880A41A7AE6106E8254C414444BE77951DC94618BBE00CA4AF297541655005F576C711C821C69C2D7E0939AF857A367CFC0045EE3D72C796963B72B233A160B1E881A5379B8F4074A3D561CD4A153B5012F98FBC4B0F809CB816001EB5B4A6AC98E371E7162AB5E5367317670C8214A3DF821AD8A2F994A85771535B41BCECED355AE683AEA083FABA1475918204625B72A11B5D261192B9221FF93BE6687B7D193AC91563474780B080B3802FA83825B9871D489375C74148A95985C2E9B050EC699C5E766673E50A58BB5B54148B523964C9F03071A842EE4A096C28C7A6C371D5F7202BA2C8B117B3650A736B1BA212AD48F4535782BC93F9A5678AC72136AF291CB73A6AFE10FE7AC986BC4232B78091F992A2B7A0D3AE3B4C96C80422474B55351BB089758195D0823828BF77522B6979510502783141BC8070BD1A87B8C59E91576E32A6759C634B29CACDB97CE2C3B5766D51663203239CBC469273152DB9EBE647B80EA3CCF4C5F17AB86745331A0536AA90C0504CB43A7FA481566499FE81E2CA1069B54B1BDA8C45F396565B90750766580BA0B896135735C9E08E1045851781B6C2F1F8916D6B29FA3DA3E23F1ABE7844DB38C229D507BB4556A2A6B0676E7254CF52C8137169F773A80CA896C857E940651A0E492669C53CD12A3C49306EBEC0FE47BC77E0C2197A23C21D538687279C51323F75A26233315F09BA27CE724BBD6BA4D84BD395CBAABB66A9E162FC9940297C88E2FB03A779B2CEE4C163558565B748F36B31773E0C981A7CB27B8B860FC7E5654CB7FB4B371A301F78309A5DB96F381C628CA729D6C2090330483D44D2C707DE1C6AD7F4368B83654B08B9E22F7491D02638CA987C695A546193E5DB089CAB578C4A2C9CAC42EA98B1275E42F4F6831A1B057D0F14525837238C07BF5747FC9D559CD458BDCF5678C9A8B3780C98EE30A18587CBA559F9E6845A6D990D955BFC5E143D34A4B7A1C0285AB4C7E095F3D7519E462BEFEC245CBCBBD1756B553FB758518963DD50B35FCCC7DDB72FCC862B4F70FB166BD045C1764BA27D029A6D8F7AF46EA8ABC4A4A9320339840A818ACC1CD0447C818270244A4D4A25A54A23B9FDA9D2370CF3F3371AC5025B7E709A774730CBA9C50191F5DF31B5D133BB6C35FBB0472C3E364CB289C890B0145F57C641A08F229BBCB61925448164C37B92DD604471B8456A05DD24B956CB69571D4AA431406BD1624DCD60984BA70AA2582A831C3A3F872CE43679DF26019C6CABAD10555FC86925283A1C05FEB2580B6C0507DB891FFC28F77C354ABC0C61E919D26523A2B1A4FB57A07A32185EB37552A852846478899A57C248A9920829699345F70D54E7FE71C2F747C729B78A0768B6DDBC0D3EB40D2915A55B289813B2ADCA73865761EDE8C88C62437D7232A6E7C735BF380F4524268A67DCD148A9B40B01E6744E830BD8C544053F6257780C19D517F28682CD4B6BCDAF54FC16B4598035C98C4AB3710106A2C00994C34C151613B0CAD6F622695B153A808CCDF557FCD2BC1B464C5018215D0C2939E08876112082E315EB12784C986022194C2D1C26EEF643407279E406C381A03051DE05A8C19847D20429E1B03DC301655D841614A1018561E273150A33C960CE3AAA7B04678394CF41AB439A04F93B79D0FF8279885B418764A0258378FE7824AD2C4318072FC4B6B08D7C4C77B523AC62B9B0480C6857A52EABD3F451CCC162A5798653F3C00C5EA417E41B4A943744F55734004346D188BB9F8C48DF283557C21DF888321F1124937364A3711BB603CFB71B5DF83CF09A074CDEC191B379A11188A401AA177D113F4C427B5334E16F45E316A375BB80DC2C65409C347DF5BBC15507526938E14A61A262ABA5B5487211B2E40E59112A601E326BB50D2C506EB0949D26134B2683A851F06339AED5946E60A72D869565A5C36D842C7FCC3BB327B5EFB7BB678206212A40E12BA8161F6CA828350BEE279E25724C2DC3F23DA59DFEC79016138089B21B4065B8CABC785D2CAA3122E06141CFFD514F025CDD4E4502A7A1BF34B1DE316A85CB4B3666AB528E7441F2C75B3BCBEBFD204007A211712B57EAC9389D6BC508863C17663C34CB6173435D440C004E08AB48606EB259F21C20D0B3B172F505FE9070230EC4398F09CF72A51D7D6BE3521B6B8355C8D65318814B508057231D45FA2827BDAE12FEB623EFE579CE1BA46B86B9049ECB158676E17EC9D53D796D30112E6C70B329339C1DCCEDD873859E90690C72D8A49B2571CBA2DC080154B2E8E23B69D0138EE545E9D44A7D10CD015A03BEF9A5DB0D86DEF38633DA61727151A51317990368148298BF110CD271C4CD2B10BA9D99255C57227993EAD474FC586AAC8041D2A5A836D98515FBB4CA149B65CA936F9C9BBD4C5631CF75FAF985E2A26C49265BD124766B38711BB471164F71F744C4452C813240BC535791C27A439B6F14A6DABC83F0496C1F55E6B2314359901165AC48B0C4DD0EA5E9059835EB5832617254EA42E88A0578332930929AF8DA7A771A3679FA8C0CD614E33288CCF021AA406507C4945A6E5A8C8924E80CA509283AE18377CF9C3C8CE53558E5B8C29A13648D73E57090AB14C2AE2E3A31139367EB959C2965959762715D41790227E8B824E53722997A324152C4E438BBB013C060E442EF5D740BD54BB1303320FB10AFEE54461D2ADB4A356404C3A8EFBB6D4F85BE70060586492E2C506C1E6B6F6A028D0BC7F13D587E3C6A27C4C6A5149729322524497B220590DC3616A364474138136E47C8D9D763EA46641AC3B6F4B0339C8D1240B7650F2643B697A32EE8308BDD8595217AD42E8CC55415189863E071B6FA8669863D876E2920CEA8C995346AA3A4795130857E775CE29703136A34981CC1413E161516AC456D8A5710220D456457A2A75339565F0559DBAB3607F4C5CD525CB31419973CBA5EDD3AB4E9BA55D1981AD02B3FCB986BCB2CA0DF83FB2D23E5D69BC649CC260970BB5B2858AD3A69AC7655C4A8312B52E699B4187145BD7CB992C696D3DC7C6680C5941DC350FC0204CB08744970D55428908040BF1E7B5B8AB70045AB654226EAA6930BFC83ADD518B84F71ACC43B4C1094485D25611B53498E3ADF7639AAF8A120890A8F16BB70A607B9D43396F0CB954658357F79A7B6CACC3A48B022C957A12C882FB517702A7F9607DFA4226A1E6C1296374F61938FF5841780B01163C6158F56751DA193D7CC7C8463AB5B2CE14C6409BB72134524378DC2CA0F0A886062D4585CDA9B72EAF37976D73CCBA535DC7722BD106428978AB9176B6B2B95787C376C3FCBD045469A094577FD67C5C257E48559B1C29BD404394E2EB09FF20824AF05CFF79427618767C070F8DA25F9271244F96557E0216D4413DC00C6FC5292153E9314610736343B629D971BC71B09150BB5CBC4BA34A4557424BEC066BCC3993CC7634E2C6AC86A44E9FA1A720E755AA40C37D6159D3A105EDD88ED9873F34C5864C1848D098347CE5288E933E4BBB15D0E4270F5C2DF8B8A0482535051177BADB2213013ADC52C686095903136895F83CBF38199210424C455CEC148B9152313A6129B95A11D70864B30A475DD04FBD137F32B78CDC5E44EBD86574083C13D1B0C180230061FAE7AA849FE711F0BBCF14119FE25E1899D991B43662B554207188CC3B66E5E6578E0DD1B1BF5A09049A3B75402DA03343FE23C919BABF3ED53D70464CE127B9DF750E9F8B55D6BE70E26494F696F7", c: "C4E814B15CCF149BB203C71C9A645E65EF681C682EE9FAD35419E219CA5D91E81AB13C586CB1C66015F467A7616CEAFC1B01F220CF217A633D0F363B2FC16808FB31FDD84723D67CE8D19D9DEF6ACF89306171BB980D9F13437E48C2B64E9E140F165AD668D0A36ADC6F396C5F77A624EB2C480E38A40644077A21F6FAF0092DCFA94163424139FF482C9B5E2076817854C0D58C9F55E054DBD0EB38C244FB93B66B1D7A33864C3902EECAA3F8C2CE435BCCF0AED09770EC724054CF06FFAE050F466EAB07E4B09BDBA60F0AEEF015ABA28C35A508B0676509685CE9BDDA9BD2F0964B7BAADE0D93DC391EE6C70184895000D0ACA5E0282F0F34BA5BFDBCC6E3235A1501767B5C2A38313285CC574C62E5BB26DBD26265A878FC9BC5F6D45A909B621CB2D23E2782CFBFE7899BDD1B6BADA89F6828AB2AC086A24474262BB4D0933F3EE56E97A99E2A2257B5F7B6A63233870F76D4A8EE96F38C2F7C82BE8C55FCA6B14238ACD062EB5E308D975FAE62788F3CC8548E5E67C4C9BC564F3A018ED0E428105A1833836A69AA9ADC3811355B73AAA7F33A08C1E0FFD5CE883EF4065A510ACA5FF7660B0CB18512E6C6E181607679923D4EF9565097938A0AF5CED5A3E704B693C5D97EA610B737F46892DAADD8D89BB2BB15B03A66722B40A3BA17B350BE9452E87D7C0379D5D96E7674D636D4439CF6532569C77FD8A352274C3FD1E123BCA0CDBBC982EAFC065C7882933BE66E0AA964D2B7535F634E1A77D80E3F38F51A7792CC7BA0A4CC050F2159DCC013CD62146F05464B873826C1A664D8FDC001334C47A287289D92A69C39259CA6C4AFF0DD27E926F8C216D8FC8AD867F0A6F921E9BEECDA7EBD2D59D875CC40AC1B517E18EEC63D1EDC8B2BC6A64B974C4466B523883AD6C6A9ECC71C4FC367F2673F1FA173F0A68A541DFB97F5360F21EF29707574769CB0C7A2610676120A46C6D3ED3AAECD7954350BE846D40889EFC6A3A99686BCCB4C5A819DCBB83A7871F28103107DF8E401C8570BADB1BDCC6A5E2D263BD1862E4EDE2B024408435D4336467F71872904383DD6C9541554E4C3D8D9876C60D7A60A5CDA2E48E4C6860DA648469C5607A2FDBA198EDEBE65C9A5D5F32F87DE28DBDAB57CEA652048E5928D43DBD538E0D31B465AED1FF6CBE12327595B4577ACB0ACAD603425D781CB752D1F219F1E2A08666A1853E3D215E50627D0FF1734F2230E171ADF6204EAF35AB5C793377CFC4BD77AA59500BF5448EE5EC475BE360B25C1A48F74F8151740FD3B83C8C52C5EAAAB7FC93ED94F36962FC231D083FE46DF1AED6961F1007442CC7A2CB2F7456D2A866B0C1E729C166241ED1DFC635CFDEDEDA41EEC266B122EA86D61BD4848ED6F1D55C18F9323F946CCB79575FC9AE2708087F76D71C3B58887301D040557BC632A75D6E4FB1BC88CBE1ECBAD6E405F1905651FDF1A82841C99D30589E7E4585781FCBCDBCFDEE1C1B39F12BCA25F92202820A809FE1893700257B84F5EEB19C5F18E9944BA52888602D9D5285863111E320D9C3D8E177D1E7475A5CBFB44C3E8F8D574CA9990D2BDE0C95E7D67AE0F98F2D75603C894D64A87549D564938370AF16ED0CD21C8A494B8D37B5D5E5579B55547C208D77DA82E46354F444D577735D3D461B7031C5BB2E56836C626C0FCF8AAFFA9C2D456083D632597B6AE20B5D99EF2527ABB516BCF6BFAF4463FB9824AB7DDDEACD1FFCA44AAC2131B324C7BE592D83DB2CE185D5EEB832FB24F2E039C14DDA3C14BD4FA8F17A64EEE6B2E3DCC763F1E75E55354E80F4BFAD3550690BA81AC9E70CC582A4F8A898094A01CAC8E413502DA83FACA312507D5A74096A1353C4EE804098FE1FBAE409948D397D33C91ABE5949CF5E66BA38F0BE933809D27BDF8E672D0C594401CE22B0E25848C5381CFECDE7EF0CBBEAF15B035A87CE722427F49FDF1841ED1427CB3C40C6D18376E619B7910C10F1432371825195E5232CD9E2BDC73971C813B3E71BA3A31D99C0E5125814E0FA73B2AA54FA810E2ECFDB9DBDE650D3C67057CA4C50CC1A003BA8BCE2F148EF52943AE217ABA7C5C55745692D0B888BF293A5A4E805D09911B9DAE8CA46DD74F0214AECA8C37D5979104F430F34C41CCAA45EB6AFE15165DFBB6BDEDA847E16A84473E875F7A9F2E79900D48D3B1051DC9474F041897F49EC17D866D4ADFEBBAB161", k: "91506F4450236174DCB806F20CFF58CF9682FCAFA08A86C49757763ECF9A5483" }], mldsaKeyGen: [{ alg: "ML-DSA-44", seed: "0B12FA1C4D28BC2EE27D7973AE400991B26C7D97497B4F4EEF66D2D945BDD22B", pk: "5B682F2DD89853916B342E63945AB7E29073E3813A8766BFDFBEE9A9F900A5668349634B2C536F806FCBF0A8679E118591C501C214C4A4FEF58B6F91B17C7D5203993CE83A39FBFE2E13B468B639BEAFF8CF7642A3B8BEF2C610CD97092EF4CAF32C453A07373C60971121DCE9C4EAE4A5B2EF6BB7978173748ABCF8F32E58599369EF590D28B8FFB6DAA6C00B9E2E1F9E90346F7B7C7ECCE75FDF0D430CAE451E3277C8FD4855F8E7F69977EB3B22276C4347DEBA3C8D83575A329C70A6EB8D7F5A44C8E3A48487E49F7FA0610795FABD0B8DB4839D04F665B2F3E5423E2FFE3BD642FC59AC311F91991211581218C510BB90626BFA2097038493382F296262A86A2986168977B4018EA89697FD0C93BFAB2B84C694703AED0032465283FF7CF9663A9EC00832CE04F9B2BD9F184D120CC90D791C3D27662B3EF73EA9931ED2361EB8E3024506FBA95F6182001E0420FB840A5D6F6E3F69032C0D14C7A89C41D199B0E87496746449AB69746D7CB83670DD09DAC3968F6C9D57D99711E3C176AE29716807D162CE9ECB2D5122FC2EBC623A8CE5538C77331D5EE6032ABE1F8DD3F5577C6E7D16023824EBEBF00B2EA045CBA3830B856D8759DC4474D104CC79F7DD131A0FD955DE21E173FF01E2C2ADC132B3CBD5F5CAB829C414C0FC1698A283D64F381C88F6A0E177E2C47AF3AC004839303783AA5C531383059DDA5E42EFFAA5B2EDE59609ABE2880A49373349D7E1C63F312ACBA1A62F864BA024B493302DACD416F263D5B5F99D462F6C8D0883132CBEB2E2658232E76B93A0912CD243C82C8045ADD731A1878BB46B4F334B6D576A3C708B09CFACC6FD86160DBB2E88287EF6CC27A7E282EAF9209FF74A2C6892F38AFD892F5E3B2366E4F5B1A060B0169EAD3E3E613C55880A6E32F1561B32A9F8682B7A5C3D593EAC2C2C8E5B0F493EED0C1D970F0B9F930937432E4080923CA35B9A1A0D78B3EFF761B38C72B87D2CFBBD862C6561212CAE612D4A165E028F2BF83BAC86E5BCFD4B5EE0B239F78A7D9226B7AC8377C21686E0BB6C4D6027486BA149444A564193846430D137145DF8BC0CB1D3A414025CF3A4BC56221CD4360BE102850FD36A916A3B5E96BCEE4B74042C3B2B568C5D7DC4C19CA97E1C4C56C7D7E3A2E96846DA5BA35B5998BACE1B8FFFAEB2E1D1F5492BAC0953614BB69481541E20362C9B6E9C25EBB47356BD0A1221CD89F5EC55D63ECE968169350EF98C4473A96C2747C2816956D1F6562EFD2498135538DF05584E014D3341C1A0D53F3C7276680DC4BCC7E0C5D85F7F683AE5FE54134A8F3EEF99B4D4A25E1C33DC29980D8F38A2663E8EC8909E3A51605479B750D96FB286DC2F3DEDE7FF06ADC610088278AF8D572F14EC93F2759D002F5599BCC2B941A5C7811E70EDD5F212E73611D37F0670FC2B1638BC36310F9737628BC27C5EA13086A3DA07FB70F04250DECC1F59EE5B2ADE183D070EA810F555D112C7C2DD2CA213B1806DC5EB2D03958C59DFDF102676E35992DB229C5690F93F4170B82190A6347F3F557A18DFDD0AB3CEB181DCBFADE25B4E7533031B1DDDFE6E7B500386EF3AF1375F1D188BDB81700F1CEA6DEB75BD4C90A209FE7D47CFF3B4BC92DF70A07B21B78F18EC32BFA232DA9D3EA2E51A90172AAA97EB07461B468A04749267A14F05B9B7D957D407542FBE21FA0D9A5ABB4C82DDD84B102963FBCEACC31236914E4FE53D5B8CA126F7BEC7148EC58B0B088915C6180ABAB895F106C98290BC500B369BC700C6A767155163D76E88D6883795E62222AAC4D477086C6CB38ABB254CCAE01846CF68E5AB563CDA809ABBCB8EA8C2F83C5EBD00" }, { alg: "ML-DSA-65", seed: "89FA68C4FB91EF4B99881FEEC9C101B9B58387D20AC49067FCD0948EE63ABDF7", pk: "27E3AEB52F14AB40D7C3650E4958D93AB6258114C62E0F434F48D5EC942AE99D74E1FA22095F02CEA057D9CA55C11B41DAC0652CDBF1517A26C1B8E3239FA1E26C0C8BAB539EDD35EB6B1EA9A7160668AEF5B415BACC7E898FB8366077475337FF0AF04502E5E02DAD95DC0A14193477E7C8BA3203661E16F27F141D2020FDBECEF4405BC9105DF2395B3787A47602264EB8A8D4C3584DE42DC61671E02C1811E1CC4A93AD152A2132F481F72825AC9D9F038A34B9DFEB4322215FA9F752AC43C61D2336C935468D41EDA38505D6B1434D1865DD5893C64BC84092A3EAEF18DA7358FAA4A4F6439C83C68CBADD950EA30DB26B8EA6791E8A445C843F13CC96C3F2EA98EE549D039269BE42BD12253439DB8C7EE7CD6F5DE9C59F104D8F51D7D6605A93AF170DE5F2DA0ADC1697899CD0F7AFD0EDF7E19AFFE85B8A1B9A3057892DE2FE365BFB0215477D61F801F7A70303766C4602366380689AC734A0258FB8649C3155D26C345C3C81FBD8262F27BD2EB9E8899F7046CF3A35C497504D50E6F65C2451690B1C912391A96A56767A553E8F3C8042AB6CB458C53E3C3DE666F7A1B5382F7C730A6D2C6B00934EDD9FB10C9DE56D2DADA0FA4029792874A8FD466B246E410B61F329380B15BDF2991E906292F9A4701F5418CBAFEFC1609E9B5C2BD4B53B6DB4E7A5B1C196BA55E2E4D001AB3887790DC1EE0E5F6E3E38F2C0118D405004CBFD31D9FDDC7EAA5F0830896E65339D5662C7C949C0BF3637DCAB1D040A4EC244FD9149E1C0C3AC549DFA6EB9679E92C566B6237190FA3D841168B12AD6A9241EFDCE847C7093B5FFC5988F6630BF0690E62CCEE5A27DCEF1592F87400551286A6065970CDEA163D9D56E7C19F6E2054C7CE707A97EBC7DC771DA48D2F619FC26DEF0326D76BEECC7B1B26E313B3363080D5FC864BD2A4E22160EFBC874BD95EEEF5FF3ABBA291E05FA6ABDF8CB4BF471DCE9928761788CC72DC9DA9A984DF9893B696D341910DEF2E9B487AAA1B1F2C9A0F0AFD2D309EBB2DC9060B5C694C2743475A76F9222E90A886ABF8AA6C24CED6846CDB44425A15B987F53355B06015DE775C36FD73F9C52C3230943B923547F15800EAF09B42FF7F0C85167B0B0BA98C113A4ACE7ED97E69DC5F33F302126BC0807F060A0C75697D0B159F2208C45AD43CF093FFFC8053EFED792BF4ACB87EA8A50FE4C1255D1C5C41225F29F1F078971111975FEAE1DEF435F15F82B47308582F6A502F10F314B75D5BF60CBCCAE6066B254EE8F776F3212B060FFF63003FAD21CA351B12B73A086D00451A6FD945769ADFDC4B9AF0607265F76DF719F274F778939BB0766294F92BBC525C15E034425FF02D70D335AB3C5E8BEAE7EF9B31F718B09D4104737851D9F2E3A51F0037E258D3BDCB918DA88E015438A446A84CE509D4EC6CD68C6F114556F73F8DD873A141DD40FAB39210DB01785CA229E7AF5152E6E4B22700570EC8166C21DBAD71FEB4090EE723AB97BA953580AB61A8857722CFAC9DA7B7F4FA8358D20F1C0B1DA10C560DDC026F901B1762DDD5ACBB37CF05FE5A599E581A1D704B5DD411ABFEB00722C3CBEA721AAFB20BA1FDF21A9A9567E712A984383E684AA382173944C55E8B1551F96B9E65D988CCD4A1933FC3048B1B7F86E77FFD975E9A203EE75314E19811220A05D820A2132287151A565CC7294B7F9567BD6D38ED0338AE72804A3A59DA2BE03A2BB52B81379E68B79670DFA5564A296910EB4EA9BFB6FE9E87C0B2FF597D37E338D51F803832F78BC34F2A54487EEF809DE4F3848BE768F72972E8B9CCD9DAA327650E2BA651D1A5C6D8F610DF2AD2E000CAC68EF0E42DDCDD9FC4463B33A645F8FAE92E9BEBF95A6D06DBB0986B34F98088EF6B8B063EEFC6AA5CC10504130D93426B29F3E3BEFF3E2B7C9FF8CEC94A671B3804180BC2BF64E3316316B712B804591295C4DC859D481E8407C40E757EA5C264910BC9C2CBECE4170F7366DF8F5219DB4EC7B822BD2E535051F8287E3EDD362744DAE47D3B7C1FE74AE17ADB8595EDB1210630E3A5653BA4358AEFE270B09E7B76A96C2707A9B29FDB7771CACAE7F7C78F2E2F18367A023609FF46590ED96F4DD6477EF20C3678D50412D17DB22D0FD0374F0AE3B7CAAE317C84E6D1E61CD92E8374B50BCD60FB2B048B4E1A90E85A849170314CC45698E1ABF1A98B9AC8617C4807977A6B9900197F6CDA5EE8FD46680700C60440F8670649899060AAA019C9F840221EA35ED2BA6E127763E81A4EF8DD55F78D4D416161C1DB0FAC8524D6BBC089344B81B13919610E2DC0416A941DB8324FC0BACA501059A3FCE2F77E99CB284C2A1807E73684CE0089919724C3E95AFEB8EA787E248B18A586ED71A258748890C3E69A77E8269A88085F7D76205713D82DFA597D9417A0B26F90FA460273C7C92920E4C1F90AF15B70D436F039C3F9D5F36446BF01D6BBEA79351321C32A68B17E50144BD9261BE0B1E4808F58730C482F134661C74079862B4F8C5D3A5D223CC5C71220BF14F00C2E3D9B1E5AD1ED6A0D24CD3477CB599432D89D5321BB89538A43B4E4345AD117387037AA348256C06ABDEA826100F7C8C3AA140A1DFD25AFE928F86F317B455911A37B483C099AE7A6181861A986FF650864A34CE08442C61E2F8464C8406EA76D141CD69CB864BC03041ED1CE89C383EE97C7D92DDE8FF126C80324128971E235F7427E396FCD2F49D28B54BD54261FD26F1B775890FC89F" }, { alg: "ML-DSA-87", seed: "8998D24AC3C5BC14F7A882DB264AD148BDA19CA0245B5FF3619C23886EAAE8E8", pk: "305B403D0D357583FF2295503082D76B1786F5ED227420141692886788A0E0155B8F2A9F4169488AF4A050C037C4BE726BB865EB3C39B736968ABC7686FF20FB00C06CCDF74A5EBD4219BED63B98BC1F41D86972B5C4FD94103E57043F1B41C96039D071966DD72E2121C22A6024FDFDC6FB7C50139B3ED15B5B478A94978C6BEE0AD42AA07820A3E964B9B849D8763E8201D4F01D9C2B07A52E8681453B9F5FE4953E45CFFD18CA8DAD0B0FE087F15D3723B4E1818FC9EF2CD73D8F3835FC1714A6F13B3A222F3CDCBD253D0D6A78B54682C4AC6F1B6C840954872214E723FB52E2A89AACFA7CAF4C3BCF7E518B8619BC4D485D712D707CEF76CBC772C1CEB4CB2B52823B24A4556481F515391C5E645A31F38DA1CAF95C6D412C23A154FB0BCABDDAD0E6529D44AA6AB2F701C2A743F42244DE019ABA8083871FAD8D7CC4BEADAFF66291FB54FE53CD10A85C0C20E9CDD919DCD5CBB44D1629C52DA0079152647773BD33E9935E48DD1F9EC9B65B6D3B530273EB5BF8C4A2EC4FC306CDDB5063190AAC472B5241AD0C0767CD301B9E2586689BDFA59E8A06EC1F5FE6D5DEA52AC1173C0CD432A94A337AA5B6169B3F81EC463107DD00B8D0870D4C5BD0DC6D3DA1E88DEB419775BCCB247E057F9F70A0F5CD4AEE6F5B353C7258214DD924C43CDDD90106C40B2CACF12A67461A8ED2A88ED89AED01A57B338E47609380EFAB8E7DA0DD166EE2E1BBCFA4FBFDAAC0DFF9373936AB03D17AF0F7A92C88E21AA5F82B7F7A45880EC276F72D106EC3BBACB7AB8E85A1C653E3FDF40D836DFD5054F3560F976A842BF0C448C2D111B8B67A794DE4C0A12EAAB3BC8FF695A5F1E40E80A24E95E85D92F7AD4F0ECD8C565453EEA7D70D1291C4608881A9F06E688D326CC9DD5B5B23CD66A3A6A22D22ADCD4F6EF1BC6DF7DF95E8306E5A997CDC5855CCD19FD5446A4ECB52D431240E5C4540FFF81199EF4CFFFE03C47A91F99721D145366C2BC52E80611C303D0AFAD9159F788A8BC7CCDDAF9793D3DDCD38624E0864E01579079727020A372A48B65232A33E83BE838124682349407550F42ED8C82DB1C6BE6DB66218D85B5E1E5B2278D0FE23234FD5F1186CF7340F6B63AA6C00EC9CD107683097D691ECB1F06910738758A7720B2B7DDA82A6708FC816BEDBB575002897A33BC72D457F5A7F5172A6DA2D411A4048AF1CCBE8C147F140E5BDF07712BDB3C92AF593D54A7F5A9A77B8749D80300D22B4A012D7B3738AD2F117DC4473DF33DED75BD3347F37E024BAC19614B27C2D659D0D62E5FC14FB0DED899E8E727EBDB7B391E55F867AA05E18AF8DD8DF50BBF3068683C2BF0EB776DC2FD5D1BDB43986E4EC35C9B350B3AEED52ACBA8BBAF2E6AFE4860C428A64A4665C48AEF473BA3D2B515660F38D9D553437DFD1824E96D3E0BE06A4B2305240779B861EFC33A4F122C9A92AB8BDA85279B395B59B35574F2BF9FEEF5C4A7F14B9D9F986DF7F5F2F37F457436763392C74F048A53B2B19E59C332F5A8C616FAC0CE9E5FD4683F1775A2FEC29DA360DAF975BD7664F455E7456B78B74A8FA490CFED43D58201E571E18DE76FDFAD34F604B8CFA2B98C7729188B183F2327D4517C245F5763B7B29F12C599150225CE94D23EC90FAFDD5DE65CCDB40EEB7491977A0970312A319CE02F2B395822C04423C378219817EAABC53FE7D7751BFE4D5BF0A52FDBE3D1B155B699636132C0889AE975FA61BD844E3EAD315E98E1DFA8B2A861588D3F8FA0C3960452FC00680EB17431546B438D27DE5C20EE7A2F574E88029464E08D998143AB37D2E7ECB1EAA4382A4D93491E22B2F0FE15812360F70E88127B73998C685712AAC08DDB608D2F7ADF8E1619F177F89E28D36E63974607CBDE77FF5452ABFA0CF7AAE5CAA06AB424530CECA714B93614852DA8C6BDE5179730F8EECBDCF94DEA7B617E2244935713CDE8835672D903138A5CD2F5227809605BA041B7B502C11AAAB701B90DCBB2EA08BB2719FD76EF19E623673DC91EF7245F748F60BE0006202EFA20AF6BA23D76D3F9A67CD539153D02B0EB8EF2A81A180CCED191167A52BB2EEE6F02F035A2B40A2BCC5C511F8350B504FF3018B48BA876E56D3CD9EEF35D16D15A3FF9599835ECB1952AF0FDFCAE4B9CA5EE7DADED934C99D46BDD2656D6AABE6381A77033025702BBF435143A78B447C8F9ABF65AC996083C7EE1096EC4B50FE616128087574B3E5FA88BA50F40EF44D1F43FE1CA944AD9A625A4BA74CB465E4BDD5F607A6BF0EEC4A2C6704911C308C453D8C2948BB1B5AF5062027FC4A941592665FC156EABB2E04F59385805804668541532624FF252A877E27F7DDAF2DC5F8BB9303EFC1860A34E02156C03004A20DCBBED1E065BDBA17AC37A6C833E87A3BAFBBC2394C342748F50892E32057A7A849376EF2C917BF9CC3613D9E5F7844AC6B3CCBAED317AAE30D8E26ADDCC742E3B7F33C7DB64996143E4CA71B09F540FDD835C8A0CF7BDB64FC6E5A0D065E96ED852D2EAD25F9E01BA24F4A9A71560900A57923244AD1F5A7089A2CC50DD5FAC0D78D89F988E2242C171C792C2C2496E0C29C35DC0C1A085DE815AF5E5011718EC492E57A6EFAD95CFE2B7BE0FA7AC25C5891973BB98F8D32BDAED2D305A6918C9AC4FA971002557F569CB30F15FD6EBD95ADB7615374653FDB990059F5BD9C23623D3E770B51353E5DD84C5A1D9FC5A92AFDFE26951B3341C8B9792C9F62ECDFDAE437A3CC0F4E4716BCD968B54BB6A5D6888B499E842EF79BD242C0AD327E54FAE0E15E5B33FC777BD389CF78B4F74A5CF81492B1A5D070981149DF66512534FBF51E9581B5B01928882D3A8CE66DFFA7A47764E8C22437E5A35431CCE262C3E2809C906F96DE57D4961AB8E776EA1798B51764CDEB287EF63F7B2A586DCF155AD4DCEF57F0B49EA8BAE8BC5DDD23C7433646618585C57C0D86E45E5D17ACF1DE5828197616C3E41C419ABDA8E14FB7899B4C5B41FDC7264AA89194F154ABB48855A7D9FE62872A26FBEFFEA08B15993D70D1E4B1472B6399B7D4DB8362D73D6FB01E5BF0DABEE8B2B6D2F35BE21D5F29C708EBCFD06C0D41B51F228F06175F3060A4262314D22D26BFC7B24388180301589DD41671322A46312D134A174CEDABD9FEF6AC3364972A5CB364D71DDAAF5E7A4D37D517FEE094E5A0B34A3C4DF9A89C2928AE6201C4E966F902BA1A9E3DFC4E05437D56CED090381A55A473E2900E10027128766A56151AFCDA276AB13B58B93C6EC0640F2A5D531C2A6DCEAF8093B497949926D4475D5A8988E54EF45D762CECCE9891F131E65920B7646FC017DAAD55C73ECCE23087DFB59781FC3E6FC5418A2A3AEEC9C193B387F08961B776CA80BEADD889DF7EAB54C9798FD33EC7C0340707D40B846933E7F7487E20906005FE401982BE6940EFCC15A3B0BDCABCFD82FA96B57FDC805E4A88614A009F29D5193DFFAF05965CAFF414ED09D4B075ADD758E25A4750FBC9C88266F89A4DFCC7209BE62EC9F03B383DDEF1D3DE1E3F909EA7B54F4B43DEF2AFEEADDBA571234F3894F5053BB1F113FB3792E68EB2E65CB4E3C472F43133B10D0F9F59952352887539D431B620AF256745F835A7F606F71E7B2E771522E2C085B283612686FA9AC88CCA7589D6" }], mldsaSigVer: [{ alg: "ML-DSA-44", pk: "67A8B7F0FA3B4FF0152FF85B7F7799F3DDB6AD258CAE1EA78E1B5D5F8E1F1B92EFFB7DCCE4388F36C21FF8B3019A080E671423ACB793E0C8E79F83ABD5EC38FBB9DD4368F84BF5071DDD0DC1F9C6C32B12A226DB6309B6E631B7B934B779145F2C6278612FDF6DD3394EABD3E68889516E878DA36C4A47DB5D24E134962FD83F490000420A9685BBAC343397F3CE854F6866D13E9F56E69AE4CBA495AD7634681436E7FA9CF3E13DFAF5A60A836425D225E4957D80BA32E1762043D7A75356CE93B0924EACDBB125C26C2F2E75925A9064D4A1B341FAA317A6730F15382E124DFFCD1111F59DC39D5E29656A05B04E0EAF7FE73D7816160B55934D5E9DB23A2E95B8CA81E7DAEC1308F5B069BFAE2D54CAA537FCF133D3C460C8B490631EFE394FCAF094533B02BD13BD16AB6EF24FB8314030BEC92BD14830FAFDD189EF123EE2DBB7EC2BAA41ADC3640E186F907F42B5964A5B13AC671933B22168B34DA9F43CA0C286AA6892B493615D000BD318157F657DD448E750FD34CFD21156AA05C1A88582D0097FF10ABD1EE54554A167315F94679F7D0A676C277442AF7BCA32DB65E8A0E2DB32983D468DF7BC30C67E8B197A510FBE523659E5101CA933E2BE1A26987B67D31BF76E29F6210C06E30FA951263450EE99D07F4DDFFC03F41C5227AF273E50088481B1353EB9A95E02E284BB77D14474AE12527B2EF202C83EC1666F9735D658AABE70066CD428D74A03FBADD741D9E593EBEB5A24362B5FB92164E3A15C56D3BF07178C8FA8DD1D2733073204A408A03174E4076DF443FA9DA5991FC31AB2CD59FE40D6B427764CF1FE53ACC2B413EA7B4CB4FC36863634F0DE179CF8FC5E6441C7A82CF181C4C30A21DAC455377FAACBA8FB945EA7734B77FAC7AF9DD0ECB07AEC32BC07030ACE9A86C136B1AE3B042A1AA51F9C8A7CAD64EDD99878F503400FC7D8A8C88F6C5B2D889E9B960640509D5672BE0446AD6D9390EC89DD57CF89C0B9E95E09958C45195BC98BA22925235CE14D83FDFA6D815B1E633E7D01658802D4C9ED287C7EB25245200EC7127CB956C24A0E7CCA62B76DF9D8B9D6FF5F59EBD443B59B265769FE5D04F4B1310FE62A0CD3DF37320CBC2394849CAF1922D8EA1CD41E4EEE0346B05435162B31B5FF2189F3F9618DA98312F7B3DB66E9DD38FBF57C655FF4BCD0304BD6B5B35F694C22B4657AF7D10612DBACF896DE42529ED16544C79641B24CD8B47BB20CC62BFBD4E6C5D033F079C34E354CDAB8803DA61AE23980024E256AAC015CCCF5A2D07C722653DD045D169B3FF58EB258F3D4F6AE50BC133DADCF80FE7046D092748502D09A7F60F3A67E0759E9CEE9EB2B3D678348AA5DE5867119158FC24AE1FFC7769491603B6619526946C4F569316E9C12E0B9EC840A450E3CA7BAFE9545B7DDFDB4E1F8A46A6459436D80A63C6404D2AA1E88E7D4C9F5C8ADCE32A5D5364B3ECF5F32344A5D5AE7487BF2BA42527509D9D22C059DCBF17C36FEB6749C984071887133DB2C1037855D03A5B1B29905721A6C5A753314B8C7E37ED1B50BC4238597A8A2BB05F089583F96649B9E6FEE3B49494E2E92B7C0CE3D693D225D33A3712B614B0CDB632253F14C52B9234010FD10083D3A849BDD2E72344D587E68FB0DE24BF265FBFB8C95A0902286CBD90C9B4FEC3FE87C5F37E2EEB82DF6B6B4E5E31D4A812BD8E41F19949B1B2CE544C1A4593864EB860820F91F78FB97100BAE47378D79459395958E1A420D0BBD30BC53897FA8265E1A6D4DCFDF5E0056101B5557E5B15E05EB8DEBCC9AA087EC78D4A5ECD4AF903AF5C4F7DCA8A908DBA2F8527C90CDA4CFB8B7BF9BD4914B", message: "8E5D1DE68690D24F261C01FA08BB774D3F44F435D8D2E11F13B414096E21C299E08D49680A235312A7E8F25A6DD6248580A581A408AF9BD7C62709D9A37A3818776ED12C40F7F3C0E8FCE474AAA7461C8EB783A73A3907B1B98960FEE43C0F8B5D9C01B4F3B33C034DBCDD106055612626ED15B30595B57823C5E07CFB417CC50C45CA0BCD6C0AA46A893DF0B12B7699065C3F60011CD027A8CF21FE57A78D8AAC8F3BD7EF6782654E17CFD6BD5E4744C3372489CB2954471CBA7350D259BC3A60FA4EF96F3AD12AE50B8A5663EDE11B1FF35813E2EE84FA88AA11C1926870D96E33C49E7967371C4B06775024DDF12E7B05B842322B6D2499C860A6561D315D5BAE34551B5D21D8368B3F4F121DC3E85068DEC3C5CB87A288DFFC9A3F6DA78A568A6DE7C6429759C97E0EBACEF60495639F14FEA787E7C995FA98B2B7EA5645450D4517B226886567864BAD941C9D2192B38595B3ED979CA2200D4FA8FEE0152BA3D66B189748E835C7EB3F2389E9A34941B197FF82E91C785EAFFA0EBE2D53C66F377EBFE762444A85189C0910FA511B1C0ED552A684622296527BDB926D4E63F5501DDA04BF5716033D84E50BB3CBD98A8D7C0C9149168D12837F3F79478809FDA7BCDCD3DBA9991A669BBD1275A51692F4231B774B0BB22DF1B6AD59727D9EFB975AB0C95ECEADA9F3589CFB437EC831D8B2F7E683A05758863AA189528D73029601913DD6EF44EC099F18A2633867924000E6E68035FC289887B9A2BAB7480CFBFF34AB110931BF98781B80C9EFDF3FDD5C419A996E02CAACA24708AEDC64251FE192427845EE819B7F548200A9CBDF8F677F1FDD68ED8D42ACF0008BCC3FECFB1C2994CF6FA75C7B1E0286FB44779DA3D2D5EDC95F41497661B21FA16AA09E0650C778476EB16555487F1FB163EFF4CC926A2B6A453CC294700380D4FDA4FB3EB3EAEB39442F0DFE3F330622D6B979E2871C4565DF52F03B00BC777CB0A5884EA2F56ADCD17BE9D8D00ABC3678C350E77F317985F39D331EC6BCB52D07DD09FC697EE627A1F81300A239021370B7F8B6EA7E59B9A1F2CD881C0CD5E57C8C11D21D2DED70793A66D9EA1B77C026502B9CA231B919B0272A56EF606108D1FE1C1AF929639C549AE7A4980AE0CC48BCE97E14A7E398A70AFC81CA410B61DEFEE3CBE7C07D0FCF404486C96123ACA9F498FBC24007B5C903DB763932DC9821B105BCB789C0E1B8ABBE1C5DAD9C828135B4A6D92C13E3BA9B55A8A235BB8E5CA13366E3A5E25D9B7228D524C2501FAC7DACF4C139395417E86199E75C53E081E3DEADCD48002E2975DF13812BCC1C343D04F5163C713A4F00AEE3D30CD37A85AA00F0DE855CB173C23032738855C6CC35A5BBD7D88B81D3BC3329FA73F05AA7539BD7F29951DAF8DBCEA1BE45F7822AA957C4677BCE2082F28A3060558D4164EF776B0B806F24F90D36A5F90D745EED937F87B4544A1FBEA65861BD4BE72F81C7AE32A3E516A9300B19B19A8DC7DA54477C47840E0812221A50212AA02F13BED132C1E8C9A569DB0395BD676C390FC88302ED5FA600B38896FC484FF1ADC5C9811DD49C8F5D5634DBED85C291A91E639F13D866F994DCA5CF504520DA45C989574E118B9CAFDB5B68E6F482A683D9DC1C2394BB361D1893A8704C6AB9BE1BCF702B456B863B8634CE0F83112784161CBBFFDFF61439B49DBA98C623E3A96AEBF71C07BC9F95DCFB19A9F5EBBBD22B6F94301423AA13EB77E8E40062379FDDC3FA3EE353F4AA4CD022890900B09C82BAFBFDC3C16D642ADB6FFB67EB65FF8522A9A5883D8C266D57F18288D5EE5A724FD06561BDC28769827C6F7961023D52AB5FF85B23EC521F5CBA8548D7E7A74BE85D6929B8AAE51A05C8758FAC8328DD3A59707C3943CFB9F91E0CA2DD8C32F70B1BFC89DF77AC1CDC319FF3A64B3E695D63D509DFB366E5E748A065C6C14CA4BB1BDBEAEC85400F63502FA029B7029A83D3642A31EE13E706E90F1F870F6C0CD2C8AAA8E5C13DC18D06F7F29A6DCEF668277433CE1F6C66C3C1AB2947CE155A42CA0DF8AD6AC1F80632499E54D6A9B11256EE9C6AAED6E0C05813A7B943F4D7A44BC9431FE14D56C4DFE1A4FF2DBED769656D3BA5BAA60C0E2CD9FBC186D7E8D749CB12AE12178092945710BAE40D9A53D42E902CCB206F5E77563662DFEA1CEF9C890CC711AB97F69907C62A048364633BDBABA2C6856155932359AA0D1A9A5A81153E4970D62E80D057B22D760381D100437C79459D04DBD37C9E3F2C684D4C343C2D865565A6B855F040CB6034D2316386125A66CF97AF9B93AF168E8371102312614834E557139EE249DC4DA06E82932CC39D79705E9685616CAD78449A9ECD8D6BCFB7655D27248BCBC4661C110740285B28213E9E8EE219AE910C7C9F6AA7AFF95EA7AFAAEE55E4DC17FF40B033F3792917AE414DC6EB137E6253B20B00A3CB051650048069400A6A6E058AA2617B0244187C4235ADC549622819EAF8BF53E2A1A2A12B353891A65AE4EF12104E3B984C4C725FE2456DA741863C120F9AEF598115D8DEF9C84EB7775F87A35507CF9F3A2985E719D4F77A809BF384EF0906E2884419DFEE76C1D1348C33DABFEE42350A2C1B167C779D9AF5C754BA998243AB3A4792973CD9CC563F015FB76FED41D5558D0632B440291ADB55B9BACD00D39343A3C801C398C2115ED056A59279F0AF8122BB6D16874E02485530FEEB2B2696A7F2315F9CC3F710FA1DBA034371700C54A4E5F4967A86750364C5BAA8BD2E19D49A1703854554671651E79CFC51670D10D9BB1944FB30BEF5B7A5F02B0D62E2BAB655AA7F80E510BE29EFC7397B2CA855F0C80B9FE8CF294497836B5512910519211829F9BCFDD8E45B02142475567922FA03BC127B04D2E04E667D59C96CC13D133C8FF54FA258ACDA87A4BBB077AB15DD34C2D4CE1855B10D789C14AAB36BFFBDC49C216B5657BCD78B2BD1B5DF58EB7B270C356C7F01AF5DFB4CA65F30370658599B0863273DEA6A2E53D0C7B2AC591EFC45E1B9C45958CCFF48A840C1EB2B5CF283613977E7C109C6F9C5D8CEAEA6A38D684A5C93F8DCBBD47F4AE846B064F42B9F76584FE68747A175B2A0142D4C4A31EFF126DF57FB69DCB120FE2E637F7899DA051BF8D7927E8E2AB38E62B86CF57E794CC528FECF31BA6F30E2641571550414598122CBC37DB41924AE88B6D80D938513A0B8838DF25C28E6BC554798B2D93C443AC6007A92190449B6F02C59A02B8529FDC74A91494F1F829D5DDD82FED015DAE2560493BD82DBEB49CCDD12DFC64399D74568C7B41E9B3F59BDFD6D044E1593030B1FE4C45D6E658FFEAFE58E78409BCBE2D1136318E6013BC9F12BE86AEAF9B16B8A1F610F7BA859CBDF9A20D7084AE9E5D8EF48C7FF8D2B80F34006C8316E99CFBC96C32A80A4D119DB62A511822F09F7F419D983C96E024D49E1B34CC2342E85ABA2061142DDFEB272123501DB7462A68DC8FC5FF44472C3A805077F56432B10648186E4D697C0F078CEC83C31AB5351600990ED4492073187DCA902CE77803B4E66AC2EC6C2B01EB641F1FB76FAA05107D5F6D77E797710B04CA787B576316AC93F36D1FC5A2756E10F67BCA3B87E2E645E78FFE14A7A8438A989ED19922E1DFD94B3F52804B080D5D721F9FEAFBA3A3AC019E3942EFF7D345FD5ADDAFC2E0208656B5DF2B8EF7D420C2EE0C7AEE40E5664EA4795368369F2A6AD1881F38D03B8E9A7E2BD119E2408AE1A1797F123E27757A068FFE6ECB048296E91DDF82B5D24C5D1EB905C65F7CCEA2E81E7CB9260378B11AD51B1C889D5383E23086B0E372F02E32A515A6D8904F219C870C1E9874D77FCEC2F5B6007F02346FEE56AE9E5B39E43D053DFD733774009B1B8B8AC1B36248DF251C2D573D3360A298EE4C90EA3D2811DDD1FABDA694DAE05CF333EFA4CD5E2AE788DB835BC20F0FEBA41812546D8E4F7B3F9F019D3067F09F79193C335C46A100910E688C93516CE387EE1E957A59762F773BFB6E5ECBF5F15816AD2EE297D9B2AD9CADD3BDC6A72B0D6059265958A616482EDB26094EAD4ED216434A7C7A53E10467EE206FCE5E426204BCFC0AC807AB5119994678DE2A8BBD1DA20C09192FBA6C53EE60F4072FE165440433CA5A5C74225C53AC24B034F2C8D2279FAFC39676387756574C39F7A4B5CE06ADD0F36DD4AD41DF9F9F6821C2AB3A9AEBBBE5AF6BF1E537283EF9C5F1FBE3045682D03D63CDD3855F3F886B7FAF9541122BE397CA14898E1E572BB822A10F27FAD7D157FC5CC6DF43BFC3F58FF39E53E72C76F113DDEC27DADC8A2AAD27351325185F0DF37C7D892D0775B64C646A9881D8DF67C4244049D5C4D469E5E3E6B9660059EA9C102CC6843B256427C1FCAF46701E83D0AB237F02EB1E1042F1B4526B9D783913A118A05CB002E7A34334F3E5176B9A464256EE396D9BA4B079769712C8B75CB5D1C6A21A54D637895CDC9E9FDE99B998D71B12FA3E0ADA5322F522E79C347FE1C4C28EC0F4715165412C4437EEC7B5AC6E2357489921885097A68BB64B78A5A1148D67844617BC2E63BC1BC66B61F9AEBB7E6041E5946F3C56C4E8B09FC5216CE2BFA9E876611ACE753CDCF85DEF1570671B7B6CE59850BE65DDF550E6315B40B479A580E250BA36DB45DA3642D50A4C15CEE1EB05D5E698308C4920A7F6145F632FDD683B3B4F49068142CC20814ABF0E9D46FA80CE6081E1D0CC31A9B0B82E120AC78D8418E96CC972B97667C878FCBDF2E16014265A3ABD517114A818CBBFF7AA84998E08A1FFFD6B10DAF92DE352F5644A7570BFC896A455963608E6D7DA5DA2945B1B6E610868521FECCCFE80439779FB7FE319529BF5A007EF011A521D47DDD989717ADCE0E43D8EC34BCE46AC3497405AF42FB8272C05C5F85F4535F7255BBB03AAC4EAD7D4EF9FAB408E91CB9857244701776902E1744E5C42A1D073D8CF51ED99EF0368DE41D25D2299AB6A62189A3FC91EB6873954F2AE2DC919A74CC244EBF903E43296FD55B7FEA257D4126C156C492D462DBB5AE18E219A5633F9D10F8A7DCDD68774D36D0F3C61D22AD3143883FD13785C4CC2A9DF8B6915F3FC9229D0CD2AF84AF0127FB18992E0552A6CE7378E52D623A1DCA57608D699F494E6921CC70C87BA5BB6D6D3371A28F238B2A6155DAADA9EBEF0DD54E54401C6E5B6CBA2851917D08244E258E185147F219ABA1A9D8FAB60992725DEDD09FF3E0FC8585B994A8CE2CD43A5091B63B5D4CFAA5EE482119F4E1264FD01FBD514274DFDCCA769E429707F3C2C3CCDBDC5862921B3F1214D3BCC6FB24FB2CAFC2EE97062B6D0F9EF06839B8021BDEDFEF05227C80E1ACE949A04DEB6866067C50090FA0A3BCE0FED5E274C7285BB421A82E612A787CB9D18F3AC20C6CE480642F6214B63D860E51309AF939B33B240BADBACFE8CA36DF64C04C26B10D1199CE1B27034D6761DC78172C6158E1791EB5ECD01D06B29C8B33B07C1819FE267E91F2DAB2D1F110DCCBC1828556698FE1D86624D88CA28CA9CEF8F45E442C9DFA9D83CBE7C25284DAC45CC0935C6B84270EC045B7F9C3015CDA9D0556CBD5398B54DEF0DA919DA21E1D1E9C8DFE6747D34EC0337EB8F2D98E5D5C856470A2F860EABFFAA33ED3E7423EFDA9D2525FB95F0275F8C436234A4F812FAD79E0E01BC7F0EEECB8C7494947846AA102415BBD0BD665458B69E84FD777C1EC881A6CACE0FFEB2D0F6A8FC5480162AC85FBC1106EB8C7E58CC11BB21DFE57478C914BA931EF9CC452C975D3BBF207A71C064D2EBE4E7ED3C39D9C7DC43DF6853D4AB74FA97EB3D229805EEC8B8B82293FDFEF1483959244E1F427E4C2C645B1B6015E3E1B47870C1BD1C3509260C7EB815F4409EEAD879C88D396308ACEA3EDD1F14C5377048883E9DEC20B311B187824B2B366B316A30355D542A3CA70EADDDCF56BABD8EC9D35C5F82091B0DC72CB7761A075AC80E33D9C253F15394D7B0A7073E8A4E68FD9C5275FE69754402894EB7CF1467B5B50C499523AB2B1C595AC8F74D1D9715D4769A81BD0FC457D8FD7D7F1DACFFA0B7F424C59012EF881E1F85C2C14E4170085C64BEB51FA9D9D1E9B80333492BEF1D8A358E9DAF7239354F9166E9A6319100A0C8399C0D2AED82B275025C14D7BF766F6902DF4220C095F0CBE00D2C8C46FC14180AF8A24E868D04D0BE70082A013F9E8375ED3DA528BBC0EBEA93B7E25370E51A8616075DF9D55630746ADC8171DB6F97FF700D3C169A3E12569C23ECBD893B9B018A0560D78DF37329444F56CE17781E70757B8F0BE6A49B76DEEBFD488F74C3B1AAA8F9E9D00D6B0F0922BB35B4F132997C6C324CFD35AA83FF30E4E8F28C4BFF750BCF4A118ADCA7B87C4191288AB7C3C4FFD4DB7438CD69F31B74BCA5138B5AB3E3B06CB507894137A675CAAF9D9F63ED9A0C7DD70FE335787451AADC144E3E36F12EC7FE955DD17DABDB577E35EE44B640C0F341C24BE2ABBF0202D906FD12FDF3F08DE255B4AE8D4E3022E29EF47A873AA1D9274C22378F011DB343DB1FBDDECDE662B0657F6819E83F63F9CAE3C96245DDF8B4CBD0E456B0F361BDDE86CCB239EDD65856B065236694F83088E87262CB81CA97D1F7BC944EC960CAA2CEBED06FECE24D5694F41075DAAC8865332011CE047C8D673CAF2C2B2CED5AC0DAFE132D5D63A90A3077481F21C48113E7C13C1431A5A0D1DC3DD395FC7DDDDD03424A5BC070266F344363B55E6995003518A90ACA5E031559D39D83D2DD5DA43CA678C6D4B63C90CC067244CAFAB579B1B6634A120A838C091F020D00F275A6882EB013D356C6A862CB154DDA0C346BE09E864883E5D2ECBA5C1D9B6EAF5BD1544C410F56A608480EF73FE4F73DD816BA70BC5CD3C9F2D92E16B9EB9EC59FA2B01C8BA222FEDC9CFB5A1286CF01036437AC610E420BFDDFFE73FE333303A2117DFEE60AA20FC31B7F0E68C1A9F15D2C49FCEF30E71D91A6173DB1E60A4B9B642BCC781C2D4D6116ED481BE3B2051DA05A087EDE67CDDDE61B13580326A0638AE22AD6B7A1A724B8DB470EC4F3ACB96F40D8867DC68D8EF27419C352063C6DEC1D1F907B645E88E076456BE6C051FFDE655E4F848C709A72963B062A97AB0E373DCF16F38B2ECD806D12EE6100153D8A345AFD14739BBB24031B9A31EEF5F364A67C0BFDEC34296262B32047A4AD9E207CF5209B0FB4A339CD0327B48130439D5A830E9E45AA7F64E60CC926D578373AC01B6222935DF7B50A41A85B991F6F3BEA05CFDBD85E4BDF17B3E8F769BD7B755EC0C3E06C2D931A6EE6FC81899718DF0422E450FD95FB940BCE502678569C06D321F2B1FE636ECE56BD61C3F257AD77EA515E05C44EA75172B253CAEBF9C7C0AAEEE9270EF3305238A8AF94E76E566F994C20301746F5BC58F1A52EC597670642493248B736B40A91754CCA0AF04327D1195252F01A09ED37905DB30DC1C78562AA852A962788EBAF205A21242D4CA6A4B2E08D1CD9A0D763C8703022533AFBA670F74796F7EAC1A67F3CA0F17DA5A7D0701638CD6DF659F22C1270F92F6ADBC15BAED9D52D26CAFBBDFB133392F38639696F8D2EFC47454ACC74CDB2D67F91826033F503EF11300D353504B3412666E9D54778C0FD3BF540A2B8E66D240020B2AE545A09ED5B80E2307A6AF197F7F3B2D1E1B307324FE6BA3DD25F6FF36077A026ACAB44D938CB885EAB10D3F633230228E9DDABA0475F59993342B8D3DF9D415E5124BAFA2CACAF8D535E91A97FFD809B334F90B1D6015B57A56185E858EBAD4CBA53E3B3BE35687A8F71A1A2B6FEFAB92B01CF8CD9FBA244E8693F95273EFF04F148A87AB6ABACF2DC6ABD785643C0D4F6AD1757F0AE9552CEAA6F5B3844E53CE9F7E677D3E1664269B03B6F5E70EF57C467DA1C6BE90CD7C07C5C1CEE06A317DA0BE9359B854CC0B98340FD8655DF2AB75D61EB5CCF48D33D71FD20B22FC5AAADC1C52D9BA6A5264336DBB4CC4A59BD9D1E4CA3B150D99F3984EC30AB9FF795480D37E0137C38F401134C265E825829B2A8B0B9B50DB7E5A1D8A9D4AAA6399F6D3A4714641C665DC7F1B169467B67E35986E6E52F64CF8F21ABFC79CA00F5B28C92A1C665B1A0998DE01E748CD991AE4273E59058B6220EF0ACD604B5F43DE6763E42E819BA573F174FAB4163B02BF7B0A26E07E76BF0CF7ACB80BCF0C7E929218234B8D14250B07BDCFC59859CCA7169C6DC9F2D6F68AAF7242A6A7AC30C139920EE3E3195CE8D419B775006E7F39535FB800CDB725A0FB0764EAFDF925BE32D03318932007CF9C3B811877F291135C3FA0CC6B63916DABA103EBE8F92355312E679282DC79F32C23635F25D042FFF24CE3214F56ED9962B6F40C1333F2009BA6E8B9F184604060EF2258FCF4239FAD171FDBF9BFFC1AE85816E21DDAE34F7C5F544970EF161227DDE04B70D5F1799811E7F6826F60EFEF59A90896881D413B932DEE6DBCB1940EA24A59AEEC739161AD6A3A1B1FE2AA4EC105228425B472368E38E4675326034C02156519AEB0F57C2E2D4AFA54CF7477954194C0FE97240763085FE1F0C08EF7658FEA93593F8F56C6211C49BBD53FED1AD428E11E69DCEDA9BE583E07BB9E4B7606D093BC8E4CBD23B229DB85CDC5BC46669D8E0B05FE3523A721A5FCB309F0FCA11681918553B86333E71C9EFF95CA6355F110AC9AED8C8862191046AFF10ACFC8DA1A97291137764A29F99286973CB76855EDBDD8B8D7BCAEABA3BCCA028C2D79A3363C4D32B943AEE96472A93A3305D6DA483C1E8373FE1767CAE254E660AE9BA2CDB99D1292B1910C404BB7EE23788EF7A22AB028CF465DD34FDFE44A4FEF351B61CDB3C1FD7805F964EEC9D0D16647AE2DA3D595CAFC70807B9A8B97ABF6FA0A1C88556A27BB9B78BF7B253FC6D86DDA778F4049F951A4B638DB7D99F1C4758A2E90A83F41BE3E6EECCEE66EB3A85CF8337C5C2080289AC4C8962966298846A6E9D8E823D1A157D4AFC17194166C4D6141A721376B5E6316B37AE19893ED2F5E62FCDB00099D9F55B4C77FE33E4E3FA92EBC5359E7A9A2C5D9F1C171F70B9C2EA4B0E355167B1E950009E10D243C0875EBD8A32F1CD40E4651F27C2733A05E96D5A32046C32A82D2EB6F2DF6EFF4B75519F41155A171D2C5F6A67F984E09052DFFD101DC922169FD2E45A1EE9905ECD18ACA3138CE5D67D77FB2682D28B0188C5EC6FCDCC542204B2DE0B3094951775FD4A748669663F4FBAEC71EB26D97DDE14FEA401065C179D331C89CC259159E9E65D6C4059167779ED7619E3E155114C9A20C1EE7F0DC3599ADDACE0E02CC5C4C053404826080EE6DD230ED9B5B26AEFFD79E8FB561A4D26958258680D549CFC5FCF965C350EB6832C2808CC2468EBE335BA357D19159456BF8556DC9B2B1EE5EF333291A5A09A22E70210FA70FCABEC6EF3831C3A8C2F92613BFCDF31AD953D2279C8D0455AE6C8C6600948A7F592BC54888A3068316FB80387FC8C796092F05AC8F003B90074F923FB5D9A34231A5DB8763FD4ADEFF6128D71D0CA440AC4240A4D7BC2534B22946D28206E53ED29D44230873D849D4DC68B535EDB94D2114459A1876E075C9E4FA3C471EBB68165DC4D659C655F1DC581BB732EF18AC658DF13D6EFB9C97739EEA5D64B4A2EF939BA44E991EDB1352B496B40D5413B3425FF1E90D4F03BBAC5EF534D9A7A6720C290B46A35A0B5676FE8C72B748F569D2C3040B27AE189FE147A9A5755112DF274DFD03BDE677466A189826EEE50355046B86EB86CDBF092DC82D1AA1766F0E257B58BA9DFAD459AF8BD9E7B845680E624B1BE560375A7F079AFD914026D24300506B56F465A01F50E722E04DC7A42A5A6D4174BA6F5F90D24C1F3E192541D26C26AF5D70C37CA3BFD554C0C82DCB27D917B681F83E6AAFAEDC1970085FF5A5A8EB0E18EE7E4211EF3AB2241E0E6DECBD279E0FCAE9BD7A3F9EDBB2D46CDD71FA73CF3519884F7726816BB6B8AA4D8A8FEEDDE5D1EF19772027A13DF569935BF06BCE6C98FCDB9A0D70FEE361DDA2E1DCD11C67C8CDDCC8E06831F5235CE82565CD935A8B295BAB56A5B3AEB8F9DF511CC49ADD8EF82983C55995F4A73140C11FB7DD412FBFA576AFAB60F151A222765CD826631D07DC430FC21A31A00B56B7970451DA6F3C2A4328B8E46B3B3846DF8A3600FEE9D7C570914D7E5903CD2F94169C2A9782ADAC5CD6103AE3776E908D1B1DFFCF9F6D53C19BD4871C990154629B5CD9CCC661FD8905A06B3D9960451969175A5730CAF1F068F0F88037B1FC424DD444BC87FAA576742F9A915EBCB29454BFCD9644A137DF1961C66BD871B99F31CAF94BF599D837AE9EF967AA0A522E5CD1F2F1512E0D461F3956603154156D97449CB1EB0E6546B01EC451E8561970C2F7BFEDDF51E4CD7BE4595AE0885573F0E1BEC37B15261CBED14235FB892B789437E986C7054F560817C6112A2418F354C0DA14CEADA7AC7E87F22EA7ECE442F6837FF87BAA34CBF58D7122C1A4A3B100EA22E0CB22FC132F6530FBD045E3793A87B6CDD518DD76A1A636CBC0D711AF83C3738A661ECAAD5155115920D5712C5831F9D2532674747588FF96CF4D6841BF51D042713BAB345A0AF44A8D53FEA03C06182918D0005405E5C6115225B7459F9EAC1F75AE33715B12A3547A7A5A3C9A52BB869208DF6B7146F1A5AC0646FE5F6EC5E78F99F2F88DAB31F73C719AF78B7318992316B465853CB868A7C01D8D0ADFC61571E5AFB2EBDF9D476D65A729AF9866C99350DE258337CC3E4BDDD72AF29F5DE49B4A8FF13DACE9013B379C527A04467EEB0F2C67C4625F01D6EC5ED5E1D97E0AB7222DF51751D9C0B7A287E338A32BAAB2B80371A91407C93FA742166DA1A4C31BD5F5A6AEF937EF81D67BCB2B9EA81903CB76859C99DFADC8DBEE4F405B97336EB382E1BD2E75293EA00B89C1CFA52EF6837104D512769DB6B2D4232375908D603D9BD0CD9E9D75D04C981337965F9DFF12C4D0E8F87109834F805AA34676D6B44220216DA440BB545AFC461CFAEC370D786A994C44D0815E08750E5AF2CFCC93B40E23CE6D1669AB1115B879CF12F85DDA4D7312098BC266EF8E840EECCC6A1276162EF3", context: "DAEAFEAC07A77576C9745A052D5D34FC4E7A7B132953C3ECD3E9FBD162E26FABE709C4D807DB3CBD3188036F3C823E10E8A097C05345D39FC206874465A6FFCDE497886C6E1D9CE53ACF58FDF286F25B2E617861B053426F7533F5A4C1768C8986F6F52FDD6C726101481396B449D2B8AA48BBF23085C3D9C765D8E07E9E2E4E660C47C43E9DA3E953A9E7732D0AD44E147442EFC5F296CDBA34CD8156C60AE9BC41A08998E62DEC3780E5C7537E0E94E72EA68987EA8F0695DFAB6B8ADB6A38703BF23B9EBB7DBAFDCAD954F92CAD66A0575DC0FE7B25AE7C3F4415A12AB711D5DFF301E4AEEB44EFA504AD980B46DAF54C96", signature: "EFCF7E1A3DC6E2E2D258A127CF8B0F00FF4324E6C170CBB63BA894F3334D69E2FC9889A5158568ECAEBACAE695868285C72DE6A3FF12E0FC732A4666D240367F196FD3CAE4202C493A9DEE0E0EE3C12A0583FBB4E6982FB197EB69DD16E015402B29223DA100B56663A01244C069160785066F41105DDD609BADE2685507A3615876FBCFE9A8437A8F6D614D599C7E571339E7B476B9303C32B76AE822F7E6012E6CBF0D47E613153117BFEEF99BEF6419C756C184B8BA38BA0E11845DE5C38255868BE57F93FBCE0C76558D01DC5CA2E1A8ECAF1204AB4F2C06810D1D3B527FD8A272191B0899EA62B13AF5C855172F0D5C3E75C91C85407E457EF4A4FDC4D5898986608CCC6E405BBD80B68D54509AF5C1FCEBC464446F09D504AFEC43034C4FD6687D8832183006B0D82B697CA968201071C95F901708B9281748CDD33FBD91F9B0D70BC450725E49DC69A02D8FE02B44B5ACD4C4530EB237BB77B8C2EDF4EE5849F8109F73B97F19389D177DB9241EFE385D49A5995BCB7E791755481A24A78D0FB06301D6F6EEBFBD2F2B214623CB76BE21880D24C8A222FE696022E6D83948415BB7717E06F2A71EF9BD463211EE2099A823D2D34EAAFD230E371D707674BEC9F2C174F315B59B7FE6D45740E81DE5A277A71D7057AB04BC1753439E4DD7B8CB3D8BD123C3F0A2A60E2A32EC0B3F4F5EBBE4E5BCE60D9C7075E4834FC3BB7772677EB79713792E34EAB4DBF5C4A9680373B2F1A956AD1327CC836DC5D948CFB0E7DAE0151DB876FB9F7C26FC5F0244205DE81D08258ED3D8C24B81E0AD0DBBF4EABB6C13F56D9E46FC593A1DCBA7670A28FBCAFEFC3EE8573D10C666D35DDF51080E845264A0CB907B6C5B6B0314CF58889427DD475D02971F2A8A4150EEA17C124213D8AF5997E16E0A56966050F675ABB58627232DD045E8D0CCE82B79A4C70BF4E113D1664AD4D96F1D5ECE665EAA950158C9F5FA5B351CB33451016A2EC0769FB91FD61619ED0FB4D4FB82392BA05830AED0871721AE4C5FAAB0C44B40233CDE04FFE7C3F0766553378315CA56BBB3C29A61AF0FC4FCEF4A6B945B3833FC685A75BA1EF2448AE35697BB8534181998ED01F76A979BD2D46470AD17B67BED1F989F8CB47C78D2B34866E09A418B25F7FE749FF652D4386EDAE0130B26EC8F703C5976B60E799A4D46DAFCBD2A4595E43D2093303F83310639070DD0CA9574D3270A4A0F24E2E36C496DFDB39C82047302916A3D0A2EE1C8999232D8192164EC81F48F4F7A5B7E2403A1170CDEAE16F05D28506BCF5296A2330EC03B6C09D98D3E86ADE6F6C020B87EB1BD1502F9C0CD0F6F88EB5CAFB34E533A9C4066D005A14736C5C5EEFA6522EAB10B95219132FE88CE064F4A5FC977CC442EFAD7F2D27818E7342B55C42E6C1146F1AD6C5CB62724AEBD51B19AD00B3D1FE4E500533D5EA7A66BE1CC3052F997546C013C1473A6BADA79B99CF00D710265A68C49139AAFB753B7CE43BCCA2458DD795F9E450C22096E05978CABC05E48E95E57F31C9D1BB568729296BC74FAFC8F0BD406FD33249E6F37D9F1AF2F0E307438189CD4906D134503FFE73763C979912BA2DB18327847072A14C93183F3B942A9ACF4045B6B8A981AEAB18A0F38EAC3474CB2FBED13E6AD0C19FC7B9262F22F2F0B11FAF4E70F8FC768D1C5654CB9EAA8386989D1E8F6B4C406CCC76126198F0CAF8B850B471FC1A8871B21E69FA249DDB01DADA53C2E1C2B3839DEDD6EC3C8EE9F59023584699D938AEDE85ABF193C34DEE3267DE41545762BC9C721C45CC00F72DD42752D10863BDD37009278911E044E374472DD3BC07815ACFC50628491B6434D7D0EE0A1884FFA876774883867D2533B56D952BC42E12A9B16161887807E56C2BCF93A41F9A54F074749435344FDB718BCB0E23896235B8F196F66F0D1C1C8CA41D062338753097A33866D317A7DB9A0D8866768C107B10F24081A00DB34D93276CA897DF6E86F218706796D8F96A804A546DF9702647598F738E06A878348A30179CD0F6A30FA37BB761D2EF16ADBFAFB2F71C57A0573AC82D47ED6761EE53FE992EAB62119DE9C270E3CE7F92E1E8997639F91C0B4CD2AE6A59F45E0FCF8DAED64D296E2826051F36A33C823D14816D01DBEC6AC3E508154E04B92D29AA0C8ED8EA6923ACB0A0AA249A4DCA03163D21D022DB0BB14389CB62C00B5828F601CA7D544C02E4286DBFB0AC6C3B85D3953A0AE7C0530DA0F6961AD81FE5A9193BC0B64D4B63FFFF4F1BC5869278B31701D79CF6FF3D4538944C3ED0D9F5EE1A019BCB0FBB4755EF9C397EF7157EDC26C2D58A7878E49E523AA00B32E5268C9DB78CE8BFFFFD28132E5D3181A972DCC5962F7545137E3BD4EB0F7679D715A642B9000EAC8249637A6144C2B65476CCBCDD2CC2A55D4A306F8319D72763A9F7C510DA59956246B5F77382299503D58A7651167AD9FDE689A08C6ED80B9828FE2D0165A52093991894D4A3625D21DC04F3A459F7C3E3FB1253B7E60A60470426E503A6D320466F49A13682176CDAFD07CF5DF7EED289270808C4D8F075520B55396D4DE8862B79F333855C019C1D6F7483415DD861EB968D41FECB9A756CFE82E5A8B6BC659A01117D39BDBBF021AE3C1C8D1A1E266707ACD0EEF0799D0D29F50E05EC2AB7F9F45FB097F459207B2F15AD9CE7546FF0DC188DFA93820CD0AE04B6D85947444F72D980E07337E1240FB567C681B5BC85B1BD44CCAD7BCF42745797DCABC43AE68EBE6D5988AD961582A09915A01827280A8E4743CDB9B64EAF6295B3297F0907AB9F8F6B004AB11E569AD686F4A79D4EDF3703E72230E751261103ADE9A5EDCC47DAF10FE5008114C112027FB25816841983AEB1ECF17EF0588ED3537D0C6D6DE770E3521AAA3BDB7D6AC8DE7E84BE88E54E385055891C1498D976F4801F18B85810302F009277C1880ED73C3B8DFA6943C79889A2A0C92251158AE63D618924A4F8065B57F4897283911ADDAB813BF16291D543EB732F4B1F11A0AD6DCDC0C9410740C93E6DF7806F7980FCF5A3C0E52E7EB6A61EAF9FA7AA880279F31EA048A6BE2EE5FDFC0A5D061E486C507BFF22D320503849927F86374828F05738F02CB56AA9372CBA3400250305097B4AC368C26292CE3518015D3CC85CC4171FD82142535E2F244F46FBBF6B844CB57C7B2E6DD86AA20A2A9BC2FE75A845B4557E3CC4B0C5D0AC7A33A691A84B3012D37DEAA6CEC08556FF1F697542040D0C4A4935918AE2551E3FA4930C0016E0E6C7E2DF087BE8B7515B0E66ABF0ABD02273E45495F8B9CAAB2C3C9DEE1F5074150595A6C999AA1A6D6DEE3E9F910233139404252556A8A90A3CDCEDEE9F4040F4554595C686E6FD7DE000000000000000000000000000000000000000000000F1E2F3A", valid: true }, { alg: "ML-DSA-44", pk: "5280CDFD902187C948847C727247BB35B42DB3AE14BB8DB171465AD74BAB6F668279D9B7D77EE6FBE505CCB222EBEAE9D28C3A49FF34EAA9174BCC0AA8C5D89B76268982776236423FEBA04AF0F6C4469683F8C4CE3AC563C8E54C336F842DCACCEF42C2D23956280A4D1A03317AD2A173146F3B91381558C1508081819B45CC1DEB0954CF46C4AFD312448F7E2AA658BD3E66491727A6D9B8D2FCBC3BBB017EBE6E8B319D5EEC56BF2C783B55388DE4042164472B28CDB3780EC17346D21C205DD56EDE6A561EE0444B67943A9EECD1A1D308C03F311E3C7AC7A418A25C6BE355198F30A9654B11C29586D58F30136D520128ED4D4FFEB0D79C7D8A69B0241F883C513C6397898A07CE1913AA6F8C65D1B3230BCDE0DD699CD70B2D360D7EF462BBE25427DC8D118B851EC4CB362774A800ED7170EF92C3D0269335C52257DE3C1A35D3A5FD0A27C618B9D700D335B2B5E3E5574E1012FDCB126CACAB331EE85379B0EB6B639AB29BEACD39D67E48D8E6013B6A41ACCB3846242A91E6F41F997E427596822E3CCA9954CB57C3F78F7F1463AB0C4680F7CB5BED9E8E75C0831D1E2138222A409CA0A2C3969884903899DE77D61CE94EF966C34CC11EE9C8D1BA2BC0DE75B7161F359306B80D646B55B4C4D9DCF48B59F3D13F1570BC4624183EF344A827EF13DC670F22608126D4665369BE63B1446DB9C35A0F2CDFE58BADC45F329F5BD9CF9C3CCF2A34DDEE05FA563D9B54AECF7A40304CA32BCEF50677839705958CC7C4870C0B01A7BBF5868ED70B8A678723E1253C31B15ABDCCC3D87B4C58E38618E015783C12FC5575C1C8FF2EB5E6F780DB7BE3A469AF5261AE710B57790CC7053C4648D9BB06BB7B17BC6D0181766FD3C165BAA1110B2939E32AD7B61072C38C7C88578846A516581B2A2D1578DD83C8E66FA2309FD8C4B077200E4D960892C0FE9923B5A2D35A076CC6437708755CB76808B6D9A27259739E673A3D3988F8669B9F86DE1D8D7131EDC9D92AA417CF313B4B0B347C04CB621563D4E7FA7ECBE046DB135DC403690C88E0AD27B6EF78E73644E716E3B3C329C06DB484D1A6297EF8582678241220D20B3660955BA49D388670BF3D409DD18B437898A872B375A637ED889338E8FCE5C23E810DCD6B4CB01551F3A03F2C0498B36987876195058944B85B5C24B00A9DF8205EBE8188B98AEE3B499EF2CE1125A1CC8C5463019C92EE4A313517748AA75B712F44C326C9BAED73061A5D9EF4A76770766A0E03A363331979B7C21F918D6B8F532FDA24DD2FB727BBD2679A75A840EA59ECA63F5D1EC1CB2A90BFD4CFCEF85F359517496A30E242F050BD3A18D0992C5B7C08F2A45D2139450CE2E089803B27CBFD522A495F20BEBB9A3673A689A663FC5CBE6869AB6E38684048C797D597A59DE072557084D91A94CE4DF172E11FDB7A1A8575EAD68BEB972332C2C1570DF493563A287F71C4823F7557BA57A9EC958A7944F813BA63430420F0A02311717BE56F4BE0D261993BFAB342D156375CAA1C71D93A674AA9691E8C97DBE77A322D3E9C3721BA17C37F56FF16E9B55081892D7010A6DB349D9C2FAE706D907EDA1ADF088FCAC3156F1C14BDF2AA36489D9796345231ABD10498AC92F61BD1C3D387FF16676C47060249B781186F3BBCB68454C1AAD76738A0921748DBCC22C4952A2B869CCA360154E85CB02E2552BAF1FB381A5DE423911FC1F231961A0016452E6D84711FDFABA7F8668941110DD78BB6F986FE9D9B3063317B6C72E28EB0E5A78206AB62DEDEA2D24AA0E2918F3CF8E441A47D2F59BD67D1524267BEFE68E622AF799158474587CFB12BC5461E27DC49B8", message: "7ABFCF94F8A4AD373B5EC76FDDD0B9BE286700EF1D2065E004CFE765DDD5BDFC9EFC26506995925E9A703D64380A3F9450FDB3A7A517C8A10F38298A0347A878C200791D640ABBDC0EA607E5C175192E59EAAD854E80FD181A8A5A2471A105A156FED95138997FFD820227A330E22B6A5D9B2C08E9FE779C51B2B6E3073EDE364937C7EDE076C985F39684C51C4ECBD16E62634FD74ED91DECB9C7021F729407C843F2FCB39ACDC0EA0357C31B635619B5D6559C45A67A3B337A87AD36B4894A5AA029726881A7C4FFA8F6518A0D977367FEB7A9BCEFA7F1B65A7D5A5ECD69E155E1D0B3D6BD186C7F128CEC973096B0D4E57AA095DF2B2A53FF3081ED26D68B958E8220BE6C59E29E4C88E81AFBF1E7DB6A813459FE6FD7018E2030A0B7B907FAA6E88818721B561AD49E05B72DB97330D138A72ED0327D169A92D9C273B63D523F15D36F21B81412AF058B7C86729468E3A356F50B470F7A57A9D0862E061F5F1B8B29C12257D3272DB275E0ADD4C06B1907C9931659DE69D7F6C6F5E042C425E6385146DEAD70AC366D4EE9B0E7701D9EB1C8F22B05986CD2086F92030A947C9C26C71DF15F1CE1FAF498AFC5B0714688C9FF75BE614BAD5642A6FB8F6BA0CF1C139A222DF9E69E26865476B3EFAF7903FFFDA4D9B18F3748F516D8FD43684F6B4B9E742A7545866DD9264D9993A36D1AA43EF8BB0C1BBA88C598737F53774CD4EE0A565CC91D42F7B9B0F46B18FCE068962C75903D3E76A2FB3E48B83D3F1DCE926596740C03461ACF36F982BDB5C60D50B0BF7146DF3A857F62601038122DB233B221DE0A3019559EBC6F78C3F5055B4F80CA6BF15181B344A0A52559E5D63EAEBC78C211158D1A1BB0C3C7927F252488B9F50E51DC6FAB7532F4974B3506618301F8E91A8D15458F1B4860FCF6E63938F15B5F465A40A7A59350265B1C366411BFBD78B85E16E3193C699183153FC5594FB481991820417AB04830712E81F8ADCC763BBB3F88ED72F477679BBB57EEC4C155DC15E33087FB79B8414C88D891A3044DDB030387AF2CCA65C9A01CBA33F294B94AC024FCFAA7793F42EFB5B8D8BE178355EE4A827E0B150112DED8013ABCA8F6046197A9275A3C26868192C52DDC43A1A15776DBE9991BE1694C5737CDFFC0D5B5E3941C60B9DBCCCA331C99ED7E4D6915A600FB925DDA997DF86202260659A21A80447B455948A1530838C33298DACB4E7D3D27A1DB56F95EDA75A85A2ED503F64E31C84A9CE753CDA1D7E8563973F2A1BC31FC0950F14C488E182CAD15432AF18FFCA68B7B877F79477792289F87760622BE9E59C692F3F4BD43D11C609B45340087DEAF7A155F5A8AC29C43E60A8C60348D485A782A796EAC20A0DBE20A3CE3BB79322BE8AB946A19168440009F155E1FB4269D7E01AD32B3C75A0E8079710E039CE3FB68AB145A2BC65B265D2D35072F2054531840809F749BD7FD05C031753CE16D35A7447F73083EDDFFA022CE8AC460CFB1EEADF070D28B40E71F1D9809C6FC482BB7F967FED2420108B0532AB482F61A9EC9F771850D252F0F4351B609478E52CAD75080DEFE98A95F32FE95019A8339D527DF9818C7207C38D866977CA234064654C438BBCB417E611038A58A5D0775DACE593E4DD5A78F0F0C4C207DFAB998D888F3090F5D072F652D6DBF56308885F8E391363B0C8F3A5ED495C2FBA7ACCFD08FD512E300596B04954ADC100564A5CE47C729C98A28AE9BD70A69C80BC4B00A7DC5BAD657CDC00C5AC064BA2A12683D5ECEBF57B64C954AAB6AB1C166C6C4F90507226EA1049C071EDF162073590588CBCF8ED0BEB611A0345CDAF3D5DFEC70E0D7142F9A340DED9E7D0DC8ECCAA7865E86A05236A5D11A36BDA2AEF23B852CA803EA1AE0630F6B22C5758FD0485DD60BCC2F5A0C9473CBF1F593A99F2FB3140DDE114AA1B2528DE1ACE7AA70C30FC96742DEA54F930BB94D8BCC33F0F0180970E652E012C419E9727EEE174EC157BE28839AB83924FA60BF230EBA9CC50BCFC3356CC781384D01FB17C94AF3CADC5B4668F8FCBFDC3FDCAED4195FC514013CC8E1E12A1C9D27207F59957801A934D883D4CF9D01D4B1A5608865A958CD5B9090CAF328A360301606F9D07082A065137D722D21A59106BC0A848B4CB32D1950CA171866BDB24AB0F5742E0890BB2AEBD519D7721D25A8A831B1DBED10258B3501612CAC8B3B2D54E54A474D3A386DE5729C723E631BB1F6C4A4A2EA072FFB3CC26840FEA19D8748573A8ECE1C6C4DD39BE21D0C624D9D425FCD4A1383848E731963BA870C08C890A8D58C005D10C40FB8266F96A314A07CEF4D07692E301DE43AEBDFE07B05FA0A78C12003CA8D8F66367843A169C95FF844368C06134051C9D8568EEC77FA88FBC7D85F020DE5B27C531AAA80F9F63BC9D856DB0401C1E3D8C32EE97D0AE381E0F93D98A493374F203A8DC8F71915F7C1D499D0F8DB81395F7CF33A5D06ED0A1C12C395F1B80F62A94FB7853A2160CBFD8BEF6A14FF93A48E2E50B3F6E19FD8BFC8EA57E51383B13EADD08C801067B030E91BFCDEADD20669A8A874694D1079DB3795A2D290B51988CE17E706FD4D37A3BA01065A7A0F556ABCE79A2C0B7F5694D689CD470A6A31F07576EE023CC35143D580E9A4A5506404DDAC3DC1A58FFFBD1A24CA4E900C23A4A5ACAADF143217F9A93FBB0B3D70B9A1D75D542E0FD69C2056033454BDFA82908B27155EF13C6231DB4C9841AF55C04F788748129DAFCBBA0A9C1C7763F24641816A60FDBF31292070F1DEDA91A6BC727A9847033B04FBEC24D58F1A5CD222BA262AE86CC83BE8BF8B8416989CF08F99B7784986AD6C6B69D72839A7F0B4A487897ACA214074EBC41FF470A76DD2155D7D7FCF0159AC35F14B28E0B3FF07B3FB2B846BB14E0D19867AA332E25DB791B7DC38AFA3B0D00BF42C182E5AFA656751D6CE5EFF8AF1962C237FD265A161097A82DB1966598AC98A83F5A3E4393D064C08D34367311492F59F082D795B8EEACFFD689700B26F251A3590131CE7353451F92DF48B3107E21ADCCBD67EA4FF1B97118B1A6E8EFF79FC5F746E142F6EC17586D2787625FB5B17D626002B6C848FA4A4428BA9ABBB2372A31A878C1FB841DCF7420333A3BFD99D35C629B2711D16E6018DCC704AB9B88A051C36FF9990DEFFD87148826B913271B2D6626445298ED919201DFDB8194E40C56EC4D6318C73972A6FDB00F630061F8B848999F97EF8CAF3678C0C28086FB3723FB371B0BDF63C6F5CE23EF38240A52C450627CDC08079E0749427C9E2F30DADCE8237D6326491AC575979F7D83E878E55EE1B161C82F47789A4144FA293C8D5DA17310ACEFB1A611C444FB5F7028489E3C95CAAC9E8C5008C06D14DC5AEF0A60E70FA5DC76B57B299E5FEE282817D5AF2DAFE923AD746D475F97526ADB3461B26D236745D7663E25C97820FBC3AFA022D7E010CCA167845E557D42B4DB4491BF4BB1C7C83AAD9F3E6C8A9B31C2B2C4924C3DBF6CF3BD7434EBA1E366A49AA054B9F3BE9841FC50874D047A259C7FF048E3F74F8BA94BA30A5A09B49B24EC32D6A037B1C2FBB8899BB958B896B7CE3EA03D1842E771509C6BB6AA40CB8819D005AB31E3DB203D5136DEB0DC35B759B49AD54CB504E1EE089402D1F05CEF685C959E6FF06C6913ECF21D34C589E4AF4DA6F73033D4BF6E75AB9E5CEF0D2F6E7BA44AC0E4F500BBDB092174635789A6F0F1EF2FBB5B0C97567364F118341D0E66809C5F20D5913CC6B29B307C15D1DAACB690FC1B95EF07F37BA67621D76E66399D8A4532266D81FE0AB5AA52F002FCF996D886AA56ABF0C5CE758E679F378C6CFE308F12CB61753D3B52C786B4C6690A1E156953DB547A2C9D10A39B9ACD40C24C6F29691D0B0EF02C51FEC0C88DE662012934D009C8DC17999C2DDA61919F3A1390149B387A2342E5632CA76C03C8BAEB053D3A076462510A51E3405DE46359096AD48148C1774E633C346C29D6797CDC7BBED4EA9894E8215D6CAFB8968F29DF567DE5809536A9DA17D29C4C83BE7701ABD6DD1E32AF774055267F7B515635D880EFE84D7B28B358DD079A1FE54D57DCE8011ECC57AABF3ECB60A9588F76E1B1E28199DB9B6F02BAA334C8F1EE42B10E7F0EF24318286A1ACB73AC8DD3568D95F97862964BC6EBEA4426F4B1C57AB277EE8CAF1D1CEB2A5527E5A2774956E197F68E7C90CA9F8B2E2C0F2E327D81F06DFAF5D4C4EE741466092D35D6E507E962696243B5E8AD6DC3418D91214123725DBC978F32B94AFA3A44553E2862DCABBD307F65FFEFBCF57A289E0FE8AE58BB3755A8B390B529D1CF622372DE17866151664F8A0C6AD8067028345C9B1A6C5DB72345BED43E11FCCA8BC0D7E62D2DBE85391A450C1FEE8D147CE1B2B1F46D903A19AFFBC61BAA7BBB4BA9FAE7EC7351EAF640F8AA9677572F1BCA7EA9DD486476B8B4698F08A4C631C4EB73770D98EEEB8B8FFA58D448FE733EF46AD1DC30A6CF110880CB6EED6AE0A9DCE394FA861386AC4AEA7417857F398FD87C6395700EB8806E0D211F8B36760401EE53828E5BAB680051EAE9273D2E29A056A5536EF28820761346318B870E25C39B44A3A8D9E67DDFD288083F2E93B44EAC96996C39AF56820C6C64C98B3A886A1A07CAE16CD636F0019D0E591A3CD2881FCCB61F684FDB6636008F10D68F7CD0D1226BF12BC40B62B5F1AC15059C928B7D4B58F81B698C8608E6B56848FCF1ADB203E5BCB85FD368B4D178F4C5D45CEB78C80DC83D2EE4C6EF24410F2CB0343EF671F952881B538B138626F0306BBA59E5E2288D2BE82FAB666DD80BEAF6EEDBD1B950703E42DD915529B05CCA5B24B7302BF61B9C15E856F2279555ACA8B4C3D2E15B5522EA75EBFDB493043F11C30BB374B49FCAB1CD2D0E836AA42ECB55E83DEF6E9D56E82BE4CBB0DD6932E6DA5CDBB410F290E2B3418EA24D5EDF419CCB2DC5FB097E9EBFD47745827E035BCF4BD239F5CB9673BE28E8ED3C16CCA33A5E3ED0B4F232AC96C18FB7764F1BAC2EBAB909F2199FDB9BD2B83DA615604F8BED849E1A22067855C4438597224676569EF29C564890CEEC5902CB6A9860EA5716D9CCB5623B21570F5282D88C249EAE22C616FFB75665AA4A0055536D77A8572C11BBC0F4991CA5F253ACBE4B08ECAE5628E230C81668C2AAB15E7EE113BAAC00DDE178C2F4C714F6DF062029106B987F36671823B9251D8A8EC5BBBE1384F883D5CEA6A16BE4BD4115F9ED23F341606D0C92661C3E71DF7482E4A7B2082AE0CC3A137A80D89511AC7346A58899A06F2677C3D9045132A7404F7F468D813087BB7286C45277E830D596B74ED5C22EE3D96228E29FE663530E75E269097AA853C22C67B78D79C15F6A63BF77A4312D32B878C125E4F2B4233A144E23D74294950E6B7FF2F4D76C9A880DE544099D774CA9C9ABAE1FB6CF422F6C8EFA04596D4FA7C9152B7DC6FC5426D0ECA434D39FC90E428D34824C5E1386FDB9F13B836B74B21A179956858F26FE3DEA7DDA563FD95DCA8D7FCE2F59CF627BA10CEDFA82014EB6FA74BCED838BB25B53EC0BC08F380AA7EBCD94BA3BBC8EC486EA1141725219F63E698E4A814988122A09DBE893E955B25E504CABF77D2088BF3E271BADDC553FD4AFA9E4EA590838799C375C354E02BDF5BF2DC781EEA5D84E78938971F1AE51561126A6975B717C27DE9AAD557EF142C7A91D4C3DAB410B4641306BC5201704399CCB3680CA57130B5B62D2E9EC298ED468B98905D7EE1157B760FE6E7CC79AB184898EFDD5BB712213241BCC98C2B73FAED89CCAC888C31BC91C4C4B89262F772F7BBCA3693DAD0574418E9AF9DA6403BC77949C4ECA2D313CF83B82B0F573A1CF15A70CC673B73374DB84E5B9F003F49EFD40FCC7EE8CD6787317106111E0F937489B0DDEF2F10D645C8ACB90A5A45408AC9491FEAAEA5A23760FC7711B9FFFA7159B5E441C91339F3FA7A248A04C883A983C0111881EC296DF2A6036903D0C0EC37BDD2DEEEC44ADB62A1D7D81394DE63657BE27AEC322F2B93D30613EE9B94D152371FE22BE924663AFD4BB018BD41F8BAF10598A2132457A0FEC7132B84D8AD51F095548C99556A14858D1089CF2A5BE63198C649E6C2E88CAC7B805339ECC70DD4804319272A53B84F7F64FCB0031C7F1B4C174CE682D233AE7CB7EC0DB994EA89C18DEBA9763349E5ADCCB9F5970963688E0DCDD651CE626CEC8F5B7339651B385A93B966840E281AEE9EB4E43E203ED82A2673D5CC441D7AF370B79F4D378361B1F715D5E18E8E01E39A1B6F4955DCA42EA9ABBCC7CD3070699AF5130F0CB4090DFE3A1BC56C81D6E23AA2FDB48715E883C7AB01419060EC12DA426265713C8597CFF65F3E606CD9AAED4D28B9434AACFC5A844C924BD9035D797B31462CC430625B40FF33124308133D4D1B94BE658E0C888E29A29EE1D8CF2A7182688017F808E2E61ED157348B8327EB7424A92ECFFBE4B25D24CC13497A1257689DC62FFFB171C4C28E6172BFE5B3F5B5E75CEA27930F48987FC96ACCA5747F44161A3E79DCD3D00ED0C1DF447D32268F99B8BDFA566E83DB3F0CD2828094846DA5F0F10C428E6EA556409517EB88A5514BEB6129E12534082780084A78274F65D8CACD2284717AFAE29F1F8A76AA5C48574AA9CFFA5D387212757DBC89504476CB0CC248D0FD9CF4BA5B871998477EA53D919BBD9D1B719A129E202066355669B9B7D2F4509AD9F30846EA6CF84A113396E4F2DFBAFE2E9D0112E2AAF0A43BA5C77F64A97A14892F7155BBCBB973ADF54810C5A1DB1EE81E604C09D9CA4A48C312A4DFA53F59435B85CDFDA21C8FEA0AEBACF439684D49A724A402BE6F0EFD6EF8D75AA37D98A13D492DEE24C50DC2630A78E7C7B9419B6C475C3EE1978D8873F2C2B0DFF2F583D373AE7A03B991036286994BF881EF31A8B74D98006C15EBC331A8B6C97048FD567169B6EBE952B9E05DAAF68251BA1BA88C2027F04BF43D2A9963567371600D7C1C9DB29D98BDC9DE3DE4F4A93F8527881C282A7DC51AF324074EA8B331F7C451543608794237D1B69EED0A3F1844794217886B36B262B22416F5D5697367CC48230DEEB9C73F10875FDCDF783F0A19DDB81C1AFD3FE75F43EFCFB852BF30937D6549493122315E3286AA1E12A5A2F4CF47949906E531926D3E11EA267196317DEF851A33D961715223002FD1549E54DAF529E9F1AD82037F7D239293838232B57C73B0FA7CE9F931854789E8B00F90D1A46EA8A44CAEF09F7F961CD392F799ACE9DFE0E56FF9499ECD359F9E2182159AF6258B1D2F1C955D5820F3C587C76724E6AA6BC6A987F72F8CD8C0E10B49C0735BA49AFA1C7F5755A68A6D6729D5768E17AAE8E1F6713E901FA79D87713CE7C6871D9BFD557ECFCE8C6238E71817D72A5F321DF20F4790F7A2EF78EB4EE4B7DF71857E00FFD5C0349DF8298669E0809892EB6B291B594B051D9AD316B36CC6B6E9A1C798AF6A15CA5C394B5B4DAE9275052C57149AA181391D2D6A15A01C6DE8537634FB5585C5EAFF06CA9D93693388B073322155192D1E9D1D1E745415D126D6DEC4813642E9384DAD2DC8BF1E573CA2BF2A724344C717F86B3D3EBE12972DCE8ABBEAA5D647DBE576651C302589DA5CDC87EC43A0B192C969577D1DCFAFB2C95EED48F9B4192AAC6E12F4D6908150E85B0D6DC5618CBCD2B59EBE00F349F76B3BADB17572366A4A4D4ECF5C83476828587167C61AEE771063BA301E6377FA3E6E781EF8A9A85AC3D488B4D99C1F8DE5BD2278EE8766E459A65B1ECCF93FD301276C7B102D254BD15FEF2DFF481D6B8187295E367921AAE9894B1EF47AB9B20187FDF708A1140F1B59F10F324F6DA5C4509886AB415AFE1E741C253C41A4C36F217C6CEDE2BB1A0DD59F9177401F06AE885F993D29D37EF4EAD9C4BB21E5BBEA695051561B2D24E9D6AF7EC04EE9F838D84622FC8F2CBF72D3881B07A4F0BD5460E0613858DEF5AA5C286AE945517C06E169ACDE391BCACB89A93510D880114098C412CAEFD9A285255B185AF7491B0898F387B631561872AA5112FA641A0674826232605A15F9681FDE34528D751C9BA3992BDEF493A2CB256CDFE942C1635AADA5CF14E4BEA1C4D17C49D4213EDE8A3B54BBC774B41A5176171FFBD9CBE468B256906C0057F05E60A0920EE518E24567B9B5262A15B03E12D06CD41D0164638A2FEC03834643F07BE5DD25F22C22E2EB3DFD3D2F6F989F5A14B244486B443DC5843A07FBCE8364F6E496C2B40A52C414B53F623F29E8C536E8D206AA3AD511A8912F45F137972BA03C671734CE872C1A5D7F1E7CECCFF5C92C3F92FA23A15DFCCA913C376D2294D3BC4F0F1EB2F1767ACC2A4C98D2DC39CE66B213CB6BE8F04B85C9264502F945A917F158269D5B7C400AFEE214EDE3C6F1D63E30B2CCABC41576AD7A2E328079AE3F397C98CD0F0C9665E07630FD66F800F858C57BA784E393892636AAF2E120812EDF7BE6E4BE4A9BB9D737AF3F4E3BAC576D0F5202A78EBA1F605718ABC66E9C8FB67F3912506D07ABC722363E03F4E13FE170617DAF37AD188E3652C6F563DC0E76B233307A8DC7CE8C023954A74856B21D0E0EA27D1242E9AFB3A0183C94AD0177DE8759A6FE4DF013DE8FF1215CCC2E4E8E5AA36453ECFD0CDA2EC87EDBAD1CF45AB17477A54177B273F66A104EC4DE7B1EF3EAB1A15C2852FEFEE876FF6409499F40E53A484D41790B45C07C3FFC0AC3A5C7E2E5F6BC3440ECBCC4E7BB83F73473A90C5987834300D8E16DD59C150FC2E5A3F9F6987DF2AC996DBE8C4E1A5B781A5D914EBEF0669EBE7A62E968CDADAA49120116FC119204F7CB49ED22017B3ACBD6A34ABF58D5E7B9F5082A81EA77E35AE08EC955264FBEA851A794D82094C6A5E4D3DFB0088AD7DB563C4BD03A569F5F220EB6C8211E9EB554534A2FB13DF640D865D889D605699656EA73C40412FB9BD7451516D49F0BBC5CB6B672212DC6CA014FE236F176A437258B672CDBFB6C0AC56C5D7708F790BA9CC9FF7B3D8E21BE164FC0711CC10734BC1E0E655AA7865C31F30043ECDD19C1C1FFF8F9AB615634F0C2D361579DFEC6AF4A5522B951BA94C3AADC93C21280EAB0180F1B87B67F1140C8B7143B49060E87C3556DC8C9DAD01A7FB02A7396FCA7D60FAA5EAC858A04B71DEC9322D41474D44F2ABFB957FA5B76BBA112BB362F2C5CD9E950BDDB5DB1820FC4C225508BBB926B61A2C35881C05F683A0A370C137BDF11E4AE90A6DF36F1ED173B175AC3B0C5D81FCEB20F3D40877AF69D114F9F9A4ADB1DE8015194B13A13B10098093A56054B59D6A75D57FDF9E6FF25571A4AA3EEB04451B1C9FC1FAFC62B090C3726879F4EB75BF28D4A8E2CCEB1FE704477661DBD37BF90D9A4BDA74C64F1EB84CBABE47069CE8067602670D42A5687A46B14B8178DD7E20BF7081C38C353B3BA63572439A2DC582F7EAB941ACB88E1C1F56B9F18AC4FDCEFE4874CC1FEFE13F5403B5D0C177C0F0B2C646769C7C79243C91B36D648F4F6C0643CB5B2E78494E5155CE25ECBABDD2C41E70CA310402C9A39334692E42851229A29B8F5A951F2390877AAF361CC7710AD1BFF9A1790E91D315F03D9BE9C5DC050432A43BC8B4741812433FA5E5DF93C0D042F41E9A166C46C7480F192745D3C7108515B098414DD5CE83C7E555692B150964E1BD9CEC8A19F33C7D168A42ABEA28950F00E49D25B200810B24305F83345E896BD32FFC5C1F860A5DCE035E56D9A7F834E89D899E653811B9E90C1014410A7064E12C53D26D7DAC8A83026DD3CA7A073444A08DB4C36A88270269D9BC108D502BD718D0E0EC4CE576524D08ED6F2423C2C830A19126578DB20D402F42E3FEC79BFFDCF7EE3CDF64F631B41C412C857721ACCDBAD8294008DF070DB05133173A6E8E3572E645C0807308CAE13F3684CFBDA1626A2E6D55C162B34DBEBD427DC122F342C5EC43188416EC183DEAA2BC1CB5CB02DF044A2DB15411B5FED9D77C9B46B583EB533A8AB08066A44C1EB9E318B2179629DDC476B6DE960076F3A8FABB3836F7DDCB6E344BF4E0A37AF10C475498B997C492A4C23E835F5987768F9123E19548661E7BC259EC28DEAFF30A06382D86F694CCDC50809D06499DB82074C380A684F73474EB8F4E6490F3256F34DCED11B7FB4321CA669C8CDAF9FB10BE8D1C040F37D6E349D57249B69732ED0D67F034AE76BD90C79FEE5BEA8E4A5DC904FBD3D032C735018B88658C1AB1A8B2770B1547B415AA50FC36D67CE87EC23B0E54683FE564188D47F8C4110E9D0E665B346950855C1D7D3BC9445B548D0A4FA97419291803F6D06BAAA3D182E61A40923B09F2CE7BBF177D8043EC447437FBDA470728DD9091552727CC34739AFD7FA588DF9C78E496A0ACF6B9B9692E0827EF177C8065BFD961C772D7651C5C1E3739BD0A5CAC171346C76CE8A70258D80E9CE89081C2372CAFE58BA38C2B6E0D85ADCC02412C95107FA94EB7926FBEED6B0F02C329E1BBF34BFE26F1BC96BC857EFF4865EFC3E7015012724DC5732AC6D7384A48B0ED0CDE03ABD6282DF522F1E7043ABD269625B557C3A036BFCFAF222644E6EF88A399B9AC7EFC15793EC4F049220D64A5411BCE27C2FC4A96B94D0FC15F66F2F57C13F468DFFE32544D88440E36E00CCF60718D47DC5BACA7F289AAA150630182D337393EDCD516CE53AA737F944D2063FE602450E9C62CA542C13DF6CC960EC0F7E85B6743FB3F84D2771E08F0FF69308077476F23F96B3E9E8D2A0C59F94561B3746F0D8DA0DB35CF485A54F4CB227CCD97E001F7B23566E5D9082F30FEDD2CCC02D4236C36D860794F1159505117A6AC6AFB3716017487A7DB3456115484E0A1AAA61C71DED7C8CF06137C49DD321A3F1973B5DF7ED7722F560243FFA7669CBB6B36926B46C02010DAA5ED8393EDAA2F23FD87E1304BD84D115331FEF89374E397102787614E3CA164F62B5714837288014C931C5A23CB82CDF3A97361851705FCF2071665AB6BB719D2150BDEA640BAD6A3740FA971E59E269D32DCF5467379F209FD554E592B754C3C8E3FC1F22000D0AEC9E4FF190FFA57456F9120B7F3A811E6FDFEA71169A0887318A96C3CE3862E6384F8EE9550F0089466B7F9B3F864E5FA7CB5784E6455A7B87A5009088ECDFD5945292CD9929E9C764D0B67015902C321B1FAFAE0EF739CA1D28123FD7655AFDDB942B6CB96A7E5779667C1F1077A39AE5D8F6E3E9BB6AC0BE4B381880632EE1F0C7E7B82A110A1202996979B7F716554093A305464AC5C34D567EC47C81F1E3DF331726CCE32E88DE3C2EAE7FB8163C0FB49972470E1507EEB49C599AE94E3048E831CE342509D905EB135B52B377EAAF18ADCBB239CC11024B4CD5BD3473F2988062F6A2C655BC7F4CAB142017533A8A598D0EDBE7B1AADFD49489E18925B1FF3373A6ED01443D2688B264E4ACE696D52D5FE3E573250B264FF8E7037C4432B090C006AD2868E93D738101F3D8FAD7BB980626BBD641BF3A20CF55EA81B0A889A53DDF84A22EDB541AB92733602CF6A5E368B424CD", context: "", signature: "EB294621A4199A2E2E441E62F65A0B0E3CEA06B6A4E9D18C52E048A6FE2D1C14519F4964C0CDC72166548A3DAF63C5F5C8A36A7C552D086F5FB835F9DAE030EBB7222805782D3491DFE6100952784E28F4CA808232AB3552F997BCCBF9F01B476808DEE66E14549506D9263F06341E27161B3583CECF40336962FE307AF737E3E22E2CA22DB0394FE209F12796615EB09304BF6A0A35563BEDCD8917FF8FB6C2597575337FE7CCD1AC8DAC576BA22936CD41F7F5D31507FD11C61647D97C5E40EA47837F1CF350CA0251CF76F8BF86C5613CB032280F3B4687ECE5015C8081CEDDA621839D1CA6CC6F4EF2A804397236799C6418AC706FA16CD70B31C5FFA35AFF0BB55F28E8919DB9094DFED7907955931460F0589121D2207A78F4C4FB735CF35FF62139DBDD7EA36C2A0E755A3494F943477C5A27FC58B9C58CF1DEF590C42EED4372DDE77F50A05EB89B8F2EA78F40D7DAFF4C84D7C39D9830070942928E5D444EDB907AFC17AA282F52592EBB8AA29B0AC6BA2A752EBAF121D9A904E36ED2678BCAF01CE231110687ECB53665BD1F71E9F734D550C2B2D6DFA9AC6F6CE7705E8CB9F9FDA2ACE88044CAD574B54FF2618287B9024EE7BF9E0DF73B72649F356E5C9E48D857DE8EB507EB9B429548289068E1A48662908CBA9D99F9624585A02D86B2B4BF6F39C482CC350CDB078E2CD09ACEFE7EE72D543331EE0BC1EABBD184A82B8F93E2DBA9B4F3D3919FDA526C69B7D761FD469796B16C0A22978DE973D26A828843C9FFA0CAE84033D17F230DAD92C4670AFFF1FABC145FD6F5C55BE3EB1654AEC5765004AA9C82757CA523CB7E015B85BC3A462DB66F00F9E7F14BA7D8122200DE747E6C530D576F7AE52F310BF01C9618753B758975860DD3FD6526E5D482245233B7CFAC5EAD923E248773CCF0EF86E36A38F2365E8D7014B97DFE748AA5D403999522910FD1E3BBE066FAB7337755CB6EC9624A2323741AC5D448467689D8D3DA529FAAE7646E11B979012CC76FC9612A1823FCC0CA0697F0E1775F5856DA8DD7DFDD71C3431B5D546FD804551EC0FA0B7CDB06EDFEB304720260B7654D6F9AB73F3D8BB6B08C9139FD4AC8BCBC28C99FA666F88483698B0EC86D665617CE6707622FF2E760EB2F2D4D0E7581CB5B6FC509D87B036D008BE5D8A6B63C0E3CD7DDDF8DEEC91C639BFE592B5FB7B63F730D3C39CA0737EE7EC8A9B5DEBE92B48C0D6D8F5CF56A815630FD573530953B6F0A5DDD8104CD09E19664CB27C0FA9DF6F5D65EDB837F8EDCDE182EB544654CE08575C6C02A01FF464B317F1A14999D5608E91932E88386B36412FC4E9A385AD196CD9C4069ADA28EEDBFB40635CF9A1268D9EFA1CB1C4AA5DFE0E5687D3C9448C2E7EF94792DE0230F7978EE47EEEA6113F5D1AC87259B018CC1C7C2706C43FDBB57BFFF9D4DB18C560308E89D0BCDF3C623FC50185B134D81E48E86DE24B7698CF4FEEDC80AFD70C3B19A49D878025B9C185BF42EF5FC4D079F991E6D58395FB16262FFFEE798F9790F674309B2BBC7592BA659E66EEBF9B459BD5BD96D8BF2B2B7E4BBA63B34A94AEFC4E2E8463F325982C82EE520FC7642E512CCD3BCB608A8A172C068FE8079EA492668DDD222904C0EE594AD0CE70376C8AB6B40E21B68F91198E19DB70E23BCD165B240D9C909EE8385777D2EFEB8DD558F8D5DBD2CF4310F09C42E7919B13F0764B427BAEF7C68816BCCCFF385D528F749D591DD1F3C6B8EBB370E13B37E7F7FF1950916A994FC8E6ABAC3FE733D90E904D820B1DC6E6A9FA8C99EBEB9B3EF67597AA2E1E2E1D4C176D7C2E8C1BDC561AC18596C2A1E0E10A6127D97F955F795C90D2BFD65B20451886398AF1ED7DA4CAAD36F6BAA7CEC1E1FB3B9C7AC38103C13C3EABB2DE6EF0958DE44B79F25FF7BDA3A5D81780A8F1B224B07C93421D494AEC76C751DAA9603277CA55C2A785CA6031E76281E235A18C4649D0C8BD3FBF2B7774826DA67FD71E591D88F5E24A137CFEC588C7E797C75E666CEB5957AC40682BE0FA015370BF74140A74546FD7C98B3CC89D9B174133512719E68BC9F8D19D9E08F48D6B497618D3F735261308A1AD3FED03EA202FDEE7FBF5FB9635E55834D556FF7E92A7E069F657DFC8305C3E12E2CBF0C74A671067DF2752D78E1D4981F6040CA460448EF862ABD32B2890E705EBA4804A2691AA049B8B6A68D23DE045A563676939912B7C5E0DC9EBB43E48F177D2960498DA1E789344448A4E61DEB7FB8139327D0458417461D31F1B9ECC02E2A42C0F6283A97D4D450EE3A50482D1E0BA2E17124A9B6B4B0470EFC0B4105969138B13A0A11FDD17C82AAA75936424513513B4923D051B33D266263F3E54D90239459B3E16110104705EDECF70528C7CDE180FBE647CBB04F28AEDB3F397985EED2A66078A51161A57F7F3D583EBCE972C30E32A007F9B8415F28AD39F1E3D2D1DED28204DBF1C08D54825BA323E6421EA12AF2FFE671985A0FD70BEDDD0D3CB11578B9D6C02CAFAB9E71981126A7997A48B42C147C9125A8DA632D432EF8200F770B107DF97CCD13CF517E721353C7F8DCAC76309DC414D7269567E9038719CD9178CE4CC71D103FF4C28F5AE08426373ABE3DD151B676794FB9704A2E4E5E9E3C0096D59581D490010F54C5276C1B17444020FB8832528B90E6CF7E65355320FC5AB2A95EE9F11DAB7520BA90FEE74232DEDCB683E0CA1EEE4DC0C88CBC2B8DCDC925C60AACDB8DB83B0FFD09EA9C250F61D25150A9F40437FD3DBE62092BC41638801696980494A783A3F37718581E7A8B5EACBB7598BD6B5DA5BBF1CC85C91EC73B5EA89FCB35B15DB51158B8C5C772C06661974D49344FD92D0660B2C9751B112CC2068FF11C8C4A1954C28CAA877B0C5FA982A6DE475C2DE014F5AB1400178AEE98C547B8D56C62AABF11894B9ED10695336EF8E01F7648026D7E1E0940AED81FB56C2FCA0A96DD458887E7B0E4EDD9751B6DA5EF82472A7D89A380D333BE636E70CD34A827674DF7C19E917666BBA35EA56E69F9A0D3F83724C317377F5273058FA3A2BB2A1381446926105091B8DE9D7726092E952A08C93A104E7BFF579F544AAD844D07E3AB520391DB225931A7694074CD3869AA224D28F2ECC4A550E6B72815DDA4DF0229A0D9BD3F909ABD7DEBF7362C32561E2BAAA7468A1296A826AE6E2F4995CAECA81B2152CAEA08BE0E5549E63278CCBB98B147DDED738B5E4C7002E9EA7F2FF9AB8ABF571EDF5D5660E43090FD42FB7DA9B3D9DC20B7E5441B4309EC589473100028FA65D9020E1F7688A0ABAED4E31314161B3A3C72C0C6D8F436404E5073829096AAC4E7ED0128343A404F596061AAB2B7C9D2DFE6F50000000000000000000000000000000000000000000000000000000000000A152132", valid: false }, { alg: "ML-DSA-65", pk: "67264A5BEAF8FB75B53E74030E6500CF14C0FCF8AA2E8381D9F0BDA45DBE1AE38E3E11BCE83EDF58FC818D926D4EDA0CA990D7B06E3668B676D01BD93FA11849306F3F8812B0F96F9D2574717BC509098B330511A92B0AB5F2A0F65E893846C37F28EEF80543E181491362A79C6ACBBB8EFC70D88D98101EE6610F856824263C52F24F963795C304A07F9ED3388A80C9619FE8E5B4A083E01585DF5549662D8B0ED8C1D0BCE4650A49833D8F63CF15887466A6EB23C8715DCEF3EC68720EB540699E1ED2CF54C916C665E3F515E6C8970FE0CCCBE983EEBFE6A0DBD84C06F6CD4C51B94BCE9353E47AFC51194D8B24FA3AB6D01C4844EB75CEAD3E7D543A29EE7FBF43F64916CE9E7341221BB3D4BFCBF7BC04379324F055DBBB7C9A6EFB8324B047D7CE28F1F946FEC11C2DCA53515346C099B462075DC578BC3D6B4728E4E410D244056A2FD65AB48D84A2A2F8DF1431729C13EB99E910E76FD6835AD16550B2B8C5563105CA3944A156CEA07EFE3607EFEB21F98EC62415207F712DB89CF0F1E6773A2BA01D642A3381579E0BB5859A5688BE4DD6D66B3A8A9F2AA05E25A224691E9E5112C84ACEAA0180A15A0C337929867F6629B98DDD2C8DBCA4DBF17FBB5D521A6C73AC65D9C47DBF7CE7E3867C56FC31474C3142FF94D0021315447FF255B92905D71E80507B7E1DD4E3C1164AD5A26BE79689815323ABE3B5D14476082FFC2595FA5F16EBB095211528236DB721046E02951835ADD4F79F07C3084DEF1A27303A6B820FA9391A61E4D06604906DE1FE1A874AB4E2ADDB73CF0CA5A16FC01C4839272D0C60D0A01D0F21C11E4184A353E236A44857EABA3FADA9DAC93FBCEA0D0FF721852193F245DAB3D7F8B0686442A9BAF3937118A6A7B112C5F677DE4512C39E83096DB19DDF0268E98EBAF656D1345891D8D9B06E315D1CCE709BF9F0F4175C7A9E6B7F0F47C85559B12770F3349331588D754CB7BB4F27B3864873CB553DFF231CDB30092CC51D48D92D763572463996EB93708A24D2DF7E0C9C09525D636250AA9BFB640D4F2F5536F7DE05F07475278E002FB36479F82F70FA55ADD502E012084A9FD98A2880471A5139A3A65119CF5360BCD070386BDEABCE8CB5CE098D8C6B161DC4981939FA01BEE507B79549ACAE90B8A3F12AF6CC5027FA919C936371A396CF1FA32B204D1880AFE4930406433A88856DDF076A519261C6386A039B2EEC13F2D539035FED909DC1BDF04A8F3D45CEDC62E3DDF22D58699C7F309A348D762D83C1B2480E468AD97CBEAA17E0B353AAE464E58D8E128796DC4EACEDFC8AA6202D887D5D4FFC29650274152EA6EDBEE48EF32F6357A21926BE5ACBAE642EE25699883887B77611975AC65411263E93060169EA9425E8D9FA14CB76728225626CDEB500F3DF643614B3C302D7D9994E3FF3A0A04C7AC127AAFAD887636D0BC085757F55A87B502D3FAD3DC14D85141A95721B82BA87793B509D2744F46AAB78EB99ADF24831AEBBA9704C8E259A5F9B71AA7BE98C37779D536D31BF3D60828941773E202CD519D771971DC75511ED6D40559BEB9209E8D675F0586B5C124C20FE5CFAF016998B72BFFDEE65A1EE1CE7B3EAB34AD50AA083C2246204CBA272BF4F2996E550F6204D5642EAA4DECDA063458D11EB90A682171768ACA0DCD99F8D6521E76D335BD4062C7105E57FEFBC18669430EFF45DFE37B10EF176B343711CEE68C5BE5305159472A297466945FE1C8B03DE21E26C4E23F4762369F7B195855E144AD7EDBC004143E3E56DC73E3729BB461A2A1824FA1225F6D451D0847EFE86762D11CB475A1A739E9AE39D0C98B08CC40B226287F8F8EFBAB9D9A3E2B5615455B6EB136F86B282F38A3DB8E98A1BF993F92A61678AEEB180E153764365D8AF02E7F0A75F8309C312BCD86939CE18B0C66DA4FE7ED0A40BD438B94638667E4F41F3C80D89E9B338A30E872F1F21784F3B8C33B3D374ABEC48DED190F4A72AACB294662974B986136531843ED6AD9D87BA8DA2D3927D4FFCF43A29AE21B6A2724BDAD15ECF12C8489402FFAA85822C768BC035810968AB58D85B441211484D8F3F7C7237EC6C40DC2152F504746111E0022D81FE7C8814CE09DC74D000805F00CCB8FB2ECAB55CFE0B3B9CC54B68E0CA77CD7DB4A76877A846FE38F96A60CF8E1C33AD8639F6B32315F5A0DF7E3C5FC934DBD6B30FF2F029B986F8B78CF2B1B567A81EAC0B69A5344AC5E042D791CA4E1B88B07C77D49183BFDCDA282042ECC5B07D2C569DCC3859F25FA7D93E438A9A5182BA68066853BB3086AB40CDD2BE7F6332DB3E8CC8A696F4105F5400DC4D5A265C15B7AD5AAEBD51A3B5CFB013651AD4E7E80D64DD1675B91C7BA617E53CD11E61A1C8CFA979B54262B38C5785A3318E3B4847E8D2F7709B74BCDF5B54A183756C29CB91204F09911CD43B97B041475555A1528FEC48EE5A2829E1C6F1D9AA4998D316391CF0EF493BFF32B393F30DB4705861B00B23BB70F129156C5290916B1FF5FB9C1103C7BFDEC4DCE753A79E00A3117A5D3EEA3DF41FAB209AAA3840AAEA7578E5C384193380DD4494C92313B11F7A9F0CE122033599628DBF793282F69B797AEC614649A8FF904E055771725495F7F18E2CC15BA8FC51716FA13DEB18A246B12E9051FCE3F3AA6785C8B011ADCA85DE512D5EE6F636655AE46E79B1CC8162C1A6EB9E54921EC31B0D479CC8354DB338E76930B8C3973010F63457441262D3DB7F4AB8", message: "43", context: "26F6627CF049AE60F77E151A5062D07BBAF67E001D273550DBBEC99403C7CE2887CF7F66EC2B3BC8758F4941B13B72C72CEC0719B18C34A65D4FA72C1123F041C0C655C22AFC67C210308D52CD939F83EBDBB8F4088EEFDC91A96354EE4CF802E217D450BE5EA3E4E010A8A169C64FC0A395780A26D25894171420CDE148D3B8D1F7191D54431964E5DEC7612307F1B277459DC104C9F9FC342994D8C289C3A772CBA95B79C70640577DD31FCF8DBDABECE357A5F045847A5292E45A8471E2B9FE96EFE1B3DE95CEEA8D0788444B8F19831849A543C23E61AD", signature: "2434D49149324AA5BAC251E8AE96912B21E0314123137C670503820E79AF94AC06E889EC467FCCE9F582090E232B36F1DE0F74329529E4CB23EBA67B5896416010414EFDEBA3A1E773DC34818E16CE4AF0DC72339B1307C327EC5465E2FE9232ABF3A89EBD88005B8C11D7E72212FA6885261E6389C748A6C302F83539963A3F73F764E1D1E2AAAAB382D8E1C20E056473EB61637084B12BC88097CA5FEBB7DFBCED805E5842111257A4E1FE6FE61D05676462074EE10EA57F618577227C3B94C089F70334A6EC8470C621914597A31EF753925A436E3367DC0525F6C6283625DA44892D2AD2818A6A4D795C3C2F57A24E3BD653DD619DBF33D6615C4F9802FE485CE796EB834D25875FEE61AB167B8FB439BC712B6464E0637DEFF382EFD2F05AE1B8A138302EC98786C0E3966E5F788D5B18ED45658834C4A9763253CF57B1B134AD8FE7FC9F8F4B06B4F1460C3259E2A91C69982A050A49104EDE4651997418EBFE3395207589A8950E16AEE81489CC8D76544557889E68DA2E32C86897F68739B95E341C00EDD300379ACB4F67BD8AD448615D788483180C4B0C4692CECCB38F1486FD923FA56DF52C6B824F3EBA574FDD7F05F9DA754BB13CFA8B55A08BE6E70BCBCE1AA0F1A7154187009A51B63442718886CBBB770F1B4841F5A2C031E70EB76EF93C7DE719BB97EE54E1D7083E61C2265FE361CF96535D8A445BFF7D08D2FBDA065F0FCE250AFD7B798E1A3050DAF046245A2E5DBE5220B6386F23608509F7CA8189EEF059B2E78BA76F9FBD5684927D656C152D3C94458625ADE010561C535A94737D9B9D8F5E690689DD886F1B335CC0C29126F9F05D0A95334670155147982D4DC1B2E87F7765B8CF22A0289AE28E1D258B7BCAB6A1C71C66911546406C2C38181078F1290E244D6DC95DEF945948DBD9D1E85F15EEFC89E335D6420EFA98EB3234B86EC374831B401ABC535BB6D7FC89B7199BE302F3D05F357BE8559A547D2163B1DC7305D82D02FA127EDB55FE99AC2D98D277529A96CA8E6CB6239A90D98B9FE3977767FF37E0524B196CE1F71F185656588E880BA279AFBACDF5CACD8D3EDB1786367EDEAC2B16C0DDFF5B6D6F33123CB54530CDFEF7B5C140727175535D5EF985909479F1DDB0BF6F4B621B958C1BE8F36D36C2CF0E250A0933B28CE9B299E36AC77FFEA7DF8B769E12D0E89526B03D52C27C9AB73DA0C7ECEA9E0F87ED64D76D5509E8BED460EFF1FD9AF5FEF7B2CC24B7B36EAB62333C080481E4221F286C98C203D9427980B807015DEF28A91313052747FB1DE4E1AEAFC22DC14C9E2D3139EC5E02AE9373D3049E7EEE05943680DE26D46B4941DA9D13F1F5A97F05F58CFDEA71BE890BA8929098E73A86978BE83A18250E45D28587F59A226DA4BA88F24B83CFF9D2A94850A9F80C37CA7FDFF87C61329E4CBFF7404CC74D30CB751A8E37690386331F961936D18854E960B049274091BF5053EA1A804DB7837647097C91C3FD3B30058E5FEBCD07050ABB5361CC3E9E562A710A3341FB23B8CF7B1790A7C59CEE270514E8FCF6B0C9D32F57B5B891E82513A02E54438D13D2F49613407BED40D124A68DAD3F210633ACB122069F20EBBD0890E8A9BDA597231215EE14ED5E407FB368A4752824F6C697ED2C1ED723D886DBC15EC13CCE102A5C7C98896C3C45E63B2346E3E4E404464A91A218F3BB6286213505C089005C4657C3A32E50C3F0D6DD0DA2CA17E6F1F44F5BFE4BE6A9C78C9D7C7701C3266409C8DAD7A192922685520CC0093DD0F380960DF8898BCB68C6DCD62304C24ACC2B3333982D285613F396B492EE814C78D4BD1BCF40B5D2317CDFB4B849353B8C76810726F86DE0E43E32C3CB21F09B908266067B4F525710A6251F49CC59EDDCBF656C13CAF518F5B2D5DB31D10C69E344E24B0A1D088F1178914300673DB8182E5EAA95C2867F9982816B2A02C6A6E1227FC36B77E1A46730C3AA16CFE93BDF134409F45D513326ED92E3E412AC8F9141DF99FB6AA4AB22302809CCDAE4A3B173C716EF8E1EBCB4EDBA8952B819E1A74EE856A2C51C09F6BFAF87000B7DAD58571D78E113AB1C34E2C278E8FF15E3DCFF61FB41F378CC3C1FF323F0BC4A37367A68501C477FB3ECB22652B4AEEA33E8535EAAF2263D2D43CCD2FC19EB42F6A138C379B4D77DA3C9B62A96BDF8C420A6315B2990B5BCCED993FEDC8C92C2F7082905EB94CBA2F4A08D7ABB31356F5789877D1242E455DA2A279A92EAD5763A90FB7C21A55DA0451DD3151BF20BE8D04D808416BA833E617E3B61A1D2B35F534DB6D429D999A4E776B9086D7E4A30B6CAFF39CC7FC2FB9A1F8562FA0666439C95BE2B6CB4A1F170DEF13860448F2A710342AF46EBACD68702DC5CF7A46A2550C75D35C6F7C431E331D8C163354488C8968642D4E0685DE7E031422C21C25927955EBC9DF414E28FEE483F5A9339BD1F0E61769742B2E4B58E5A62FBC429222F4205207F6DB59F0D7B2B3CA00DA04B5024E414B2D6CC5174CF94AD6B733BCD56245F98AAE51DCCA135B1A07828F743866D527F1DB8B2E1018128A6011A7735E4D21AD7CED7F7CB757B06D7B6B78E82A68FD28061DDB70A2436784DFA308FF0781892B7E097ABC23E02633FAE2A67AFE22378B150372E60E4A1E2301DD353646DA7715BEFFD59020FD57D0E18F5D512797093B78C551801A5B2A0F821F1FCAEEA412792B81BAB0DC4796D0DA5F17F8891EC8CF4FC35210C32AF91CAF8742798A9F5B4A8E90AEA11B00AF1402713AA0D5D3BAF1C9CC04F49B281C18346BDD9F1FC60B27B99D4903FCFE2FDDAC46EB23E9021277296F778E3B2C1E8E3FD10352751005704ED073501E0BB4AD631F1CCE22D58C811F6D375C5F8336569447A86A19C65DDC63F4D9A0D8E9A6A7FCC388E5BDBBCB3381B2860BE069936B78828D1052D7748E769D6D4DE6580B1114E6427B077C6F62691FD8697B8E113183EFAB8CD077FE5968B8E6156AB785287FA7E19B7219C4A41A64671D7E4F1795205253259748A4E166A422FED15131134E7BE316D52CA9CFF3E8D9BE691D63B3FBD2EAEBE874DAD2F74C878B3CA0EAE852682E90CA42868EE101840BCFF80C5727AD3DF24524AB02703FAD62965B04F75F1028CC148F2AF5E48E3BF7D8D3BEF0865EC0FCF2E7C7FC0DBC1C85F15D7E259941794A4A6670A4DEABF2831F91021C1DCC40DF8596272C5E4280ACC543970A7590F756FE79BC28FCC813F42B430B4E8E2746673839CC3BB04C999413B38E255FFE3FEEA8A740BEE83E9EA7A4E9B4189742264740BD3576004B514016C7A433150478A617DF50D405F33E00A933AF734F062DB6B17C51AEB723928456A5613794CBAC78CE6A2116B33090E17FE8DFAD7EDB719AE975E5C8BB609327B773D9FDD7096B7E1177B44A65C67A33E996FC406EF19355799F35BC5BBC77C33EB6701BE1C495BA3E01DF07C734A09414C925B9C3361851961C50417692ACDB75745403365A0E88129BB027F796E8D493E33E4C993638DC6546246004DE5F2B24BC70B1317635BE4AA322DDA5FDAF1BA9B6F570F9BB295E90EF5781427EE6DAEAE2EE40243D056E3D2C0C9959102BB2650B746A1EE1B9C9763DD89D47D867F91BF543731B0ED6EFDAF41B9C06FB6F939481509DFB3518F7E6DEC9995A287B63DB4F69E95685137725021DAFCBCD1FDA74123252A02C09D919078E1B0D0226365AC518D147175F2F895D6B466BFC5D31DC7B4883866103997CCEF1DE168415589F1CAD0B0204394FEC1A715F4416B112A94EE9B233A94AE8F5E755CA4C1295E63133FFD4CEDBE0CEA941FDB9A600345BB31E93AFF45283EBBD28B26F95D947F88F550732D25FFC04A55B3E78FAA1E9D33500AD584A06A46094863EDC5E63FC3EBE4DEC2EB292982A83242030E6B099225FDC488931B5BD67F1E282B4C48CC8790E687D76E71A5B3C82A87D5E8C326C2F9F7B81E8CB97CBA790D0B085B3B0ED8E266039C2EB72C29926A106F54C0FDECEE9FEF88A8D8BEDB01180DF21D148CF7696B3DBFAEA398C7F5C1E43A6CD86FEEE9082DD909DB8A7E694CF472506328A69D211D80BA126B5644D62FFAEFAFEA470D92538C36F8250931853241B950B08968E93BA7A4A88355036C047C7B74B55FB103AF2109152C1325D2EFAD5DC9ED3D85DA2734C95CE39387A511A9BD52EDD900C40517EF53EDC8A8448B909875BA76BB7FF37DA55E9A96D152DA3A9BF7F09DE6D48B1633F3ACF963B17061FB356684F4A9B1CF3AB80C5645D345738D9FCE9B15A101E0607F8F24911040679BDB0C64AD22D5EEAD9526A16B5AE88A34E8914CD2F4D31E8FE7A32DDD4E38F0BED8F6BE9E00FC236A5F19570425F7832D6ECE4F3269CF848402D717BD513221B0E25BAF8BE8CB778CAEEC6E1ACCC2F0896AA84E20CC2C050284C0A628B84A6CC9C4CDE4042A4E6843EC09125E2D577892AE60C0ED643165CEA399686923407E4D4BCABA440CC865083AA8167906D7DC441E809B00791F759519EAC28121D817513D67022FFFAD3591A61D040557809D18C0F42BEBE6CBF71A0E227AD36D574863AA93990FB9FB88934978722A4492B2BCBD23455C7FA2E214455B0F6E7695ADE8589AA5F501203ACAD1D7F10000000000000000000000000000000000000000000000060C0F151920", valid: true }, { alg: "ML-DSA-65", pk: "2F1F219FA392C10D1D395525F23A576BC4004CB4B90C997BA412D92B5CAFF878F78AB84F9CACDBFF8FC765A0BD769224EFD84AC9DA40BBBB975731EEE6244F8F5851BC63517A21CB6583E9E5567D2E50294A4A7048FED1372BC56C1752D67BD079E6FAC4DE15D84C4C0E19108E317C1D2EB835A695F091EB55D965068C0E625716FF1081458CBFCE4B1177158EA2DB0D0EC4C818CFEA609267DB470301DEDBCC67FBBF4491BEDC42A49F665C6BB7674C30EC77EB3B9CC7D26C97C2BBCED8B10BC7A7D202D1F4557699F8066984FE4B35C0E91338AC097827F845C6512646F69D9AB2764A060EDC743B563D07108DD7701B99BCFDF4A96100FF3EAA3BEF12ED180C64C372C00CCDDB98679E4B06DDCACEA614CFAC28AAD89A63489C3F3D94C4EF8F1399A4DDBC1E45B9C72BABE2CD32E29356EA3334F17B3C615067C65DEFB1B2951A9C83ADD9F3DBC2E5196FA561980ABF98A58D8AC28BB1597E685A24798CAA0170E701D8BC1CCE6661A8DDDD5855C2A36AD8A16C5CE3BB97589C07E261B18CA3A5C8EF6695D2A842DA03CC1F8FAF01BCEE79F23DA4A70B50D9076265C4F124EE26FB583D6DA496A6F97DF030773A8FF2097F0498E0359DD1DDEE86ED23BCC7176E4DBC07D5DA8AB94BEE0CA3980B1AB380C2F22D65165638DD0694A6C0E059307C93C1142321C8FA6CA388DD05433CA45629D7ABB891782AC1F004327DEB2788B0EAA1920AAA69BC1E08DFF36E4348444E350AFBEE1F15283920B6A827E219D149FCE30AA4571B03BF4102DF9D4BE04628D72EA4C4E3DC226D46847A2D03C6FBF1015286AD2010B1F6B0F8063B4743A034A93D8E45F6B6897B33548660F2D9AA08484C0DCE26788DC071EE7DD3A5173627228E0F69F6DD955170167B96B335525A9DA991D30ADB3F4727158D05DF35B2301D58D8F20244CF30ABC9E8B386222A6E951881C7B7A8E64DFAC3C0AF8927A64DFB9799C4CCB05CD3C72ADAB3C68C920FAD77F34B885F63B341A86634D289D5A2D100870654E4F5AA815BF3EAE089F905A64703109533B5F9E3E72225AA1BA621917BBB3F8FA9A75DCF3E39E81E996714CCB60BE099DB90E2ECDE912E730ED595A3B9DB3D9FD0D6F8324316886913957EDD64395DDBE9F5C971411ABEAEB40890FED4821A485F14051E3C341A96380F79925B2E9B8D2A69664EE491B93651808C1B8B725724B68675F4F5E9CEA4D5D29759AF02BB1DE6BD97153434CEA09063C7EB0E10AFE8920D8AA611A47057AD602E79684967DB941E361C0206FC05ACDACB1D6A9BDA4BF250592C9D9FEA1FAC43CBC53DB9D23687FE793207761350B27AC65256292CDCEF071C14A6A047A150C0B7D9195089153B6C54A261F6DC0128D996BBE6F71D97EF3DF7BBBB533EC802694AB17539DFF8B58F50E5B147D5614BDE79F18568A0D81A1FA186E690845F34C4CBFD3B0E41CDB8DE765E3C4B9F7E0CE97BC486232E52B10A0C4C7E8046A7129C1B42046A7DAD8CC6062D9EC88DC7A8E858751D4F108DD3F84EA3C71F47672505191AB89B0F882F7739EC4EB92F25D774171BCB908465F990632EF7F8542515522B888E7AE5FAC9017CC5AC3315E80AB8676250262CF5BD943F21AB77CC46DBE147A0DC582C42398EAF366818722872D4A9ED757FA5B8F2A21925F8F4653AD9CA3CA15A723B6B133075323301B4CBDD55EEB82BCC35C8C648719CD6865FB40C08D266109989D1E191CCD51B539D61E4EDDC7063AA04B6F9747626A409955FBC7BD3B56C1C310EEAF011A6AE41439C65296DE9CD2C7EC2174865B1605E7EAF10BD9554674D1B64AF441F4556ED5D8B7422D4304C0A87498C0147AA67B2ABF4BADE6DBBFFA99FDE4B45A8BA9A47E4C625E6A07F721858441AE9EF2FE32D25EE0C9AA302D1D2D492E5945522D8D45F00D659162B5F0755E9F560606F89B54F9A4F27C3CC294E4A671727A23988B37E8343DAFE5992D29C4BD45E93C31D751CFB92BC48FF818424CA6F41D787686ED17790F723C2EDD9C7506AE0366E609C1551D06C271FEB84C53C64DD13074E7FC129055FE53C6BA29EFBCE356DCF92D364550DFD436634EF79CD087737D6B83F00E23DF26372444E161EB6D4AD18427A9545B0B8083CDDBDF41FB4CB09F62FB008F306864C4D14391367AEF343683C7C64E18FB5DAA6434D967E92315E28945EC832AAD2DE569951B07E5EB76E83A51A71BB4F2396C2183218AA0AEDA7F9FE257C1B956BDBA4C90256E98AD4F5D120D65A3C60877CB0D318ACBE34744EDBD564BDFBA3FB60DAEC1E6236CB5E8452DD06E89E8E8201E3807112AF513A7C8D70632D5BBEA1C93E561ABE8D277513BC8A8E88FCE78BD50792F122E91D0CB63308F0963B30DE7D52BEF1B1C059D2E8FE25E6C8F6E5C23033CD3AF8AF2740EB6A25FEEF904BECCB6B8E27302F205FEBAC990389228EBE7D0273D3D269EE189CEBB656EBC33BCFBED632DB48A7EB12B9D608724DDB0FEB772C8A5227D85549309D7BD745F2A2E67F294A4A9DA2E0FB849AAD1E6FEFDAF99A66D5DDEA9E5A17D6E5A087EB53F048079D59BE40226F9230A14EC7207E5DBC04DB09EC38DCCD7409A611158408CC12B31C545E6288057C6C9651D57F7B13106A17C6CC9305757637314C7AE40A3277D626F930A0C060170206850F597333086EE7FD67910B7DE222121BDE9DADF191217AF375F375D4F27700953A1E7DF3B0D4C274B40DAD94400D3479371A763198090480310CA9953D7ACA8620930FE4", message: "41C355C0B1F2DC4246CE33C97C54E63A042C424352130585EC121EEFE1368B5A2BF1D38C6F5E022E2DB3A2046163E56FA9596FFB482F101450C51FB42109F5E9D2952C62C4909474288A726328554A0BC63FF9D7205DEF5854981C04D22BB9A016CB5AAC6EACAFA2318F59388765AC6DC9F2DFDAA90CB42C419B0E7332C50382C2F9C8D5C214FDA61AA3E3D48A31F3630B4EC9D6AE7C99DEA01CC06C52C9451464E4697BC8B8BC92C98D5643EA54490107613C77DA67662C75908D7EA7C63470E6CE29D333FBC448C6A33E15A80F6F2D9B6733863A2CE38DB89D768D00823607A2FF525A82E4693BE876A3BDF51FC9EB1E8D01DDCED7703928ACB89D36ADBE6A61343472FB8DBB9C45015EAA660B3A703AAD3ABFED983BD7714EE73E80AF3C462109C82F8F0399584DEE760AAEE28710EB384C73F3E0742A64C37594E6098ABB0C0C8CED1B25A986212E9F61C29F9BE7E2CE470B6A4853AEF7E4553989BB87ED4F38AA49C96ADE3344B6BC468F6C0EB9FCFF4F6EF6DAF4B6555658FA59ED3DDD752ECDD05997E6323D3EE55FFFA90450DEAE26C698FC1C1D0903E1B09D1B712915BBEF93BCEC6823C6E86A12F8FDBA3706F516CA17529965C28ABDC1BBAD1BA750DD5CB9E00B46F4793E193261DEA8C6C59C5DB8C3C2077275D09E03E1E161E01BCCF1A0C37FD463AED98D1EC50F35618D9EA21D8D3674417E2039B46EF4CE065DDF419640366468BAEAEE37048592AF840DF7AFE7BFBF5C6331D628E88E4E9C1191A458BEBA6F854E8ADC4C92D77255492143BD91E0970137FF50AFBBB2F39737810F76DADCD1C8CB888F7EC0F65CB4E092DBDB25861E20077F348F823A0EDD099D43EE8B53E724FD6944AF019F806B8ED3E9C990FC347B709ACAC201CE310F38901E4162EA87CA5C6CD75A018EBBD241355DB449466E27DFA6D9131D4391D5C3453EBC71C2A1EC873310FF2413214AADE70692A3F555774D8F0403D70FFD6C6CFC6D23D969B947C701A99FBEBCB7E3AAB1221BB0FDD1316917252B0A69ED30D2CEBCDBF6CBFBD003B78F7526BE8E72BA0E6DC540D03B28D764EED439BDFE5777CF5E4C2F72F2177662ECEC25A99558EB5EE809C06500301BEB4DE9E27132EFA3B41EBC167AD1A3182E2A40015613254DD1456BADA20C968B74C700160A45A0A3EE4238CFE32931CA95ABCDFB8CA5E3EB63F32811D6DEE6EDEDA040AC9B39C3FB25CDA73AFF8941F957418B88FA842BB5749C4FCE40C570957D38582523890C2033C77FB85A5788B3C269D74673632546C56435A75AF7C2A4850291873C04632F88FEEB20CAF119A943A9C6036AF5980EBF952A87B8941F1FE749A97401CC5D886D413B0C72E5DBF0EBED3C7A17AAEE2F7693539A8DD070C40B5D05A6E104978024DDAE58240EA2122FB75728582A7CECF08B78994C81661B9A601A14F70BA7421694A59397DEBAEE2C9F1BF3EC0A242571FCB18947AE15C9714536DFFDCFB24BAB44337D50EEE9A215BF48614AD861D03F18E3A95653874A12F6828080D0AD740066CB4EDB643E54A608DDCEF927BFF3C6B7AFAB43B2B177920FE28F438FAAF28D41880ACB2788EFC3275C08CB195AF485C5102BC33BB5897197756454017B0211A8E7531C45B9D6E273E6F93C220F08733691BF92BB9B7494A44F85FE6A62AA20982BDA21CD2B1684A3E75EB04A2EC01D74CFB6AC9C9B3C830920475B3E79C9D196436AE32C7C42ED3D5B2DF81E7DB5ECABC37834344164030E079D101853E0D0DF7D2EFF1A6BE0EC03EBED019E4B8AA6315FAF1E4AA94FC443854F0D6846D82A5DCC43A924E64B5AE2C2DE8306A8885E140657F07E3E9C232752E566C6C3AEE26FF3A926A99FAD88502D5DE7CD761729EB15D01729471E07F2ED48D26E9C873FAAACFA1DD17373E51D80389C458F116F2454024D02588E69117B9A1D84CB0888C9A277DEE63C7DEE63D270B8B12F828D0ACD9D772551E1218AE05A4F62D6B88E38E9CBC71C1B3DC2CC279FE47A194A6BCAFCF33C594172956A93FA23FE4A1602B7EAD1FB9B4C8AFE0AF6B897E74CB58504599978D96F7909E56714A61A47B985BF87302F9E4FC46375CCACD24B57FD7E3A146BB7CFD589E719704A60B0FFCBB6C903EFE4CAEF997010684E6356927A30C7C4A6E5FD8288AE6CFB1E38BFD5CCC32F0365C587C443E1F9693A5884F5E238A90A357CC3FBB92FC977A90ED093D94BC0D25839CB233AFD4169E0B7B152251509EFCC99218C96883C30E8C2C1854ADA20ECAAAA0BEC2875A457095983F65FB23A6A931B6DFA376A7C6326F398DE544AC263AD11045F7F9D0B399359F712EC622481A116CF0D3DCDFDAE0A8A8933AF37B0006C70588433DB806329ABC7351986EEAF274716044B2FD40695383B000034E55B8E1199DB124BC9B81A1B3C12D393E7458B896894923F12064B6BD0FD949B7E66BE9BC901CC7A3890DCA9435E3520716535CF9C7E9AA3F6581266554BDCA6615E79713245F91C15270703388997256CA1B6ACA3F5F9F7D8F0E0C31EE2A240931432DB83A1C22812D9C596767394D61B3049F88C6FBA9339FC13F56D0BF5DBBD7E76CC60B256B69A421C5E8933F4EBE54DCE14BD60BF0AE1928ED9575C6A2E374EC96A5F7A24EA4507584B7A9C26C7D66B51D7392D2987E8D546849D9BBDF28E96FAAFFBCB5737250841E7E7A7DF28162B75154EF8C431FDC536B6B149F386EE40F359C43CF34C81A0D0FE5E274C1E8CF8CE9021AC3281EFBFECEE17D9D7F607A00E34C66C21E5BC97C1817AB4F0E9B34D8F8940FA26FD74BAC6E522AFE342214BB24F10006C1C820E8B48A9A73BB6A50E9DFA1BF941B9F01F353388A4F447DF6B28B56A96F75148AB8381B3161CAAED4E8A16F6C3AE4A001CE50852B4C806903F5FC65129042F2494BECA4442D5D52787E850AA84863F317ADE6EC51CE60675C8C389EC4432D59F349A7C02DFC5DF8BAB2538BB3DCE54C84B0A83FEA363BF11C0A9092260814CC0A38E79D84F8A3BFEDD1229DCF7C71FD2E5EA6D91F2792DAE73CC8D1BC3BD9DD4012F825DA13AB3B99B7578D11133DD4DC4CDDFFE554EEF26EB1A130244D77456E33A0FD414E49FC5E9C3DFE29F19C886CED1F23714810F1104974140FF9C7D7B5818EADABAAC1FB705F380645FF4BD2D5B139FC253CC6ECE15CA80349CA4B969283FD65D46239A6D944504825024DB85CCDDE5B906A6BB2E7530FD5419B3FD0976D0893B7A890A40CCA5680EFAE4FE131E9AE899AD303AB27B50E750636612FC54FF674F37FA20B47792E94058367F5D8161BB2CAF5108DE1FC1369A3E82D3B6E5C0457A418074D9C798EBB60E5973B1EA25D3371CF8BC9979A9CFACD4E74C6349F89ACBE86A825498D7256CEB8187EF6D0A818AE51CAE808B2DE4C4D50DB1EC04D6379648E0BC6CB0B853CB7848C75D6DA4BA86D3513A808EE3ACA5D6320DECA39DB4B2DFF593279155DC209C3D6338D3BBF7E2F9548AB989168BDC084EC28CD9F008DC809A186487B3DA5E0AC3971AC0B5F398BFE6DCAB79354DF75A1BDB6CB3E6E3335723EDC754B6C9D50004EED60EE5F7E4BA7672BC2360FF6E626C1B5189DB62F899A500B799AE0F32A3FF0B79A3AF64756C644716DF7DD957DB867563E86DD50C7D9185725B6448018C523AFDB7DAF4D7CF04BE5FE7E08A1F185B1CE2AF9B84DDFDC354988734792AC32FF66A9DF1B3F76825FF6D4AD2CFD12A0DA7D58E0C3083BCD7EE6AD25DFDCE710831B7B2B42CBF30AAEEE01F40B5EC2E26F68503EB33F5E6A91FCAB1E4A257061EAE00BEFEF82092AAC0C202172CDBA1A04F74B504ED1F08F0B6AAD5BE6AF16DF1F84C1C568C7D9AAC89F00B3CE69D53F4881BD50F48FF6ACA564B7C93CC1B9BCBFEE8B580D02ABC2483FE0358EA5F3C323DA2DA05BD6BD9ADCCEC8149A21EAA8D49F59C22CF90966321937A22AD37B7D8941EB177A8E4C19A0A8410668DDEB8FE21B18FA138D051EF1983EA7F06E432DD530F275A1DCB3ED997D4F22180B0E60C128107E0140AE7BB79CF43E7BD586EFDA5901674EACA7F2891A4AC1F8CCABE5C6AA8D775E2D86E6A8311259DF4CF7D43F37EEB3E0C50B4EAF6E9B883756BCD9E6C37B63B9B627C91CF23C59EB575114927218B59692B9320E373D75E693D8D48B0DA130519A5647FD854699F71985DCD4822C102B47D797F3DD0E100E154E639C336361243596CE9233FD6E2AAD0F0C573B9B35077507FE7ED565F858E88BEAE371470625DD187FB723853346466D69C557088A0031D4E339994E4CB55DE2177733B48816D4635FC5AB76DC584197BD122B564B0FF32E97F96DEA893CDE1B2DFFED84DDF37F951B92088D2ED9DE4124227B1AD08BE1F50C01A807ABF0056842CA40AA9965BA382CFBD22D050F20400109DA9E9510E57EAA86FA882BAC80FDCF1D8C5F29DF5AFEB1103BB5FA8C7BF699D3B43CEDC475CF296A89F4646B4858A1CCA970F5CA23C546B8531AE00ED9247B5EF3740532BA689E82194DA491B7042B1BB4C3A0F7558D57C96FA83D044132B82E961B7F737466905A785B478B8EA660802F31419153017A62E779995AC306DD60C9234817945A4CF66503F8DFF04F4308F2F00B2EA38151DE3303CDB16CF55E712B37CAC1BF53803A5FE512B4EFBD76B53B0640217808A893F4F76B1484ACEB77B8D88D66F47E0F332183274C1556D59E28425E586D1749B8AECF4FBE86A1BD8731280BB54BAEF7995EBD38C1B1575334B5F1C632242CAFB49DD905FC076DF05A44E893689B8B9FEE8482751CCBE781B4BB571C870BF26FD4909730EB8D7C1BC3CA04A9430C0E9BD278C23493F1305BDEB493782331CA6EEE3BAF77275E18A0B916764D27B64658337A4E416AE0AB7417CE9EF43E35324A172C5F9954421620CA2D253F75482A6DB8D1AD557BD18B4DC503B93D7ED2DDDE55EB9542140F29E0DFCA22F63E6087C10C1DD70C038835BC7E73A88E22E5EAED1353AFFD19268B9FDDB0EDA19E09C16D81EC2369CFE131F5E8BE689FAF07A1CD6BB0FFFFDE09AD2F77A6FD457E1E6AE7134785C4A346AE13537E06C645F346DB065BCFF8E0D4B507A0D6A07DF48563FF84BE92F5D2A8192BB9D0D483115DF62824F1DAE21DEF95A64D686CCC7257E427F128244C1B6BCCD13DDDE8768AF2601DA312D5E8BD6527A8FABE61AF795709A2575F85816BA94AFAEA884735889064AF07E6237C0A4B7786A98FE56666A75985137116EF9177F3C69ED03424EBC128E014C856D2DC1D136E3F16F96F6FD9CB1EBD2306B18079675EB8FF892DB9B69DA2EF553031C606B81A32976908D6BCC617FDFDEB8974184544FA2CE984375605982FD01C25E1C91C98BC8AC9C5CE618B9283C073CF5EBD82FB8B11FAD2AF64A50C5D276A524F59E871BD3A46F713C066F50F88F8DC5252CF8A225B8FCA3AC9D2F381DD8625568B2B8C9CC6121E47A5570AEC35AC725826E9D34CC0DD7AD67537DF488EAC6ACB532AAC0B50F33C360C4B0FD6564F72992B722E484178812726DD9002582A92B52D513BB845ADDA552224C5420491B4154A37731151982C9ED2E1A92B586E5AD19D04680A64CCC09E938FE06E076418D008E860B2FC2FB9956BA075163C7DD51282DCA61D61BD0DBAEA7F411B3D883F4807E5992D70EDBE4321D9B76277BB0DE49B1DF646BC10B59215E190BA62DB6F2312ECC14A5270207913523E275F139C7B29B3E69CAB4234C92FFB9DA156D1955FF10686043637A881BAA188E0E9D59DB382F78C082B603998F0F7720AF1DB1AAC4317FCECD72F72B5CC11FCE4EB25C0A2069F8C717DD867FDF35D33A8ED64A3A7866406AA87A4430F7909E0935E3CF624A06F6F9582A10059B284911A3EEBBFACA55B11E14A710166350F128E322A72847762949D1159029845511B890A781E8B8812BDC0B17D87450C70FE853955AADE0D9B825D7737CF631BD35ED1B60DE723945BD3DCF8802FF9B01BD4D0BC2E6B9422C196F19BB2E75BFFA640E1674750D151AAB3A4E9DDAF949D1E005E93BF096CB4C61906DF38CE57F0CDBA9824BD17C07A688FC59B205A4BD8762A5A0AD829AA4E75AE8F07CB49D1604EC54419780AC7781B36BD5957E2634510C2291A3E96B611C4103F849FEBA125E91D7D83AF5CAA9F4488919E3B7E6EA5232EE36C6FCA8DBC58F37612AA0C00BCC4E8C7B6878664043E88E4BC430F053A32D9809098760EB0D3F51A1350D9282944E4AD30A8917EB3CF8BE26E8B51A16306D6FBC225459162197047F63A338010F7600DE4720C012E9BB5E639E828311BEB5446E0FA1F8942C91F4CB9C01A69A5C5CA96BC7D9CB74DB7F5D1BE986A81563A0800A3D945EB8E1C7B713959C9247D647EA4698E7B23FBF82036D5ADA5CE4A48A682E487DE246A241527A188BF7DEEDB8F5456B4CA0CCCFC9871FDB00FA3441D09E8C7B7F00CC8D569238B3810847A1DF6E540E9EB44316E4AD484A6F9C347906FB21D398BE5B0D04E3208FB6B07C12D18F7835733A3DF1722539DB0DD1707622EF63FE1A193157A3C849DCA6B53C1D88561BE013576869FA3BEDC915FFD64EBFC645F3CD0568ED6F8C8CDCA4382C5FEF4FDAE31F303C68E231048207A0E330A5EE14D2152C6D63393A104FBF4B9BFEBEF46AF9307B3CD4995B203B69A2277FDB4C284037EB5459490B5E5B05D5C3036C6D252E20BF7DCD2E4CBE6A86B66F98961525834E086CE3238AB9AD486A2057C5A6F1D83BBE9501D07748A4CF77E403B8A7C6252D89AA5E4660EDB5C04D4477F08DE26AB928405D3B520DF866B34310407AFA8DE211E5A711AB017B1BD154DD70AF581388247DB335A8371331BB0A48DB0887152AB42648A16A8F37DB760672663EB470FB1F19C78F254208598612A0E3DCF12144BA1B24205433A2EB0DD877B1919A445CED24CD2ACBCF46D9469CD40C7B45B4EEB7030082115E20ED43935E6B1C4FF65B1F1B2891DFD948BA9E367E7420E57F6C44940187F5637815B5AD031389E40FC411F4F2FAB1F882B88BF5E68973D69A46A7E8502C1408501116D9896291D4AF85BFF14BBB2B265494C0159045758EEF3F0F95E7386ACFB65DB01E20058C42CE1C3A5C186216AADB8F20BAFCCA65003036DF16A45FF0EAE1D854616507B5754EBCE0F545A5C5CE55B4F5D8224CA80BBE1525D67BDBFFAE128002DD316C5ED0674306A4D62416550D5AF1A40E026AE3B685CDC4D81DB95561B61A5CFBD228475803DA8D305E918CD9FDF3343160642CDCFDB05AB3B6D341D1360367B0F053008E2305722E47E166DF817AAB5E8A8C641DCA4C4FD2B76B5D7509D411C4700E54A952BEBEC581F7294C83111F14494BA548C7D8BE45FD524DE1CAF425702EE9F1A08FF5AA2FD52CF589914C25044C28692F4540AE62AFE49EFCEE93F17780BB99A8156C3CB37AEA88763A6D299C4F3B74BC6BA62BC892070DCCA8241A5DA22FF6BBE97540C1E4D5D570084069BCB0472009F094A67776821D562D20884F5B90B7A329DAE36F446550111DA24AB05D3AED307376EE59D32095CCE4852734E6F31352F1C6F79D77947FDFED79980C4F02DB55556F426EE3A86A20775B04C4443D8BB6AE9AB3388F429FB6E5D1013D410D28E9496B7172A9C1EDA4FF86DF174A64B0EFB7D91978EC24C0C6E1EC30D04C69A757734F29F52C428FC8129F5D500981A215A24EA6E9649C3872619EB5398900445CD7E899ED7A533D5DC27E14249722659625BAD091C67F400C3CA3486AA0524627C4F5736E18C8D073E06C68A5A97516A909558BD02708514A57B2B54AC61ECA2B23BD9AAECC6EECB18AF89A18CA97BFF2EE0F886B7D69E45EA33FDD05795A6B7A84323C686705B892C0093A0B67F58934B72FA532984F5D5F2501B38400ADBAC403010D53CB7621934121BADBC9096057C3DDB2331F6F7C928608DE8998F9B37BE40315C74D4D126963C4A115E2E368038B4C7EB4299FC819C95AA1DEE08558E2369DBE320DEBA34292DBD3E88846ED27E6BE0EF1DCEA18A33623B3F090A44536AD295BCF0B4FC29A3D5A9E4242FF3C7D4B318225BB050C926DCA81CF86E19D311D15E7C4C3395969E4C9F6E87C866DB8F339D22DD5634B95EE1F0964B8A66434431BC8B0B72FB71D5F5889069BFBB1762F3A76EA15E04CE6C59FF47B57B8C16DD092E32DFC9CF26924E70E22491034E39A601D7A1335C62749C44CA998DB056D7AD217CFDE4BD74CB48A1FDB0795AB12488D575C253B40E861C179D3E9A6F343C315B7F4237D70F1BD42B5531D28E8C29836508C1FC88332C73B4C4E3D948F6ADE3D04F058434899197625A86D0723AE10B6687810D180C70610386B168968E2EB235B41D6F97900AE615EA0908942FFA662D8A5767A8D397EDAEAD144F7FA7717B532B006CA11E85CDFF29E0BFFA1F0E27C6311017F981DD4620CE7E1D5DFA10069A0327A247C0974D9250F98619B8AC2CBA72498FBE0B7E7ACD583D485C182EE8A00A78A64BC89A1FB0CE1377FCAA9E5E06DA357CE2C01102A9636AE1D0580BA5D8E620B806B2F6EFFF2C5FCF1E27DE383A0DA057CDF7CED0C27F5942B8893C108D319FDAE2D85BB731F364A1A0D38202A6237B0C7888D768B11380626A28E363DDF092902A845BB51A18E0A5508FE452E1C36B9BFD0A011FC1CA5F4E8D65C01298C531852663D611BF681679A8A93310521DD83A4B7C390F85B903F0A61B1D2092894E93A04660BA0DB708261986D8C5CAF559AA9652ABE758D1CB872DD3C8C78E2000717EFE15BBB86E9CE75391E1514021D46ED2AB50930ABD81C5F219289AAE6BB7FAE818F79F643C45F6F5B694EAA7CDA0567E7733362AE89A668D89F7FE6582ADF87C891EE07842D605D17B8BA5241F4FEA078E2D4C642473F7097FE24A421762715BC8F9E7B7A7D49BB3976A9EEF93D67FD43A15C803F9B17670C6985CDE99AD4C1A6B490A8F14242D562146259AE4CD91CCC0D3FF538CDCA4C3890BDBC53ABCF9BCF583AD35A330A8296954D0AE84FF7CA26D879B835A31AE088EADBFCC5D96BB01E4AA8A616FFF545C6749952AE5236138D8395BE5BEDE678FF51D34F78D1F730E8FC5C1F63844DBC97D4A51B1C19325B3954CDBD0953AC7B690B2B64BC8C1A6B90B66CE0AD70685B409F1107684F842AB58FDB923C88E754DC0A8FCBE08E5CA8DC0E6BA143E7EB15E70A45F0A78985F9D70BF21834F67AFC57AFC8998550658690B990EE495C35A8A81089B7843E03A5A3151B4514EC616DFCB5FD788F932571C2CA2FAB2E290FF3510705966477B15428582CABC12751BF64BF17584F86AFADA7EE2E36922CFDCFC0DC6D66ACC62D140D4CFF3F40CD5FF001C1D72CF9CFD0BE6DB15D918BBEA028976C78201852813CEB11281F451C5E047FB9F53354953C39FD86B82E021825366B445B9ED1DEAAF6F52CC13509CD4426DF60AAB1F40C6CF30B4AFFC2497769AD4631ED8A423D64296BEA40C1884783FC4802A56CC56C6758CE9EDC360815E035EE497D8CCA8D2884CC701D5C653B91E78007D82AAC57F7C4BEB7176BC231998847A5FD192F0404202C51C3BD302610E6099F67A29D28DAEC63AC90CEAE55D6902D4D8375229A87E7A9765287435A704F85C6C099C1C6D6CA1A20B4B6ECAD977FD90717A17695ACCA38286874F2F50C17637C7B45D5AF9744EFF90ACF64BF1012EA457D5071D4CC010B9648580BC5C425EF1876FCC081C4565789754396B8608181743AB71BFB30D9793CC79A06EFCE653DA187C541928724FC994BA2AE463DD2304F48DA2A01C776DEB78F47A6C1EFA32B2389D48A90D0CA4E65B8E3720E9108836D5BF692FA88C6761256125CD58AB57CBEB03F4FC0408B45DAD4B3C83D8834C9EB1C30766C61DC63D894CB1C16A523188020FB425BF49F9ED162F4D6EB9F0ADD722801F8A3359DB9F39A4360DE5DA8CFAB9F674865A7F2EC15D3AC091AD0FD1BF5AA7ABF74CEB8E76960EA4DE1B5727E6C0EA7E9BB0087ECE775C65B1D0619DDE7241651DB14DD52882248ED94DA62DC2FCA1034AEE5400BFB55D35120", context: "AD25269A00F96EB37999BC56F78518F4111BE37CC6FC04E7C56837E5F33F186D56DADE219854BA9F5EBF845F24C73F1910529BF7EF690F8B47BFEFBB98CC72FEF8E01E379F2946AC13D2E6D6884BA6B523CFB1653D104E74117D4BDF01CD7244960CAACB7C63E9C2B8D8083DDE2109929EF1890A10080BA3AC9B9A88ECFE851B10C4F891DE45A6ACDAC26E48B4FA10AC0638DD87E982088E9E89102210C3852620BD38EECE0FCB7C78728D1997A92DBCBEAB4C", signature: "A0241DDB7D028FA4A787137882BBD3D18B86F02526E9F0869C357AAF32D74BE692E0888D83B01C7CB5F93F25CFD64D7F1FB849FDFA4FBCC7CE985231D41442E2FC437B8AC0301B644DB6A9102880BE491922ADD1E3DE3F735F63559C0D480A94A30828012E3CB8D33D3DE82D27A4DAEFFB7D41B0B57F7D1A5D807EE4F7318D2B045A3C4338C1E41FA8B8740CB84E7CAFA96A6AF3AB45A94D606EA72C637249F9E0312327D5B496DF89D31CAA7DA10DD9E55263FA1BB998681C7EE00B64388B18830CAEAF182045702CAEADBBAB616F1D8BD83ED44507E92EDA7C8F888D601C7991ABEEC5FAA5A27E1515C150C793FA7B4F97E46CD78B4E9C003862E4580AB7D32A15804461DFFF67A6EC9C6553016BDF3F3184548B05E45622DD7F2EF57A7876FBF1F0E1E0DD8BCE14D541EF7BE11C07B3F9A2C145CFED5128205ADC3E4922461F83D37C85D3C22DCB52FCF75F351F4B3404591DC333DDC07B920DB2CEB1E11927075DE7D3E0069954C1F3FFF6B46F877AFA21F0B75851275306325CF87AA96AD3678757B6545428CBC0C2EC0E9A949E73AD16BAB5FED79956823F4AB45024E1A3E52D8C93EEDB3FB39F3C2A1364CA852D46F0EA9754E2112AE377A3213C9123E2B569857074A54AF6591178C6C15CD1694889D9050D68A6FA974A1DDA159FA0B675949C631FFE8EC932CA10FC6C32583A2DF82085BE33D182BDEF2C6F72EEFE5DCA2D28E2F9A789982C85FA8FDE42BE768F8CAA1A9307A05E85295D130738B9BAA2799EB9C67A9D1615CDC11607C6B26B36AA2F12C869C9E79E0691F0CDE46FD3DC4206DBAAC5F61CC47EACB3D84FCA3D7FF1844E545023FCFC66F86439C5DCE9F12BAE064EB61109721427293C8C90823ADC1D094D354A2FAA535646B3319D0DBAEEDBB592C85BA63861F775C381BE5ECF6EF76844DF81666C02646BED88E993EE5DA5FA74BBC928F487DDFB8BAF0CB5149CA5FD03FC57BDD9C9FC8FFF956D7EC624AF832FFAAA06D4583CD43D04833CF9185EF149CBF9A667A5A79315E117EBCED1467140422AA8FEC3F9E270D9CB92AC45C0DC37FE21B22BCB585C0158BBBC6A01D3EEF9C1DCB76DA07ADA787FB177ABB2823407DA25AA1D4E4B294990E9E8C6B7D0C8914F183D2A0D2433ECB40339E58502CCA4EB4475A2E2E2A4C65B24881FEAC74258BD45999FAAE443E89B04D2C1835F9E6CEF442B4642D5BEEC8FED41AE6EDF1D27BEEF2CAB6A9FCB1DFD59715A18DA13000A9C110BE79BA27C66122C68176282E25720DFC0BE385E9AFC53CBB2AEC7D03F1E21DDE1D81B0255F2639EE2EB1D58D63CA1A4E18D397D2B788D8C74182056EF909E83CB743B258A7AC55214B13CF9E3A8EFBD177EAD92E2519350215DE3C965AC29F3B621598F1BFAD4F057DE6FF2C839D762B282332FC9AD422C4B190C1CDFAA9214431488A02573D26E080FD1C27C8AC3B3B4FCE3F66722AA43325F36773E85B446F60CAA81C02D650707D807382F3DA36698301AB3D2079BBF9910C589D51F54FDE1663E7D62CD33881D7B3C344470E79B66D77CBF5276C040C743D8832F6BBA6D2876AB9A3F425FDDC0638346F53BC738BF6FEE5BC4F174561C26A9EA254183B1BEA0FBDF10786027F3A52F02B8F3988129F7E91A7C800568E6ACB538D62E77B06C2AC3E8FD4FFF15E555BAF9F243105A5AE6CAFC56FBF66024DC59DA5F34E20218011C558CA42891C989BA3B1C4E7E5F1D67203568CC419E20C8697C61A6236A27C6623CE047765D2C55025CDCD3D0BD38DE8A3A6E5A4D254DFC1678C5562FD60530E2F4AFB8DA1ED508C20835C5D2534F3D69EFBB9AC18A22720B88E7546E4FD5EDE468F8652951BC075B142D1C9B5DCFC7891AA567B53A6A53B75F6429B1A98A9AA2A394B2B5A0BC285221150127710850B2B4E71E27EB9ADED3A52ADFC473ECA05003F3147CB520800E1D31E95E777D9B6E11142153F3D502428B6D86861E47C6F830C968447558D0D5C72A541BCADD01ABFCD403F3B674CAE2FF3C7FCAC0FE74617BD092A040F4FE7F2DAD420CC33DFBDFF88CD37AC06C46134DCD727B9A069457739DEE7E0AD9760F4D44479AA4F589BA7980A3911345605ABE304F81A93DBF3AD578B36BE404111B5177A459C270C5A1F4A4689EE08B38F6CCBB4A8EDA6DC85CCA644B8CC7DE4F7DBE65DC8102602BCD1444C219660AD5C086432CF2847B8E396D3431FA8A235F5770093E0A8E1634447734C0AF31A83A5993A879129E317B2D6BAFA09E6ED92533BFBC07C0B62026CE02EB7FF59ABD8EF30ACF85B9065B6F3E33B19FF5343F0EDEEE63F2F74DC803557AC8480A67DF18A9B98BED4172C94A64421BE891267EB192A7EE85AC30FD14E00D5A0F8A548ADF736BE5107AD6D1493EEFD634C6FD5827FA9BF2D2889F76745A5BDCBFAD94EC78C42F903E3905E42F6CB2E285492E3CCEC11D39FA0F2276EDB51C26FD95D4C69388F50ECEDB36FB9DA41CCBEB190B664344622AF119931832037A26BAA676AB59DC4D2B4BF76A65D7C1F8AC1B260E450555E7669D7B5ABF5AB1701F4A66A988F56D20F93B41457DA98AE76ADCCBD20AF300E7012190DCFF80617681E70CBE2E11893068B6ED51FAB8FDD7865A90E7373A2B41AF8CDECAF05C06F64DA98BDCC7443BAC593507219DBB1C215EA5910BA25648E4DF08901CCCFCF4E5A9604DC3440DCBBBB71FFB415BCD38E467015A0A8E59C527A28D01A8A4621E0A0FF4B8EB252CC8B46F522167965B514C60CF08ED4E40A4BEF857D0D46AC9287638AE34072C0C586CB6E4C2657D2F5C19AEABFD3579F798EAD3EBAE208CE664C512A9B3A7D24FE58450CDD34E2B49626A20E8F2C6F142FE42142CA51DC0A725794E6906E7FC27736F0870426A244F206B1AD34202BD48BCD39FAB93782D714971A0737DD555EB89036B56B7C82291AE06BDDEC2B010A14590EDE9D725580E17E8B9BD9E6E4DB7C3AAF449E42D7924E83F42C2415ADF9AA844CBE9289F238C6E575A3871E955E9CF3A48C9629C76D4D184ADF8A91017A4BC1848FF8626DC7F89DF6276FA30CD7ACBEE9BA2B13D1D45A028D362B70E546D32A5CB80C2E9AE7DE78FAE1BC5C52FE915D2124A4E56299B7B39D2C3D8665E3E84F49682F500A1E644A54C1C4CB97E47CEA541AFBABED28E8D4C3B72583E5E9A07D283F019E670DD9E484B31A65036B5368F3C00DA19E545188A53C1E7FEDACBE0818A5C95E5A3EE77991341230B15D882EEE1893667459B699EA308801D53AFEBD6B33B35FB294D3AB1E95D9B7B6B97E2E4C7740399DDD7052B43CAC866DC92F16845835B4C749EB8BBF507121E2E59154246A951EE625515B073A9C0B508FCDE044CE280A4A0D1CBC3ABCFEC28EC52DB33FEBEB55375C43F21808B978FA89A0477BB6280F3E1A0B00DBCCAF91893E3A548979A25217445DCDDF93816AD7EC57211C080BA1CFD6CAD44B9DB6B041D2766C9F3A80E81ABBB442292493DC878932D035ABA9D941CFA7700814BF372E2A42212F723BB7C58FE8CAEB32EE843B442574F5D9808F5663906C1803B17F0E08547626017E3CE7CD54D64C4532D4951D21828A5D33FB7FA0B49437154DF50425C6938EBA1560399A9678E0C73D3FAB14DF4F4E80F7767829A649471FABF36BA15951C7A198FC2B093FB87D89170CB953C46BE9D1D58E895722936407FC8840E9AC34124167C09029AF7484FD093142EC330FA6970E7B097ECDC7E5A603B141A32199B5ADB715013F77EFFEFA836BF5E759D232E41D62D24B3FDC94409563D79C4ED5FFB7566CB9127F1CBBDEF124D48E93EA384E5649FDE6F8A1FFFA1AAAE195F169E587772991C54CA0871C99A68CBF0668584F95D5845A3A445C528B445170041669ADDCFFB9A9428664452EE76987992AD17A2EF7413AEA131390ABB9CA2B41535543D9CA9D39BD22FC895E76723CF0D8FE8B25975CE02C51966D5D13F052EA0F8C3F50F2631C02BB1D9FCDAB3A22AADF2DC1716CFF48910DFF054A186E66A578E34BE6C08C69CBED5E144C985FF857A7FE09089F0E8705D35584F53441E7071E7E49AF7FC3A00546C0026889F4655BA3A69E339F972D60CCDF88DE90432801ED5B9196886B3D66831DE371001A4CA97842E3F05592B4264286BFD2371E419116132500ABEA19316A717D03D823593E3D3A561015D3EEB438A4267672709C8CC41FA239BB1257195EF3401E8A7E5BF83DB36ACF83446BA25C6C8EB677AAB1F8A1186638E2C0C54DEE96F269351B0ADE08ED9202AD8E8CDB60356268302F143CA9C38AC1429EB4B04FB4ADD9E240C0FCCD711FDD84F9974C2E1BD7FDF29BDD3BC33F5520BBFAA7E29D39A43BC6E8DF134D44FDE97FC36EBFE49168DE4D384F7C161B191C3BC4CFFF01BB6629E098FFA50407AC797A793286999FFDBA1B14A80C2857DF76B6A4C4828A09AA6B5F886AB33D776C10842DB91E96E0A5E5050E2E86459E4EF386BEC2599BB6CEBB03C0D0C0507AF7EC7E217155E4CC45570C81C7E1CAD9FA4B5DB098C1E2B32D7794B5E134AB5C3493A26F94FFF9468909A5A283FDA8409AB4079ACF68EF83CDA3C0CA46FF48C5DC3FC25BA91D2357E644B0C3C4655889CD41B9B37596B9FA8C8051041E8FBFC0D11277DCBD26E94E00000000000000000000000000000000000000000000000000007090F151B1F", valid: false }, { alg: "ML-DSA-87", pk: "7DE0A9C31FF37B560D67531CAC125D183930A715A07D5D9702FFAD0FB86AFD9336EEC29AAF751AEA7004171AFA81CB2D713EC4D79C483BD7CBCF86F81BDF4A29BC14C71557FE704B32A551CAD99A918B0497CBDB3A685A56BE5B75110CAB69565C3C8747255BDBE15CA5E9365F767A462493C4196205BBEFC07820D693699A040821618C2AA465781CD8273C1F395BC7FDCFF9CB5E03A55533C45A879709D2927CA7E984CD5BC367AA1F1014A88EE14F87155F84239FDDD7F3E7419FE0392B9CD6521B7A757A833C3D24C777C0AC27B733DEAEE2B41F280B010DC1E30E29DC4A0C379E36022C4034816C1C443A232D93D299D4975DCEDC0B734C1137CA5E85D041C3BE9BF4CC8DB88F74610D6BA42ACF91F5A07D1D9EA058924EABA2974A5877342066C1DEBCF819AE88A078DC81E216F4D4C23E66C3584BF1D3764E362D4033E07ECFCD4F63AD9C155849F36864BB81EBF25A6730E70D42720D49404C7C6E718148245905E19655F20D9F1C57E5E5D643A0E146095EEF9E281A5014D6F8C936AEBBD6F690CF5EEBDCCC98FBC09CB18BA17319EEC5F256EE0930032CE7F9D764EF1A559674CB4367C801111431C8E11FAD8C38F9101AFDAE5E5858621CD0D5C5810728120F9164A0C444E73EE1A5B7E3BD0099ED15ABEBB4619EEBD704E2C5E6C7C9778B44074812890F47C2C32A745565A0D7CB4FD0C8EA94E183A0F565807B9ED8D393F38F9D0057C27E93C9F95BB137FDC2E4DC81B3CD53A16944631C76C5FB5EF32E9F3B420809336A5E22ED65097F4F18D9DBEC9E459DACEE491ADE1D32576076829527CA6BE890D3F5EEA82C648957AF453B0CE787BE919F44897BE10B803C9FD082EA5DFEB0789231E6BD1FEBB009495F0B29C088A4E1B257483AF5E497531D39242583976A63EF26B22A79DBC4034B83FDFC194285B9367F2086D8BFB49F96C0D7BDD7C5FC7C29DAF57C8381AE86B86A560F09785C2DEC017293AC601F015B1E72DFA46F640BD4A95129C65CE96173578BF4E120FAA1A7C5FA7C0A58CEEE4E8593AA5963ECAC58F4F2DBD5F9AD5D5EAAB60A55462CE86CAF875B9AD8F8F18F59B8508A3802AE9E1C9C5A90EE341DDE5105BB2F143440C880D04BE77A6A6E4691B6D1CCD5AE34BA39B17E70955DC645073A568F996F164790DA91D6B7FA1DFEA4CEFB82BA243E25137770F129A221FC824E6E96FC229E7F66357553FFC0231C640953EC6E1986127C6B1849FCCE30B580382E48A9C034C3D7ED02F42F012EC0E5DBEC6ECA73712A646716B85B74F43ED3943EAE80E76D4A98390471B9161D1B27296501AAF5B0DBD8F3BC5718001FA10C25FE8F2F5ABA10B9D5BD8F9AAF3130A4E891F9D1A9E6B4B5B39213A919FD15A56DCD49E40D8FC236DCB0E3A00E0379CE255B089FC7AF09817D8E64E0ABA5A9771B9BF1209A7243FCF3D6C610C0D35741182C26EBF05590F8A026BE72A906F74B663E7BB39EF987F241D618AD95FB3110276E581C5571CC1F19033658E751CE55BBF6A9556CA2DD8CB3FB4450609387836BA7DE2D2798EB006CF0BEE6923ADCB9DDFD3D8C187C2425D6C2EC63BDCC32CB745F7385156436D8B4A25EB5531DC140E481CEB8B22B0A6344D329719B7035B42178D4915E4747D55714BE538E8FE425F5E425F481A18DB43A8BD94DBBC0488223EF6824CB78897BC234ED9D5CBC5DCA16CF1F519CA4DDC41004E5E1A34DD64584696947A7C2FEE7FCF1A3904ABF1B9677D7213CE9CA6E8FDCE8EEE1395A594A01A81FCEA1B9F650A56B0B8583E5338813FD994D7F38A4A0C25AF21C4CA9646F5DFA5E9F24A2410F1AEE2B905FD55FD46036F4613892E1DBEB36342E026797E75895C56C1F6D73149D851589B9E3AA1151CC8AE21F9CFECAD2DB14E352FDEAB9DB02EA209D84618667F80B0CBFFC0B79210A9CE5570E27D09F0C86D4E2D49CC0FAA2C0ECAAD2B8A8F251404E481A526807F3C2BEA4C366E3FAD1AF07D3F01AEC7871CB970B3359F0748C1F33255F24845B7091F23BB0433A28C3EFAE6891A17E641192F15ED705538B77EB2C8055C3295343482D80FE6D82E20D48F7FB917133429DD8BAD3B2361B07E8BE9ACC8FC933F0BB831BB62CB02170EC8FD99E446F87A86F5C4EA3DB96F61B8A0B1A57806EC97C290EA0797DFD7D05EC6EE7E2729ECF6008BA73F6AEE883B17932136A41FF83E5661CE1C4080FD5F2D28288439A0651B16498241EB9A5D26404C61E1358F9D0ED523747D2FFA0241FD45FD6308FBD2559E13BBB1972F863A1DE8C6A23CC73D791352435DB8EAC889D6A4C46439E02124C2FD3B9352428769CE0870962A39588189DD2294FACB8F146D70988D820A3898754C51FA7CF49690AEBA0034E658DFAE4290DC679415AAB59F3AEB3095159AA034A82D8E53FD9C5F6B3736BC4995E26858A8BD43DA17664BFA0F3083EE355B1FD45E9B726D7B387D5F1ACCF3C8FC1DAA66B548139550089C12A8452FB96345A0B627193F8B4431E3ABF02CF9DB7E612416D8D4482D703323797FBE69CD855CAFDA68C438BA821199C0C547C048D2DDFC08ECD7204CCCD14502CF48527E564AEC6E1E74BBDB650ED3FFD255BD988195D698FA4F07BF916C70C41AE6E27D6B540FC9897D835467B987F9FA77B76FB7C9985AFAFFF6C875AFB229E9EB31147FA9932C3DC4B9A0582C20B6D4D3C941B850323291BC78F52A1538C2CE11941008E24EBE699FE312C5E4070961094F63F4E09880A8310A41307353A4FC90C68B10FB17BF3A8B0A005C8410A8019BD668AC9F2E8B15C61C6EEC90AB0D39E5828FADCE24DBCE6AC1088739548AB4988FC99FA2CD87B2D6072B31EE8BD0499230A05DE5FFC68AA8F4BF0A8E29DCCA033C6BC6B8435B88EE731A1FBDA42B91821986ABADE827DA2C607C7EFE3C1EBC12E9FEC3C83F0E547AC65A3E2B4D752646511C955896C57C8D51E5893E62928E954D95E30151F3C223D4A7B2D127FA474EBEDB1380609A907B30AA4CE6B6079E760B756E98822434037352005E799B853798ADFC0134F0C8B3268C4A05C375786D28DB6F7A46E29E4CCDC7A5A61A8863925814AA4285CC48E86AE9D1FF958538A8D22188646626E0EBE7BE895C3CB10812052AE02F69FE7F4196FB5F2D03F5A8509FA0DA4D0F2894D0FE3AD1238FADCC0909F801F18E0F2AD025BB56F45F35D6027DCD2FFD7D6F9FB872254BAB96D44C86C621F042702A136DFB55C0E50CBD78ACE4F7C4168FC8142464940D66A97E7EB3ADB294D9EA6D92FECF9B8FD107F7E7A42EDA88748EFD6FBD7B15E828C574C104EB0829F49130FC212B7B724877FF1CB85EBD067342FC908A763A68EB8A0F8EF0091525EC395FEB9C4B0B47CF02B77933569EF3D9BD07BFB0BC267013B2F60E1E2E4DE312A905F2E88F3730D609BAED48875BFA5BE9F4C870194DDC02594CB84B60E477A71CC6CD00427B3908CE4A8575C09EB9D63AF0711CCC95534883383BB9B736862A6F12C8A87D4D61D70353D70D6A3B4330AE275EC1DF8735F286D85A0E75FCC223291E19263E1416A071F075762A4B067755318D631F1624BE40E45D1FD1D7FEFA3B1D638DB4975538FB926F84BADD039933119B5C898D11ABEF705F049647B48AE81454D05BBE5C61979BB2D4777203AD35E216E7CB62964C69B424B28", message: "C7996B3D945F4FE076E811390DF20A612F8E642DEEE47F254F1D352458B7945A3C95434CDFF5FC103866E5FAE84408891ADB8116003E3B0BE54B33917088465CE3F97D167C253CB1A4656C2AEF657082AEA5AD9F137854BAACBF721CA7A176A591D55F58C7B72EC87A958E55F8E7CB5767DA32E62DD831435245CDABEDB74733BA6512BBBCD75DE18CDB7745BBA6FF796A5FD3EED4300AA3901C302498BBA3F2DA49FBF86135B73BC90716387BC25F8269656691AA217CB65D73F1731326E8A313F3071A2968DFD1F17E1051E667178190434A815EB6E5E26425604007A8B9D958FD9F9243EFC6B4E7C5479003E1DBBEB4F81CCCFF41A0B2854B0AEF1CC696380E1333C226CB79AC0F49C2FF696B2D6F157D079DE1C8EC8BBFC55DBD9CD6FDA9C4B0FB3151F03CBB95FE94ECCD6078E308A7C51A705AE90A4584B262870FABA436905FE24F3617DB9877F7CBD231107228E5CC477A343A24934B6768CBD4338DC9671EDDD3A0C8D5EF404EAA7F7C55ADEC7E36BA9C740B546E3283180C061BE722764828DFFDF15EA068BC8688A8571663746FE7BC5604118FFDDBC4FF693EABC7D752D693B9215C66F211A0869A5149F782814AB2E2BE754DDBE100595751B1094221D9F14E98E5BE21CA7ACB51EC70FD341C511A47EEE8B044242B9EDF7D306DDDF2720B4E7E13D49C92A1CB6FBA720780DFD788BF8EFBB52D2870626D8151C395EA86C3F3F1DD0CA410A943A415D9B48799203040C65763B566FD2B8AB8E545D645E0496FF9A0A010184F17F2B11C2A54FA1B52C727087633F5BD9492ED24F3289CF4C03F2EAFA2EBE858493C8B5973FA8F19AEAC0DE2CA0620771E9B8B8968618BA24B2417BA6EA9C760A9F20E96AA14591F1B56857FCBE719D8F99C586A4B914A58D3366DCC1AAB70342CD8C9E4DE1A137706D71AB3B95ED8B9F13165DEDEF33873D6EDB0BE8B5FF736093FDEA4A00A095F7A375D8405204583F4F92B11E17A740A7C6AEEE8798EAE635B1FD3FFE2CDB21D43465852FEB5DDC5D52A4C3AC35356DD3FC07153274DA6D3895B3AE2E61AAE4133EF643757B3CAEEBD16351F6138BF9602BA1A900EE60CA87EB006C8A49BDC0B49AE7383E958975951803934F524839024DE7EC225F7EFA7724E90EF0C1C6EF74A2B44E5C8E474807C3F88FE8D7EF60F9F13E4129227368D933B675ED91498D97EC7B3EC3423A309F110E95C8583E2DAAC6A03A5F5EDBEFE1778086CEE6691659C0E827059A279A3B9DA0050254E069CA856C46A7935E700370C8FADC65DE4F1610EAA8C208A3070D47DDBDDEEF50AA626CFC9D258F274469AA2FB89134E2094B8EE4630F52D6C71281C5CEE7C82A33296A2FCE6F19CE0A73FA0B98CFC598D316C57609228A14922B6BB6E3899B4E7542FF8E3A07F8CEB18806ED13E4F222D9755F6A263D6D32A79437B73DDB4611510DE09AF2AF0E2270FBA3665521B8C9E2999239AAFC4C55DDE22D483A79BA64EE6C1ECCBEE4BC6BBEFA6672834B14D4DC6230F830347D6FDA9F7FAF1ACD1CD76E36A17A06853C1381C26E286C26F54D9148055751289B9FD61551EAF84E3E2D12C2998888B61CD1B98210DBD453852C8A67FD48EA3FAA07BF3A201366F5A5A2AE427BE1438FB59E80EF86FB305ADA0628C8D09DF0DC6F9EB3ED084E44ADC1408D5126AE59BDE56B05FE2549CE5DE4C77874C1383622F3C4E0D59F38EACB9CB62955592512428AF9F106C0F4A140645325F309E163EA95E67638F0E4A7E671D6F2D68A32A11ABA82562512CC197A0DE1BA472F5C928F8CB3880A3FDCD4D11F13D2DA6EAF222E9A455FAC60F0AE1DE0A615C5C5B6FA44B16175BC513B501A2EC715C0D9FA1013A77FFE19A153E1027FE9358FE6F3A834D4BCD47EC2D9AE885EF0F041F31DF726260CC96DEBCEF185E03895FFC3AF0B2F0918DED110361070DDE9E892E9C14B05D9093EF222B14DA38DF4B4D34A7C723793EA133E13D02F54FEEC1F39728F8A951BD07C45E6AF092C56F2B14F9B1F5CFD135B12646656E6554F15912BDD94A63F444FE297799592B65E79950A357E7A8017ECCE18BECEE50E77E5DB79555795FBFCE6CE059F64D9E163D1334B655E4B1A9EE683638093260255820C4376F68781B50A58809919769B505EABD4D14A908439427FECE95AF65567572F16003A301FB61485F5E2846D0EC36CCE86E88D6984A81C7DA7064DA64B004B04F6284A081ED594624ACF38A0B6F9862A8F95F6907C5D4760184905B4286F553E833B5694FDFC547D8909C6CC1834C6BCCA6605A03EDE405CBD480473432D6C119B50E58DA640809536356EBCBA04A82CCC58D19470E08F78C90CD58E819AB2F7B670C0B06193059BFA7680CE47095992C6961DF61522826C014710BBDC8B1BC703B5C603976EC2DA5EF6B7035C90CFD9B8B2099D61B6AD7C84682F246D5482B179ED6F06E31244C0338FACC2AF16C4207B8E006F3C85A462CCA925DC3EF669FBB9561A10C13B57C921462316196A15AA345E2AC7503C0793FE20423ADB66066695C62CB4B1088E965560AB3419A2830EE3F142456CFFC1D61ACB194FD1AD29CC8A4CB8AC78F9AB769387C71212225F177023E8052280B35E62A5BE6C8F222E1C82BD5678BA0332CC0674D6105E247BD92798720FC9BC79E0C572AFABC5A1FB69A825469DFB86BFE223B1B1AC6188D10241841E7A9BC631C94B520F79E5567DC82137992F26CD5D36130DC60B75C532C4EC8502437A1CA141447D5B58CCC2FFF9BD3771A44DCD9753C788874D078636A6AACC3CE5403AFF92EBE6FCCE1124BEAA4ADD91BC7BDD91297A527E69BF8D28413B7C7D8B6D4AD74EE3FD81EEF701A645E246DA3FD762232847AA202789E3906DD5E3CFC76AA0E1151D692E9F05E8D39A79F85D4FFB0E24FB43E82C5E6FE4B8129C87C7CA9C104E3F86C53DFC6D67007408800C31F62CE59DAE5BE7A8E077EA5B658C06065CDC1A763A436CD09BD3572B910CC64A401DAE929E24A6B6967882F3A5D9DFB4829180CECA4C4F94BF73C245127E21637B8035354098A7DDAAE4C289E82C546E2869A9B27041CA7542EF2B3602419B68F26B2FFA47F82E2C53F10084B19283EAB9C496ADE713DEAB7A7D2D6EC4FBDEBB79841C6C170E22BF1780D64EED44E2605DE031D0FD04FD1ED747086AA735BD2A3FFDD9A402D1DAEBA583B2D432A5E282D7D49472261EA943382F3DE1F9C832CA6508F4CFC7CA44E26257EF9658253E15290232E9F0122334BD916E47C43D43852A0AF960CB0B851ABE9494594356E4A666F21F4D5D6CC55E79BFDB4CD50386F6A122FD3CCBA517484F8046C570ACE488EE434B4B23F4B81737B505D253C4AB055A04F627EFC2E9B24D43321573FD138F822F118018D0FBA75ADCFFA557548B71A5CAB2942C76B7FFC3541C2F9C02E4376A6D36EF4640D01C99129E97B2BD166962CE1868348DECC90E57C0E8FD94B9F964B2627DBDFE4FCE22F712193FC647944D19B445FC58E9DCEAF4DD860F0303BB3BDE5E0A516373271414B11E6AD7BDEBDDCFFBF14FE5C7C2BCB3D1311563D2E4157CE0EDA21564390AF43BC41BA690BC25F2E9E1F719281CBC002FB59C7E1B5FE8DCC4FB83D3EEC7B1E31A680273C2EC796DBF30B3CBC0DA6864C180DD161C156C3E47DE930A29D5339DADB7F390817D910CCBB893878E20BB57F5ADA912655F9B0E0883F153E9352642C841EC7C326E126AA34265B72374B239227C3F4017FBEF8A34360E93E8344F317FB6FC4069EDD434FDC10E44E9CF340727E98828769609B492465A06A3103BA1874F86577BEA22BAA4A5E621A071C09E4CA1B423E5C680F61E783A8C9878EAE3E2BEC6AA5D70B8DC1D6DFEF79C183CCCC2F28F8DF42E604DF9E3D834B6302893AD8239ED4E9380CC3FA85246148AE9F6ACE0CCC10C88662C9C054DEE4CF8846FB40372860EE9AD9FB38C165A5B0C5347D2152D3AAFDCA7100848C6FC2344585602AD4267C2BC0BDA1B6CADA3A86E7552F17122954E871D067B45321AB3C8FC513FCEC8D05F44C904BA7BC1BCE312554A637AB52F958824DB7DA1AC8BB0B645ED1980B60DA8E8DDB6A0C82D63629AB827C0F2D0F9A615E1F5DC71B93CFB69CCD7DF24479B3A263D44746B35778DF14D36DEA7F58D9E2501611BF033E62D4221D64FBB64AFC196DFC6806F1EB776FDF60067E67F1D401C8343C4192209ECCDB39312BC7573F1A51D5DC535AA1168D57A4DFA20B3E0D53492C52F5654EEE494FC3A80878CF13BE0211BC75451D2E1B2AA28F816AEE8F8341A9FADB16422C0D4B227188BC402FE72549919AC24FFD43076938915C3A6CC14B6548A7B6390893AC7EC5436136846234EBBCD6B0DBE98A51B0141ED5D88C1065D2BE40A264D2E1204176ABD94FF41C880D6AE84BD2940AA6EB0C881A29D422299E9255520C709ED307A844E68F755D392F48AAFBB5AFF828114D1202A6E8C9855D3B4EAD2D4CD0B8659EFACABC1CF3FE0E2F03F25A7F64ED40829EDC2803710173000283736C68333A057A1A9C38AAB0293B0618EA3C865FBEC21A957F0ABDE0B8960367CC1C391547EE2FE1DF22B05A181EE6E6E32A987768CF9FAD82AF2169E75A3D4C93C3CE1021EA4283B4EF2F5D709C45A174A43AF5E3962A9B2C5BFF8A72E3D00F8020F75DBF5B8B1E207C0D926ACC08813A944DB869BE6C8A208D6BAC086200C2819A2A781E7F35C15CA4B34F214B28980708ED72A552A9AB9815DDF51CE8C2D3CC2FDD9365108A2707F20A1369049FFE828894CB36CCF15F2D8F88A8A73DB467B71D54C14AAB209CD4233F96B1D73B20BE8532D14F7AF121F0273E85AC5E4B4789BCEAA5255E83B459E44627EDE1876C153407F2843E23A2C27A1FCE607A801A4B2D7838435155C577B60F731DB39B0FF59EFF2D78967401F52EF67B23FB6B685763DA89F07D0B15627F88F84018D0B8F642C9CCE3D87E26B669B64E66B84500AF4F8CEE6B9151BF6AE205F7BC2B6AAB7C5C3368FC1BB8E352461B423C75F767764524AAC44D1429ABC6E79BBBD06DD2ABF2C45E1FBC46D4FA503B80BBFC85527EC1C729FD169D41BA532442EFB2338DC7D73FC2C876293E6F22C1628ECF7DCF08D74EEF5E34A9EBB58CD449FAB5F6BBB2CA5039CC8E29CCB1255EA70152CD8F9C1FF8E66EE65818100C50F242DA64CDCAC3B45C5F1AEF00BDBCD6B64CBAF7057E17235E82C07E6727AF53BC8EE78987DCAA62F9584CA6C07E7BA6ED4D7FC864C8DFD9CC6240782CBC0DA906DA6D7B64AA2336141FBFE458E3859FFBED3A74D0B62E290A4B33AA12BF82B93DA58A461D769328C2507E93F2E925000D5337AE754A4E90218BF1F8D2E58792B3B2CE7DE392F2339BB0BF1F464FB5FC4306909A52356B0B226ED810A92FD88170C4E3A7E569079DED8AE4E05571FFFA9B9B27AB67F7579759B3E6EB30E0BD80901590454A51976BB2F891A9CCC4BE095909F066B06996000A2DF87CD4B9967E33B1A5147A58038C02D814FEF861C45130BBA4C65FF13235290B9E4DDD9943C6F6890B9116EFC4FDD05058E29FC00BA87BD616187F8C083F43BB033F56D3DC5ABAB3BE040A402846D42452683075F12D4AF421BAF4FE7AB58E16D13E36992123B8895791ED569D9C910A17FA41965615FA39D878F695E31245AC5AA7DDB951EC1E94FE878AEC66236C184FD710BF61E8BEAFF8878540B7B710E17D547909B5E1E228BAA27F14C4F2C15EB9AE4CF3F3C201D3B1929A3314D9377E9B4EDF288125C69CCB048262BC704192BB991AEE35AB305D7CFA2F7C7DAD2C3D053C8405857DF8D39D819F24207ECEE10E17E141163CBA205364A579F8641D6A28A3E08B514FA99DDA302BF0CC83C2227428E09A1855E0E6C7D5552F1AD304C9716BA7E2A04309EEB2F996F72382F6A993BF4CFD2D8FD6D08581CF5A3E5C9671284F72C22C56E2C1250D2AEE2666679630938BB1442C18E42DD43882042EFCDCE8BC5D8A19263C1F709129467304A5BE04D4893B387E2E85D98BE8697553524E549DF2CB246B6AB9CFC42F72B1F26F163EADD6577D507ADA8882F684DF0BE3A004DA38E31AE36CDA2C068BB359B607D00FC77558F357298C800DAF914696BF5A778929B9C27FDEB406CAAFA6DDFBE837133C1A9E665B292E93FA62F99873A4DBAC68AE42EE1A0C2A66DCB41D85BD87E3064704EB726CC326CB18D3CFA94590BBE8346364DEEF7F17278D0B2A81F54667CA0C3E292E8D1010CD8D316E3234B772073513CB2451EF45703278827D91B3FD86050461B798F0FB0088B6CE34F04AA00F88BC34F2CC6DCE6EF5C11F881099835B665E7CD5C7FBC36A069892205D3B3252019316150E63E582D928B25B5B01981BD62C70229CA1A39FD14356B1EFA897A81C7B8AA9B45A87D68118766A9A94AD5C4A82C8F4E34ECD8B3DCB6F963A669B50934DEF095EE29D9F215371692DE06B40D990178AF82AF50C84E98C52F9A82AF282A34A06D487ED610CC01FD95B5174C91E693E64581DF3DE53C4904B44AA5F402DCDBBA2A989A917F570A8EB0849D11534D1FC59E858BF3E45F48F7E9FE2D2B5AC28222D66A99B1AC227BC185C39D3E3432F2E17600C6850FA224B45A46C3FB2890525DB2C154463E95C6551A8BA60913934EADE955CBAD2044F43AB0C8476287965D2BCCB0C172E0EC3731ADE6CA03DCD58C91B94B8185CC1F0E8444453275D7743BE48F82EE9034F7F97ADB87CC2EC9387FE34E1EE6C37AECBEAB40F66AEA5712C97A05933C4CC8CAA0900EFC627ACA5F8AAF2F898890FE4177CBCFA76AD58808774E02968E53E79F6CC6AFD514F2B88E42BBDBF2E2CE50CC0093E723EC2591507513FF2AF91D1B56A20247E96CFEE56EFFBBCD0C25FD2C6668FBA399AA89A1B4B00CD3FA51A83A1FC801F00F24B9B7A42D91AD8DEA416D491E40C3232CD35892117CA324A302F09D39B75D83463AA72C2EC06D032BB321532176FD524573C715953639DBE5E6748AA4D9310BA49EC01BA31896F3E8FDD84B48890B279DA5767AB2F21206465A44C5C445F0F40E69EC3CAE9B07BBEE8A17B73C80262AAC48D0A5CD4F7580CB6EA6AAC4858DF0A514DB7EB3A7607E5B33BA3882ED64FCF5094B5246A608D9E8AFD40F0952FFA8C29A94A17D2B33E79B274BD6195E209F6DBFFDC42E408B39B64899F79F0B959719D396A37CD2ACE2CD7992D1DFCF227297630AAEEA097C594E01841A1E01613DF91B954BC0B7F2785EE7CDAAA9C93B4A62A7F8F0399EB2AF1F676B7F5B0BCA9B144CAB1B09951A9053443DACB88BB0A980DF25D8AC757AA426AED0EB5855BC9C8476265A72BC198880A575A432E94DE042C3D507985F114A972DD7231D9B35C8E87086066C036D55E6BE27BDC011C1FDC1EE868E2EA50D0A7C925DE011F046B85335C5F4E71FDED941F3BCA5599DDCF51DE913645398FEBE756D163ADCBF599363814BAD06DFE6E552DA272D53827792DD3AAF6B93BA39AED2CCD4CDF521A369211037C120BA2FBD44B71E8D37D17B4A3B1B6C80287AA39B527C57369D3BAC71675EFEDECCA2AE49BAD7D647458C1B2A0361F991930AC81FEEF473CEF3EA952B0E641952FB8EBC34AD0F8AF08A929FC63B4B113256AAD570B1EA6D88E75B4945D860E9E552567524A4504C788B8A0A4C8D5B1A3D206D9BE8597BB970B35094E978167A94EF2D215588419FE2832EFC6B6B10E97C34B15C42F5C90283BBFD663442CFA787E5656D66C75EEE7CB091A16BFF657E1994D7B91F9E600A4C93F8B476BE4074349AFBC0D93A7E53FDC0FAA2F015A67C60742484C7043273B63E97E52B5CBF775391C7027BC5E24E19AECD42121638E47914012635A405FB9D6796BB7897F2BB130CB938FA1F9061AA6A38DD0FCFEB4CFA008D1E17D2841CCAB1220C378CA8528BDD11FD6332E4F6321908B9C0D0BCBF73DE4810EA7E98350A1C7BEF15C27AA31409BDCC8F5F1B3221779CA0078E39469037DEB23FCC5C3999A15C7E65166DDEB910480A274CF7528077DD46B821D6569AE0F583A133B36C13D50976B1ABAA0EBE54C1EDE4D42795CB8FE5E328601EA3180E2A1F252C337AFE2CEE4EE2C2D2765B05B6D6C4FE64C4F02ABFD4BEA188F223EC4984120504753B86DC499927B08B54A494A162428F51924C1439916F01CA768776934E271AFFA729295450070114545133C07BFF89AA8F87BB3CF4BB9E54EB2C40AA4C04DC886500A0EBED1EE95D7918E53FB3ECF6B721B2A81ABF8FF04805066339548A3D3980E7AD62B6AB5D27A27ABCF4F3A35B4E65A524794E6D70127357974A368BD8360DE8D31F3B5C5C463BE6883F92739FAC50A9C52CB03B126406E8CF12F1890E2AAA5F78934FBBE82AC1E4B460C176FB426A88D344B67295767C22CB13872E3AE04759B69DC60A3523EE7BAF45B19E86C1FC56312C79557450ED3E9D74EFD6A6712A65FF5848F798ABB54CAA2AD372B51997AAEA3DAF554646A1FF856EA5EA7088A682C876B82E7CE683E081BF9C265062AD336F505F5CF3F2DCA786B5DE2C8C470C365133E5525CF70B498A935822EE38B5539B22218CCEF7B6ADC9052578300E83D9E28A5F15C6386590DD2E54AA90A5ACAC3E0E3B0020FEB0B049AB8AB297D867DF4DE8C89AE4F361C622527B7FB7F04953B7BD5097EDC1C2BB25340937FE87E3489E0CAAE9F964699EA618D1F3A9D5F442D3894A7B2105DBF8D2C20F4E8207EEF4461555AC332CDD022881ADB9BAA57D24828B3FED8C296DF3A8EE16C666821043D29C99170A76DE1366D6949F0984D6E98875D0A25BC190DF2C5013013033D8CD10A73E919F059A533D9BAF1CF89A53CBEF570A3F5F30EB112E281C94CA0BAF05F39D295D40C64092B52FD346D2BF0748F4ED1CEF49CC5A3A048F57DF984F8310D271DC0FD358A90C36540BB97AFF907607B4E44D1C7187CFACFCB5E9C276F6B0D95E3663250EFDE93A2950D18BF736BA691A569EF05C6F08E5011EC131E325972587A0A1AA09905E43E4A98B7A7CC0BBBDF7CCE81E1C488A0FE07CC55D31CDD3A4DB4E5CA2E4A2360264AB48E67EE951C67BF30FC6DA7263E453965C3F92B2FF2D8FFA63DE8727B0F783C280802CEDA63CBC581020FB63AF3F1CD3DAA599C9C4E53B65C415261E1E8C23FB2A79B170B83E4BF60957982A93541F89ECA5A3E4E2BE3C3200E51BE232B5BFB85B8EB7BEC8F9897E9A8C87F1274C5AE00758D3CE348F79E2287A7A41BCD6728158BF66EE3416E2B073E8745CA054BC8B26C8C8B5470877C26CFBD5ABA9FD670ED92855D3C771A8D01E1AD6BC51D6DDFE26243F13D55BB9AE932E6FDCF6F0CB4A94C6337E52D2AF65ECAE00F0B70AF0CCD8CCAC7547FBC50CA6B8A666E7857E1F1B9DB742A3A6CAC2A9871FAA68506739954762650FE6D84C08D7251D9548ECFC4869411E3486043B31BC5C2047CDE3DBD64BBFC481C6886CBBFBC8B7E1FC7F05A767685C2C3D75451BF43B98439437D19F171A144E9453B0B57D5BB9DB103F6D44AFB48F9F72F2E0500E68E5773DDA07A5A3D82169B3A55BE707CF1F2DD54374D9A2C61D9BED75674873D7F3F04AB8849C799F1E8509100ACD407D14EA3B6437F259202FC2768144B25D2A79CE62AC541CB95A921D35CDF9D288942D2227C462FDA656ACAED53DE71BAC545302E293517D9F4CAEAE61DE48F5CEF5005D9CE116B03D5C61B419F35957F8F3EB8EB3C8D798F1BA134E74A05A081AB6922E95E00F97E306CBBA2C4327A28B134EBBE663BC6123963DAC88F9B6F9169DF741A5D47B37AFD1E26029FB2F2F569C383BA97096120838030117BF69D576F5B55B728E4EB34EE82C8C75B4A936A7555BE2CF2DFEDBE979DFE497CA2FDC5E6824C321C684A27F0759984C8F8BD82CAADB478BB83D9BB8E7220730BDBAA870690BF19CC5D172ACD7AAFCC9A7B31B7100A25262A0456A59B1890349218A19F423400F9AFCE8CEFD4DE7C112875D41EA6B28BAD7BECBC078A6FE7584CEB08498CD8416F9AD86A9CB7A013E60BE1158371DC209B622D7783A39AD2196A4490E7C487F33DF846FB", context: "C59061A1C1C863FF67208532B0E00F36F385919839B33450D30715BDC663DC1A9FFCEC74DE637C819D5C29D83A65B35FA78F37C9852B8CB20440053D4A015B91F9BF97643FB7C62B4F17C4C6663890D9455FBE21F4D5DA36602C2BA48ECB9962228F10CA3EF9BF66B12C9E6062EDDF2FE59409E4", signature: "B032D7FD4F8CA78677B53DEFAF61C226689031F10747123C106A46B3938B9C7A2A0EE99B11B39E7110DAE2C13B5AD4D35299AA6F2B7FC16EBA8908D10B438BA3F521F49D2E52342C35842408E925E0F62F5CB6F3D86BC4395AD4E5D16BB29EE0ADCCCA73A066DC212F2BBA5F8F842143979A23D5B6472F14BF82F3CF99DDB695E95578A77FE18736F04C309E873FC1D39C505889E3640665E509667103ED2D73A683EF803EDBD465425203EB4CB665B5AC645FEEBA76790DB2216BDB8966E35DF2ED55102B66571FE7C1BB8C7B08D29200F027D4C0FE285621D1F54719AEB5574A296F7C9C475BFA5A27C4C509843970925512C8859141ED83E6E06EB5370036C0E4786F31A8B3FBFA6EAD3B4A7D1E1288A6365CAC93C5361BE21939D6E9628AD0628F804A54E0A9D48D4C15646F90EA727A0925922F9F99CD6A8290E24E6104582566F63EA80102B68A4A40EE12A66AA8E594DDE6816CD56E2FBCB1E357CE41C02E0FCC757A6C6E66020F40E136342D2D08CB9D4C41D04344989A824836654F69138FAD4EF01837488072D6B7A04A89F43CAC269CA4165C3C6DC39043F4B0686AA016977F079C59EA6E6CCA005498435F6D63BE3F98901F38F00E735A6CB43B679374C5005E84C5891E32A2922271F1B52A314107E4A064412EAA58182DDEC89797157846E6B1103D8F02997E3D2D8A74C63B4F99ED1B61B504B6D723DC109ADC15E2A1AA1C019B6419EE36F4641259A425F19C3B9DF1D3A1BECF765687E609B898377314F441AA551B9C2B83208340F28C414F6DD07796064F733020D2BD77D8433E2D7944E400E6B66383FF3BA034869D9F61451CC124C9A84643A290E1046B53CA1BC089759AC1DF0CE6CFDF7BA60B673AFBBA3DCEF5DA98980CC887B6818FDCE87FD4143C9394FA6FF0936EA9473528934E8D0BA60A73FAE247F6AA2EC2BC69E9E50954081C54F6AC0384B6FB7EE7047CEE37220B95BEADBF19B18B69B0B335E37DE95E5C9C99700837072B17DB82B73F6B0E311C167A713617EF735162EB112151F7DFE84B6C24892DEA2230DA26CE3C9C3136779AB512DB0050CB19FDC7CCBECC377951B5CE668FC1D06CD5AD832106C7DA22DD8AD35036FD42AD238267A7C6920627A628795E99DAB6FBD1606A0A9C87038B1DEEF50BBA469F722FED8489F598A2312A189F626546A76770EE0DE3AF534E492239550FA55159C6D789D7C6C9B3FB2BD7AF8FC714CAAD51102A210F94051D4BDD601976FDE2C4978D16410970D99602444AEAD472197E069AB77763C4995B695422AC85229EF9926DF3CD091FA70D592E4070D89738B2DC8C43901E4812CEC46AF7FD6F8A4868BC19D1FFF4FCD4E80E0E430CA4E0205E1A9B01638A85F1C1A931542FA69F9289BBD723B44C58CE9D0329526108A52883B70E81A6295603222C4ACD71E1C8D68F2BCC50FA9214AA3553841A322F10B44A97404D554977ED1DEFBB894F07BDA569569FCB10CDF3A3667F02959F0FE0C404DF2F58F3A1CB95A042016B3B0656F1ED973C16CFDE29C55784E30AB0DBBC3932C7CBDD081538B67A7F4E94C241DE545C0A2F220BDC7F2E94FAD2B34497E6D5C1B754524975281AF7F82109FD9B76AE07AA9348D32194FB641610635BAAC975399083E8D9A9F8402CBB3A031820B811CB0E0AD354DDC05C74F711BF7A526FDF9BFDEACBBE7652BE935B7CA78A9382AE1FAE89AD13F9D04003A6C1F69EE63B8B1C5B6C8D33BEA6E63BE146BF19BF860E7734072D019EEF6241F5B644952AA63CB99400C8AFC6BCC33A4C3B691650E975ADC22A2C9BF61F7788E0EA1732B6C1069DFAA023B1CC63B38B3609B68CD66B26AB3D53D49E7F2CB06A7B6862786032C70FF503187EE875988B98E06DD9780B06C08D29E3F1DE18CF66E6E5A195B9BAA10C5BAC5CB57C34AE240CF89A13051C7B04853C3F3085A23E53A091C1E46E94DDDCA68A915BE23B877BED2D8BE6788A5B90ECF81BA3FFB126AB196CD5DFD83066D3AC3B21E5637D63B265D1152CAFDB4657790D39B6EE90F9B2EB77253196B687C28CFD162C13CA50A2BAE5728468C9310B77A91118B8C6DC62CE2018CF572E82F169531686CEF7E105AA6F0C7FCBC4C8681B9DE81C9F0DDFEAB23744A4E1A7386CD7714CABAB8EBBE8D4F10F28574F7CAB5D7B04389DBAE4B12632512A83E0790B612518501EBF7605D6D8FF32B014D686FD6E4F9636F9741367C3A8A0ED8E8F12208D93F0CEFF1FBA1098717620AC1ECE7F739A101BE90040CC414404F82FFAB5A871AD21B7F36EF82F1D6337EEB479053E1ED62526D0586EFCBF5FDD4E591EA4EB088BF54FFBDAF92A47A4BD7C69639E2756B22E8DCBC7F3CCDED1C9DA99A5FB6BB37D40CF3CC82998F54CD84D76D24B151B3F50651CE988C6619DFA6BF5D2508069E360126C0037E850AD1895D4F16E510DEF7660B523D5BF36A1DDBCD897E60D943FB938494B04D7A0C8F85AF060DA0504C10BF8583F0829390EAA5E3325D49867A4047F9BC06391D1C7E7E01E2D98337EB660025334DB14EEC63048BD010C17B7DE6A6D0BCA4F5FFC542920E2ADEEC12F376B4B951E9822D1C0978ADD2A09563E006DFBEC036625A0819B21033E373658CF72970761B221B4E66AB268B42526C5EFAD01C529099DAAF78F758FEAC17B32441B5FB55E2551D91D1D1FD166991F115B56ECED7758F531BBCD78AB1BDE3B83DFCF613E54DCF29F9731E03BFC29121A4986A7FB41297528D58FF9D7EDC7E817CE6DC6AF3CF8431EF11D2DA80BCCA385FE2D98694BA8E1990045F98863B08A19949A650F565E56D5B821E5B0D5C0F78A5F4E8103CCC052BBA966F53126B8CD8E00E698683E62332F12CE822E3069D02D072924536030C182BB176583200E37977163FF9C0FE81A28114EEF78ED430EAE325567D9ADBAB8671926ED1090DB74EAC96F06EAE81FE761F52D339B45A7BD16C7A2731459AEC286F2B5335EB79C596EE82AE07887D95F3E95A277088B1A43CBCD5B7B89FFE6D503737AFCDB2A33A3DD8B4C808108F8D9E4D5E5D872F9E55083F3193E4C11D55BD16D8540F4B6B4CC94FE114033F41F3EBEE10780F8792B8802B147FDD26A7716F7A4E5FEC275F79035C44BA657994656DA6F2BA5470AA008DEAD4DC62E653B0ABD06F1C255463AEDCB3A249C1E9F024BEB3110E3A84F20B012BE3082574EFC6E82DBC8A78496E363C75AF6684EE005511123F066FF2DF2AC1BA64150BD230B357CEE1D1C3BF3D4F69577B66AAA9F52245F97F269D1A9BC2A84753603076344BE4008C3E828B72A9F52C58EF0ACAE8614B4AAEAF44A40F8483FADE04D6F116F2816639D573242AF36715CE93BDFC4F2E58E01B13034B960A3B42338AF647083BD60999A077A1F174C7912BD021C32B2E6A3295ECF61873EDAA0E186DDB1D6F5A0C710F31A7F9BF7BF942F283A7C2CA0DE58C1DDF2BAA66B7358E6AAD671440810B183588CF46EF2F296DAB88C92E4AED6518B0A1193EEB9BA0D1773FDDB4A816534C3ACC3A7E33C61FE18B5531651F79A30A4A88F32AE1377EBACE31886AA4496519C8A15CC999C247C62A16A7549B883C311D397A6DE92866112362762CC837D16C9A2B1E5A479DD3BDF1C132DC77E3BCC97884C3F7B57FC6BD104F06B8239B7B37DCF39A61940501FDE2BB178D1AC34667452F38F233EE9A1F8F506DB03A00A4F2EF2216937E1FF06EF779524A606BA557CB5614B215895DBB87AEFAC9659BEB6357C3C7B9A5343AD97B974E74C653DD29685E3954AE0A8C324FDCD5D1B366F1D3EAA8BB05586390540E1A248925980C3671019CD4CB0072E255A81AD6C45B1A0914595F8229A2947D170CA8197596BECC6EA4037FA4031DFE1E220613A8031579BD5579CFE4C48F6A656073D6BCEF49B913919B0674BA0670095C27FE5B56005B83218EB512C05FC12D5C5C22DD3872C3AA45E114F076D248C600C54642A52BF84F4742A16035FE27025FDFC3C476DFDEF523CB79FDB9838691BF60A219AEA22BC151A0907C2DD410D3E209E11461D28E86BD3A95250CD690024CF9ED0CBCF2E5793904B13E223586164A99090BD4D869E60EA414B17CD7B6D0F2DCBF6546ABDAB9869DE8EBB2A5D4CD16DBFD96E58C3F46821AFD5D4097E8CC732CD975AECED255D241BC8AA35A3F53F9D116465357A88F6989184F650AAF34FC3D8BC7032F63734426848C30D91D765401FE3941B1C032E7D18043954C7D1D2B2D52040234923723395946D5D4874C234130774931C92582FBA9FCE9DA706657D0758F563E44AF3513B0CE775BC99C0432D7F716AFDA6D981902CBAF21DDAA4E6C180367E3D1460B49CB7C0F49BA1058A166EA772F7081AE990695E70628E2CD07F009CB9C345C1BFC2EB82F945D511B6638375E82DFD21B522DFAA2BCFA2006B7F3411C5E74FF1C525229F0944141F9C2F59514F647DAF6963D106183B0F8F7C7358BC4FC0B89C978904331AF076761F491DCA2C57209161D64DB13DDA6E8F02B8D9A41056CD158A13F6BFFCA6D9132BD551492F166D930E7F7A11FE52D014858032E94469C197FA5D2CF13597DDC7628F55AC237C8062766378C9C41C4C0973F8029EB02DB2CE9EB3845F14D4A43181DEF23537EAEC861FAC4FC5C5A72171ABBAD9E060A4E7C6408AF835D1EBF97A0A5CF6D08F84BD26E26707EFB680162DC18E2F8062B623EFB7B5C5239327684F02E52A76ABF52C2D0D1FDB7033ED71CE3AA8FB617343230733EA162E691D8605842FC8C68B0EADF0E38D1F7E2F9C39C94D589B76075344B8B6B516459A7F935F1CA3D70E12FB67D65D0E3CA455512B045B0064A7720B0BBBC081E4EB3B0D8BDE5929CB248D02E1822440E9CD8F189BD7DE36FF5CBAB399402648D4C3CB1A4C06A205312EB9B56CC4B1C641684FC37F38DB8D78F12731C5A6F0F08C798A57A4E40FB5DE14A95F5F7ABE94E1D6AB43BBF4A6D470B8DF28EFB26B5C973F81959661EA6E1A28AD9F6C03A4AB8C342C83CA10831C62BA04DE3471263D2081C1F8D476AB0BF266584AAADCEDD162E75DD6803F5FB507514371C504CE4A495109D2F9699C9A8102B433030E6786BC9782836F2B04C986D498A049F0E6F4EB29643DA0489B5114BBC1F45209FB886404966F4EA39909896EEE4FCC74D60C387B0D3629D249ADC9732245E36ED74678FFACF14E0B14859420FA07C22F41CBF0838BD544E82BA0446C51A8B04A7DE01A8DA9E2F3A6F11E3E844913BE1751026A87C158B0BDA3D5F239292CF6C0A245CB6460498EAF3C2C6D79BDD55A69D70F25866A72431B29E3E84E322D0B786B707883E3170819E111330BE1E14DACA974E8189DFF4791625B45363DEC4A2AF6B4B10AFCB3AC7D5771D08CC97A1B84452E07D67D8CF1806209C671B274E5578EA16F2BC8252CF76AB0854830CAD5A651332272E7F65018FF466F0481621C4E59BDF4410444CE72F64551715D3B3C4682124B6BF6041949A57122984BB0115AC1A42C9F0DE9739251F4CC5FADCBEBC476006FEAC0365853F012438D3FB9CF0D10AEEBDAA6B3F96AA50B726814E37491DD41EAC0880F1109BBE87DAB26948AC17FC7CBF7DEF96F93A5EE388EDA095D0E97B4435079E6B414C94BFE7A1E98A5C9E6D02F1EA60187E6E60CF65C61A381CB32AFB472CFAB9C5BD3B984FD3DCD78F4B9B10903222413A7F45E82566F70762CE34D9F25E91A0C7C26464AA7923DA9455AB8501121F7D30B9E0205EC69FB770D7BBF26A4A651C484B8766A41FFEE335BB77E0585FC78615241AABF0FE72DDA903747CEC49447AB28C14BB18A46B235F6DEC8DA773B6F63700709E873B24521EFA323BB085EB23571D6B900AE8A3DBDA5F0A8470B15589B6D4BDC0D203B9D4A7ADB54E9C8EAA937FE66B7701C53AE0665C9FAEB400093E2781B7DCDB48CAE503B499F9287EDD30B977D8E8CFA0D10292DA6F05E21E8378D57071857688D868125F3A27755C870EECAD9337632E4D634DA2C331FF1E2DE1BB3AAA18B56F236797C0D293AFA8651F425A34AEB996EC48B5B4145DD478919A7808FFB3089164F395D6D7294ADC35A3458ECF9203D5E69D203318FCEAD80DDC03F77B8466FE9C629DDA5DB0C90051A19B758DE8326B799DE98A7E538FC43631E4D466043D210C82D11CB255C7B9CED08CF0E0D22E57AFAAD99BE35993C8A7BE006F8DE8BDD9AA03EEC7A8FA6DFEF21AB2477D3405DB48238F7B41F099673D8DD7C113BC56F65CBD837E0E07351B89A7A996C9535586FC7A1361B23AECE30E793EEDAF746248C397D99062607454EC9C619F18A9F87C462FF2B8E5BE643B092023B826010B594C2720CDDA411A3D7E1FA5235A1B7015D19452504756316F6AA6E73EA1F13CB4E7B46CAC1A4BDC7C39B51F85192D4431127CA412F804B5B17EDADF3990058324F1313579FB2791D4D20C10120314243516D95305568818E9DA8B3C50C1119308C8FD1EC05124477A1A9BC26525FA7B0EC325C676E84888997A1CFDF021D2C323F486365989A9CA6BBCF07242E3E6B71F2F7000000000811192026313F47", valid: true }, { alg: "ML-DSA-87", pk: "938EF04C1D2EA271CAF9BAFA04C75511809C9331378945689A90BEB1E7A91CA5CA14BD085637AE8D290C5E09DBB154766486916B31AB2933F49876DF83FC98314137AB966BB1AF2A35A4FDEAF921CBED3E5C3211318DF505E03BACD8B943BEC1E00E94CE60BDA2B9367C22835A55D32FCC6DA6EFBC9BAA4794950D329BFA334240E267C58440C5A02DA646413D74773F183DA32B3B7C3234D7B9EB36309C5F48E09D968BF0DB81AACBA7C34AD7DD262609F14C7376149834C69AB58F0642D42D558AF1352D00A575BB3565B37AF4D739A7430BB1C59304C4589CA526968CB3AE0E42C9E5C476B8E9F04BEAE2D7412760F49C12529C40F243EF060B409C841A6477D00937ED185F7794A29BD294569482617D72CFED5C363506C77AF1364165CFF087135A7EC62D1900E524A58148EE1F25868B5AFEBEFAA03C91760F2A564652B9A286CA21E832D74A920D2F0380ED115812EF25A67CA23C3EA8640CD42107390954DAA9927A74AA328AA1CA4FD220C4A8DEB2A863DF92C7B3CC5E0C87719C8E14683066AF78BAA35D660B266A8A40D074CC822F97BEB3745C05227DD044D319290291D93531C6B57651746132C4910B19A38BAF685EA474BB78030EA24ACA5E7F69B942EE17D4C839392C338FA4D605869577E298BBBF67BAB8AF19CDCB17A843F5069DC7C663CEE4640D2AAAEAB0DEE0A79E19E39C4DCD322215D8D870AFF52EB7E82AD9AC3CFE512192B00A99EBBDBF6FA90C2010C21E9339D357ECB1EA6E5DF95BA029E95D00AD2D57EDC221C201B50377311337E55F2EBE836015987C08A6CEC85C12857853BF9EC4CC89256025319A5B11CA7B76F59DB9EB3FAA933C59944295231F6148872EAE7755B0CBCA0DC020A910FCD5F9D871E5EB75209703B2717E8A40024E4A27D6AA31445B29ABC402EB8263BDCF4F6E017159CF1A29467749877491A61A3768616D1BB3ABCF4E14FDF204C44F4B06ECFC4D6B2954CB08F39827E8235CB697BBEE89B95A247DE0DA1AA8AFEE17B47A3B3730FA42CC30848DCE2C1E43C5DE086538864D1CAFA20DF4825311D5F5F940E2FD8F3D0D348ACC511B9E7AA9D8CCFDB2884C0FC4E957678A0D04B1D05EE4EC2C1646FDBC43E8F6912298BEDB660311BFEAA6628D62FFC20885CB7CFCEE820E921E7ADC1BDE8940CF1CC9ABCC5C33CE3421F21731B895F9CF2ABA95BDDD1A76F92A926C320613F01D9F690E6E3C11A8A357DEF95327DEC59A4446577EA8344E16ECD5090B73EFB0EAC15ECD3144A4BF586D5AD41D4B09027E7BC7D00474AF8D3B402BC7127083166FB34F78D23C37754B0756E74FFD2BC5DD04E487A328629CC9F6EA3E8CAC30057E3ECF3AA3C78CDA9E980818CD7CAED1652B412B33A28E271A93A8812705F4135C21EA724E1173350C4D938B1EB496C95871C796C4679A6E272D548E42872080D27DB85BB25F5322EB19B3A1B4905C92FABD055102E1859FADB3500EE1DC8864357F4C6C5CB48A94FA3796395B1808FE656DEC76429B1A6F8A728DB3786CB7BB8A7C5054668E9D2F615964DA52EA1EA1554736E3E5E51AD1FB5131B1620277CB01618D14C814783734EE4009E0F0DFAE7045A52E58ADD58A5E328E79F6BE114EE910829E716F76C7D519D429B1EEF6DBEC4F854DB3A534E17CC6BBAF9BDB618DDA50C41F75AC7D9D912946EEF6C6438DD1501E239C5B979C9B49A1DACCE17E1731C0F606E1D517EAB31CAF6AAB1459B38DBA2EC348128431EE8E1210D5C81C22F0E2F1F310D07FDBB022A5E1C44FEDF45EBC7DAEA8DD128B3AE875A37F45AD1D72DB9A89D24A81A563CD3114BD286913FE2D33AF1B6DEC2174C40CB50A3244C2FE07E8BF3CB16A4C43CC8F2FCCD41A912EF58A7D00FD52F39AD37F8F93353B62FB51A4C67E97F1B1B517908382AB266BA9AF2FFBF813E367A13B79AD489CC662B9A1ED7B0A6D6B43B419D3E97209FE5001420678837189A4C9083F98471E0BC4B624D28288F30A5E6AF1A91CCFB61024876C1778C00954FC157CD783682DC2572B773FF74A33E039068AE09957CF42BB7035BEC11F820905BD09C5A20ED6F0275E10103CCE8C292A98206F261C277E91235813B4F1D0F8103F613E7C4CF1A2E945B768F4793DC63ABA1EA785A4478CC82CB6A8D835D55B521AC3749CFCAFB27992882C5DAA70AF0D21D722EC879B3E642D047BE085EEA6A750144AFEBEBBFAD1B7E02D32437C1EF19AC01ECE818CE9D8FA2F19E69AD29A1513F75DFF6904A4D37A4D486EC02231FBB2C0266A69CD69465E6D5107B7AB877406178BB587B18817B24D03FF5BCD68C0A5523A89AB8DF0102785965B569E5143095D6C61054F81E4F8EAB288EA1A7A672FD93F378397FAF5699479126C3D8C5EFF9204E173EAC311BF43C9A5149DF2CBA14577CB3FFB9A021BDA8199C52C65ECFAE8A636A684F05637521BCC3E01AD67C17BA51D49E90251FAD89D472B788700414A67D19EEECB8412528A18A40BA13C6B83FE74DDA22EA7F372A4616CA647A7030A2A45C6403789CB4810C6C541E31B0D48BD62ACC7B8F5AC1F0DD75EB7FCAC57562B25FC2511E2979B53A1F465E395975A208ED3B6314819846A710435BAF54834C135A205BC23A361469A0EBB9AE592D04053139035F6B004F6674622C47C89207057F4345D895BA6B4365D3AD6DFCC52A7483E6B93EF5FAA7A0ACE5F53233CF28476FB86E2C1CEE28FE2AA5CEFF9D513F2B10DFA177B78ADA1AFEF8D9750639670AB333B188E93C7E270D8FADFEA62FA88CB8B191592AF493A817AD2A7D1D2A7E7A6B904B9972BC625A557EBF27A121714FB78BEA1D6344FA031BE768453A6AD05AA37C144B7B83BF52070017B59A4DDD85A5F34F46B9441BF49EDAD6C3BD581DAFEF2FFCFFAD9B74DA6D2AFE9317568439E130AB7A8BFA07D037115E7E63AAE04E32C3D853AA12A09B6943D5D02C5009B5731CF9C516A6BA1536C13DA092BAC6C80225BC2DB3872006140EB5B65CA1AE05CD3BFDC70723FC02EE48D67792ABB77F2C2C1C052F2CE8081BF6C3C9FD286D08E5702CFB003E30B4D7690C227796689E628CB1FF629F97C4BF8500E36B0D6E6E0B581C3103963C14BDD9F91E5D208B77A4C7FAC66C5C48FF1216D50138B24A2973CFFCF6CF2E2EAF01BFF669E34DF7E632898CE9D7D0ED4B9F707B5A9AD77689E41BF36A6272E19B5E4870B46911DEC3793A1B52C86E5CE88EFFABFBB53FAA06570B98C60BDAF1DB0D01BA0BB47735FB630C02E570F08859005776685F95A9FA108FC657AC44071C629003129DAB67022F8D086C13772EBF62165F6AE3DF7619F0FFB63990B48635717E8E7668FA89BFD9DFE792C5722EBCC7A093CB53631054CE2AA6B0DEC40F585E99432081026F67E936AFE5E2B7F1E0CD086155185324F30AD729E370AF0B6F1219A31FDF21F17B4D60DC7E17BDED411E3462AADD20898FFA2FDA510B3928497AAECCEFC7B24E8DB326AEC363EC4EFAEE247827EC3C6F50E7979ED9973839F1C9C6455BB86310664477684ADA56F221B68E58C6369789FBDD80299C31A63CAC142591894B3CA9E4C589EA337F8D34993F48058D7CBDBC7E1B2DD214AA33DC5577215C70E82F82920EF26B7D8AD2817F9319B054F77C79F032B55D88C89A98AAC8BAADC7BE9F6F903BC18814EFC", message: "3E936156880E38A183DB3AAB07AE9B5FCFE7194631116441021B24EF60FBDC0203823949EA371623F20B61C5BB2804DDF8619058A07F1A78DC4B8D9F322BACE5A0F6D30B8C93C06040B9C64B8A418C90BB561B0DE07DF9D78DC5DDAB9857DCB957EB0648B8BF34136E71D69956A83EBAF726F60FE404D0A73F8BCAC0A72FD217521DF4C8FC84B6B1660012B1253862588684DA6A6F2FD64CB302CC6E719A138022FBD1B901C43FD190653EBB5184AA0BFA3B5ABAB0F41323D7F58C3B554717A4BB6335CF445D94E03F8A5F8252AE42403E22B6893ECFE458CB151795A57F5CF0E8916993C4E82EB0C4998A944DDE39EE8B31BAB237003525F7FAB7720E597AC91FAC608C9CCD72F8D5ED8974F4DB53828825EF1F487B9D491D066137E1039E4E0D7E70A061C2147A51032ED449532B59319876ACA788488F4DC24EB048C3FB03C2D2C71F35841BFFD296A7910BEA0B6CB6AAFADC076120D59EA5257DC1E611F99439BF54C0E2032C757D0EC85DE635723F10975ABD903D8227870138B1917CE05F0577405D4A7C4E04B86D44E3485DA0DED60E3EC771FE0C7A1C9F3D3007E4E3C2F211BA8613494E4E5ECBBB9CB89FC6C4324095743FD270BFFE54A698CBACCF7309FC820F21D21E6C837D9AE1BE0ACEC33808DCD758EDBE7520DC5831B5D1CCF8AD7AA68662FFCD0F17EE61FE48919C57855C6A97A47CEEB083E50EEFE1355AE57CE2735A61541FA3A08153469D425A2FCB3A6710B748DA20D408DB82A26D906B34FF40A2C06791ED6C22E07F9CC2B85E67B15C72A08FE4BC8433C1F2418CC58000F00956A1C2E027AC089F9C055F5496FB1C0E67ED915B3E55E165A18F3EF50BBEE5DEF159B37B76194A03FCCD3A9EE9D5503136988365DFE1630A1C39FA71AF046DD6A44929E72C53A7EB53703DA15FFE9E9B00EDF9799589271A40DFCE1E049D73396F9A9D8870511E2F1118EF06FCA4E9EB57FE0F233DDC7141D19A394B83B8044277394549EAF69A1011375506CBF8B4792A52D609E0EA72B5E3877E0B613067671FBAFFB01D143E2E07EF0EB09155C94FA59A7BEA2024FD76EA635E2824A2FF20E8E75B94485A14A63DF72DDD615D1842B0A2AD60504F4E7B4E480B32BA7B2535CC6F0EAA9779F252FBCB3A6E9F4CBEF59619A34AD7CB8FF691F30D3BAD10727765CC291F52AF5B53ED842CE046E06E5C83B8432DF28B01F58F6059F3CDDFD728AC804F0EA841AED94696D5D9C01F57EBE6DA1B84381EF8B5DAD2610088A1E9C25EED009DCC55379E3D7B4BEA40DCC7F161E295B6A23515AC1D1B63E0E0EB55918016B58811B8CE7B91BEBA4DCA15D03DB242ECDD336AD9147511559AD0C95DF8C91600111A7A344DC0C8217B498ABD73B533AA3DE31EA78128D00245068E44B33A04D8888886715D80CFFCDBEB01E478565B28147C97FDA29E89988CD7B41DBDA40D7D2E0314CEDE4827D5E0C1460AC05CDAFA234BE9C0B733DC9C5764BA8455B0BD21F6C14052507F73FE3D4E307E3AE0FC465C0ACE7AC6033E6F56654E52466423113F80EABDA33704F2C6AFC3F6A23201A5B701E979C1FDA2E07EE38A55713AAD0144D2B13C86B3474683907869E4BD53E0BAC08CF46568E3F0BD7171EA7D88823E19A8B3F512BB6543F54FE2A5EE6052EFCE07DDF379C6A9F8C8C3F8ECF73D96663567C936AD22E898B305BB0F61ACB4B55D682813EEB7A6E2DE6017FB531948B15E4351A315AF58F71BCCAB1FA98759DFBE4C0640EEF4A9870BDFE5051903645F256496BA8C730164A81708983FB1C1C46631FEB8796E15F5FEDD171713010E2464EBD16B4BBF11BD0480AE04EAA76522F6F9062827C94AF6D0E27A9D3106E4571BF340A4D4B8BE6C592681C464E6D8787A481DF8582A17A48FA5230A2C6AE3864513EBC320E06B13F15E523F6EDA9CF4ECA707158C296A06B6608440CBB0CBAB65EF9F01DAC51F825EAA21C231CE0514E6EFBAF8164976E414C5894062CABD1320840D73EE82E4A79F1D5E030D7ECC40A0E70A89C3EC2F72638D83BE6CBFA0BDAD2F40FE0EA5FBF0797DE446BCD9729784F5FF03876B4261821B19E9735D2484631BDD7F165136A0EA91F5054DB28E7C77F61C914304D88AAE564F4446E5826E8332F84B56EA8EA18743075FF6F1B7D1605FCFF5CCA7B75B663369A4F3BDE3F1F1EBF70584EEDC47ECE939FB603EBE18FB420129D7745A7A387C3932317B8AC03E679EB40AB3146188A7692622F0D8A0669B207D7D2159909F01B9985064EE56105BEB38DF24B41BC07F4B3004FA7BF2158A9720D19B1B299F7DD9BECED5E1D4D86E219EE2ED2BFDBCF219994BF90E79BF886E3238C7C531F9CD250A22700DD918962A13733B7A83BCD0E797CC15F7C587FB2FDCAFF96A028294D95C70E7CDA489E5AE42BE9675EE641D2BA3C947C6D32996F2F01496BFC7D9E9A9E82ADFA1E874B1DE92E8205B7AEB43736EC144EB2B7D043B12D04155677897631A106132D88CECE8B57343D765A8C2326AFE375E3D03BA495DB72ED55C6751D6C086033C1EAE72A61F81EFE5C761F340A69EBDB94E58EA1D4D7FE14B330C6AA4580A3958E869D027B886B7272107C83E0262E2C60CAAE0FADEECA6EED62B2CD6A910ED90A0F6A28965C9642F52C80AF36DB77660E313B5469AD94E8BF235F11DB50AF02BFB36F579C2C6DAC1F17BD42D779823C748E2E1993CE8C6956F654F3F8B55AB27F6818C917EBF43C4ACF12E616FBDF041747C726031E6AD87C87438058A86B31FDD43EB67DA9844BB431280E9708E0AA76ADAC53F75886AE1E86729C37A86D72CDB9FF079655B1B3ABBE8E99CC895EFF137B38B62B38FBFCDBD51C2F6D2FFA32CAE487F5F80425AF63C79CE3456", context: "B967682BCF75F323A1E9E7E6CD915BBC3DCDF36574EF8E8E0A2B84EFE8A8B3413AE135191C8233546D6C97E4901A220E970F4D59395EDBEF8185AE02C9609039CD7800EF9FF2CB8A272DC450DE0F13B92E4E5079E181BA3BD1D50CE80D5A8132BD76F3A4D3505CE8882FDAF49AADC48D6DBC5C4A934EB0C11DD440FCDB54B902215FFEA39C81758A98E3C89142D70F12D1E73CC75CA291BC1A902548DBF5CC51C11DCBAABF9675A983B8EC240ACA52421C1BF1A7A57B1FEC09BE3A122BF9428508D35C951A2C2EC28EE2427C8E9A7A", signature: "F29610A8F609C66CBD804CDD8A344444E265185A20F2CB4BDD25EE051457AC680D16D5045CB9300467D9E6D929758538154486894DD1B3A8E6CC10CE8AD839DA37C88C01EF0A01A5A5973000EB46DF013F286F75E92CCDEC2E427AA43E3691A22868881E58BF80196DE2257CDDCA3651A803AA9FCEDEFF9D91DF1C9E0E077A672DB0FEBF15A58814CE2D43410AA81C277417A68F18529FCF793E8A1CF388BC277B8E25D793E3B2AE7A63CDC769915323765FEF236FEA2FC5B69C59D411E8718B8B589D4D43529B622FF5DA1F7EAD95371AC6F2A079F55163DA70C5EBC62057E88100D79A13DD707B8D1D4A68CA2B83DE6A9AF9CD197E10EE3843E18351A4CA53C39655102F254C5E59F89A3B4836714AA90C91C5EEBC0737B5B5289C232036FCAA721E7D979A0B791504A0373BE69184DCF430AAF8598C285B773783FA5D4E7BCCF65E27DB460411E1D573EE286FD162ED18C6FD8450E175703ED833D1C72C3229D63DE8EB746936B2F69284C59DAF08F1438AD86011A44534755BEFC2942FC67C6B985C2AFCA31CFC0E23D4AF948393101C40E69EE48A9EF45E2FA3E4BEFEBA2C5C71C10718FB4347D6C013862283A01E32B89DC8DA2DFD0CF1C898861AC399CD5CCFDE27C144C659D57D19D8606C7F9146F29BFE100E937D3F66C4C887AA049651C979229BE6389FBEC68057A470668C79F431BAA1CCA3D5E2F65AED35AC5058AB29EE24B388780700A99548D7CE28B1CA7018EDBC7E35064F2F74DEC34E626B8B875291D69168AD6C9702DCB63BD973CB1C18443A013242BE4C981FFF1A9CEACF9C4E08A79E2383A0C468B67B9F1484D2F753EAA08227BB5C653664B8FF8C2EDAA87E22C712D410DA570DE245177DBE2FE6D03AFB61A1C90111B80DB0343836ED7C6F34B3CC822FF33CB3BDCF780375955C05C16BA011BCFEFE42F3B92629CE97296A5C6A4CB71AA73E9DDCA642788B289885A765E66D3E6A9D33B50B364D30F7173FA0C0F833213401F07657E024E7698DE7653FE9C32C6900CCB83AE1C509C65ACB92874002EFA6E002773A080A5C88B1273B11FCAF2E1D43088F0E12BCFE7BC7E9FDE4E56A6D283254967EE95491A4E55FD66EED4AAA0FF9031075F9FABC4B3CF120A0B4B2AA546CAC39ADB43C6C6CDFC2F475A71B46C8AA7B7C23E24E92AEBC90C6368EAEB3399C7A9C34462637980453AD5E9E4443943D5959672E2B38E8D8B7208F0A4CF60AD09DA9756E68B9493ED32ED6CCEA49441052777AF5DEEABA791BBB927C78BC9D98C793BAC91DBE84D2058CDCFB26E06004DB940E88D0C3B7FE8771B6FB04469A860ABC8B4B0B2AFDA6C40277842B170FC9A994FF810A24044C225B9509AA1761AA8A2A50A516C0EB3F0D23DBDAE3A27C44B2E691901194C8609C2DE8773F89A1BEC8255E963402BE31563D621C5EDD9E9218A5C22F63716EFD8E5071C84AB180DCD82D3194BB458321915F37DE5D442624F193BCA18F27A77E3F8C99028E6C6E11045095B3FD595C7EA2A532A41E88FD82C5ED46A7C63DFF1864796F3077AF66A00AAEAD02D0ED641CD9A9D3BBEF86887F4C5F1F35EEF28D264B1EFFE1E32C353010224BE493F2B97C4981E5689E894A152AECDEC84CECC401D9250E92AFA146EDBEACC8E6E93F81220B663A39920952D26004932AE31ED844DAC27DFC6431807263C5A4619D5B486155C935195056F4ED85DC5FB48FE769D6A3383399D2EDD924F731CD1EF2DE48B8BC1536B8902073B719CCFE834FAD5C5FFA9245614616655F158EB79A9DCC583BC14D3436595FA74ED69E0D8A1426C6AD0F4CFBABC026F43661EA8C2B55D6811E2DA40D42C3EEE221D5B99F472640B6865DD0CF263C4C4AC9B12D8E4E9E26EBADA28EA91960F06787AC14BF118FFBAE07FCFDD37EE8C80918CFB31162115EBD64144F903F5F29CEDBE6159952A7734ED45C7DD841D1EA13651925C7EAD247B25ECC1CA2B69DEBCD5319FE241B38CC7E24657FDE77E8DA83BE7695F72B47CAE213775AFF043E996AA2C40AF8E56AF46E3A3E66E808CA6E0C876DD1C53C485BDD4A879CA296AE87BD4C99DBAB1C44F63F2437D2952FB336E49F9E1E3BC2AFAEC56810742AA4DC0FF405DDFB78B98EED92A423DFD374D24245C8F84B99FE84016A5370C1E2A04578B8B821E72742325756E013F8E952D392447A68F25BE089C9E647B7398673BC6FD321135F8B404E28125E98BA9B43855704AD9E418A6D6A7D850C085A27D0EF7C8FB9DC64AB4E319D614DC2837AAC5AF48A80582FC2122F8C3D7745A1F8E7C6EF16E4900072F5A0DF2FBA877236B1EB6E6D6E62CA690AD35D3BB5951AD34D9D629E6D792B183855E4821D18564C441AC0D8DF834187ACC7B572232D8925A857AB39A9F262B6C1A42DCE17EAFB50A8E1A229A2E8DDA098B13766C5E20EBFAB2EC5E6FDDB29E4D70B1CBBFE74D4F1DCC0051F9AFEB096883E1B0F3913276457513C3709A2BCE887A4DB6E3F3CDC6D205706AD98E30694A387F8E7CCE75F1C63F15927CC1F5101688BFEB465E12DC3DAD4A63159CE1B94F6B86D7C0BC627A7BCF745A1ED4F99D96772E320B63E04DC16378D07094539BAC8E3D66B33F0424BA28D4AD7810DC81ED336C322F11D72EF7E8E6DAE6C38490D58CF5D2C384967DDCA221485D094B625974629E8B3CAF30283B660A322EA750F9CE6A265CD787F6877E377442201B46546A92A0A114E0BA5ED9D9229B932F3B9B9530B3AC50B4B99EB5C46F9CB6B694632C328473120365BD8661ADAB3AAB405C15BAAB48038A212554E5FE4F34C22F235A86E66CE7328088EB7CD5235C636D09ED10EB805266D29A5205163C4F1228DC80D45B738DFE71F408944D134130258454EDF9D9690B4F30ECEA35B13E13E50618CEB7EE7477F0D66F54F72310DD40255FC2BA7326E1FC05151EF9C236DC3125F29E00C9D5A9C1D9E7AFC8DF8AC95AF33F4C9268CC067EE5C09C248AFD989C13091D446FF8EE1DD92D15EBDBE8B74D4B822FD210D9F9F7A6EFEF432E848DCDA04A53B7D6CFF2475E2E51F0399EF6C3446E4A431B5DFF85C4F40BC5E57B6213D6F816F5F907231B1118AADA77935F51A0B9B9A4B117D4B7126FBE036AA0B1A92FA02B0981336E372D5DABDACD26C41B98282D81DA369C07942F835B0F1161060AFF30D40090547ACDC74642A94558AF3FC6AAD8E1D9E93B6C4AB6CA4A2523969BA6810EEAA7FFB83304FFC96445FCDF1B5C6A896431F1E004BD1369C23083187D32B151DF081F0041D8486B8DC46A7715266A5F9B51DE24545A2EA6BE7746EC02182DCBCD8DE4439259C0DF91CC2AADA152373ACA11664A48E3E271BE4B67A4ACDCFD7738079E6BCBA89CA5671099FD0F3B189B28290BAD550D6308E7171D6CB1BEA01CA9729172B6E077EB304B2A012F263F0362003A0EA77C84113D01AD8E14854DBBC4AA049BADABCE328F8A3C2B22E2AAAFA1D3D3AB028CC71F663A701A92FD76660B17705945E5B274857D7F3C78FCA5E971064D056BE1EB1B6BFF3538E10A009F53F519ECF3B4FDF4A1F359215FCD2EB2624744828AA1B8C45FBD386AD34A95F1248C8E785AA4B56BCD0CD89CEA7A23987C2BFBF248EA69E244D93B56E9410977B8708FB58A96D1D55D528F958791619A48B1742F6BD81B1C5CFE13A1DC5A74B376D5F0C22B679CDCF1B446E46DD436BD4DAFC101362B63617E1429A513BB7D96B99045A59A94DB77232ED65804491D141E4530A5AA640D061F7517A739B1125C9E9EDC5919949CDAD568DCE2229727AF49EDDBD54CC4147D0569ED4EDD3C9850DAAE7EC1F556C7B60C2EB6D6A371AF6E75C609A4A1FA19990DF629384521D0EC79C066C01EFF9C71DF3D3617E460AF1CDEAB2491C54B5D0DC308451E15CB704D221B232F0233A241D4CC4F884F005C78F2CD89D0B95990BD65B7B0F85F5E9DBBF6474EF44E2570AECB572038D366AF282324D48143A12F920483FE48A18A9138BBBF6C0F6A57704B84B5FA8EBF52F8784F5036A500DC96BE34DA9E02BAD754C8EE93412F180D08F518A14936F067258F138068F4BBDAEA798D0B4F2D02C412E6662C3A3E09F2E64A3A1057655C4E0DFDB7FCF5D29B4F357EDFC15724469D57A64730D5ADE2EC3F1F8D06C8E403C802E8DECB07B666BC17038B3D0162B35148FCE132A0FDCB7BC9E056ABB64EAB5B4497F0A3BF604A899697EDC0D1FE153ABC8C12BBF11B28DCB4EF7521A7BD58436F895538FA49E0A0C2449503AEB6F91AC5F5FE3771CE71F1639D46009916E8955B263E055F2D61134C5E71C6C677F03026151F8D74D17F9D151729AA6DD6279DE4DFB37D85B9DE5CF345A9C8F5CA3AFBC54C5E34ACC55957C2445DEF4BB2D69A3B2497FE5946439CE70E6DE6B376D4464BC6BDCFDC7D9A2382271D7B57711B4F225DD36062673B346F34299E74C009DA8A0414C0BA3F46180BC78CDE07F0C378F98E223B93A9CB24A3875E7143BE1A5193DB817E0428782F8B8CD552553290EDDAECB10C910C8FFA3F3399AB4052EF8A81ED5A0A19828EEDAABE89D94592963ED5FAFE284B93E5B759290B8E8BF8BB9EE7BBED0C52DEEFA0641681993F8A64A5C2F4BF83775EFC961741731E5C2AC1D8B13C9E1BB67B2AF2255EC004D8B80150DF761F7DF0B2FC6B7D5AE520A0ADE4855E2266A0ABC44DA0BF1A32E405C48E580B18DAC4B404548E2D7F9D8C07F0DB07974E77850B8D4DC03339C5478235CE83895F5470CF493D2E2642303BF4B104A467442890FBF06853E6D1F420291743324F5E8B0FE248B8BEF443C44178CD35756879EACE7C3FF36C03AB6C8E4DFABE9182C4B6BAC523C3C5340902F57C7C348B54DDA6C0BA13362447FF059F022128F17A6AC499ABE764B3B927CD13AA7FA870865BA812BF52D069348C5077C753AD3205D101DDA8FAA0BF04779DD3E371FB3ED861646B9A876F5C423AD4CEAA34B67A373B84B3B3BEA03A44F25D9F50035F82967B9A028BDD558BD229C79432D0768E0413B92FF1B616C8B297B1270878910C9D3C8C5E64BE844E67B5CE55F63CAE7C30E76223A95F4F7F1CC5B3B59DFB83498352164445F2F570AAAD664F384E045D6632DFD808DE4AC4AB3CE20A41837DC163E67735D39A857BF9AB95B8A5F124DE3150161852A3FB0D358E1ABBD65D4F635522FE18CAC4277B5676BDDC83528A93A4A545AD3A037C1428D502013F56769E5B8AC480810CE553EA7D0720749947FBA04BD8EE9C99F15389261AD59873DD96B861B99CEC8468545BBBDCCD7BC7744A36B0B06E1F2F62C79317A9DCB3843821C5C9C5431D7268AC1B898F678A0A90965EF516506CFC4DFD2B7AEBEB8941E46B67FBF10206DEEABC52FF0AD44C54DF5D7C1387C1809B4D4A04B7EE970592F50DD0A2000FFA377E95AF5EA5576A010DA571234989A66AB88FEAAF19549D94C5E661E7017FECA59A5155B9685647DF9C1BDFE14C0453460AAD7DAA50E4E39D6DA30B9EF322DA2AE93C0A09CFF8196ABB7C1E01BCEA869FDA769DBCB68877854A763F2AD8CEA81EA1A41BF4895E70D49AA7FE21F76FB9CD25D5CBB6244E9BF1EC53344D9E7CA431BBE57E8F24400F30B67FF26102D09957A87660328B491AB47E1D97ED89E7FE4DE63AB5490B0AEC0482B217B10F0DB06E2E5FC093DCDBFC1963502387F4D37982CBC063539F6ACE95D92C9AC79312F4B5EC246587CD242E7999BBCF5275F7EBB43F68FBEFE36C834061D924C806F66942DB51F5BEA8681B0C77BF680C652D0DD60043635EA58A3653B3AF2218F47527ABE79F655847B611DD9B4F8547F4B6BB30D993EB8B737964A60EE0A0BF3B9B67531F6526BF8A5A18214BAA60404BAE3D06C936E7A9178CA50FD673C9532FD1E11621FADE33E9C7F0A2DE3F30AB2BCC2964FF6C2816DA87F102B3ECB3CF533BCA68BDA452A8C02D03C67234AC36C67DD2C8D32D4FCCDB9019FA6769E13E2282EDAC5517BAB38CA2B9D2C38E47B7A4CEDD8BA752733DD26F0CEBFB23DB3AD244AAAF1F3A2616410DDA9D7BF94BE87003F3D6C1D9523EC98F676F8DD39C9D11D7CC3E9B4872E0E82BC44DB7AE5AF89ACEAE281224B19C0A971E7DF22B05DF76CF41E141729347986C8125306D06401AB4865DB4D13F70D08DB3775C0A4A7480C1375FBCC9ECB405DFA795ADF444FDF71A244E82E6B69C5C6E50E377F44D7F34ACD30CDCA26F9AC225F75B43515F300BBE539681CA19CCE7C60C74BE5DA5C630D107085B0FEBC55B76B00A242FD06D9709CD20AD2F85DADE9CABFA8192CF26D102B10A28302C9C539E365AEA735035F756BEC0F94FAED689DFDAA3730650892F1FD7340415A6CEC246151B26C934CCF8CE12835B88F11B7C414022D5F08CB81CE1639ADC3F6813F395188CBF10DAC223582046292B62F1698F9BFE3B3C8BC82EAA8D7D0CA14EB9BB031E6411615263F566774909EAA2A73D4F34D54708FA5B1E3FA0D1C41525D6B6E757D8A93979C9F02163B649AAAC2CF07253032697BB2F303647FB7D81B2F329FAA000000000000000000000000000000080C14222A32373C", valid: false }], slhSigVer: [{ alg: "SLH-DSA-SHA2-128f", pk: "502915FE00D27D5632818E554188AD7666798B6AE64E703EA7FCF505B895ECD8", message: "90B97FCCA6FCA2E1C8E515246E8CF08ED09FE67B45DD0A17DE120B4584093F1033B346F01089DCBD5CC48EB1861B5F5BAE92DD7EFDB16DD7AA8F5582B9FEA657979B3FCDE79F21AD1EE42DB2B4B4A73495C4432A61D6AC73812E8F3137FAA1897743652D4FF420F2BD3E54A925EE053AC18D7D5B881D9AFCC98FC10791DEEC738E52A1BAEE68C1131FCC47FBD375024335210F246E2FDC18FD539611073FBE043A281F28313B5BD1B2EB8A653598505FA1C9474FE2279BAD7BD2F5493974FEAA317C9424D5A40C7D70F24C09DD57EAF29DCF8506EAEF81CE4CF5CC3DB8CBC3FEF568BC208AED2F26CF323E64F6E8A34710AE14FD72F413ED9C1E1104CADCAFAF5642F1809FFBA1B2CDF8FAFDDD1EED5EF9971A687A1A41E7E95B1B2C9FFC1ECA301B82E4469CDE2A178F17B4DBFC49B74AB101E9A7DFCAD927381D7D25B841E4ACD6FA26D63810FB80C14845F3681F06D940E4E1E0CBA12A42581D56975FEC5FD50A1DFA0222F82F93E2B548090D32448EB5DC111817EFC9D1FC49CE68A3DD3509525225ADAEBBB552FCF8CF9472278C2785FA7494F6B12830CAA9BED84A2C8CB24ABA31995AC9892A7107C93F1F937ABB2219942F8F7FC483EC7F7637E5275AC638EF28EDE2AE411A2A0414BB3514AF41E1A4FFA4F3C4A172A813479BE3B32E86C2FF54CED55B5F22BE87F430F26D97341B5AEA14AD1CC58CBEFE4942D000A21E340728CC48CB9CCBB8ADC1B8515F71F155189B86D1638DEBCB9D99712718CF8040468F635EED4CB7E1BC773B08912A586F705AA080E265C46B86B995827D8830E8C94A7CB7E062B0B91C693728F97285331CEEB048B84A8BC24744C19D06D34AF39F347A175D745E21A358CB6E270CB048579B55C77CCF1D4361D92B3F835312E7D75F34A9BADDCE71B62D18D58EED9B738445F118BB2152D3DE34F42CE5144EBB2E595BC37F348D48B310E8CFA3FB7855051154D20E40413222B3DE472582829FFCBBD10642A184D8170059FC547587BC7B1AAF68B44B7700609E65030CA4490D0D3D452AB8F36FB47A081D8641A1D188B7EBEC6F908FDC41E68AFAB256FEE135869A9D25FD3EA767893FF8918D5E8A5A50BB02EEDAD0A7AA624369605BF9F47399AAE4CCFB2243BAD9C63F373A3F8450EA56AB4A727BE06B66994741F8802EC87733D012AE75B0FC067469BA3B0E43AA8462E189C16BA66ABD9341AC1E4A2F42807A467EE909B2CBDF6DB618E59DFEA845668C27C3AE42BDB2B91B6140906ABD8D4E5739B68910118AA43804295824D9F5813C8907BC91D8B4FD07F91B3D701872DF710976F32981EF94E45487F7BBB9B3379EB0A8DC9CFE57CE2DE00B00A56EF9C0FBE412D7109332E565A4BBE8A7E1DE13F9C0AB69D86EC483E186875C675539A03D2ED89ACDADF74A19814A61823955B43D7255DE0E36EFD47EDF8507DE4B66B0063E22FC961B854F9FBAA0C8424363678E66A7CE053FDE5F2B6FB552FD9605B9498DA5E6A0E31BE4405A1DED961A443432829EE405B03DAB24C2E0B200C6A9BCA836E2867895E92D4BAD7E42EA03210B21B618A653ADF02C131D7B8A116692BF9D08F0B82665EA4A29F292F6DC51C8A04CF118938547C598EE09EC62E0131FDDA35B94B3A36EFD39499DEE1946DF3500805C9D3043361A31BC9426239F34E8170BD8D5125149FCEA225CC99F78822C152C8B97C82B2BB6796DE5FDA0581F96133D669C73F4628B1724C95CF9AF8716B9347E423547257EA84BC974DD6021B37E5679278F3C61936FC0DEEEAAD30142E2C25DC10C9DEC8D64F6D8D488D24CF5137330FBF269D917F68BE021D48A748020514629563427AE516B916853571F50E2B3781E54219328ECB3F6334C3DF9F55E2B2BA7222EA98B92841D8592C5CAECBE2D5FCE7FD3AC4BF86958FFC0B9326FF1242E1E44DD7D4181F8F1006D8C9144B3B6EC7FADEB198D4A7084A0702B8384858B12240A7EA3AAAC0CB99960F6BB7D09C92B433DB8FA0448389CE7882A4E3A9152F729099B0EDEFA2937A7EF62C6E7580CCABF6615D67CB41BC0185D9ED4E3B4A8FC26DD1389D48891591434AE200951F9865D0E02E38E79D53D9370976F543D6C560F6B17E0DE69D9C249A35052F2AF30AFCDF212500AB8673EBEF2F3AD4BDBFD6487A1CF3901C6786F5E0D9CF6B8942F871DE24B52A2F3F7DFA518A757D937CFE69A08E622364E921844B44302970D576649CDE51AC1976C6DC3068893DFBD24A10F33030FFA795503FD0CE90E60BAE52DAB8714FED9DE199D17E19B8B518F242EC3A4BC7D3A02ED5ECBBEF9DA35844E5E92D92204ECE846CCB03D12E8D820C2F6E71E93AF197707CE8B01E61FABCADB29C973AC13850C4D5653D6F442D1785FB2DEA4A510AD18D23FEDA810393E99A2A580E36137D3A09B8C2E40C7EBB6F5769B3A25B84D6F5B0D2AAB7FB421997C971AC2AB37471499D797F2146BBA437DBEA2C9A9B5D6B36450B72B75D1AA378DA19AFB0A6975974045EFFB6CB2C01238A07C29ECAF3B1693242B21CE885A89D203A4D57DF3E4FAE88E78E5CC69D8907286B3D05B7C3B327718EEEE635E25B92ABB6544423298EB71D8A628E1B22E82138F80F44185453748E70816DF55D28FB65A97FAECEB1FF27AF555A1B484197F2ECE4336EEDB13C2B65130622512E1C6795BACFB325D5056C56ECF5547FC89784A2D29C01B4CEA6355C9583C41E5614A4A9C9E3EFD64AD588E5F82D93E698B0F8E7248865C2B621799AA5FDFB5DEB648470EBED20B18EB93B486EC7E64830DB5A90E1BF72EA858096FA956E8F761DE7ADEE75C4C1E341DAA6A772FB534D2C1EF93564194599430A45BDC0729C2550AE33B21512573A00CEAA2758C5F4DB3E576D3183D01451A9B2F0DD0ED2A1EC01FF6D67C691A499508D05886AEF5C33D74480726EAE24BE15FA53B9ABB7B716470516A4F9CC1FCEC9DBDFA89E2A4BFD7C9C84B5E8F8F128A45723D6507E65202593B2A6ECD8C05C0A796B5FC6C91539D0A43810E7ECBA09BBF37DCA282A38353B9661A3641C91B4AD6CA2A2F2AD1C22215BF088A3A0C6973726C37E8D7DC8AD1C6E0CD2EB3695D12CEBB1AE83F1307F720B37E0D7449338795CDA09EDCE905F1B2694331C9E2D694CC7CD36D94FF41120A14D2DDCD3D3A0912971189FD2A8FA229AEE78025120BF3914C4AAF52461EA6579DC86C8B2EA09AEA6944D5D667E0172C26B3B2A698B0D3815E0B6DD82572566CE7F0DD41BBC8DC618E19D5E68D519CBA22D4C49C8A8E487B0A28540B0128043E2A6227049B3A00EB503D34E02BDEA9B2176F0029B181CE0EF5797CBCB32D9FC2FA01C43603B42A23FE751D599D3DF486E50839A0EBFE40EE982BB8C55EFF616E96D11E1F648EBA5110EC28F16F663AAE3EDABC159C3594182028C4BE053A0F26678DBFD7EB3260A11DD5D67F1660175DEABEFF6E26C8FC56A90951C430D826E66C3F5286C4246C3D48E2DD988B3E2272EDF5962C207B65B91484FB5870A884FA6E61BD39D3045281EB20E98C8110DAA562C26DB4D295482978258B16A5575E326E5FA966E384345BA969C169A5DEDE9F9BA1B0CEDBF25917C8A1BE085FFBEAAC898F6A60B07546129048A62CAC10CB362DEB129004E7C2D8BF59DC2997C5A44F966E7971140C8BAD31B5B59DCB1971A4CA56CD044B811B03007F6C3B2377C846E672461EB5958DFBEF5E1120EAC2582C9400A1600C8AC1DD8C2F07A1077A0C43D5A060234506A46BB6D98E0D5EA832072173B62FBA9DE646958C24590143D57E6B70C81CCA79A04B2F5BFDF3D05769B08808E5DCF877B39DBC2B9CE551D4C7B3CD5F64C759BB100650AFA76E3BA3713271752EC9F7A2DDD03821D7DB7FF0FAD7CA38974289DA26B7D2DC7ED648ECBF94061CD64BAC92EC64A1EEA27F72E2E2CF85F05BFA38784E47C0DB5BE3067EBFDBA14ABE62BF7FC82533CFBAD822E6922DBF855508C861DEC57F95CA75B81F335BC7C5660510A254DAF8235B163DCDDD8B5013023ADA86A1074FCE05145AC1498FE6F7A60072E241C2BF2F8E6A682D9384AA253601AF19526DC6D9E85164140A878DC444D15187B08615B2542DF368E0372069286448D7542BC8F78823695674135C82D24965B4EED2897FD903451B654FFC51A8D9276709600EAA853F5A3A06EFB5994858B7DD89C9434FCB523763D54E37E35E6F462AACA5DA8927EE7D312255D111661A699C325BC1EE03D40CE4EA369803717C90D7001BB4B2F5EA384AB74624D83622996E51A960EF4747466058D07460393578462E0733FF89BB45924A0836493565B45E96D138E9C3BFDF341B3D6D3B7D8353EE90593EEB802F408A9223AF267B619DC60BF1E48C2308A06CF3B42FC945D8B6F92EB1ABD32BC04F7A5E5CF2632CD2E84A06B314337D819F3B2C69ABD0AA9EE68487DBF864ACA4791F24610EC344CCD59E84D9672C5D3DD527165777A4E074DC6C1F363002716D246DDF717052A9B693A30D8C45860A06BBB7DD69D1D111599195B4B779D770E32AC960713218F4B291E72888FD71099123990DA0E59C3685DF128A64053A9DBB2C0BFD4E182EA0C857C3050856F16B1BF9BAF217939CEF281878A0D3E14B7696F07F79698D034B15B1A03CD5C44FFE7FE56BB07CD18E3BA6748B52644451699398CA5754705186AA37C3A5CE4263B36BDDE4244ADF0F6147D4EABA14AD82D9566E7E3878BADB6309B58F8B32D50F902F9F00E61DA8D712D1431130D45B3C39C2F57BDDD293526BC401CC22F1E0A45904BE1550E745CED24C51CCCB269F65D6D7806CD62F144F44EFE72CEB7A24649D0E37CF393114BA2FCCAAF122D84253F0ED4746557EB391D4F84765A1759B7C3E74A40E7990521D1ED6EB8AC0E8488C5488A287F762D8411DB1608C4F32901B576ADA6A6497DC93743EA92EC0D042348596983290F2E718DE08A55523C75CC705AB5B031DCD23ECBB3379DE7BB649C2078353ACFA96C6B26DF737878497C6ED1D24E50A9349B8D94392C857A45510168F29EDE9B57AEBEAB5EE4DD5A6667F838A1D348BCDD9ECF46D0826E6807CA0BACDDEED031A500B52AFB2E3803E26E2697848D44510DDF47D2C073AC0CC9A9D996E8BFB88D0F7CB5E634468C25719FCA8C9F3801D160F46C967BEFBE6AF6F9617743A993ACEAC5CF966EA5556A65C3B28EDE93062B211D408C5CA352DF13248B89A0E1E9241E992F956332FEB170B939CEBEC18F827312593CDDB2460A5B32C95D56D6239F9271406E15794D8A5A2E3E92BDAE01EC71E25FD4817B956F07451EA0BD48DFBF5BF77CB0BE0164D2E6DAB873114D5F79D386A626858F970F31FE6F8A5C346", context: "F2DD7EDFDD0656B06B100FD0669F8068B7E15FF29719DA6CD5870EFF2C738798C228918F63A3DBE7FEB06945C91E589DAA74A003CD7733846CE282B8ED5560D556D8EFBE3D2BDD57E52C69CA9E474F573FFC548D48DD71B1E7CFBB41FBC014687B078D19769799FF02E9E13F291B5328247E7901BDDBDCE3F26556D72BE041C66B93E5F26F73D6B8FD126925C163173EA6E6213C8780FB60F9FC8C4C5097126C0EA2A24059FA0F45BA0081B93CD6E07EB1A76E3D4C50690ED43FEC7EB9", signature: "1AE5F902B992F12A057CD85698FCD5845BA4C60A5DCC201AB0C06FAC1CCA65BB2BFF653C6E972A715860798D37B2930C15643FB44C85C2FB21DCA8B0568D7B95C41B53E8792B3EF6977D802FF274941BA44CF5EDBC415884C2590D9C6F3BE2F3BF2D056583D4105502233978879D2075E85DBDE8253BBB5F62469A3162138B81ED9938A29030F4D5CEFDDCD8F36E151F5532A624BC4FAA9DE3343B1613FE5677BC23ED5AE566409481D4CA6306D8F8A2F3379B185CE0FEEE7C76272071CBB34CFF46D04423D388649AD3F773C7084B4DDEEA0FC1001F769431A9BDBCF15CFB72FDC73F7893345F871CDAFC514D843874E54956B54BD135A9ADFB601896A961B70E81CA777C952922A5B4BE202CE0C284EC06B12C5054FFCF0DB4E92EBE226AA94A0B1CD2A230DA1F575F4234C0DBF23A1E8F0FF075BE6A88CA277997BD4844C1C8FA7ED099E06E5BB5223A1310FD355C53EABB994C5519ABD7B81615EEA6E7B84877033866894C2FE2A4A323975A2B9F354798AF83B862C2DB39D0463EA6A8F4C6B856102F4E6754FB8A490191AB93A8F4C8E4716632BA6CAB779AC1C95183A9F9441542E6A4EF1497187AC070B70DC1A60E225F118312D85AA8E0B803D1752E23630923BD3FEB7A90E5B466FDF51303E309F7863D759F8D98D8C5ABADC6CB9BEDE9022C3311A06E3313A3939C9A1027713BB15C6B606B15F7678E53F0223D03145921BAB3657E00B54A3043B5FD2D536DD0A631A3471D3851C7739E97A01516A72AB73919EBC981458555869A7A6D784D7AEE04845F681FAC875EE09974DA2085EA31FAFB85D95A1DAC1CCFFD23B1E19B04776FA23B6BE36983B2C01ABD620D7F1A10515D532347C9B5D63274D1D2D6101C55C2F552F358250755F8247DD7F7B16A2E5983E7600B47371AC9EE8233F4F4388E71B02C78A5CCDF1EE6CD8B09815CFD0DC6B065552863A30DF7E061F0933884808EE9B3558C98EED63C7FD81C4CF5FA171AD47E16897D8E76EDE61BDEFD9371668A730897A77CDB6F7A262830032AEEAE5E31BE657A7138FCC2C85785E0061AC9801757ECDD68E7B0EE2C6854B9496A4FA2C54D51CC52BDEFC1C43ACC0A9C76213728C12AFA4DA76A4E341414DC09A27257BD7E0115E11D251968B4F635450FA6C7D7D37985150A59AB37FA9442830FB3901D8F1966F95715A7BBBF6CC7BFB9F1FBD234BE782A377FD3F86252DCF7B1FD4F71192FC82BD49A446516B8D3C2747ADD3A2304E2B8D25CE3E5F04B55B8A4E4DCF0151EDEC783FFD7D9578CDD251930B9AC83D6119B966AFF7CC0CEFAEB98260F3EE099BD685C2B86FD5AEF3BAA8DD06F03EBA9407277B2F8FFD86FBD9AE62C0CD043E7326DD6823F823D8EB07D71D9AE681484FB928CAAF85A3990DD656021944048CCC6EB4C0D218D929578F21A0945C0FDA17C3335CAFEA79E4D65D8507011F53E86D206C7C42E36BCC5E67C35F95207C6F43509028A270FA56C496DD43EB6CD725F3CE70080E4044DF973F38BA82297C7883C5E0909D40DE7B7F8AEAEB2C5A6E1D36FB0F5C9850191CEE42FD10012C16A8C1BC9EEE4BD2992435CFCA5CC705CF2FD338E86C2D967CD0D323E5F1ABE2ABA2FAC31A80F5B6B692DF7E2D273B7BBE5016C1924F51725A2486A377ED1FDFF9CBAAF0B60E945D2FF1D4ECA6C4BE6A49E668AAFBF7F676BF2D225845C1E861E3BB1F3EAE4B2465B2B6737CD891D75C5D30C0595F82D787749C25907CA40C20411DFC13F474B8FAFE33809BC9C2A0116820C791029C8DE8F2DDA07EDD8F63FE2DA3A6E70353EF6B90323A05300A6B5CA24A6C879AE963C20A4CBBC2BC1D80B86C639973BFFE278E42CA70D15FFDDD943ADC35E5950B1EBADEBC72727969080CB9280E5C3EE76C4273FE9E6D1BDEE21923426EF4CAD6F67D184E2973278E174AB0BDCE6EDCA55BBDA0CAB86B32FB394FD1C42F9FB399FC5A1B3FAB9731EEBD85F2B151F676FBE1B89E4CC9ADD250666DE0B0D23750159316A0B9965A171635046F78EE1CB8A4BF2DB80AA40F185BE242A6210ADE0DF01F0051C7F49038DDF075A280672025FBAF111F8F6FE3A8BAAC9C49832A2DDF0638F6DAB1563637578A8C01F5118F41691908A25A8C466C868B596BC5CDC77A44013318D50D188DCE804B159F2D9AA48007355C9FB5BBB657C558BECE2DC84B81BCE84A29F671C4419D39DC0605D03CE01CB6D6CE32C20ADE72F309ECD3AAFE58A107834DFE502EAFDBAB376AE1546EF2742BDFC46B47C542C4BBC5A04D86CB3F2BD93758792927A4AF63565F2D2362A7DCA2377D8DCD64F5E2EC39A22C0873B2345963C95C95706314B210B7DFFA42E0E4710BB8B7DF035CC62C74F2B54EE6DE0B5AD85526CC19D99139145A5650267601E51FAF30897757156B0D2A469F080B71476FFB6BBAEAF83B89A5AB2EA91BB69585D62809B67049CCFDD9F2405501ED323FB8D96FD93C25C0D879088835C8436F38D367C443E2C5F8C2232D94B54306D0D8089B613572B40D47EFA2737A4BD7378DD70036EA00B2061D2D28A8D2E4AC9AD5AB0EDB561942EA132D67BF3E19559781395FD96451AA5C4B7C3697DF3E4CAFDC687F70E01540D901035CDF97C5D8275BE17CF0671D607B68D8ABCEA579A9A36D192FDC70CB59F58586624E79229DE73DA7B4B8FEEC012B6F438D51765A8F218410D4845C36A480D25960531A54FA364444A68048D1F63BA2404311C529FA286346E16FADF31F00B17EB1CCBB66D7006CF573B67367CE8A5380CA67CD7F9E932B3519E99736F2C4D20219A084B7BCFDD807BE45BB2CAE6D9C1D53C025BF47A13B28A34681CA71B7F40584802A7A7759060C050721B3196BEBBD4A2BB333DF8312C4595E8869AC54C7FF7FD7B5461021A77E29B7261CF73F655AA51EC81082992144E112421EC0AFA7B6FF6B8CA2C4DABC84B1336CF45916E5E18541D9BC482FC7D2E3EAB159B5D20B69D078D93814EDB82905FCE37291B3ECBBAD04545D21D791A27CFD581EF1DCCAFE3B60A03B4CF2B569BBCBD5A95476F8D59FCFBE693DF75B8F65BD12720F561579029ED187412F5E0921BA1F7175550A4DFF3F9E3E871F57538632FD0B22994643E2ECA94E95FD2EAFE9C5C76C6AAF9EFD0339DC29D66A65B67840095398010C760A1AFDC653A1AD18EEED1B104CDB80635B91BF9471F8463C339CD0B9488EADD813B032906976EAB800B7CE03D2415E80435A281AC8D06AD8DBA82FF7227411081330A37FB5BF0B20EB98318EF7291FACF99DEC771045EA662449523D09278535DE4DC425CB9730DB5E1EA32BB92628E94FF6C7E4C7C714488901FB889F89AF9BD0D9E88F3FEA26EBC67B93D6FFAB046990BB5E0EB0CF213EB4E3D310B25EB40028FD3622E64E4EF960D2E36F7A73BDBE4B7E69D24B16B2369DA99F6A55D530F8AE8472A23CF731A15F4BEBD933911507C1CD93009713582C4AA6D5F47442DAF82B08AF8FECF6D6AD282561D97402E6815C1268893C8F19773DBCA49148DC3F74F9FC6C0D965F0245DD3AA2F221306AB6FC43E8D404A2B0BA06E1A8CA7D105A09BA4AC851CE4598F1486DA00488A49CD8ED950192A362762CB21FE32C2B6C714A8A561AA120ADA807F9DCC7F3119467C2C123F325409250D660912E04F6464553544482BE705D4BCBA75C11341B68E0AFE7030613D69E257A7BD315F27FDF10A31CCB1A6355173E60128B36ADB028B456117505EF127D1876F64B90EE15859F7CF6D1A5239F6F4DD6277033656CAC13FA9B1ABE83BDD8EE0BC9F9ACD68055CD8028E7537AA22F4E4BB5FFD26F83F16FAC85D4DD89812920C84C9A80471487960E72052B110400F6AC2B215EF28D4E3A49BEDC52AD93292220F64D3E447C1AC1ECB980E1E2F6330119B4A80073286205276248175337A1A82AD300490BC5CD0714B97F0E7B2793A89B36251C2FE053A1A7E4E4C38725188256237D30CE827B1892ACD3CC3032ED79E6509013C5A5DBE7F18861B4538A130D660342FE963192132D5A2E8EFBB28B03D5CC09007B1A987B5A6DA02D51871150767BA88A95F97C4E58FFF019A5579A01D1AA39B079DF4682EC795B7E5851452CAA98A68D7D284BB092B46A987ACBE726A271F834CAD5C2796D0717010ED9AB284C0E8B7A8B1ADA03D546929F38FB0D4B66FD2B5A9562C1A8E66205AF94A8C9A8970493EA3ED559B8DD6F5A442572A09C6A51535B7F17D92273FA584A33152923CACEB062062A3C3C125C7350218A345691D1296915C7EDA3C411DF55069E71150E3115FF870FDC974131DE9913F39A101B221097D7A7FC81FEC193F98A15271C06DE8AB534C1BD9310C96948C5E46F3E73DCCAB44C5AE035052D22C04B839E0AED5F558E3BB90814D0F1E68927C230A46DBE24C22E388481BBF9E34812248FAFEE1721B3BB0743F558DD950A322B6E0C3F8ADB9C1D4E977DC73A4B3AB9F942DED01E07806338D9972527FEC071A5211B10B371AFA571A0BE7324F358690A377A614867090C677128E4D0C7C5067805CCAAB77EA21F9693A5EEC041F6CB7BDEB093F62BFCC6F3CA1B800FDB3D6136AE1009D5190C16F038DB4985295997E5267B7EEA80382837291EF952EEA5A203E57ED3B5909B8E732B83465032A9C86EFF6E55BA641A32638ACAA619C7B343715872F0720808CECC6B357CA79BFD1FE8D5C742217E21FC78431F320A521CA171F4BBF0DE6AF7BD75C33E561026C3B3CD99087BB28B1BF4B743EF816E90ACB7B241788B86A4E815F3EB98C4251C32343E3BDAD17CDC30DD1ABD6D1D29A443ABE6D4C5127A13062E3356DD8A6C48797A9664692431EFE57EA04D3B34F83BDC64A440C1CA8A46B49509B8802CF9B766615241D83762A8BB38C359032CD9BA2B22CEA0F73394CDCE74ED15B42C6C86B3A8FF23EE92E585CB06F6B9D758D3C1E7756FBD7CBF6D93D2F8A3BA9B75A0B65673A26420C0A14EEF10E0C2DB614E15DD0FD46371E90F33DC6F3B08501753E98340AEB93B6F509863A1C721E462EE7187E946949DF0A3F6C995C3028C64755C36F61A1DCFF42688440787FBDC5D8FC8E04A5439D7A73A0ED5FD5DD93C7C827233AA5F122243C5B8A76F4A12B961781C22C8C3139C079A3DC2EE0EC2C8083717C51F8F7E9E0407A5BF4E7CB703D04120AF5E941BF39FBF4F68D86FB708FA391A2F6E54967E250596D83B5C1FD5E913017C6130C623B91D5D064FB2E56BEAB1B50DB2E6474B6E9384EA2A7A28D8A9C1655099F5F93FF23ABC80DE32A8CC05193F582100B370BBA425B5F80C4DBF6516A3EDA80FD7D42AF5EE644EDFE810E0574F5C9E98AB66C18437440C867CF223ABCEB389DA04496A4BB0395148322F06F6A6EA2C97193EA1BD8A90710FB7324DC08ED2A14EDB4355A6DAEB2DA467EA154561E6168B6FE9D24327ED92F4DC73943695C9622977E94B9313BAE17816A6716442A8CC4B271AFA072990FD8B7AD608AFC6072CF439C99BEF27EDBF7C43623B37D3A65375ECD20A40B1C48155B8161571B258891009E5DC3D774DD4020F0A8E386CEF5932C561590B134DBAE0C4A136AA12552A8588CAA609F317037CF985C06EA947521D2B4303620297BAA192B63A5D8D392C0DBC0BD8D29EF155DA0431414991C305C2D43EE35348F2504B197FC6E1B7DA27CA52AB454E5059BBACFF627ADE46C73E8B228F53783917B9495EF687EF852FB1A36BC8EB09B8ED4D7AFEC2D5FD539E43C5F7EA01A86307CF72C787B18C8CD285D97B4B07448ED5580F805F258E04ECA6C82C7F546ECB1CA6CA0E6AC8A8693283826D7833A4BFD5D1AFD06ED6C574A6B686F7EEE99F2BCC41545BF25F056946BD08C88E6CCA93F79ACAF661C057811F327BDE9C6296AC83398E44C0C0F155518D354A3D8A77E4E7C0D908F7AF7288AB98DE6179CB1D1538290F7AECC8EADB549636F674696CA64AEB4568E05EA68797D32B9BAEA54716D0480F366922A8237109A8EDCA0A8E3E5BDBA233E2634C9E79DA277F8784D9040149D8E26F4FA44C253BD89F42A1646C3445EB6C453E0CDB767F1057EF4FF3D918F10426795A6EE099BEB70C6B13B216BC7AACA5358FA81A7D7542F7A8234ECBA013C3926EFCC3575775E0F45DA4716871604A7994AE18EA3CD51A38AD37F5DF697A8005673922A8D31A3658D3A3A3A6E78CF2D12FDC74FA9835506657398A3DE3D350609D822660A0224A98D8229D2F0FA1183980DBDE65F454A2BFD8943B5F90611CC9C3FC6C007597C1D1F89236EA3149205B3C2D6E191E7C88199EE31B38EA3D9CDA828A33FD5D76985B4CEA46AAFDC7CAA83C58608FDAC509A5063F5B0BC513E7961A768B702C7B6F44CB391D81940CAD5ACA29189C0310568FC65F05097BBD9085DFE4CB7E13FF72F6666F809C51C014D2DA0A529A99C0555AA93AC64B36ECAB0EA45EC1A926BDEEF73D1C0FD9AF916C9ED6D1F8CD9E6091D24DDBD74F3D1A2AD2642F272DFEC7AFAA2FE0D3154DE345E245E154377B4C3461742E1A059BD4B60606ACB6F56EF508267F756E1CB2AA9616C85CDF0E08225BE3C8EFF9B8412C47679EDDBFD895F4CBF7FEA013383415373096A58E9A470C49FA80D3B01C2FA1D6B4108B210DD1D4E44F515C0C4BAFD608777A33F29FD86F086A3947A13284F8D981669468E33F182EDBB45E6370D566C40FD9B004E67FC44D387DFD81E433D74FFA386E5F3804BDEB685DD5DACDDC7D6254F86C38C3E707F98DE9C317078CA44AF68E316246E3738CA31815D045885E73CB81EE3A727AA45E6E053D7F6626A26FF1BA403A5C83F9B3853FE98A609CD85FBEBF8C03006E62D822693934EDB0BEE38C046B6293029CB9C71A85EE48758EE45FFA6A7FD66E69E9915E799C7DA739E753FBFAABF681340AE55A29A8C18978252523679B3E2519AF2C78EF83FE6D5F56AAE2F3F3DC344245A103027884AA578D221409DB81BC79D7620004BA1F5BC6A2C2820BC854A6CA1BB5263830BC586BFA8FD753D55BA9774CFE4C8352633DA966055A4347EB417920DD82F9AA6DBD2242E5D6F0D9C778263F2A48087CCB0D1BDF0C3A00CA823083829D625DA3F254F72D49F04FBD5D95FBD0C513376F94DAA4513A52A9CA173EC8CE0F1E5A0CE2B6AD2DFFA2D8DB219E8FFA2A20EEE6A3C58EDCE434F243D0F1FEB9C9DE1C6DC8FCA1BB3E2622FE4F97B5EF181BB9192D8286E84292FAA8B3BD44A952E17DA1E0583AA0040992B89983C02F56A975D466B67C8E5A0DF3A92535E2C91585FDD5A2FAC0DE894CB616D3844D5F2707BABA1F82EF234CBDD64635C3FFBD7983F065A19F4070B44AB6D646BFC701230FF7D59B65A035872FB224C6F282BEE3DBEDFDF22D5F1D9BFCBECF791FD20A3123D3660E1A72AE53651FD6294D2388549BC243A17893164DB44CE93D27192E4AD6D5611D2030CE4FA27AC227BFCEB82D73B4CEFA09D9541E296B135E283F3B61E7227F13EDC8604B93B94178FFDD416045DC2AF8A10B15128A34FFB6FB0F70681D707E91B9A5B56070740FFE673F97014B6AFF21A340619A9F1D885B1C3E72394D9BECA6596FA60A43056D35BE94306E85EB69AAA5F565D38CCF7246EDE1CA42CB02E7725350362514B86AC4FFCB94C9848B1FD5F37CF409BB4D1303337A1E04ED6CA221425B2AB19E44A7CF69D64E8C457FCA5F80752C6361F303B6CCB605AA79CCAF56629A74BCA9AAA67420D07024B903A1C9B64DDA31F59ACECC1442EC33BBB1E3E802FC893238A76B52226A10C1F9EE6B82705A215704CBAA7554B282DA0F34FBF3D1E08C25C9D9001BB365EE6D16391A3C40010A9E08F2F9CD24A20071FD555A9E030E7FD54528A331408E259A1C5677E46631E8CA8885366C2793DCB41F946BC9DCC509F912D7E07A8DBBAFC3C7E3C102AEE5206822AF64D34D7556AE44460EA3DB0ADE258F99E247FB751AB50F53B4210222563AC7A7179F75D3963AC66648B70AE430B15BB6B135A63A33CC8A078A72681074BE9667916790D76EA75C213569B21D7D35C38B530279165F159A9E84715A1B8DFF9AEA98D19043A994535D8C650A38A5526B94144DFF708ED2335BB096057E2907A64D90AEDC423812145AA7E4A8E2FCD60BBDB692402FF1CC39FD6637FC48055439FCF12BA7D43C95936350003B8163CB524096476ACAB6974AA7BB3DF53DF61CA30DF77BAD47ED68F2B23429AA9EF39B8E9A21EF66BAF0177215926E03D2AC36FBE194CC0B3DE06E01AFAD4DA6B37A7B836FF64585263BFC91F624441026708C33712726ACCD0864D58EA8FDFBFE7203B42563B0E0E5366EC327B7FCE1C6AE92DADF33399EAD3BC9547EEF689B48702BB84C7BFF149CADBB31A68226FAE34CD374B8E5CD10EDA2F04F49C399B98B3EE934590258092A15094A5218B2B1BB137C5F1997C7AC27EE023CCB0D3AEF3C195F6B256F0044E560BAAC6C981FA0BD15C05717B721C2DA7F84080F4B10BB073A6F4363291A815174D8A36F0C2C040594559BF74C61AF55FB8D692C0162F6D8F8CBB832CCAFEF99ECC5090089E61124D84E3EACF3EA764AE5FD529D1ECA1F02A30037F265A82D55C11C9C1E92D3363F8FFE7B2871E3D6B48A61727E174D815B1844E2CE1CECD86CF7ECD5E47785A0CDEC38F840F3D0B5CB572918363FB676C73E59FD21F11458F77248B83030E56EF04701631894B36EBBD77C14714AFA9219783058E656F07DECF793F984FB6BFC54DF51909BE3667DE90A5BFF70E664E00B803168BED01C6FEF003641F857392A45A26A774C0D7BB128959DEE609F05EA1387B7CFC04E02E344E1D3A505A0C21DA0F4678F3B0AA469F5FBB03C4A827D82235B163B35898EA395113E062AA01D96490F541F23566D2632052D13B7F39FB1B92670A72D09B88391110EB7B17A7F69F0B36DB7A2E840F5C4D4A62FC3A76D791BC28B606F6D18EE74B7A75B1EE5D0BA53EEA6217ABF06253EE68E81772376DBCD647EDA59D09B2F80D467F29677A51C0B085C654C653E3B0777DF3D96C05E58492F75983514512064C5824D1151BC5A88D1CA4E2806DE7DD82014F929CB61F6E70085F604A2FFF37287A66506A0B760B701895C247016BE9CB7160856748590336DE4112C6B1117696192DD1A7B0A94843C6D254CDCB3E4ED0FF0CF0A2271A1A8089DC682A02BE9F74B5905211A05D899D6A78F82EC6BA89661E85AF131B0D188E50E7DDB7BC1872B4FA022B91D9A94D2DD223F25F2ECF9FFDACE73EB54CC16171EA5EB155ACE3A430D6F92A84B8B152CEFEAE470EA9B37687ED99C8CBF04A97223C376A63E56711BEC4DD055BAADB543BFFACB583CBC6311AC7A2D8C75E86742FE1AA164F6DF2675C7D2DCF28760BEE43B54A820DCEE0DFA33B0F4E6AA86CFC9806833609F3EA6FD7EB0B225ACBEF00040992F3A3222EFD9C71645205C7988AD2984B06D27B4092A7527E184541D3F0D19C66173CB325DA8E34D44820F75FA1B5830F9FB8FB5741B8C940E4BEFA6EC95136FCAD824FD481ECB0FA9B9AE6154348F1C29C65F45AF1D03590EAF203F0C2F0C4BCF8CE574C63987ABD4F05E429B6487C28F9A0A286532C630AF7F407CE550FB71CE36E0A169465F7BCAA28D2D4FCADD261844575445C01C3B05C3042BB01EB0E762447491A36BAB3D54662C6EB22BA44F56E5D8DB4EB536DBBB5CF05235232324A20D61AC23BC8C393D50DFB0F29BF1233B13EDB599AD4A28502ED14458A35D281EB1EB713273BEE322C52558283EFDFF2A72394D7F91DBF7AF19132615FE608842F66A4ABB1A6F5E508A14ED6C816ABD972D4367200372AF9D79B3AF0F0EC6D50C4714B4D651902FE847210B2B668A63E18712FF986E9F490BAA8873981860D6F1C3EABF44EA5422907E18658BD1582783BA8185EC464A59E1FF4B0089FFA6DB6665B9872C543E411824A8F4E4B9CCEFBD486FD0E12980B12EBCA831FF0FACD96C14C01BB55EA311A7F807AFE25918534BE585BF4A2D4FD2341A083B944E0568EA2F479C63A08B6D34087088DD9A990EA42B972C1806B828AC04E8125F4790404BE3AFED3D4B13E28E0678E473267C4DA4582D78721FCF62850E234D277243F3093E82183528437BCE6F7403F8BF99C43C3987C73EA2BC276322974C7956FE5FFF89FD7CA61AABD624C71819D1B82F7A254C934774AB47FB88B7EA1D9E7C1EEB5455F372FF174247B5BDDC82560CBF10BC719B8415D672F1A6F65E59D94FD7C213578A2EF4B696474BCE9EF6AA5EBE1136389346F8F078C5EF85CB98E654C7A67886EA6F4D9499AEE749C2457EEB738812AF362AE48D79751ED225BD636CF9FA80EF55456B0AA45225181155866A3A7B9F275E37B63C80DCAA1BE38023775DBF0C06469C83201083C20C3E6F9A37737DBE75F177F9CA2A6D041C11D11741D62E37D14F9DB3A7B1D544DEF2D577FDBFDD8420C38396C46C3327F279F074716C57237B31DDDC28B2ACB40EDC23921909989338CED452DB6A83147F97ED7955D36FC6A9606DCF7A4282740E851EE040A2B9D93814115B86081AEBBEA07549CE27D576B9F6C99070C88C4F9DBB8C3BEE27E0DF0AE545BFA790F173D44D3D5D10E71DD47602A8F2519C332132808F57F3553CF2E1074B561E2DB3A2214F77621C60B83DE6AE4BC7EA9C8EE67469C8642E67F991FE77BFCC3DCAA1201636882074759982753AF240BDE0ABE61AFD75AD626CA669730845D4AB9E59644F093E2106BCB9C7DCE3DAE37D247E197151522610A9372308DD68722C878BC9A4E35CB4183269E69035793B5CBA0290A8767BDEFBD642FA62F8A35A5DC371C5A4D5A933E1A7E02D87D9F3EBF0B4B23BF9B730DB2ACD146744A6CD8237934F173557E5C22DFE8FE75C77C5DCDADDC83E2C72ED594A8706E197F4399DED8CA3B65D6BFC15B1F9ECD1652B7C37FF1D046036AFF862854F3254EB132C3C33F0529C7B78C9D4344E364EF8E02F8B6A6A795314623FD141D09A24AA994D0303EA981756F08E8A6F94C868C6DFF13E0E85885094CA06B8304F1A3B0EB0821FC51265546628536CD678F70255D116906F23296586654543850AC1287A16F4EDBFBE600C6552AD0EB15833D4B6291A7D0C9795FD2CF7D17D903E6B96178676736BE56C002EF5C28C19EFC3EE954C58676BECCB29C380AC94705D9E1805F4C2C4E754E624501DB9B4EEA546F8DBB6DB4A6AD66E863B2659FBE58B9DCD4B609A2EA2A71F80E0290054791BB22386F553FD77E19661576F3E43918D603DC698C4529E381D67272F9DFC012853D0DC2612BC677A33A45F4C4710510E5A496B9831504B8CEF86D09EEB56FD6DD64D7C32636286D0142E653670738AEFDF13EA7472914A920EEFC7E111C3251FBA54D72F160E22C945E79D22101453E7348C8A84ADA3D20B918192A3D43B7E963667EB6DD9CED33D76340B8176EE27EC69BD2656A4F8A97EE22A941F0199BF621671648FE9E33693503D56080CF04D18271993C5544800101AA221D5C98A3EBE272A062088B0895AD25D3BFABA4BBD7048C4C816C998BC233341FB6CAAB866A6F1AE4404E16CF76D1984E851549759DFA5C295FA32AC9DFCBB49E503CC6952CE639F0561CCE3A7363B473A522D7397CB97C32E632973E18214FD1F7D4782644215279C933C99A5CDC7FE4A95DF870F5D8FFDEA976F109ED11E7892A38A63649D9DFFB1154FC5EEAB30183E01869E7D7EF0C300971169634696F3E7E5BB8946C7562C6BE45A0AB8AD9136F260FCF77895AD5ED7FD69360766DB1ABC40D2C1A19C6399A7289EAC277E13332553068B7D4E329DF31418EC75AB91D92351C3909863CC35BC9DBBF8100FBD7E92653031AFE6BB634A01BDC62F90BDFF8561B7998982C6C66596DC0B3A4A6E77978C4D21584DBB78DF9219CF70CAF0119AA3673AD1D6F9BAAF2F37D69DC70E9C9E539B33EDFAE4FF244F408C06A0560E4781B474677A0A9590DF5960D2355CC625AEE64BE09B05E77E6709DAFCFF82E88072886842C28CE34A977B348EEE5F0BA32C2D2325CC56E3317DB1A03D90C3108B8B2EB0448D2ED149B3184D1806596F59389F435A199F866DC382F5CAD3B3C3CBE40E5873B9E1A1291615A514B8A099384BE13A70ED2B9676D8602C00A6F8E036BC395365ED2A9C639A613319BE551A1D76A7EC544073B0D15675B85449EF7D14E585A4A177933C3F32BEAEF3E5A771A11A61323CD946ED9D9A42C89B0929BFD952669B7C7FD8D6D5FC7D9A49E81D42D73F41B56A189F0D6CB3CA7CA20D9FED18F1D59CA409BF222BB1FD74F6E9A44BAC4624AB896839270B38F94F753B55978C36F1EFB384C7246D640E69ED30E7CE5F157319F7D08D45506CD55A0E1C07E9E42AC231D1EA3A00196A7113D0709B1CEFC45E0D1999BA0C5BA0FE4DAC3F5C1705C84E9EDB784E3F2C191E70832749ECFD206104EBB034317D0291213496134E9700F2F44C50867AC8B56516D2B6791E5409153396BC53C713133A920368EB7D535883E11C6F06187F3224AA298E046526224CD9B75D1CA03F0032C6AC07F7EF986E08AEDF3271588F0EA36F86DBC2692D0BA4E7BF7D303F6A58040731A73B5734BC68A01661359787A69EB3653A3D43436F4F8F415BC40A06515E6FE492EE76F0293158827FCB29CE8534D518036F80927E958FF9587C9397FE8947B91FA67085E16EC975C58B9A4800EA169A1C8584F7718DD4E32D074FA71E334AF0FD70701F68522CC03708BFBBD4F8B11DEE53B186D470CB33AA3EA57FE5EA38DBC33369D11DAB0AD3D89936B2C035CCDB359347D48516248ECEBEFE4C15CAC1E9AE66E7061825BE823DB03A801FD5AC5E2D8DD6A3D36E700255D04B29172E67FF6DF7173F4C1D113C33C6B88364CC35F68F4FAABADB7CB36EB1E6A51BFB7CCAA9F804EF519CE7EA2DAE8167F20FAAC75A62692B6B8128A2C9ABECFE3C9865FC311A5A896935FAC19EBBDBCFCA2B22584011428FFC94FC68A9246C86E250968AE774C9CE9A1FFA3776EC6D1ED3535AEEE9B59DAEE428D568EB8BF511D42A5BD2C5EE0DD8306DE93C3FF0E3963597410E5E135CD87B9B564D8F6427AAB1D8DB9635FBFE6EB0EC5B9A071C074A1BF771C7A73FBF7A0B527A66C8D26DBB0CC0094700FFABB0E1DAFAE53F1A7B462A0C32B6A6E44219BCAC611FFDCC614ACD3898C141BD338B8C28A575B29ED34BE09B8B163594DE52775B161A76F5B22126EFA5414BD77E5E3BA3918BDEA999450F7E6430CD1AC02606050525B30D01EB38D9541D13E472D2EFD97D377854C12BCBA1A7DB501423A7E2CE9DC080CDEE50775E50E310F2BB854E6A5ADC341F9222C58B30721C09169D304E594073A80E86094BE76002AE279ACB88F3823B43566DC599F94C7F669BC98E606535CA4D22CC0C04C9879125DEAE854EE3EB6E3FB18D12B8BFEDDA1F9D449D6B636C606D1098BC635E9507FD7725A666EA55BDF6940EC239C3E8738C2CDF4F7CEC45EC2987B68AD4251A71D59583F657C7DA7EB28F3CACC6C53976BF1DF6ED56C748ED847320F37D372B418D85FD16680D7E7334E70729028EA82A1B9983908F9B963C19E3A66CE0E14F67F85F8120AC7C363047BE67E204C4D181932DB2F0A1BA5475391F0F1C503AF0F1F5986FD7D2232CE027152B6DDD50960F869C7B7F4CE349DD8C160F170057599214A69E68931054EEF34A679BBCB4DB5F931E6DB600AF013FA782A03B78CCA8514EC94EBFFD907D3DEB9C10DE051AF04F77FCACD07A5D5BA080597DB8C76BF06B9E2914F616E102AFACA6D4A87428D5096B90211BE81DBE3A08BABE7E1CC4F02CA7B5553D63CDA9C03E5676E56498753D2C63AAC1207651E82207AA741FE56E6BD82E604CA82C002C0D6AA6D6416F476E3DB1831D8EB38E34B184EA95F1C085468FD624F70D2C796F21F82587CEC07B9E0D781B73E0C2FF0888B502510F29A52FC06311A57BE2EE0AB2A1FCC84D4051AC940F19B1BB537213CF2321C70BAA68547EB8E57FB680A2C77C452B648AA44417C095A1598FC0B00C7D6B55ACBB2F1D8984BFE8E417962BC85AA9C5BD844311F606E78A3541E286F37AF1B1D9A0CBB4CDB70FEA4C77E891CF0687CA1693B9AB58FC9719246E9BD051BF190C83AE2A8734A67FBFAF4AD39EF5578FCF982BC9C4970205E1353332B4EFF96F4F05A6C225BC749CE8AB3D7540519A8D5B7648B06E26FE4A08F36E6EC82E4D3EED4B9E5115B7DE27BF96B983FC58D322C4D745E51A60B7B40CB3A55804EEE1FF97B5D4835717AA01958194207438B366A182510641EB38DD61B9A38B087E367CB49815EB84D40F6B8A2FCC641256FFB6279E3FC8D8ABE96D653B0018DBF2513EAB00E19F8B3E85AFFBE2A76FF53D982482607C70D076E5E6134AB49D52F9A62BFA48969685B2C70C944C31EE738D3E7389373913129983C77571D8FB58D977EB65B462D4C061365F93649617C09FFDE0954CF8F733256EAD9FDE1DA0740E775A48D7386005024486B9E393F204C3070C8BCCF9A0A61A8B8E8AEFBE3F8C1599D76AE30592E3A9D02333407A452FC59C173C8F8A187FA4EB722D3825B010923F1B90FED0C413849CA35FC3DEBDDBB006AFF195C51453C98850A6C2045844C18CA5EC5666A664BFE7C3DCD44953B0DD4E58594F97041CC225C3D111361C9E5FD930A66D2A12C91591270BDF84442C8715FEF2549F41BCF7B2ADDB45613E0E6C029E28C24A73190DF669534CAEB885A3FBB23639CED41E83FCDF9CB93C68595ABE9AAFF1E14E56439103F98182E4E5AA8B148D1B671B217720F067737D4E37FB3488230B5D57764E2CD99629D59B234712ABE6B6E9C03A3670FFB8814F0D87D8FA6D023BB84A6EEC3D9BD1111370BAE37A91125608B518FC3D381406B60653540EF233E6B6B7531DC9D2287A6559810E3379001A7E77A59CB55600629D66CAC7DE327F94BB4A035AA1E6DA908B23761E37548083970D6CD8D6891A0DF110E10316523538F1CF2973BA4E86994A2F862F9D2FA625FF1E2DBC11AE960F889419D0D4B332BA30DC3B332BB93DB3FD1A4BF5730FCA98CA988706C931C898EAD665C60C2796B2150198D451360774672FF9754D38E47D356856064F59F2BBA43D7B0E683A7652EB13EB96D50258BF9D0D761BC95B5FE79CE896BE005E5EC94F0AA3945900380FF7B4932C70794C1A96A76319E18FEA93E9A0B9B6C53661E32013A198156F10D77168AFDE139210A7927C9A1FF400E810807A963FB47D484E5939A3485F2B399FFACD8113E7AD31027825E010572EC88049B5F96EB338EB99576F7719700B77AF17BDFE9C338F8B27693735216DB022F3EE6C585538AC6DD50A493B92178E00165741AE979C613432CF72AF3CCF3C5146203489E5D71DF54BD8B162514A1D23C6F3551750E466E6D36B5A44675B3627EC07FABFF116C930B81D4DA32072050C2365D4E1772CC29FE692030213D1BDF14D38D35A58E9268E04C33E82EB4DFD893EB16C11F92B89F201CC97343387424A609389845F8EB77FF6921AC0C4ED840C9B334925A2CD5094F4C00837CCE6DA3AED141AA38A68BF5E62F29CD3DEB459A78CFC432B6F06AD8F4FE670A3521807C5697F238102C1193A8EC2644E113FA2E7F4D91CED65D497F930255E8E9912D06204F84136AF13CD88900C9FBC80ED2E3053C61B4F7DB127D49AA80858163FAD7E592A392ACABF45A737FF7DFB24AA963242684CFB7FF284BD1A3766B5CC1F008595FD547EB7477F2B33C85754FE1761C817343E982D401670566E82C191C71DAEF4F4E54B43C0785D371E5FD3479045858D7B3C4E014D72586E922507FAC1817D259757C9F6A1291908BF0F67D708EB8E8B2EB5A1E63FFECA92BC422C89C02E5EFCD2A00C2499D0EB052670CC2C42A4865813078C1A72729A865E48BCAD3F1C96053756D8D39B09C61A525A4E11C6DD051541315272A0B19CF028FA3BF98549BBB4BCFA1E4776B6465B117788BF8BF4722FAED339A8895E9E4AD182FD2F3F3D55D83969179DD279052B3FD372988C91CA1239467FDBE5E5950E246A794777C46A00A304C1E65B167F795B050249906BBC68DCC2FBA3135BC64ECD67C23404696699C778751EE19A2DC9701B1FBA127655FEE9210B7F40439B9BFED81EB0EB3E25A7F252A6B213BAB1B56441AA6A9265941A870BB97473BB55DE59DB5E0FF14605BCF48ADEA699904F4A2FDDE96CDD987445043E97CE381B9518EB751708AA76796611B925715CF11F3D0324296D4B1C91CD26FFCB9131D0F9B54DCA6953335D87664D0FD4C4CF4F1CCBD171A0027C083AFF7D2C2E513BD4B9A2FE276681CBFCA8046104E6F6E19BC923B18831636EABDC2DFCFD2D87A25A488CD0229EDF303FF8AB86755BC8D1A38291DF95E8768CEBF19D3479E8FD66E6F321968AB9E96FD65848260EBFBDCA109A9CBDFB95FCF07468C5E9718BF62B32919505B56EF9BAD7489693CBDA4A75B9BE1B6CB00C7E57696C12B332CADE19F86D1DBFA4CCA8BE8E2E0F60EB7261A69840203B56573AE39AC39A856BB6911B6FE846FF5BFF546708613F66CE586B7E0C8C7B927ECFFF8BA5AFBB41F6D338485CF135EA9769ACAC680AEBD7A710FC857485965849FB639776ACC9E4BC63BE2D4B2CF5083DDA14B0581A39F15C641565086A56B0347665955E77124728AAA92AB32CFCE4F99E28127ED9DAC42111C4468E16B2A2664785A5EFB452BA19DF77A44C3EC35F44C8238D7CF9D9ADFA81629A6E10BD7327D75D85AD6C4A31482F134B9EFCE0C834C4A852E9E270882C159B34A7B5F51D1EFF886C38A004A4FF04E3E831C6FB3593F5BFE0E0CA7F82FB083C9827B7531317129C98FFB61C5C05EF78C68A9778C8CDC48B345B3BA59CE0DCCC9C72F88654EF54396D21EFACBE7D1EE74F06620E5FA25C71721FD29C1793B37EC4A3659724697C038AC929F8ED4755EBB96C213F18CE21CF570383FB650A49B47DD18D76356D34692E04BDD63B65F0DCF47EB1D8EA37BB379A7A3B10B5D7917ABE857F3B383434D63095701DEFB320A8CF5235DAF652ABF3ACBCAB00BC66894056128DB5BCBD83B9ECCB6AA5B1F552823671684B26FB10C863D15316B1D39922F75F592D7DD197FC38EFDF97CF8BC8B058AA376D4E175FCE895EFBD55470ABCFBCF3F5F37A00A7832239D10E50D5493B813B3986CDA8EC559D04071DEE4032A2DD845746012846A16E34714CD7DCD0556813C71447EAAA183EF7BAF54CA9450B81E079C3ACD47DC3B4ECBE77E6DFBF1A48308E94199B21F1C5C509C6CA883D6B4438F1F579F9349995CF6DE77AF28A49D41CC98995C2E5421A4AC14466A8A25E4D960A9DB5F02A251F7FEC392E57A8B3D1EB5BAE73C7FA36F7987C50CC1C403DF8EC13778A76E52E5862E15773C1927425AA05E0EEA4728CDC9312370EE08C50C2FE29BC8AC3530AE25D8C1EAA863BCA36C8F7F899C6FFA1AA4606366BE79E9CF8B93013F3E39C35F0B0B3F321BBE6FC63B72ABBCD20D5B2FD638A342CDB7FA2C7A2B9E4F5DA54AA34EE79B71898C6E227A685E86A8FC6311CA6627950B107B85CD30383C7B55E9672EB9080AE661EFAAB55C0D08F77B7D355726029CFE3B24AE15D9570C7685EC32C7059C293CB28FC75B657C8B2BAE93BFB73AFAC23BE885C26B84341A9F2F154A0789DEB6971030E8DBB7D79F65FFA5C5E568A8B88FCC76B38F2690083C3A4270A6D413E45E210506A2F5A95AF037D7DA4DE8510A350379C79991F521D9120AEF1C8529FEFC6EBB89C6ED709CE81ECF5991CA2CF7917ACEC19B6CB2E4539B99869346A93EB706D56C3361F2DF6E116124465D7DFABE66C7BCFE7FD3909B022512D9BC7FB8ACA76F2B66FADA80E134185DF0002D4DFC3BCFDF47C4553D7A92061947CDBBBB2A82C69ACD781211177D263BF0A4670DF04408954E3D485164A86DC7A2D8B61BD43E3016C8AF41E77BA85F7C022E710D74D771FB5EED605CC8A92B21109C01522E4DB477A049F61049C1027A5ACDE892024C06F630706911D1C15F5A86A6AC95F9F4D15C4A6E1FC5ADF2C09738FD9CF9DC834F5715B591E7F1D75B1684CE59DC7853C6D8D6688BC57CC90681F97C278C0B222A9B34BD7524D5B849389BA52D76B02AF56CD8FC9B7DFB03058164EE34F624247E5BA2A85723381517F7A32BA0C0727E81DC8D6F5DCB1397494759044B92FD10AFAAC827E9A0542A748D572462D59D1C613FE5A5757E283C684DE060F96A4F2176960B0355EF960C3264090D15861688B98F8E2E8F1C3FC2FAAE90843BEEA77C48CB9717F8A35AA972DAC273BA006317DCB2ED0BC33FE2A38D50AC704E1B7FFC30699E66D8D0CE61866F0E61DD8E5D38A54B30CC279C49D1F8FC94D3A954D64BF9A13FB305760707D33950D4F911ED260CB067C4DD641AD58AAE54BCB660EB12972F1C5AC08B117D925AA454F1AE213958ED31482B217B42DF1B8A9CDF34A773F14EEEBA1C6264E2F39071ED26A7EB258FF4C9641387A7FCAE1FF44E1D4E088189C150BA71CB194432E0AB57B8BCFEDF3046DA17FC8B3F494F91D3D3BF7FBC226F3C425F8B7C96A2A2EAEA62EEE5841CA2C9749152BD73195A632E6A00E2E7C8CD35BC1BAA6F8AA36882B1269B32A60D5CA94D567F3C8F32E159358132897E994129E1C29BFC7DA2A880D687D74536EFB9F4C552FD0719E5EC7FF09F3AFCB5F9C9DB600FDF34D5F2D59A44B6CD1E57E0BC07FAD72B8E5B0A4C04819F40D76F09FE3B3A8DA8F803CCE242A0409C09B652994AE653FFD60D7AE7034BC4FC9C777DE2CB110172E458B1785AFF7C36394EDEC9FC298E5883FF31CB6D0D3CFC9A1D5B82F3F4202D701D2CE98E28F174016DF94AA3344C329019DB440CF435CE31D36A881D72F1AC73FAE18147CDD7817BC40A95110A7814C9605BAE9C1A46C5F6CB72CD472F6077E954056EB43087F73B139D3D6743E433E7ED516B77B8B2CDD1348A259370EDFBCEF6DE73883E49BFA952E8EC297C67E87D7D948943DEE7460CAD46F8D40574161A5F12DC9E038F49737AAE63EB9889035F85DB5B31B9C212130D725795E6CE0DF524541B0470BC3024C27E0DB32586A07E8C192D5A6DB906D90D4A47176E500AB22DA0E1DAFD6BDA54120E0C181B1B64B7D7E744643F11D3B37334D599BCB884CC1566F73D65F6D1FB992DEFD62E8426D5F77E18672AD5BAB18995D4DB435EBF1A8D1F762BD9AA073F0D799E13A62953C343A0BB7946FCA3DED4852DF11FE741B365DAF948A7D959C51EDBDDB389440752F1BEC941BB512A2F1F5BDB5114BE12AC28E28647E572935211CAA5C3B3261F2DB0F7E9BCD087AC70C23E1D157912937E24082F2748832C346B4C6AAC2A05B0E61F8CDFD5C1B838832D839C522E13C22AE93706A11B3A43915A6CBA3DEE890E766B62BE8E5EC614771F6524C707415324999798062641074E24E1F3803309D488CDEF0A3E2B1694C5F8A363F94C3080FF90E2508D4B80FE90A334F262ABB4D3805CE9D2A3150068A00094650803E3F4FBE4BF52284A0EA722501CD37FFFED35BAD78A678AA801B49B5C836C2976984874736A509C8E93AD51CABC3A4E2675BD723B5D8723A516D7F88313BB0579EEA7CDD75685351937BEFD97DE3F7CD484553D6B640AB7D64DEE9C4BE9B3BAEFF2218D32AB56D26CE295A176A0FDAA821AB51FF0DF6B9F03B08CCFDDBF607F5CA9080980F9F41F2D12B4905AAD386B3A4D55CE4C82C353ECCDEA96D57552D188F338E3366417FF048594AFA28F039C76D817A098770AC090BBDA179AE93924314585C2A752A763FCB82590B053B6E1968EA80BDE3962119898A95D9F7D0D8F4B2591F954F3CD7873CF1651AA2DABA182DBC932653816A8C26E89926C363168DA1B54FC336A15F385BEE7CFCA48D25478871ABD91CA91F8F8CA547B4123B0522CF5D4E98FAD81618803971012C62E33D427F330DAFF6DC3F5EBB49BCFCEE4752B8A1C55531ECEB68B1D3535FF030BB1F825E665801136AD4174F39E5B2E2AD68F215E71FC92308160299261BC40343C7FBEA8656972405BF126029DB83F4B87141E208AEDBA3865F94DF629C53079CC9C6DAB16DCF998B7C2D34F4440EA187401144D3C10D9AAB086544FF1FCCBC7134A5358D4069E10A9832C7BAD886B292F6C887873EB5585DDCEF40901A6EE8274EF51AD1AB9BA534265711502FBEC5FE0138D2821982B7E2EA512796624347B8F506D476E2D4950B3BA7C1DA177C75DF981BCD08ED97BCD07BCD871ED71986A7B385288250288187E8268D4A9D000EFB6B0C148C954D86C3323399088C133F826DA503AFE71324EA9576FDBD8F6AECB3DBDD9837306D59857D84D9607B902AE0FF02F09D25192A6531B8A50E0628D263B817ECFE50493A84CB7CF3C5B6C046F438B8799B9311C27654B9354077F1FFB1819477D9C19BC1E9948608A344A7FFB46183C89268D49D00ECA5502816893F47F441CAF1DF6AF32EDD8EBBE740D8B861381AD78FE2DD02B0BC1353FBFD780320DAE4E84062FFC45254E469D7C50FD3F53D364A2C1D431FE26DAE9B1F7C4975CA6B9537B94829C9C0CB75A013FB849373FC3D1A63498213A4C84611284947C4215B85A55B3A1D0CBB8DE3D197709276E7CF96895CFC3AE93251F9E06E977CC144CD2ED25BE2D573B90D44E91AD7E65869AC2F4A23C0C7F0DC7C7FD769905DBDCDF303E844BFD563EDCB5513EA188872880BCADA1C4CA9FF5B11EC56A703C1CFEDFFC0DF09C7265F261E5B8E7881B01560DE88F9ADFC13D697F8954694982EB6D45DA0D777D6C67F3C486942A69F9AFE6EE5EBA3EF3A8BFFB81F231B7D2A7A89002DD0F742F43F03EE2848BCCC28DFA9C94E49256A10D33B87AFE528CAB51C2E00EA44A1A06F39F61B60AAB213271807D61F61EAD47BAC039E6C56349C3E710A60D979C4673940471593249A75F631A2FFD4C67F1C580929F7932DD28C674A84106C647AF6F7CBFF15E68C2D9BE0D282E4BE3915F99D350D2C2DE0A3D74F55B8B1215E430624FEDFAF124C1E52462E6F374BB685E9665DD6BBE6855E46C57D85077BDA0013288C4FD31ACEDFD37B5978C7CFA06CAAF3704E966C3AE0FE70A77D8E55D47621A60AABDAC3F41AD48BED4F34C7026AC42C13D19C0D76733691253234377E0C4B379AACA894E0256B4B87BE67FF37B78005BBA7DE2152F486A5E0FFFD2E1A2928B216CA08A087B70278252E8C92214A3C30EFA61FA689FC305D7A1A64DBA464B9C9C93EEFD50F12217618450D6FC23F3D1BBFC1A028A71C5170C4881BAF756A97C9DE384082421F477B45230D38FF3E07A0013BC7F4C2E9FDC2B84E3752D8CCC4FE71790A217B2BFBBD11257CE5A1206E86A4381BB0085986D1C4D7D4625F77A2B8DA3530DA4332D0110C7D29CA8FBDF3CD12AC7D8BE85FF8B127081F99815CB63746058FB0996FF43F9F36316EB478D7909C4CE1E5788E39578B662AD6E7B6F0386DB4010DA74AACD6EED088E9314DB7DFCEB518FC6BB582DC9BDB42003F9337AB4CBA2C6C6E0FEAC8F7171590DC464B16414FCCCEBACC9F907E82D89160FCD41F24C75247F15D9A07D3A1902A05B801C52BB68B40CEC9A57C3EBDB6F9BEFC15ADF96A05E4FBAC5D9B2BD782B38BB247B283DFBA0E7BCCF46ADF97D295C82550FAA41B3ED9B965DC48C89A6DB6D7F5147AA2A4A9803E127C0906911C23A05A0832CB9B27C49E91DF707DDCEB5B7174A7FD699EEC086FFBAA2B29CA919931678407D71C0097D73F76B41E70E0F122FEF0A38B82BA9DC55DD7DAFE85CB2A6065EDD6A4A467ADA6E84510D0B913F1930462AF50545807D36B6B5F039A1EEA14A1ADBB217883ECBA293384BF6524C08C030B08628A37AC3068BA9C623B1B75F8121464790D5D1E66C2B6061662BDCD7923D51B68531AA6A0F009981E355C47A019E619912016B68B5B8BF6DC26E0EFE1CEB56BE5B3FD42340F6BF49C8A42D7968A3B3648556033463D39EE73E8154F30FF65CB3D189AB80196174EAA5193AF92EAA17FE3C2EFB61A37FBFDC4F38AD62D2CB06DB70F385C97DBC12E04B37684CF74014FEAF2D9E343C77C0743FC7BCB2120032E31CCCEEB3C6D9DCF91D738044BA2E2EE01FF7F5EC2F1362DA2435D9219B1E10742C03F7B7C83D4F89156F06EBECC3153BD4C2F303DC1BB52E4CC5E2B5BEC06EC29BA06861591AF10EDEBEDA51D5B9DBDCBF957BD4D3F74A036BEDA75401FBA28BCA6D9B92CAB188B8518C14DB96397EA73555964E391E4E4631A37C7BAEFA11F9E01D676B4EA71EBDBDAEBBCDCFF9F193072864862F36FE75999DDBC9AAE20418AD02B89FC870373D35B47D2792906BB14F8EE1F84E2E4D9D0C7A062C8A066A58596353484DBC3BDD304968F55FE1EBBA51FD7077F95141FEA9C9A1AF2E6A4070593C9B37E626812221F9CA642FD5076B13760B314BF183D12192AFAB36473E51252807BFA6DC06DB988456E8C312EAC2AA178AE5B08E07AE2A1BE48E2A1198993D8ABC0E9C084B232CED811ED5BE9F9FE3E29FD4C3AC428E3E6792683CF102AE33125CDD2BFDF3DCE893215637A1AFBB0BDBE01DD687323F893618BBDA3306DF99ECE045927C82EB6E6DF4A0E58FA386CEC543F3FA64B43FEBF350D5F902BA07CC5D50925221D35A46EE829D7C47E13C923181DF7F530749CB8E3D80EC0537F9AF8EC74E36B213A52992290AD5E991AE92AF78861CD73D7C6120E100AE886A46DDBAA6A97D31117BD8372F779089F5D6E2EDBE6E4536C434DED9CD1954FA0871AB3FC5CFC3E3F2C5DA4864624A8156F4F0961BB5113F33DE39649A4D80C2C1601AA9EF1C4FF324D9B0A157E46D8B9BB785375AF6FEBEFF692447774FB80CD319DFBF6C4917245B582FC6E563DC048748BFF0691410ADEA8766A706039D0F02A3D925D9E89F681873CD52F9D3E93426A2096620427BB3038476FFBBDA6831CD065D22A93B833D6907AC5C48520023B0409E5E04B367483F00B4EB8C612928E3EF53BB8F1A6EAB7A836325F168F0DCAEA6D27E342ADCC84EA20DD9B327647E594A24884229BA2C4681345C01A222BC9CA3DE0423E6EEFCFB1B5E45C044717ADBF354A51040ED1ADF658B0A16DB71DDA300187885871C1465A01F3B3567F482C59389D9DB9B9700E2BB4D87BACA238AF943482578A3CF70491965F6D37B910AB8A0D86FAAB682D4F2696B23D306222D9B4D7BF26AF06FD70023BBA17BD2D9653C8C51C8BDC9786FE2E3B174A451DBAA4F2464BA4F6DEDBAC68FB767689D3529837B0F351CA2AD8CE5B86637A0B05F5DD83FCB1664248D061D62DC7F683C71CE7AB2082F9E5F8BAE7368F95B67A1C7D67C8EDC1E47B0C6DDDF3E192BE8E4EF84FFA1ED6D8CF52D9411911B47C6C3F4405F159D6EF26F31EAC09C77659FFCB4BF5381FF96D291EA72F8FBA4D4238FF65D62F55C6FDE73459382C1B8DE9D893D1A33FB99EB8DCAA4DE5274F6BCFD4F3D591465A9BC7271123A3868982D6A8FCF97C664068DC35A243D662D73EEA1D2B90593AE5733C1D508675BCD6EC653024A336479F9543B3F5EA19FAAE46DE105BCE17870A8AE603A158CE99A925BBD57100BBE3F726D360A4E2B64FE8F7E8075692BDBAA869480CC217EB423E94C740E12F7C06DCDF512F78535677742F81C10D805B9DC0667D192FC9ACF65BD87F89E9F83981DF03C4E67791A42E093D6A474CA8E664AEE8A0AE8A9E0AB0FB3AAEECB31AA0B0CA3A1D0D2761DB3DC050AB7A782F4D33FC9A1EF7F420EBB8D91B95D44C01A87608B5791D34AD9D4441D34FFD3BF3D1783D97D52A8BEB249B33B0882B8C5BFDD5A71A4B41A125ECBA84277079D1C39F65F9E3204D087661933B001B589D81CE2FD43629E908AB7D157A4597C65B932B51E76F2647A221286AFC6113033918A36EEF77CCB8B3A6B86AFFD4BF2BDF84B1D3641AD5365AB0FFFB2FEA605E5F2869666E61E08D1E9FEA17102722D0AD35A3E729BF44A7FA2F5285790C2262EED5833AA229820E6AFDE30E7E522A143755ED13B89542173C0AF92B9AA8B7D02EF034DCBF05F56BCE455896BEA8211ADBD623AB780DE91B710757E6F5D4D86AB25C2ACBD85C59D195BA2F18AB7FB087EF685BA75B103EA5DD9B4D01E32C19D21ED2E8DE7099EE1ED5F85C9936C3E981B3B12D0BAA8604D0769BB84B44A3D609442631E18DAC6D5A51652C7D8344CAF4B1C19852AD8ECC521FAEFB7D7F586C23E3609AB65D5FA0DF2A51178CE63F8AF22C9BD1DDF316739710F7F747E91F068F176570978BA", valid: true }, { alg: "SLH-DSA-SHA2-128f", pk: "1D5CD4EFB3F38609D62D1CA15A4C0D6A51E974798C43C6E3EC718C7DB63F5906", message: "B3868A49E7ED7B1E8B89134C5940F42FEC4B522C3EEF6A4989A37BC0C53481AAFA6C506C2A71912DCED8B86EA505DD8B7EC425236E1DE103F2B4BA791A49F744F8B95136CB73F4126FC04920F25DFD441C960ABC787A644BA21BE01E8401EE18F8ABCBA349F92189819E9ED269831FD3D23F7B0962EFF0C45D9B2FEDFC75B00D93B2A31230D083979F6CAC693EC1E6D209DC94340F81CB9CBEFB73CD91C1F52E07DC94505628AF66738A8B2D8CAEC0D168C1AEF2A4B8EA2703FA3ADF37F7222A993917FE924F94B7CE38EDFAA9CE96F8DBABC4B4EB8F671FDB269FEAE07E9F618434FB23A79C7C2C759A810BD8C54EA2E41B5ED658A75F945CBF9A0E7B09515044C5BFF8707B133A811D5B4A23C4DE76351BF332CEE327442C6C9EBBD6FE49D0E4A5CFB63B84BDD84D2DBA80EC8B00FB7A710DC5DA36F5137CFB7C2E5461673C9D47D624BF58E742E0CE68C4F7A440A89AF31C3E3AE718BBCA8F0F23C69EA7B6F1B1242C349BEE96AF47ADF3F1BFA38C1F42CCFB1759EEC1740AC0ADEF968A8EC15A839A305FEB67EE339728A98DC58A3DFFB9502C6810754C548C2002DDCA47705680B749E08BD893F96428CF3A16012BC28ABADDFAE44212CD7ABB387F61525C6763BF8EF14CC7B9974B11AB2343C710C59F632F26AED3160FA896A84470DF0B0F4B120226C7CB26BAE08CCDFB51BB632200A95E6C62A77A65E655BC73829924180DFCDEA7EA106FFED092CE2839FD6565092ADE94F7180C29B9EC3736C9F74DAEB506F8B6206D4DDF3E56856ED033521E8C866AD048D91F05B3FE1438EFAD5556009E5C8B1BF1EB74FB276E171EBF28CE2427E31F4D4E4D119214A80BE24806AC6EA42EF90277466FA5B81E96EBB11A5C0AF781F65AC3FA2E985E026261902C19BD59C9391B32C5A61E3EE3477CE57094760A9C0F62C30637DD492BC81D64AE88FF9B7C5B469166A706E3BA61FBD778C3261FC60F192CB439B50FCB82D9CC89D89FDE1FF5A997B43D19B63B16FDBC46A8CB0595A63C4D661F9125F2FACF805D42FAB71D418044C9BBC6035D804B455FA8099A02370F838FBD209F3A73537A417736875C5D645043CE3DA42ACC0B87BECB99457410F794CA56158291C3120660F0D068070A11F8EE7EABF9CBD9D9A53FB1634D7AB36A11E03E916D5652CEEEC7087E03714B38221913F9DF22D7D25CC36BD560B1DA0FDFF441B3402C2A0CE75DCDD19D369D101512142889935F53937EBE97623A2CBB98A5B4A182604B37419D8C3E756B501A5BCE0F8C6D73B59495C4148B636CA9749C433CEE50F8DE259E819B3E27F417A80A22040CAEC8FED594059A6085E9B9DDDBB3338D135A3C5FDABE546B4949992F249A741C498527CFD050498D58B8E3F3EDE488C0243C427E3E4D91D698CF26DD92F21969DCA6C2637457C956D97BAD6C94ED3A6F262C223D0351C30CE99B269AA72209062478E02854AEED467946D002597A71BF69CDFF9CF93EE1BDCF1612619D439CA97E07E706ACA43C26C81B7CE50E9222FBFDC4DD44CC870D0C7E8DCD91D5B662F62CDF957C766F844711CC23074A604A9CA8E7170039C98913845D7530EB4EF2EC23C645592FCBE315C5170D559A9269F4BEB8E0C7A286BC7138C4485984495E1E22BE99B354085588AFBA86F53AC1D7CCB7FA7A4A6D15ABBC7A9962845392D04C0D4717725E20EF38034DDD4E42360B9B489BEC55956C663931F8D4434158D58C09C92C465D1F67A34F10B6D44FDCB54EDDA4DD291ED915398E7592C6C43E49BA212C2AF885E83F25C50B2EABA5F4AEC3BE98828B13F7B833C1B12F9D452CAE7DBB5CC8FE9F73E75F2FF020D70DD7EBBD12D7F372BC0417EA2ACA6B6D486F16E5E23B8291B2C19BB20B3F8F2BE1E2FE2D1E770C5C1290B93EEE7BBF3B25F39EBF1B02BA0B040A341E34050376430565E9059160E62E32E79C46879BE7DFCFB80EB5D33047CB04BF7F5E3A8EFA2DFFC589629E0ADD0253924C49860FC3899358C3003175088FC787106F623AC07F3022564B257A3792B8402BDCC00F53142EE299FB0E2B505510AEDCD69C96427E6E0D58D923F26B2C54D12B81CB193EA45DAC05A5B92F8C89FC793D91A78B64E3C1F6F5FEB3B1C13487532A9BB44CCF4D3F836200790375640C0C8AE426F37F7E6CDFCD9B677E28BFAD7FA82F939895865E6384260AD0C28F925D7CDC716EB33082BE3449D32EB1C4AA6DD13C9208C189E8FB53D923023DA028A0C91942D32D7FBB3B3755217D82B13DA8284871EB2F5B76BFAF9EEE6F6CBA1455C655E0EF6CD3B54327C2633848989942488FBC51F6EFF6A908AEA6E2C2E2FE9B8D6A151BF48638E59A68DA26057F6E5680B1516A55A1C0DC71D475A4B84FAB01E969B7B6EE1AF39AFA11F3B6CB677D7E535F326DE4E70444210436E72132F68D1FA68D83FDC1B5B31F36515AE6E1E0A7BB97D7AFDDCAA776ECB478A3CD12D14C6BDA98AC0F39162A0E10388C5EF1F99AA703F9F37F6268B7529DBC13ECC4C357C3B04BE07B88ABB58A56114582FA14A9C86567906994FCB6BB1434BAEFA0812055BA86729AC2FF0F9463877B1923CB8758ABB46EE419114A22E6A37B97401912D22A684D816C557DD34CA97BDE1F9D5E8FCCFB08B2534BBE0708DEF03FD35B3EDF669BB6815B5453B467C22FD7195201D6E34FF37EF8786EE1EAA8D6BF09E4967B819431217341DEC079002BC12CA9B0DF9EF92469D7C07497BD29C33914CDB593845C80CA319FD007B8CB3F6C102B0AADE2EA8CBE771AD8025F63C14349978BB96D3CED375793C92AB89C83AFC3D3FB7E6C0DD0A08622CF7193D85DFBCA88A43C7A023F0BA977BBB38B12E0468B6BDABD5F8BCCEDD406BBAC4896AF1246553D99E20F1B9E905A0A39FBA4A642CE170842EAA4500722874B96A0D066B4B1B6583154AF5E93AEC561B093EF751F9C5C7DAE4A60C99E86924941A2C963F10A9D2870C4429E4CC553A2B342D7996CC8EE6004C17151D9261C74F3FB23E65178A3872D5B3D0EFC603E1F9C39F0BBFB854564881BDC9492CB83ADD23FFF8AE5EFDCA3FDD21FB12C777BE05603", context: "13B7296DB10FC447533285EFD99BEC0466F44B6CBE65060E3562354D976DC3CCC63806C441B534631A95A0ADBCD9B10060946898D52F7D197B6B22E673DFDDF4DF41C98B9B4D98CF8D209C3B7E82795748A92D7561A30E8FC3A112D984C284B7D01F303630FAAA8D09CA3CE3BF40BB8D44A7A8F896AE130F78FA8545DBA199C9045C7B3910BEFEF1A1C42374", signature: "CBDCE78672FB1406B7ABD231EB47D04685EC81A7B63D7EA04CD56C39B081EB6BE007ACB2EBB442123A84542FC27B00186700AED2EADCB4A2A515919AC49EA29C36A28272B785C91788FFC04E1878B1AE2EEA4DF99A1184A99A2F6AB3A0D592CB5C1271B72F0B56025D3434C4841D67D757230FDEAEE971216DB43EAE054C378278A162D0549615E57B8F34408D43DBC2EB540940AC07F8EA7F41CCB6F8C6269876EB940C512E71276160B5D0B418A36609AAB4B6FDA6A93A52810018E67C58549A69572BE8FF96669075E3FB5E2C67C30C2EFD044F1DE12F77897A1B9B27CBD732B260D0FC2CE576819344DFAD397FFC93618EE4FA33E2FB7F1C4A79141E764270F4E372F10001974419A0C262AAF6432B9C5670A74C09F198C2D3614A5B46CE7F4461B59E4F86F104822FC50E13481F0841784EBC1A1DA4107132A2520502F5F56611342BDF3B6247AC5A54F545AFABDCE9CEF02C4211AF7287DD1412B577A6555F1A807FF082A7445567E401D6618C412D21FF7981A24957851CA81F4EFAE6C3F70E09D39E6FBEB6187EC59C7E110B1E57A26C9AC6504E4A0FD21E3314980840EB862EAACD17147CF6C1500506526499AA6B08540B3F32845F2F6AC99F4AAB401128ADEC277C11E0DE6364C6061E6F412E0593A0997793D5A65E416521760E2632C68F4225CEF743D81327BD31569FAC72FB74B17FEEBBC80D271F56D3E122FACEABAFCFAA6B27F224F64C67A186BABE65AA4F323A18EC229F2D9BD3081E7EE404A794B87E8E0D84FBE35D62F3E53DCA3DD620CA9E154695A4F6D9565DF6C8A94AB4D6C2F8AC627F0CD740A65C0756ACA73E21135F23E93B8B13D4AD4466491D1AC3F867EFF0AB293E75F0D7F472B634C7039A237B46DEEAD5198BF653B774D133B3C02277FB284491A045534D675FC77CD155B0F188FD163D362B21B71112712C6828BACBF2E35DD7C285F81CFDB7EDA37D63A0D22E3807391C21F41FBF66FDBD18B542E67C400D0BCAEC9C8FF8F36AA5E0331614F02D3BD87E183ED2C0D1E1DBDA3AFCDE32E5892D768EC45B1F390F076A8F345F8A8E1197A04D8F18BDD3E89C3C73FD80C43FABE7A3AB4D5329A16E34ADC25398F84B703E7242E6F47578CEC41F67F4161208271B4A10E6FB3BA59983768B6292FB858BBDA5C8E32F8CEA09917CB7CE64AFE91205664B25319563EB87503E03845A7F4E5CF350B1BCB8085263E7E569C913E3D8531065995BB5F28915E96CA95AA7CA67D9ADE6EFC520A9310A7FB3F1D06520585084A72833C96D5E89B4226F62AB14D96EC0F9DA7CD7E19E525992C39C6F7CDEA637636DEC9F1264DC173AF9C215653666588D05111A1D45022D360E2E324D89DA130923B0F96CFE2C5F531B267BE1465DCB9AB8D7C692C70E4B1D0BED46B1045A8C2EE9F4FE7EEF2E529B93B91FF225FA7959C3150225A239F72CC715064A468EDA41230870D4E187C47A846D40BC397A3A01ADE04B3FD9157CC759A135AE5D2AB93B36DECBA838819C75A1C915C507DF58DA50F7718667AE2DF6BA33284206CEFF45B8213ACE4C3D61376C2861DD4C97B2D2694D9414A86F69A05A89AA569A9B5A16E7C56165D39AC4B84B5DDD3972354EB4D3E7A4DB1A541B607AEA8413E0FE76807C0417DEFFCC7A324FFAA3A539FF536EDB95518601CACFB6BDC1964772CD29617EB8FBFD0D51F6880BAC7308A1B47259EE1600B0E303BDE79F759BEDE68B4A51D143FCBF77E249F130C4B35F3DE4ACE9C81B5D9B29EDF9F75C61B066723F08257F2B6CE26F1CFE3D882C3C363D86B665CAB80B279146950C975C4EB1CE16606A98E707ED9F46DE9C3E2A1F315EAE119DF868B50A8B7A108B24F2ACE14AFCDC156244AF1DF22640746A48D394B86A36DFDDA50BC5A5497FBF7909DF72F705073A9347EB1F8DEC429CE0B7B57946710E3086ECB13A984D2C01D525C99CA1824956DDD09B66B9CCB45DBC3ABF408F8331286E7412343BA813657A72B04151FEE681DAF9C9BA0AC6AFF6946F74361E62F92CE2ADDCDEF2477B6A43D0C0E9EFE1E46D73B979396157530E477D6C6599A7718CF4B25EC2BD0AA3DCDF2B9B28398F26D3289DF6F73739A2765539310780230337EEDA92D030C5010EFFDF58791000857872348A7F5C184AC8224A7A7D1D74D3D9C377CD080C7842C32EEE1996AFA85FF3F187BF84EB3ABAA816DD9DA4E952F8E29E0B3E2675BDD7A17B47E177CB4666C29F5025F7268B88265C9607DA5605F18A6F5C6CF7DB87561D2B4618765F577E0881A46DCBB2E607E18FB674AAD575B0F8B68C98D0C1D61B34703ABD03484118DF072C5E75C7CE19475F2A5018B251269E00EA4F3144108855D9E84D2CA885C8644CD75F87F7C741A9765717690A220C92DA498C9D646E7C75C3928F302EB22BAA62AFCDD3BF701162A5727BCD2E238CEB472E901A97A110201B552B55FCDFEDF26B75FB37B88BC28AD81B8D4E0021C0F197140C0C322D3C51F36C4BCC6DEEDC97913FB249A073C0552CE2689A1EA1D8044B4A6C86E9CDF8831CEFAB972B7C5B78E3B8C15FE10390084E05836C2D05D0EA9D23E40E6634D399514B2FA86ED8C3EFDEC44EC44F23432549F8E12EADF76BDADFD4C1B995E00007CCFF0E98C27148517A182912911628F995E8DBF1F547DD739132BC7D685D99F5BE7E41FE54D261361F6203B9878919E1F373D0DBE05F7515898D8FF8ADE86AB04829DD586E4D01EA249C6BDFE57223584C3767B3D70666231B0D47808EC582E3B43645AD602EB37B0E288393C69A024DA809A4B45EDF214CDFD21E0B3F8D116D56C56C16B74D4CA4EF214BD0CE16F1D13B95C47F94496F0718A21C18ADEE772BDF12E0F924E7D2474453B15DC0AABB1A0E241433E932C97C9EAFADB19B42B01F846B73CD04C9804D0DBFD715E8A4F54CB26AF516351D37F13F4B7ECDF32E058AD8CF1844790F54DFD5F583AF8B9177F2756E36748374419F58FC8A3E269395412B0A5042C614C873E6A4D6A197E1D29AE3340C501CD272DB108AB2C2AB8865A81466B31A31D8E7CD762F26ADECD72DCE78121E3B90234EEE46C423C812F78D3C76072D90D678589615F1D1C4ACA1CD420905B96731F6689BEFC2E7BD5DE739A4F5175F1F326CCA5F0982E717489C6EDA59436E845936CB4BE8D02670822DD57190D663508845A1E0645109FCE9AAE043F04E0944AC3C5596A8F2BFF82E46C399449751C208598BAA721B59BECA9F211207079E3500155B018698B5CEB9DF7C6197A4B31D82249203F61C834FB3CA4FD65460037DAE07F981E5105B35DB7684D40F8D16FA0D7542F8B1CA8C8E33CC8EA4F04CEAE6036A90D7C0A4834F66CCEDBE1A40418A6C3A4DE26759D8C36852E0590A31D9B22BE784922652AEEFC5971DA5DC3146B50D57773DD964CC5DF760E41A2A7AB59B2DD8221D35BD3C6B20D3A17E09147C5153A7F569470AEC930C65BE21C5BF7A77797393A92506D5915E299ABF8A2A77329BCC9A1D65488F36845CE64DB17D5E2F875478E68BC1C135B0B1ABC7DE67BE34826213580AA55BFFAADEE960066163C84C183A3B7F5CC736B3742CB495FC8DFB8AFD54E4199F47751A531EB7360CD685BFD5EAF3CED4B558D38A85EC38CCE31D372502194C8F497522F463D6AAE3D1C4B3397BEDC1E7D8C756AD1EB12003CF47840C343C0902467C3988BFD97C44000E00A7D37440129F10B7C05C6056827CB33D8532ED82058819830D29DAACD1818899973397B81D3FC565A9EA0C19899E323CD4275095A154DE5A8298A9F4D5611B1AB78A8F2DED69B4500E48BFBC4105154CDDCC077199E8A3181D8576F44945A59E85E79D5B47915789A8CE5F34DA98C69647FDCF3D74879FA6F88C734324662EBAF9AC7F9C58D8B07165243688759AE8A2482B29244164B385DFDD39C771018845506D520F64727CAF613FC2B1BFBF2A97FFCF88D776B111C0EF72AD89C00961755440200EFBF791824807911672A7BF508F8997C8190C13B8A89648E4DA7D0F7D6EE2302119F421A814BD27D5DE0A4380FFBCBDA1F80FBCE9660ACA3BEB2A8B9892D075B471EAF1DBEFA0F069148301E168AFDF6F4878A7DA24CB344755D5FE110ED3F00A87DD29A98A00A4F5493CA9F71292CD31B2BBB025DE1D4CCF2DAD5B1C1C6838C172771F17506BA9221470ECFA0FC6E3476BEAB12AA2B9658F474BB3E10520EE755B8589AF29501837DCF52526A482B667C0284F33599A37827E834789F82E98F04D7E0A0912324704922A1A0106762E2CE2A83E1963E255654DF6B1DB1B320FB015BD65B8FB65134006A311D1DABA9BDEAD4865269B3788DD7FA9006A7D19DBD8AE6DF2A1774AB84B73718531CE4E7DAAF741317A58ABFF50EB6034CCB297D3F30446C970E307341F602575739B273B50E9F125799AF8435ED6E321816705637CF6B569D60498C2FBB285F4AE8D4E1362FDB246806880B08FDDE264F8CCF62931440636A10929C46BA44CE81CDB63EC8BAE473D2166899942F9E0E758F8D2503C21AA4EB3E2FF8606119E3B62DDF3A4321C520A4DCD3AE13EF2BDB2209F799E99B3C6E3896223C2E08A25A35D9F5FEDE0DC1BE66E778BA6FE7431BBF875FD3A2B3AC36A3E6DEA4DDE835D9310022416E0697FADE48170D82236117A7A9B8AEB2E00A05EB5555027582C671B78D41D2C885C91D8E47557CB7729ED8171CE8D997DD407F0BACF7A45609E74C9EC10547AAE6F55800B3D7B351A56C7E9881DEFC81C8A89377848575DA1C73BCCFA7E0DC1DB08BBE060802D13F91AFCA216387A77ACBD37075B03FED788F3ED690ED20AAFB091A629E0EBD2A9583EA4B6A8F39E8AD6BD176567E711AC346BEFD3187AFE951F8A0D48C99F67731BE5BB3CE0CD25FA8AF52DAF0E46C5B78BD0C41B413426D46BC1CC13DA58C06C2F2C1B0869D378E0EE3D60B770F7EE32462F75B4984577DDC38AAE958DE8430E9513031A58A3DDA03C1AB099DBF7DA670840B8432E8DB60B55BC0B3F1972A8AE883C9F203DF63FC7A6452F0C07F600F9C9EDEF5B2418E283A5116F4BA6B138EA1E748C598B4F859ED64D18A4CDE4651A44CEFDB67D791C119BEF93AE7D35AE8BDF241FB61A09BBABAF3443D2834A47D7D37AFF5625B1ADD66F2838EBA9FA193D7EE2DEAAC269E9C00E641976F7D75515D6D88DBAB12331A07781F7AF8C92AF0F660C6E802BE21C3338EDC811F6AA391EA6F1EEA4615B9F9EAE8214C4D5151F36ECA1DCBC21ACD43F4405883DC8FDAE342CC4C07E0B1A811F585D95512EBA628CBDC7601B5D406B5DA6AA5E4AB7ACC35FF0E75540A93F2743CAB20C21911F5EAB0972F0B2656F9DC749D166048373B7AD66BE40608F8105BE5743932FA146FFD1A1EBD2BA617CAD8DBC4CBF1DF7DD80A70FFF61C6D1041D350943B54F040C17C2821CAC815B47AFFE2F0239D67374D693BB1F027F94F54E6879D3C974BF27A8D1324DED833A4AD20A15265AE2DF5586DBBF6619302112FF3E613157A0EBBFCB50487C547B6F4D07B245E95BE3AE19AD4A01BD945C6FFD0840593811CF4B78920161A4C64C66F9627173DFA4ADE1B1730938A2D68DD6CBE09788ACB58A805F0E036839C023268916E9005C3CD953D69E7EB48E7DF26D266E36E9E1C113148696133F4E3C8FDD865E8171F0F79E585ED1F6D293A4FC98AF25A90C0F8DA08ABF2A14764DC183A1AB9D6DF8497CFE3815346ABD002F1E665CCD40E3528DF8E9F4447062BCF7534BF72E6A232030823282787B52DBB77E007F0AA6BDFCB6C708D99B070BFCC85CB70BDCD49CF8F9B95104C040925933C55D3871158BBF491EE4368D65E5F4D73F72F85CC2ECE4AEB6F0E63E6336DC90ED2802C8E50E9E96628554FF910BA418D6FD2DF615AFE9096070A5CA8905342B0F258A1825E559C10FFC58A963E58024D68B9A52F9727B991BB141F374C17DED1081F4FBF26C87BE300F7F549BADC54E54310035BEA3EB66B4E415610174D2B75DEB724E557F72FB90A62E00141FE8219640156CAE445EAEE4D2E7BF9CB4BDDBF03489DB1AEBFA96CE65EF4A0BD57F3BA32FD488539C3A6031FA4A785355D48B3C2391264E3D9C4F4A2380EE941E85C065070219E9BE8DD4717E692B522D754A4F274E0CF408787008D48C1A3195C727391D39199C9419FB260CFB9C6BC507424F976926224177E2EFFCD3C620ACF35847EBBE6695C08B63A65CDE09D428429A7079BF4777F0B6E611F3D72B79221FAD57C42893C6E87234F8D29FEC51AF0197694AA8339429866A0512A6AA5AC0AFF92A81BE6B10BF2FDC4AEA680403160BD8329BE1354B5972E86AA84D13A3CF7F445324510E5BA6CB0D353E503FED5E8F281D115E039D9C7CDF262AE284EA325345D82172390ABBAB40E297F84A158F227B533405D7A0ECC10FD53FBD9305F4E7B39EF247A757FFBD8760CC797A1BCC88644D5831570AD00B2AF986B9719A538D0DE40AAD2A9ADF869C1AD909FEB5D702948CC8617C82AEC785BEC022B8A13618142A14A34DB3AE44D4C95C8EA7EE7BFAA672C571742A3F7549D8D4167588453A5C63D2718E25DABE9E16D26C7E214AF55B9724F0340219DC2D05EB0D807039DB26128D7F79A8927DE6D1A3512029F1386B9478B0DB38041B491935360A17365B7863D91D60D8B69F7A7C2DBB09B4F388AB6AC19B6DE0878A813E5D0F4073E45DF187326605FD8A74F4EEA6A4D8FC33AD24CEDA1909FA34F5F7FA5B4B0FC7FC482C080D18D34AEE397F37B68719EF5473C82D8D195EBB24ACA5231F3BA71057208AA33333DE9DB1A76DD6A275360CBCEEED7B82290203B814EA3156360C99F274E206D1D983EEDD6119EE556A7FCCBD708457485CD9A0C0563A1B0EE241F8812581076AF41E42D0CDE7436CF2B90745C3315BE12988FA0A2FAC7778355E82B73C281E9368F8408D5CF477AE81D2D0FBA06A14B7C1D9605DD9E4C11E9E251F6C0BF9822620FFA76FFC27B9A1D926F83AF444A9B5994EF22468A1D24867E17FFF20561D198563EDF714FD651C0F70D207E84993B2EFEC9DA0931B6DC83286406F3072FD003713465CEBE83CD8194B5B5F596AD32A93DB418B4DE7C1CE06196B8B7ED51E43F58AE60986C66AB0013E4CC1DDE13BC3E5774916FAD5E28DD7B4587E5F0DB1A74AA3DDF1B5C5E8684F80A897BAA0FA6FF7797E3322EF288BAAC73C482B6F79520ECBED976BED7A4AA4884DBEB5C8CE6D2D2D51EA3F923A8E04E7E0CBE4E4C6FE7C33DC9DE20185C0018762DC06A11C8CB251BE5FCAA00698F8A999B2495B2814AE3A660ABFA66033BCB90D38AAA7FB87A09872E8A9C20AB40EEEF15904E0565F330CFBB07858539E2579DCA1525E5EE2456BACB05A099273683573A2F217069A9DE68BEE7DD980442B6564440F05892570A5DCEC2CD9BA4A0EE5B21352A024808AEC7C47728A63085C77EE7034B6A5294E0E78A8E3D9739AFA693410A21C91070CF5ED0562B643F667D6883D129C05771EA6FBA173EDBDF51B0C9B6652982FCA6F78AC14F96260B3D47BBAA52B97FA67B3A449AAAC643F8796DFCB9B91B4FA88515D30A6D501763B451C986BB6565EF77383233848736408D3879252AB9423645DA192F348226D1AAAA82E4570F9E6F636AA09A7B297285AB2BA2DAFD4B5180B4C230B8B5F9C8692C67E36705F5120AC8C3D7ADC71ED2138A821B63DCC0FF193B6175EE60F1F4F30D89D8D8FBFDBE08EDDB152AEFE7BD7E40F2E8E0E99F0ED6B200699589896205AE2293C97203D7E7C984598DC5F5C4E9A5C26D7A08990E14137D07824D9EF644AD3DE5D561F383B09E29D735F7558AFE922B994928ABB3060C8E7158CA230E765CC8263D565401B7E7A3678779CBB8A0AE9D6E8F4838798428E30E6526958D050AB1164E8685502C5E7EB83E1E8D8BF3CF3E5CAA246C295FFBB60942A169EB598B90DB80A5FC32DA0DE9529BDCC37C10CC7EE5908A7427C971A5E3E4198CB5321EA767DE065EAAC54C42DAC598153C6D4D1D8BE179C93626F9A06E3D85C52B7F7A12260B702F4EE2538A9D4AE168FEED5653D5209D0DC9100497FF42D0671D3B2423EB160D6A58F9B027060D73C7BB2A1B32EABF5008C55755F696B969EAECD8FC3B119FBD7BEBBCF1CFE2062D8821D74A1EC43318C81A5E22394ECFA8AADF9302348DF51B6A0E73A8C5C5B0115141477974B81A148D1B68738561DDAB6221A9C343E3DF06826917D1731EA878E24AFCECA8C28788F3F59BA654B25469CE6EFF05C4CC5580F7F1BFAA967F023A75CEDA4318F59AB91E402691506B02ADB980324B7CE5211A8BA06F62AC982CDA7EADB6717DD159990C87640F6C98C93BE6B0EC8CDADD9C21CB5BA7768A610B2AF216ED3525C8FFEF9AE1130DB747538E179343AECD535B19BAF87AA46FC9182642BC0C10A0D850E1886A7C1C285F4BA755A55F80F63DD6B7E1152CB377FEB955EACC1DEC6902C3094F28AF2B2F02ABCDBEB6B0BACF2386128C538CC2EE93326FFAD0A8CEAF7947D23C0D76AB4962AE9387BA73693B1D009615E4674E35D4ECB8EDFD71BFB7A69AF219470098DFADFD9CC52607D080B5B646D91C8AABFAF8D2E3B27EA2E2ED99578F86C20FA93B562E0B4224853EF26E89F42BB2F630596F8038F0DC2A21FCABB287058BF3429BAB659AC80F75A8E878746FBC865C6B3D93D4816618529D27383614289B119A237BAE4BBCD9E13BCA165F4E6176F41C16D41D57A9FF484B8F43C35E44A095BEEFA6037100A28425CCD8B34C72BE1878ED950826EE2A9F9605AC636609B7A37C105814B99A375167E2312013CFD907BABAB917932C5C58BCC9B506F306E47F092631D1651880FEB0E1450EEE94A4AFA52ACFD1FFDBB9129FA35EECCF910CFC656B71D700CA88A12C4DB2F6ECB1751915C7A7DA18AF13D1B774882BCB398AD74787FEB5E7AB350DDE7EE2992FF4816471C88A71C57E073C152388B19A99BF48CA1F592A6181FBB1C1B9ED9227140C9B280C5EBF8DE1805D1C4D0C4FB9D0FC407C7A1ED4039AFCA0746E3AF1C3AF3F18B86D9E661D82B0DF8E51650DDFDCACEAE9DF585A6CE61CC718415958D74A771DF85397EECE8C8914AE657E63B402534E2565985491ABF57BD682EEDAE92B61CBCEB19EB1C5E6DF880DD2CACDFA21B4AE48DA9CE9EDF48A5960CEC99BEB8986C1CF97680FB26978A7A8311A418900180B2046BAC783EFA7E1AAAFA97FE53036A576A8F77FFA232476AC748FBCEDFE18E11760A6C4B08001BFA0003ADDF4D4A89BAAC6877613842E55240257C6C305912800ED44C83C5D446F21E1B1515697F893DB1FED27471E1A2C70EAFB38DBBD101C217B205D00F7E036F403A5B64D81219F1153B5CB1BC569540E5DC17D6F430EB9ACB8A6159B9BB97238FFC56AE0960BBEFA5C8B0DE01E6C07C6ECDDAAFC2CF23C2003D07D51E32807BF365868049A6F42860565ECEDE9E6A69DDBBE877707D384A89B5FB4356FE1693A8D140CD42F07AD262D885D1E92A55E3CBFD486AC3DB08DBD8B7CA13915DDAA3934C053E148436895E32A2635326B6DCE6B48F40CD8DD965BC07A2CC21D4E4ABD2E328C6615665DA0FBD415DD63DE4D0B00C6CD998F9C18665BAF82DA9D38BB534027E837EE10847F39F8819CA26A43EAA3BA3A29C792C5122A33FD3725877204143E9EF5EA4D521F0B938CCC5D0C1F8DE3F3754130193F0FDCB2412DF1C5E3E2C5A646182813B4C0BBA3B8FD4C5E3CBC068B680444196DE77FB50BEA556B999C3A2A7150CF75BB01C5B4FF8B8D96B1CC87846D577C4A9FDDEBBF1830D281AEBFEDF94416D54CDC382DA4823848BEE7BBF6C62F800A85F085063C2127F64716A0B74B493C2E3A526B4C91C04EEC26C657525E9E8156A171116881DA807B462C52F6D964935CF551E30BA0EE09C64E61A1E009C8142E84AE7CF8CA4F354E4D404AACBE023F34A3C699151A66226193602E4EC7832E8C333AE623E9CA46BEEF4E5541592705B68DF7F63E3C9E6352FA761F1AD9FC477865FCB70A449062212DA522A1B1C2C418D34D989A3B3EA6BC7F724881E46DA0A180666D4AF91044BD6086424766A68145415973BB773529CDE3FEA9CEE69DD3E723EECE57AEB60622BD32ED8758D9CB04415F2BE69A818EEAA906CD0C61B54D1EC69389C079B9C9324A0894E48E2BCCA33DE6408951120A1A61922AAEDE929539C4D637CAE5ADE49DEEF5B8324DF5D54FE965E34374D5317734B3777886EF7A765845EDD5CC3FDC976BC6FD791AE6E214F637F5620D328DB2F8E8956FE70688B7D9C330CE9AE3B6E8737F68DE0F323B3E51279947AC14CFCB613B70843F73C912F2D067672D32C6C99F69A5FDCC6012CC12041568DE51564BC87DB65237D2D92BA4B2849BDC626C05AA4BC788F1ED9CA7B5B1889328BB62429DF806197E01CE673C99B6114887660680AB4A61F71381BD5531E31DE8CA2395BA122E911CF515095E44EF9AEF10B1800B2B973B3305C6ACF6C6F1BC4293504E3401367BBB7CD96EE809CF4B4FDFC9CDB9BA35F66451C678FB41C528A1844A227B95372423117A8A9C3CE5B22385C059FDF588920A8874C9D9CD0FB669A9BFB5255BF44CEC102F010E2329BFB2DB3DBAE7D1B2373A762E2E6D764E84757EAB34521095C9F7A153199CFA7296EAA29F5274E13DD5C80B18FFF305AA870C73BEC8B9AF8ED2350CDF2D3CE6F1B260483AB6ECABE7F11D0DC90B4447719A7F2FC5CA5410AB7E01409A1B13B2F349FC67E1153F6FD1AE9545B72D6403FDE4ACAE658DCA423324B5986284CC01ED9A092310097794C16F0115B081AC69B4F11BEBAE51DF91F53AE951DB1D0B39E8416CAF9D70DBB413429BCFE5B9789A97927C7C0F9F64B63B952A2E5553B3F16773227A2072844AD5384CA2CAAF8BB8640C420AF614129CA80B88A783C7C04E0CB2781C52AAFD2334676D727EEDB4D9038DFA495422D02AD3F6D28B8A7003C6FC59EEFFF632E2CEDEF4DB5EA790362CBF7426E8973A0418A6404FAFE4EC1EF5F014C171C857C2CE564C757E3886989B5A937B482BB45C6955166CC07B5425760808867D89B283A284D03851347DB4B084C3671BE22102B4CB9A2B8C71054CE939E3E0A0782896043AF783D965E32F05CCAC2D518D8536616377374AEF68066945C0942E5180A0EF4506147B0B51F8C3468FDD97AFCCA6B7ED6E2BB0D130065E02D33A8F7B8A124DB7D75F77086842E713DA299D967CFFC5E6B62AAA1AB30D5E55F68088D932F7C3240BBD9E6134034CD0F90E0F52F1AC2567A39B62A3D2C32C4130A9726A631EFFB2512C1CAD213462EF174DB348741D804097F780C1F4E25B76EDFE50328B793EC797BC1D4D4A50D2A02906403D2766C87E3AFBC59E7DA79B70E164981790A1B758A4FEE25C3D942E3717233619983F213A2D0D7B0CC761E13CF1B26F57878E9CCFCECBE032409FABBD9544751C873B27A7A019E58BAEE9D8910BEDA54681CD24297A178DB5B148C6790F5D5430D8DAD566E75F92F47A2B28869D9B5F99B730942CE5F292FB42E46A871CAE19909358D01D07ABDF3CE6FA21D7EBD72EFB447B00AFB428762871EE0E2B1A1D11166427D75F9B533C6F1411C6FDF0B8496224B88825E10953DF453165161BA12359F3C9FD5D14E610C31E6904BA87FEA928D0DA7D9884BB9FB2D504367A85155883379EFB32AB5BB908AB10B367BD2E58A0827920FB133893D5781C2D526BEE9128CDC0D59DE1D18FEABB333A286AA9839A02CFB8C22139F847A39465EDC3C1DEBD9842D89EF65F45DB4B466102151C8EC7DA4628EF6A76474C8740F00B1A21DFB7F540C0B8E795F8DC18C34ABBA5179BCFED471D7A26594119B107DD960D7C5E07BD0DFCBDE5253966C0996F9B1D16CC0324B0FFAACCD64BCF4528EF6267CDF250B16D680AA4397B43CC52A2FB28EDED4FCB3A2840FF174939898C406ED464018E0C3F96FEE880E9D38F8A36F92D1F9737355402379BA82B8057DB13D4D688385F1634DE66AA2F89BB5EC6D7822E92F68E8BEFCA19E49AF555AB999B7916EFCDA71B28B65194ED07EC49B80C947CD6C5FD7ABD4273265648E27CAF4F3B67FAE00A132867F73D1167A32640EC8A65D0B8CF33966DEE2B18B580A778758503D8965AFD8F16F94018878F1BB215E74ED14CF9C200A7A3777DE4554E7AE6EB1F2DCBFF27A856B404EA3F0CBB2A5574FF0A91C682B407910ED76A293BC2F31B075FF52AEF220B611FED0F7B639E923E6F39440B26E2CDC5E28FEBC955F17003264233F3FE7ACBE0DF3C698B4A61DDB8CDF1035EF75B8F68E869F9040573754422A82EF1F22D69049970082B8F1CC68F67A05F846930A3A7CB3DF2045E1136869935927A8F2BEEA593C84E4AF4106E82BCFF95658D0003EA08417FB6C161DC3E33846C20D22649EE41C3F84C490E302FD81175B977A8E05930B36D45AB3780FDB3D74E1CD6A761EB169C03EF78D021C4767F77FF01529E823DEAEAD16EFC5C91552D9BE61BB48794149909439D7AA25B17BE4733F07A528E532C1209BC7EBFFA28906DDBE8E0360F154B3FA0CAEAC9F30D129F57F86561585B1B0C299B6E387C2DFE0A46F9F1996FE01999E61D2AE78F43BD7094C847E15CA758500E1616B6C28B88AD8FD9DF0F372A98E6F04A140402B865385F3E86455F257202D6D9501A0179897E0737124CCC3957A19460CF5100D92A06CB59AE32AE7170ACFCE8F2402E573FE5886C4C411E84CC21C375517407F03C0B27C0DEFE3B90CBD1BF984ED4E98060FD56EB2E2BD9C82CEC595A89F918D46D9BBCDC4347CC5A77FE20A1D3D7BC8644B6DCF18FEEF1B452D078FFA9F6C1F36B5F61933939CC0B92A0749F8ECD2B282C5467A4D0C053654848C1D6A8695A71E517CCA08007C4AA76BCA8B31B79713DD9459A03A94D5EA1E6BAB994C10BC9AFA0DA0D82150214598DBEA4B927B85AE4E1AB16820156F1EAD019A4395969C5D7E0B4393FD3EF7EED799ADE2BC5D84B616A1BC7DB87A7D42E87E0839F4A200870CC89BA8CD6EAC4F8B822FE839A116F760C02DFA2F6A8E5D93B116D293E1CCB94344F69269541A8EDA24D5231D6EA4CFA18775D37CAF9E0B776DF57DD117EC14DEC6609261A363F63AFAC02F75942F326ADF20CE87CC282D3488D2EE87526420897809806A361B9A3BB5FE85B70155B95456CC11EF3380A8629561BD092E0BFDC0292EFE185384318F7200E1F4094EFC26D5E17D44595BB84FB2C9A5984CD8196D15E2D62B439ED2DDCA214AB9B67182847F5184A60966A39EF70E39C743F3958461DAE248F2B374E0445F9D87B38F230813E0AC14F1EEDDA01BD997A27CFE55BADCD4DC3D8DAA38587401EB3602ED37924A9E0A8DC5539B44F50C5472EB82DBAC34755B533CC5486146888F3D39B5B510D5137645C6E120D5C731A95789DA4261F8FAAD69B238BC13A26EC8718EC3BFAC5AF942FB04E27C33D2499004591DE68CF59510FE64CC57AE0F120CDE524141A46DFF2627FB1A3F12FFC7202F488CA008A151748F04643F2253C6152C9B944D7EA12EBF054AB391D7B8ED6FB879B49E710D3BD470CA7F21CFFD54E63A9B1D62141A36F61EE00FB8D8DC871A2F6BCF01DC9A803F9F8A672F79D01EFB1870F33B79046963C0BDA9E49FBE9048EA860F5D2A7A92F012EFC17AD0D1F058B0747C03F3AD6331835EE8DDC211C94DFFBF8DB3F88B1780004399CD425C7BA387F5B10D35C6FA91441353706B99D9320C36C72BE2185208D54B8DD43F5D4B9E7B39948B3C5FFC4694820F08852C993FA69988BB39E20AA0E5561756A3566639DB05EF81C2D3FB1710928DB6972D85A7380DC0E9347CF2D51359A99AA48AC5ED53203ADC83C57E354CE8F20C42531E93234C5E63DDBA8699ECD2D619494BA81B52632BD3EF251DCFBE02075798F25CCBC1467A20910F77FE6FA015B9B46857604C9F4BA5DBD96747D67F121D72AA9D740C0177BE16FDC8085B8072006C75A43F5DC328D2B0707489E44D17CA6E210F0A80CEEDD1DE9AD50E45320B126E1C6FA2F82D92A403293994D021D1205BD38FE3A8D472B302C6978889ACAD20B80853541626043E17FB63039BA0EADE90905104F7C7CD9771F196FD5A2F907772F81DFDB393EB37CE3CA0DDDA1E0E4D78415ADB5B764DD280B12FE48640A7506C84E6D2E856561EBF822725B760D7C2A6CBB5F01604426AD16D9CF5DA37FCE6691172ECB5F17A74D1AFEC50806A043929B663EF99692E45BA9D84B3DB900104B0735D5D74140E6EB71795766ED4F9C09AB3B0F5C4F364AE68E9626BBE5F519392D80C7709F23B02BF9A1A56DB839402524D351A6D580F22AB09CBAE0E9AD41BC2AD6867ABA6E16CB1D0AE887C6AA9A2EC609E147603DA625A5F7AD9DB6051948ADF52792BE50144AF14AFF056005A6DF3C9D5BF55465D3D3719C7B061B902A5646B2CBD40D64C1FA5DCA1F0F00A80C23C92EE3EC9203A04ADDAE971523A01F0F6696B8C8FEAE0179C6E422A86D5CDAFE771203B88648C33D3183F74E20BEDE1E567815EC7F03641904272CC5C508BEF38D6534619A9612F01199012212074205B56B94A5B2F228C3A3032AB770D7EA4AE0F48294638745256FF5646AF4B10343BA91E519449120B740AA3EFB38BB6F88800C538AED01F58E0746E729329FFD5E5740165DA7883B5EAACF4B891894DED0FDAB426FFEE8C370DC1199D081D377DECAF8A4584007E77C5CCBDFCFB871C1488CFD57DAAD0BC4D07B470F8A2D82EC49AD8502A2B103A5CC557D794AF2D3D069DAB04A992A71AB5FC69D92093BCB12A9AF761D188A173CA3274EB89DCC991564A354C7D9026499FFB7A2E94AD9E256E85B3F1B52B7613A399DAA2E1E773E4906495FE2CDD36F45CFB257F163541B905D27F14DE9F6EF6447D4E7875D1E1C993B87B9297F4421F16A1D4C6C8E14FD6E6FB6E4E53DDC9730078210587956473752A4D7ED7611FCE59D92506A3AFBB0653A90665AD7D2B5847D76946947018C45C8421767B5F287B7A9E5C573036BF7A1550436DD3CCFEF77408CCE59B3F788FE802CC2DF8C60F5F5E16ADFED52F6F5C1F61E2B3F7A905790B18F2389AC92CCD900DD03EE7482E4AFD9370261CCAD3D54AC219C229843CD135D0B9B47403307675A97544F40747D47919020AA8B24F515B409CF3B0046D446C2660B800C90073B496CECB49049A726F971CAF7F6D609752C21B99625FA9EA5449FF51D462822C1601722C0DA03814AF3F2974437F174BFD12EEC3479D8CABC2AC4BC92B846C850A4C7FFD325E669D73B729577DF88C2C05A9357542622516FC66D2CAA515A72267B2C2D85C991592CAFC8D9580FFC0DDE7DBBFDDA503985FFA222CA0CD37800A065AAF46B1E45EFEA336D875423F5FBF371EA7A6EF61C158E1FF5564936ABDD75625C61BEACEFE17E1E14F0D6FD0F39A882154F917FF033F050F57E9B3EFD3AA12EF7013096825DFBFF3E233A7C710F682BCF07F68929F43AC898A892F301AB56FA515BEE386B19FCF8561C5EF70CBEC9AF67BF121348E7A8932C367988A5C5723BBB742BA5F992BEE35EB25F016937A44158A6A1D240168ED405BE07020EA76D40FEDDFE1CDF933AEF5290895A71C2CB90471F0501167EABABA6E2A443386B54AF6E0BB36FEED350BA38B93E8BDAEED43C76B7F5BA0C9BD39E09A8A52B78D432B7C038459FBC360402C29A23B02D8AAAC7186E475AF6477827B0F8E20369F6B0155C280B88204FF039C6CE24F415E4265D10A1A648FC8A9DF4DF84A78FB0695D27C1A4DFFCD9BB53790D4FA2286D4291D18FE76F6EFA38BEC33B4D82B716587F7592FC583E91850FFD61E74506395AF56238ACE170C4090B6EAFD81F67B4832B53B4E67F75AA72374AB4352859CC90530465E1CD37D20DB02566C0CD42A5D17ABB446D9648953B0BB8F41D84E87E584DC4D2109460F1B61BCB5B646063723BFF5F428AD8C7D211C2DE67486EC2E4E911CD25405E22DBEA4B0F0A513D77B4ACB0097095BFAA28FC98F005B9F40231C4DBBE73DA1341503D38770387F8C5247E6E00041D90B83AC8024CEC80415887487A27D13116B1522369BB72CCF92ECF01E8A1ED54610BB81B2CD6EF865CA26DE2DCEF5C350F3C1F315C41E5E204EA48D897AC193724CC86522BAE32408A6106F2D910D4BD58D3C0758AFA46CFDF6A29F39894CFD3F5ECB2B5361B1C4A57E7CF2BCD7D8839DC36425A1F4E97BE2D5706E86CC48C4E739B356BB3AFA7C7ECB6A8B7F49B8F5B3AA6E510E052872204FD52DEA38A1473678B582CB6610AB17BDE904A7EE6E09EBCD2C01FFE87CDF039FD016273AFD50B72F32F0B03656BB9DB77F46CB2335C38444D676DDE4D17B875E3A0DCB894F62DB8EE661B62647A7B06305FFBE230BFD823F90444462D45504FBA1E0D577EFF6F1DE3B19D485F8CE2E66E711C7C3070A39351D5AAAD87624F05E6277815638A827A566D3639CFF4B5784B106DCCD2E5C73E699EAC4BBEB48B0C49592C33B1626DF2EE886944F9F529E3F1639B2D7D75F9DC23B5CFF60AB42E68B5AA1B6341C416397B3355CCA1D2148D2121501A93FB787EF9BF2D4F4F11E4FF61E8F5288CB27C459135B0D6735CE92357DC58F4C2612515B8B6AB33B809BB6EAD3B2C5F253C6408D461942A5308D3B13A637C2194A266B79358F9C78F13D880D429D26943DA900E1BD5A9A4A35BD8121EE58CD84E96333C5D3582BABE6B2DAAA51B33E17581E10CB08CD7AF15EF0BCF1D62C1078DFD21F511DA6212E511941A2A2282521F791D9DAFFE19B629D5AAC5ABC2C80F34D52BEF2AAA1EA9303ACA58EF13589DBDB50F37A24E504173F50BD13BF18011ECEC5EE773A7CF15466119686E13C6D7F7DB7C897DAC1519D07BD4C7C9ED9D60AB14C7B5E536C4089C527EA3263658122D7D723BF04E5F6998074D277802B0FB468555F4025CA15B93029A0E839AC163D59F5E38753D89312D0BCF29D903B1821BEFE2C3636A6A0083F6CE331740E6080638FB764C215B335E27A2DEAB8A23A78D3B026B26C0081665A1788216D20CDB4D266AF51191E7F51F4454F01A6660522CED34D760B2E1756B32AFD690A9F3D5F82D408413DBAF46E1B26B55A8D70DE8D95A09DB3F3821F059C5803E67F78E670E5C18E629C3D28C68D083197FCE1F42734363002989F0FD7459F904CE13A89BC41F848B365768FDFF9D418A7A72A7F59FF861DD7E3F59FD763061C194DDE3F97B7772D3AECBC56B9223093C5583899DED97BD1B104325C34D7D3EBC93695A5860D110BFDC16C8A31D41CB55C14EFD620D2EF971117608B3ED13DF530CE6C4A8F730F5C966D9DC4462A788D12B000468B055F8C0850E8E8CBD0199B283AF7EF9C426FA2C1F55C598582CC885D5DC9FA92B75D48368345641A63A0A8583D4DB07840478AF5CDB3F4990456E31BF0BC105DBB4D0FF87792708E6D006CD2420ACF05AE6DCDB13F8D98B248B84B798DA5FF3193CFD82B18FF695D014BE7CDC9BBA6A653592689D456AFEA9C494FD8FD16925126EA90678E4FB42FFEA8053C4C10D5C0A3BA01D759A0B24F9504F53415B15CBBD5B027ABEEA1D1ABCB798277BA33EA6AE52749D44B3A4D2C79EA9A1DD7A30D30ED115F9241BAE55E7242C4CB365A4C75DE7715CCCDDB27A7EDCE87DB6D60A6BF9D28366657F946932503CC078CDF32FB377C0AD51C7D6FFD26372D7AFA07D1D92F0134594B050C562591636BEF9CE27EE725FD399351458284E5C690BBD3D7BD0C58F23D3D43E876D2BDEF241F9C3D561975F2CC830EEBC26B40137CDD1161B226DDCAEA470C5EB78B61735314B9CA6E2FAB678661CD7EB47F7D701764A12FAFD8DF5E47C3D0C4DA35161BB51AF2E9B61A64564FEF8D8609AB372AA7E2FD7C571D4C0CF5E3CFDB7B99B8AEC011083903DDFB0528F356C587E82B084DCF2FA90EA962AFBBED8AA98E1907328CE6DEF4E0B8FBAD1AC649F88A79E0307FB11558F87E80F943213BF6B2C88E31F00EC86CDBD55646419C1E563225F624AC8086772FDB478CFA7117F0F976EE38BEBED04526BC87DD8B2E3C7F78BB1A49F45BF7E695D0698161FA5871F671189C781AB7B23C32F6AE36404117998ED65F05EAF36F9E971332C86A6169E889FC6DB7C7C1440ECA4C5E9958CEB75569AFA74827DB203547CDD0CF41205CB44FDA9A8C2DA234B4000FEDCCCCCCAC85DC3CF728D752F172CFD9D760A66516B449072EA5B150CC9D32F3FE65FA440414F79581FBF3DDACF3F18F251EDEF98B624B3CCDEECF6B36921ECA3AF4DF8CA5F50603B4C277181B4847417A17647CC75922471B1C6A985B626E5D9A72A0A83C7F34BF85F22DF3594A70B0218484C6A4F0C0A87A88AEA990D70D9FABC948B1D7581272BFCF55C52F647D75D92512801A05C759EB633FC6E24C680D1977E27C96E5729A6EBB2408B51943ECAE652D5486E67B97D591800F855FEF124136E1D6B94DC4EE0430E0579221EEABFFDABE4B6FBC68042D45923E9468BD64F37554405F785F74E45CA7AD874DD339951E99A08B21F6960461D1262F8CBA5082EF14E8056BC5D52B4E2BE234E8499ECE2C0A648869739CE5C9CFD732C01FFF8CB9E411043AE0E2E949C2783DA32ADEE51130B292B35B530E7C61A2A16B3359D25934921A672B5D43D4762D153469921281C4D046A1794B52CD057AE4766815253947A7953B4CDA6B17FD897A4058196DBF545BC61F620832FBCB64567C37F30BABE719D50E771570C2F5AF07A714AE88D12E4DECE73C799FB550F6C4D84CEAE970C90AA57DC3768501F6B44CF245A7FEFAA41F83985B677C1539D99B0A6C107839C045E61260EFD352E680134B7FBF622EA835FBEB607D960699633FF21452FD3DCBC582E26848E8416C54474D7E57658514CECFB1E61C55BEF98E9065569E4C367D52D95F71CE59B4F62497EE9F8BFECE7634911DDD3EFE88E820CC8AD23C8EFD6BBE17295E89F37682414989557E969ECE3EA48CDAD80ADC89736F12314F8F497FDF153AF61FF080CA6D59156CF2706D558239C91BF9E85C0A35CAE8D0369ADCE5DA1281FD656A29A6E168599854C5482BDFB5496AFF4A37290D56649E31FF806492AFDE2319DD53C16B22486E1BED072D5D0FB8271596AA2D02595A80326BECF2B3CEE80035EF5C869F180947681D80096084E6D492DA60B605CC860249326FED14E33A5C83E0AF2E2614B858EF75A8E63B9E498587BB0A766FB7328B6EE474D3513187EB605ED8FE27F757418AE2CF75693399223176B6B1D9CF397382620060C2F02DFD11B4E1DE1ABD75A926CCF4F88D7A28E25837DA721361B0809DE58F9E44878E5BD3EB09765C61E2CBF9ED24A96480757AF7DEF20E1056822D5CB2AB198D78BF00337072B8B8E3F936C86610C9ECEBBFAC16B7E548A8D99F6E8A9989033CFCD6CD525DA382E49C4B5BC588B12FB4925252F1FD59BEEC251F50979A6229C0D6152A7285E9C1EAA396C1D1B641482D48AE3A9B1D133865EDEA1BF93CD62388B2966F0F3999EF1093F03D64154E9BA8B745EE045130233E9DCD4B4D11FABA90CC1667B16187EEF8F1E915BC9D0E0D37E48823CCB2E13496BBCE786EC303560470F653E9556AAA467E336D1E78BDB97125AEF5D1549385C8D78DE02E2223DC79C2148A36705600D49485027F1D77CA1F6433DD62657AC23894B3DAEFB079241A071278672C73268F77DBEB07096AEEB5550727197A0FA925508E2B6A736FBD1EEB0C812A9F12B053E8DA9AC9AF7D304445D3C5E19201D0DE25D82B14F56E5644BBA33B144249C297441044D5C973533CB5FA52B4B69D501240689A4EBF905986440EE9AB735C82BEFF3DC2E5AB226EA1E4AF69EBAF2C3A69611DF7A8B89808A66934F9069A658F27EDA742E621CE12027FCD37685984659FE58A59E74FAC058ECB23FE0113CCC1D706D49BBD98EEAB7CB136E614DDAB54BD3590F43DDF50D5C033E4B3244BECD52B8B8AE852055B057B883890DAAE7C0C3ACE0649B0AE66418332F80392F0A8A549E165A101E5930A5D8CAC080292A994BC01C1FAAA8D0B35091D6819C13549788469004512F3D06E4092CE2E59822521912191F0C7CEE64790AB06CB3F723F8AAB830D2127C39FCD0E3240F5601B3C80E69252637D62F563E5B37B94C98516B35822ADD1E41D7948659DFCB7BA6BE2BD1B51EE998AB02A8FE40035AAB92F3324C5115D95CDAF99D171639673231494423514D1849AC44B07ED8575129CB8A59C51290160FF51D217B9BA535C7872EB7EB1C91C6D80C3178B7FB08D3592E1211AAF8A46B06A670AEC3498FBF5D7B89DE83FA539FEAD902B05FC2615A5D117673796B9BF2E0C0D7296F579E97C2B2267EA794E514D6568CF9D9C5F2092315002C54D15D7639B35F3D56C0146274E83F5DDB15029A2202D6A25BEF2645DC7EE7EEE56B4AE1674F33850A7BDDA4B88470C147C627560C93F95253EBBB681672A76BCA83D422091766E9ED90947AF2A754639A044BD4C575EB72E51A16995DE8792528F176ACC0F9A3BFC3D018F8A902122085835F47D4C80CE76F9C90B7C2EF8037EB4A520F6D4D225C3D9F9BD26E023C41C513FE41398FBDF8AFBA7B677FE9A9B4E284F50306B89C4CE2A02DFFE1F59073F237DE4D3EADA370C2A604E3CBD6409BC276A137B3484E326F87D9E5180115FFCBD4FB2CE7C86878F164626C2E6CF2B755C412BB2407C201C49D2D9D0AAB3A390645654144B31162C35DC745FEA74D60A8BCF11931C55A53F582D638F9E6ECD650FC5DAC8585368A6D3B3DB448C5B24EEE72C296D6CC9BF3E47D2A17EB3423E21FEFB94F6A50FC80DD890D47FAFB6242E682FB754A1B865628D1DE0A837ED6590807521532598CE46ADA639B1F3BD72112E8C84CCBF3D31EC38F75D3D1FFF2501CEF64D564A48C2E3D8CA13DD0DCBA7910CE0D9DA463A0F08F9A9D1383D071CDF14829D2F22F11E872A3A2E022B2927E0C3EAEFA16D6884FA9A14F505F48407BC9029221C881426835E61B4AF891B43F5D6E007E6551B04223F11CD4D41E2FB6546E3FF1C24D99DCB9CB45885FA68CBB28689813EAFD90E970A52AE43FD882878100BD022661C588F2E022B1DEEA2681C42D3CE75D2BABB357D60C0427DF3D9333D35AFCD05CFFAD9BB8507B4F742F17DBA84B7FF3B3E114C8256363F232810D0555A85A3F087B6B2A0DEF79CD0A18080E019ED04C50A87A5BCB7E0748FF30273156433A60B3AA7345EE56AE2A6271505C44561A902D2889417A8189903FE95172F6C41C61911565CD7F95433DF2E72076B7875C3166334139080B660BF3B32566D12B5998A8CB7A68882C35DE793B925C46A7FFCC2669F8DFB7D79E9FEAAEC4F3AED02F74C0AAC82DFA2C1089115D076AF0CDAA20895C80DF6FF8D460C1039DDBDB482F68479240483B605484917E273F7169B32B8162C3817C3D6EC0AB028B452D4C33DD4097DC88ABF21DBE8745B7F8BAAB4B51B855618DB32EF2786BB67B49EC6E47F40F21F6A961D439F20B70711C8E4F5694D669E8C337EC5DDECC1AFD3FC2EC0380B7240D82CAA92AA9401460639ED50A56067BD35D04DA898D2257ACFECB9039231D66EE29D6095DCA89545DBF3608328B0E8B3B30575F78B042EAEF5D27FA9EFF8724E1286F9F99CFAB3044EF0A4C14CE5334DD5027B6D08A299D4DBA98ED63D8F20ED07200C8CDC9F7ED2CB09DA0B28D34689D98A88D21B1DA12871F6403C7576537798079818DAB0B37DE09C67263DF615458AA577DAA1AF9F95D045F1D90699A374CC784A2FD925DCACB2AFCB8B242B44737B5EB98FF987AEAE495B35680BC0A527ABA63050E67AAC3365B4B92724DF80D78B77CC7E0215A0B3735C53A99BF806827606D0E6A3FFC189AE6128116E2DB89343F1A22F9FB2E06B1901F9463923A34B671D0994B43A75DF4710F860F7D807251DB697CC1C385B01030422364A1146DD536BA2092D413D4F3445A1ABBA2E53DDCF5704EA3185F8C797DE8B36709C9F9BCF526D8B3AA479F2CF3B0CADB253BB6CB79D19F31E37AB9F58B27A6748F3B9B11799CD72692BFC5F2B66DF2A7DAD35A3B82A79D49C3376357E0858203783DD79810C791A8AF4DB0801FF9577A351196CC1618C3ACD323FFD71C604413381F1864D9D4551489D4BA66E76877DB7901014F63854CBC35A122E18B5F2BCD8BF498C862B2E66AAD87AFC7951EA597803DBEEA892A85578D436D4697D17C0D52F421CFA5DE25F151D4C39733924332246817818CA374E679E094386CC4381B24C9B82DE61F27F7290647F4D829CAD3AB09B16BB8BADE179FFAAB9EF1D29D324A8A78B51C79BCEFD056E2D519685F01B7A8D4C5186E84A8790174C6C542AC3672024F8FD705188C0B675DAA9785AE2F370E48517D9854ECF49F7658ABF222F5DD776CA338A20260698D2623058878F7E2A215C5246BC2C49655F86F249C771977A84C8DA80C9D6D7EE061395268A0D8D5BAD3DAD76E52C1CE3228D815314217B183F2E254300DB24D7F0DAC6A7F6C3037895241DC1097C60170F0779848D4DFF2010C709EC0A0895053C71ABFEB2D888F5544067C3E0BC423F0A57F4A4F07AC3F7C8921276587CBB84890D930C9B17D8FE04FFDB27F9C0F8D8E2762EADC5CAEC640D84FE14B9FD6D1311ADE07276C22E5D677B6C4A7D953C5EBD3E043A8E661488BE83B58046D6116B8AE61D2A1FAA2BAD22DEBF2B47C7A4EFC5CA06BDD103B5AAF45000EE76B65FE9E0D1D90AE2DDE40241464E7F61A2381E9EC78569DAA9D9D033BAAE38665D4EA472CCF187A4EB9C7796AFE61B54FD8C7476DD66B568E62DE0C08D076BB221E2CEB967F91BB865B4D353A5CA7B89134AAF5955A652AF80DD06FF4F72BE0CDD79394379C765E4D5399F277CAC811FA2BB013AFA45E23CAF561153A83CFAFC7FA241B357EE3044558537221A2FE95E007BBB2133BFA7C3C7434A86518AE2EE68CEB4C1AE9CB8DED47AD07702008296D0D410132E499FF08F357E32C837D0D73E9D3D31B5B2EFD25C9B3790D8637258A00B2EB2C9C9199896F7BF13D4DAEB41D23B3BD107608F712F41AF0729AADC641BF386595F559BCFC180A35DD88B09A343C6105FCB3BEE1ABCADC4C07DA80445A138B638B1013F77B2725A179B4C9B785A0D66997C38CEFB06887E9BA903D05FA64A1A36149FF0DD28586BE0F046F840BCBBEA96071DA836FD0A2FBD2BBA359E17C50751DD5E0EBC3E48446CD2CEA77B5B012F135171AAD7D99C05349C9305ED76DFCC1F373BE2C7A4135DB6D0BE058BBCC0BCED6FC5D36B5A313171A66648207AFE028512468244C255E05CAFAAC0E475C5942F76DDC48350C6C2CBB6AD382A9F05DFAE9165C05FB679F2A01CAABB87CE5F3ADAFCA1D9EF22A6D7198FAD95A670265EDC4D3CFDCC2ECE1872A72B3821DCB7299AF5EC68931AD959918C635DC8E680DB6F69F9377020EDD797B1BB591B02DA0035DF081C9749892CA8F0E7E7BB4BC8E048CAD8CCE5679106F45D46D2ADE69ABD9BFABBEE660A6817926D9E7FA916323A25FB62B32D81341AE241E3DD38E86A027549B92A0FCE08E3BE8A1253D67FD68DBD7E48EDA03255BEE5BF90BB46D3800D89D12988988072FBA4D60F57CA8E8CB93E2EF725582EC27AF0EAB06D1B1820040319E88E75F2AA5FD1BC4B33D8653464E73B76339A03D0F4940C84A22F13F152145DAE2D546E5F32DA3CD8292FEA611443EA140BED04767D5268002BCD4FAD17B7FD6421E3BA8803EA587C7D661AFD3ED1643B9D06C103981E008B880DA4BCA670164FE5D54AEC394FA7356EF477ABECD468DB1B3E03262CBDF2DE7EA1E045C10E0E6478002A8C50C85C82F9549D301691B5E9040CDCB3568BF0A4C842155F3E7A0B3C6F021E913727F206AC5C7D8ED0243CB832EE037580E180646740139A5A99DFF85FBA0C595A04C10B5680A8C95856E6590CBC8041D106D1403908D9B62AC1516ACA76044635633998BE9480FC4B65A2DE08A9850B85D3C3E538FAF0A57250FAA759C53DB7CB090BF37B6C15B6E94920857A08CB1982C8FC8EBB188786A39B17F61796DBCC42AF92B94C5A7B09AA164C42301D2FFD1A9579FB1F7E2642CE707C70E059CAE4EBA4CF13079208B3C23E5DBB89D3CBD598B33EF90D26FAAEEB396EF4A810C4348985C963155E9077F27D5CE6A49F4A1D11B6DB69C524B7E7DDC7BA76C80ECE8E5BC7480E175012555B539B1915188E74225778A7AC0D880905BA19710A", valid: false }, { alg: "SLH-DSA-SHAKE-128f", pk: "521A02DE5C79C925C1E4DC9BB4E6672FE4FE48542E9FFC08D48870696771A313", message: "6377885D9DECF5E73274193CC4CF9029771375A2BE7885B7ADFB191A6DA1E0DB7658D933CBE0900EEF1BA5A5E0B42BA4A39D8C2984F8503CAA543E2DFBE403D719F9F0EF7334C6043DFA9B0FB4300BEC2915FF7079FAD467484C6792E5CD098A2B5AD6ECA055B9A20D0623595F998812E723FB056F2E32F0E591442CD6D40A6054FBA93D42F30F251B6E9FABEABAF98D793D66EF2E5E85D49718DFB07AD411ADB10E14592701504D122963F403CA08C541BF01E881BC6E6854D03F9241224E7E63A376F37F3A4C7A26E8AB9DC7D9A5D7AB20D2C853755028019493737C7636BEC62BCEA8A1B4E51387555DD2E470FCE744BC0877E015A9324B17A7654ED4D083BB900DC4C1E993B498B3DEFDA79C40A8F9E1484CF9F24ED4EF909235687DC76653046E2419F6C98D0902692FEA99C2DD4D0FE3153B23882AB426BA8B769CB601E2C8966A7A8DB8DCF78370821C03FAA91B08D21F7FA92FEA6FE9B1D1D2C01179858632E443DEE61F2F62BF6B0DF71366F88D4B87163B8815ADDA4861ADE73FB6EF7E7A2F69F3376790E85B07BFDDC4B84A5EB9127700F8FFB69CD77A4577088A6A7E48D2B05DC5B19FC3870E3B3EB185548ED8B571A93538502A8D2FA4D72A18F796467163184723142BBCAC38492A43CB7C517090FF20B0F0ACEBF780D9DD5B6FC05865827D02A5FF68B4925A25E43C220E08823299D84FFCC8EF66BE468BC9BE16D21C854C52D4FE840A684F1D79DF12A93E0CA29B7241DDDDB2D452012909D104AFD304F7E5601BAB1DA5DBB52DAE9D4167E8505DCD6DEAD7146BAD6D801C29E61E7CCB16207A928E6A70095C18F1486042D21D53EFF0807BEA257177EF851C2602F4A7750EDF13853B404E4EE9D4FC85E39DF39C422BDAC6F2DAF534FFCDCFB8BEF23115762BFD356F607ECAB67356DF597045BE3EDB1933091EA10C1582E5B90A05C13FB455F6285C32775C5EE3E494E60AB6E487D9BE8032E66A6D545967E7BCDDAD9B073DEA1055CC98FD5B4B19748BF6667C69A196B8A0C87C9E664BF5F42FD3A778576F8A4D8720861E915F49AF84D0B84A4E97BA6455050A918A7131DBEA2A5CA5FA9E444440B4142406ECBEAB5A06109727E01F8B78A2179CB3CA019B458C0A500AA3B69467E02A6D2233076CA2BE5C8B0D7668F57A6649B033AC246B2236570D596069B6921D0D8FD699F2C1534A49D83524D29D9963B1745A48B2756F000715F45AB7EC9692B0DF1301592BDAA3F9E522946C294C4C67104D004842FC21912FC5CD654D306C6CA14D1EE90174FE74A38BAF97012FCDE25AA8E8580333FDFEFD03CD2A4F468595BA959CF62EA60FF9A6037C40FA1F94FCEF1CABD3C526023D444D90116DA4781FCCAAB7962CBDFF057BAD7F0671424B8E143BCEC766523F712CC8B32EAC8AA72509EE8346AEA938BEE4122504982E06F87B3D9C15CA820E50F0653F657BE317A0B21735783BC7CBB050984974A22FD66B2E2F11C42B593D3F67BE0D795989572D86C8346E9A35288D01C76E07C1750FFDDF99EED3119E68E786CFAD6354CD78BFA00AE9B12DB5041D0223629441C30E15226147D249F738707962249F522BB0645CB0CBCF8A315F266B37CB4A0EE249AA6EFF8F0531D46F6BDA74E38DDB7054CE6D71778A6E7D15B16678A7B86313E45DEF000FA6F91DD5D33A394D9FE3C69E12F02E5DF34039AB7EA6882207A8AAA52813C6547A8345FCCA65B7C319FBBB3A897F4F63083BF823447A92ECF6E83B8BFE53495B1D501E61533799EC637D2611927F0B4233A8F8716FE3A598E5983364511A413F0D4EB995C2820C01AD6807E91377852A4D8CA63F9356AAD6E6E0E45F3847546A67398918A959CED9E88CC819BA8B79C9F86CABA585A879966662EE905BF48D7681C1758C417D96F8322BE80CED1139D5714054C6BDD52CDCC5CA9540520105D199B52AF360EA094D32687BB2843F61FCA3409160C6262BACB5D5764BCBC961ADDD6C4C4E0DDC1603A11AEDE882E1B23C15610AB3AEE23DE50438D076EDAA681F51FD94367C775DADF44043040C2FE4864C64F633E9B3AB72A3C8C56B8A0A44E41EF9186668FEA10C94F3675A54E1ADC9A45A81318F87196A64FC351D83F2A15B9B98E5B9F988E1CE9686BA021D0F6ED8E5485E2B66DF7D04B212EF49CD37924FF6846AC3BA92120285E8110D8BCB7D53450355154197E0055C9F4C0C8A67B7A79345CE9A63B4DC3A5E9FC247E5D9A4FF1E79B084DF2694C51FCD7796CD71A1482FF6E72FCA9BCDF688343BD65D00D3D336197D2CAFE79E7B75993630AA646E9A762048B9ADDA189CA6606B7DA10A5F56FE22FB3C0B176877AF950AE3387356F4B1DDE1BC57D2F531568943185E4D107F7D6FA40058207857DC9F8BA30C6E25E978CACBB28ADCC6A322535D846E45173B3916525E5DCFBF7C906B991D751885B30DB25D76884A96D0CD01D0179D08C275BD01BC9122339CD64153FC20AC93A5F26BFA8C31BAD43CF5A87491FAA500D08D8B45B11B0BF0AD9AE3184BC53F3E445FFC76186E954EBB6E1CC882D0CE80EF8C193C5EF1F2A1688369227F754358BE2A44607A958DEAC9EA37A4BC747416BD628E8E1EFD6889BF760BA5585F39F213D83DF6E68BE37D1B373AC77BB2177429C181B8685631FB212BEB5D12A92104B2B256D3E89ED83F1BF6E54FF989B5AAD41D4F7A63EBA569AC2595BFCBFE7401873351305DEB92783BE5A30DC0DE21B6EAB65C87AAA93703E3B3BF7A161324BF04A62E1A3FA06130A5F9239BEF881D6CA0ABD3EFBD79A7B54D91D0BE1B37725E809396DE4AC262BDA61900525E8595B372DBB28972A5529B8478DCA25E0849A54C8120843C9047533545940F142C2D2A332EC765DDBEE0A117D36F911597033B29157F8CAFC8E23A408F4852466A6EF30AF139614372BBCB0ED04D1FCA87E27D98DB798320371B6C900AD8988AEE7165F23919F7149B16A3999FC4CB3573441827D341B7CF612D23E94EFD5A16546BD29B82920FA00A50DA9349E54E5B04BA8D65EEEDF6C10DE88549BA026575A9EC7EED20D0F001A90714C903C5B7E676DEEBB3730402D259F36C7393B9A81F19DD5800CBC53AF06E0169F1C04FB4795B180262217F5302ED49B25AC05E0213F8D519B83E12FF79410C32C606F01C0C4D2CD196CCA0F433959713CB3E7BFDA0C770E1DD5C02A52CAECE0315B2E99A0115F1D5BDFFCA83DAB275BAE43FAE484422E5AFA0F131FD23E9D0604F7AA6A8507C537987BF1F867711D30F5A258FFD0F1E7DBC5B3916548E7895DD854294ADC1CFE0743DBD67C2DE40E9B746C076B8C756A2E427677831F09037EE81FEC661C819CFD0DE5653B203A523D46A07E5C56616DB4CA35DC790A0BECB916F6A68021453BE2B86DDCFA2A24541EFF819EFBC21A758E901DBB5874555ADADF9F6F844951BED5AC3076DBF00DC2758E40CE64E6BC58767AEFD1E01AE8132F39CCF7FC99E25FCDE675B81A80F07E61FDD630878494A7C79BF966A91FA54B544AF7CC7E7FC04BBED852F99E83E46FE198E185663C6E26F64B67CCE5A12810D0043C0EF0D20743834C7CF5BB8AF32F58EF17C120755F9059F8AE85B343983BCE0E8481B34D5EF96A020AB5DCB82F94C12B107DDCF62F5485FF4C5FDB61558DF249BDDB2FB45A696CE4C75FD9D58F964879F718D18A858BE9A4360DB6CBEE2161D49B6C5E780EB833E20852821908CBFCF31BB992B7629DB61C433E7C9E5B75475968D2A18C99642389D044283B983CD2B29C0231357ACAB74CE8E7DC32421436209E2A45DB7E99055CEF1D8229DA9EF42F70BEA29195E573AEBE20159EB112A7526E02DA9C5C53613EA3D71AFE79756D0E869D54F966A42368C6922EEFD7A9240A1BFB9F47AD7ABCD5A80935C94E3A40ED1FED47D51CC34E0D4A781709291947D9906938BA527CFBCE6271BCB4A17DE0DDAB58091F72C46344A5E1C499392F4754CDD7473F17EC35190CCA998007F3EF1F115038607E05A0E79840A68795F8890BF1C4A8909D022DD3B8772523AC0B954C795A91C23B49296667D43135CFFD8021EE458BAD406879B31263A9977C08BBD9866685162A67418D61F8F906B53037621E913C57E51BB2FE70CC298CC68B6F60DAF675F75F9EC31A9D60B8F366EA8F4BE07022DB6996DFFC5DE4B4FD71EEEE2AEC6FF1347C17E2317C95EEB50800D325B9AB6BB4A64BC0CC3AE21F41C03FB08C25C1044A1038E74C24C9273A531ADE7D26752D326B13EBF0AA017D6364070A93D041DFE68DF9AAE6DDD6C8923C6ACDB8558348CAD380CDF5A78243BB2FC522ED6B63A520C334006F4000B339099372EDBC9D3896F466077572A31A8E68FAE7911FC225BF588A558E1A4D30EAF64098C210BCA6076632BF8122FDBB28B21ABC70EBB989A255939A52A49ED9B3E72A732DCBCCA9256BD35A99747B52F2ECFA2CE3F11805696E648EB9D211DAB0DC33FC75F09812DF0EBD98F122E806E45D7C748F5FA5E7E3A063B5DEABA7D304C47D818B5FA06F51797C99E90BB5DD24433A61A516AF3E5DBF5C265FE99C5BA89694B6F01C5A1ECF118B2E8E03A73FD6C3AF7AF75069A97B7D9DD57E6F80ECA80A9D904B9C90C3BE31B21EC01AABFB94CA95E0C634563636D04390D0085071204B4939FF4C0A7CA465AF5D86A089CF0E6DDDCEE0A127E1449CDC460945395D9F48BF49E9BA6972898681FE159AC313265CD60955EFC9EF9522F458BE93F33653C4F859B3A01BE47733AEBA80BD0438E59ADA0C7B8D1287A262E9F5AED0B6383112BB29D3B8ADF059519678777C527F28932964DC34491EEECC1261A075461DBC2626D33C2CDC1F0FA630C4ABF153B4D48A7AE4EE625E67F5E746AFC7BDA69A163279CB212709938817D72AAC4EF6357BDA1F471F5C4035E1580A35C05426D6D0DD039236CF9EE3D18A413E984FBFF01D16F3FE84877729D4A09AC00ADB2DC9567F7A5C4F134C7FD8A3CE868624E68C180500FE1D8D565B3942B5734F6787A010C7638EDBD8052E05117BEAD2B07C9A23EA27827B3E80B9FE563444415181548EA136F2BF0A664F977C2CAE3744A16D96F6C4D0BC064157BA128942179CAA31CFB33F842E0380F8BAE398BC864ADC87984BD0EB835107CE2554F6400321232038B2E903DC49B967D25821C3C476ACB0628C634ABCD2E4B8C70BCDD77B6340DCA76D2332FB3F040B869DCE7809CEC9F33C61A343FDDA9D6BF5E442D045400590C02B829E69E92205D061155A4EDA9D09EC1317710411083A0B8D1C1D44E46CABE80D4296C8B60653E2B764F60498F901F187C4B1EBEDAE12C25B44603D04CD456729E337EC9E91A0C5036EA223CA854FFD59220229C3C5DB353F356A56CB57415998C099E8F66B2399EE75B1C8E341F7B5AB3B844616DE27C3CC2E47B23B9F3AB5278575C24AFB38DD6828F7FB99A76376E795F6060C68EF0E92E4D42F388BB2E6614B6046C8EF5BA14190BF05DCCAA8A05D804DEE85AC0097DC3EA1A69C7A7E272EC4B63247B10725848BB21D00BB3D448B70A9B6B2E1BB278DB807C004E02CF3ADBFB10A0F3410F736F0D030D38E4FE3FEB686C97E2BE6EFDEC56668B83E2654CC859B50AF3C0B023A27D2A9C189FCE420C00E3B34E989491060361A365B2F099A91CAC07270A40CF1BBA30764F74014DFACB3D747C0F697560DC14338FCCDED2F379101AEDC90E4A7560C2B70DF56D1A37F0704384E413BA3799D03554B52FDE723D6BBD8E383E6B0FC25990C9A00F311269E9BFAB510F5F369F522C341D0CCEF08B581C26808320B01B9494434A598AC605536083206ACB59923D1258EF87A4569DDA232AD53666CA6CDF151C69F174B2AB1BBBC2636BCBAF82F15DE64D8D8F31B1FD35BF0C35E1C115C4EFEB194E4BEF2360E67EB95554D2992F60B7F77C8E5CCA2F6AB5E19813929A7417B73E64DEE3A95462DCE95A611CB317571FC87C352D7B2D4FF831F444863CCFD91A7107EAF14E28332DA909891A279CA9261E4F61738F89BF28552D0BDC820CE5737489B85C3D756F29F0C5B73B56A5253DD1C79222434DA42A642767BE5223F36045DFC04DD97BEDB072A5C133B32450BDEB5E00756D2B5334D692D72B26E1CFB1F96A5FA662109BD13DFF4D96827ABC3C538E9F21D5ECCBA486225E754C2AB0C03B43AE6F60A34B8B80D56238CFD95734072455D7A20BF4A8DAC04AAD9C1BA79F381D70D9AFC361A865412CCA95A664D0D0FA91F3CAE8DDAC1D5E33C24CB0CDAC9FF8DF34AA282F991820BF7FB712060D82965E69C8469717", context: "0F6C32D5F46D3F98DDD66FB326F923B3CE42F1739B600A7835BACC9918B63337DFA715C431E9AB92EB37BB28B748E34BAB9F2EC28D6542243064BE9FFF2ACF99FE26FB0A44CE52FD047ED8DD853BDDF359CBC3E84F325EDBB25A9383E6B011C3144164943C3D176E877EF5EB40F47FC3E7A54F10EEE4DA63BA37485C3DD97CFA6A18D204FFC599A8DCB1CC2A951913FAB6D05C63AA7BDCE7466359D5E6F42053A98B0453EF35944408F98CCACC21C6140D2E505E2D25856F6CC23A940AA2A2697C984C5C2D2029062F8A882FEA48A981F8", signature: "703A01629B7EFDCFB0E3BF2970C4175652C467A32244E89268537CBB40687AC59DD4A157879E2247A14985BB8D0B3E3A461D18F14217FC9513B4A6F18D998EBEC190486F3A47A0C4E715447472BFA2345796BB82A7257AA0F06AA1B402C6FE62366757C9E75FCF69D653D30CB29D240E5B6FB8E7E028FA2C26F2343CAAA2446C933A3B33450BF87AC616A2385326FB59AE472077018EADC37D34F3086716514B8A8BF60A9CB52F06645105A754CDE1C3525CC162BD80F89C962FF4517C0746BD58DC7E30DB99B7D00B0BFF4CF1E838DB06D3B3BC007F362DB57EFC2C81CB7B0C10D14BA101AEF3F97DA91A6B5627B063C614EF177636417B6853964305223492A8D306D1883C98C833B3662A046414D7C153619562B88E56C2ACA978E8850A5FABFE48F904E45DDDD2BC38272407F8B723B77D738A6791384F83A6FD69655AD869AE14DC00CB49B21500AF3BF85144A9E0990C391B18A39F3642514238477E77F41871AB1F63A308B7F5B4D3415223C20F5D57F589ADF813F14326D00D735A0F81865A0D7719E4CC40CAB86B002C97014CC0E8C6EFD94AD6BC618F953164F642CAA12E97548F3059138821037AFCAF8C18B35B4BE6EFF7C5576F5FEE4BA0C6AC844E329284F69DB1362AD6AE8812CA0C92F992EC531CD56FF47CB9EC0E95B346392E54BE8DD5BD89EBD58D3D7A61A30C6858B738F38AC95FA5C897C01BBBB294BED4EBE83B14DA646AE797D419C560A858F59BBC0483469FC54F55CE90EBFA7F80E4F561CFEEB5F798147301314A30BD085494D1C60DD007A64A727D89BDA408D53B55024A35195677151B01715EF6D91951D6645B2E12D267BFC97A95DAF0BBBB83CA2D3E742767EE180AEFC269DCBAE8069317CBFF5068E609F05D6F0E627B4FB936833E92C7B25D9236D4983C43F9CFB5B46DE04808FE130B4A89A1C4B733E563BECFDBF628587FE8144B4885521374A74B8DA401F3B7FEB373E946D1031596B42E49ED04CEF460B721A49891FD2134E5494CAA5313EAF83712B04966990BEC149DADCFE873DDE501A67922C29882DAFCB079BFC7B6579E531F301BBF245FF063B9DB516AE9247F9782B55FD76468AF9D5A7E2741E7C3061FE23D35104F526F761CFEFA88DA46F16FF60E1E71999D222A5BF44482C3AFB5C14870BDEF4FF15BDE283B31F0BDBCA9C07DBB4135EFAE68A8990AD582E5C7761467AB75E75BB02879AB6CFBC3D0B8FE2FB02F77EC973B42BF6337990C19FD10C89CAB7FD1B899262C5834BF8BDADBCFDF9A53904DD0D55FE2E0A002D5F564464BA2FDE1429F1D7121E3A353C91118965374342E70B8075F399199BE187E66B20E91D2DD673EEC839F81945887543785EE1A944F197464270A2BDF774870DA92081B25F7F4EEC9BFF221A2F43869106E7B03777C643B2264DB345F7DF44300AB6087DA23FAF83BF4D22FC3720BBBBCE7DEC72C82A5BB3DC524F82CEA34B271AC0005C517805768F130942E5AC1157133096C3EE2319568673959A43FBD93812E73A6B2126E65FD992998DFBF8E315012C02DD63B41B90F75698D450745E792A5B44ACEDEBA70DC5968228639C5F44A7EFE57AA4C685292D439C7F930E14E42E97EC4A9B7AD70F5A8528BA8C51CBD3D3DDF463433C964EFA85E6A782FE5CEB50624315267C262FD65B7E49972776DF0550D9A063C5072B5F64953587097A7A09E65A9715517B69FCA6C783584C71E9869F59D8DAB34C9A3EEADC70C4F37922336788E004996A05C449CC68D7E7F94C76C28FEC0EF1BC46DFE5270D0843D29BF0E4D962FBC80CFB01D71BF8AFB2A34E83BA9E2169431C4F417D8E7903AD3DBA3E8DB76019393598F374B5E122967DA5D113C927D5D6CF9D0FBD36B940EB1F6F03313FEFBADB26A6356E96A57CCC368863946760FAEBFE5D5973EBDE61B3D4DCA1E01221337198C186BE1B8BE928C1C4E819779BB7B90A6122E1223E371D36041C174E978B1F883CCA90FF5D64D4EAEB0645F3BA2CA17641142C78F51A7F3332F8F0FE4EA1EF9B5FF78089EF9BD13C27964769711C2606BA8AC77A29C7F7C29F8D1C135994DDF10204D53D8D27D0CC4547DA9B237540F30F9B2B509243BBC874E5FEA77EC9D861A8474FF81022349946A61446546F797E3BF74C6355846C2C996CE3FB9608FF4510463560C84A1E1C15BEEF9130A3364D8DC7A3CAB2B4036C1F1E5C02563F12B77649464392AB689326812E5F883773179E13583F0E16F2ADD2DFF6DB3328793999654CDC06A93E5D880A36162117B70DD408A9F462BF48B586F481B857D9E36368BCC12120D64C7596FA84F533F3B84B6E46B33F56F82026399999EC81177DAE9B976868F92653DA6A7B8F116EDF7F251A5A5D8F51FECC1D2C8E690A13FB00496546B4383EEDD4C9FFCD294F23EA4F64E991A346A4D05ABE2548DBE4A6A6B91670FE70E1F456B5AADC6D81AE38D07DB45DEF1858F1B57E9855F75353413B9603341332DC817A4700687CB4F7AAD8B55E48006984BC6A315A57371CB22DFAE218AE3464C367739D2F1A327FFDB703B893AD7F378420BFCEE020043E6627F134BC9C8F230EA1F0189FC758A17560538FDDDBDCBBA663C42BDF255742CAD802BC00A499080DEBB9414E9D269F9C7A1E11127DC3F4F7892BBFE5803C0F927530CB5CB1A7069F576EFFA1DD61B06C04EAFDF6CD87360E1F3A3FD9E473F4E792171B3CAD533845A89014C0857E002B335EB18337AD5FF96F28053286EC99A0770277566DD3F9622416970973CCFAD477C7D5A02B2E5D17F9D7A80191DA5D8C8A97BEAA565F90E2A8D7DE4ED8B25AA65DDD4C22536DF13B4626247299048C594A1894EB6425809DF0890F4C93A451DE133290FEE633EF5C2721F0ADAEBC41FD6A0B3111D90EC68B5A165A369C1E552205FCA99AFE53E81C641476953394674A82C354135035711DEE0A74E69632148F83E56715E4D0F1ACFB393DF5DADE1F076CE7609D154CF76CB95950A3620C0B169FE3B2D9DAFF7A969B5E95450738FD20159B1B5CB31F064B6E8692AFB2F090E84434B48390D874DD3141018A839C8100A5694298C22C761C5D7B57BFEFDCC3F9FBB0C7854A0C205104199A151FF94A7DC4F2AE7B666331033178743CE2E037988C7348C993A6121DE6D9445196E24147CDB883B4A25905A1AC793697AB5523254BCE24EAA093EF4B75E326ABC4A4F5E60A5A72D5C5D2D6B2176B1E85CE82BB5680C0CD8E992EB1116D9CE82B600043E7D2DDDC5A5955121DC443C2E49A8F953B95D722845A92C11A6A43D2FE51CDAEBCBDC8FFEC8A02BA8D9C1BB94D0048CC50B91E8942F98420A71630B14E03A5E6C4B08138743061B6E8E2F7326B9F03CE6BD67DA02C73F22C3B1A672EE774093FE39C6A1E5B64DE4F968DC952133A69F2ACDE7014656BDF0368DB4DCF2542C17A3D5434DECCD42DC6F1005A28E99259D7754744EE18CA1C33977898D9C504225D63B5B815916F4798E30485C8F9332064AF27C53C2755A4DC3F6F6BCAA07175CB6551D4C8428CEB56C9CB8F463026AA06652B4F64881E0DABFF36AF63EE6D35EF422C663E9E577C05B3F4BA6C272E0D8E8C9AB31616E173E6F4347166E3D3BEA1395836B0F40666AA05209DEBA6BF3A09D87EECA70882535CEE4DAF113933C7E9524FACC50F265761A4F83ABB8A75232AC8EED3B0209DF621366BCCC714383648B3F1BDAA05C8D99836505A7E9F910AAC4CEAEE6D770AB7DED0E931950FA9B1F9E1A201B201A4DC853321E98A0DCA87D1D71751F3C76D4EE4FABD83DDE2E9197E857BA104EDA99AFA720B712A08E2E18B6941724E22CDFC9378B504AB3C207E77F5B92FEAD2A48AA96F28BFC4438AF4414EA6EB4044B478447DD19CC9970E7050299225E3A7A89829BCACA032DE6A3F7A685CBB8EF58E8C06A8021B22923A95730E1BC1F4880E40685AB965F1C3672B6D2B54A0B246C37943760360BDFA88ED007F6C3D4A6877474760309227A8B03EA4C8C88C97F8B68087D664CE8EC828A7556D4FAC597E0DB71F5349E481B2295CFB87ED5D8B2C61B3802625B4940F6A7943E4EBB56E5D8AEB9713F25C741F04BA734E66758DF773ACA784D89283CA0839AB77BB142AA39CCC2F7599675AADA81630DAB019AFB1D1A20181D8E4A8D087214ACF621B4FAE227331399729C7239DB5B84DC7FF9B16C63B72866F55F087DCCD0B4DF375200CBA94C3A0ACB91D77B54BDDFF091FC6871E50CBD3F9AC55A9F293E1825F218E069E605360E9EE6A0EAC9152E1EDDE21A330739AF2034DF48990FA40763437F4FE7E5BAA54A6D129EFDFDD755EFF6C180BF71AF46E9D7D13306E5CCD74E1694D1F750AE931086C3B5B5AF7FEE3C1B50BA63552BEFEAD3526E14418D77F53B3F2009AEE2EAACAF60EFAA69BF4F957B0C1DDBBB4873464E8AD48675A43637748411349BCCA6618C03B6CF2A3052BEC6157E3D5D1BFF02445497C9FFD5A0B338FBA62770163AE0CD738D510D70B3E3FD6B4B02EC018826B6F4D547D760F3C6BCBF780FD5A085A1C99B1FBCE80F7991C35E8BEC374CD55F6871EB4B4AE149B77834CC1188104B759C7FF29DB2E11793289FE35B0BC2DE298E13B4DA1C19CA121622230228412D39159B290CB5453195E0B328754EE0A0024195B9890D421C121FDF6626C110EB5B08068E7B5F3B07D7CCF0B8FD286ACB5ADCA8FCC6D919B0576D0D0743FA6801AD81CD3F78C4995B62BA5D64C8A5D087D79EA943BCFC2A84CB258EF4A67EF50B02CB8604F5D59D7CDFCC9C25306F313EAC85E69BAE7D6F21F203314D1E7C22130CAA354FB05DC46AD4BE76A9E0C437E26F8148FA3EED87925FD4843493D7C96023DBFA75F6525D750548085B88E3F594FD2A9420E5C69E541CAC9AEC730B32F03A2B7F2FEA600F9DB82D469A37A16E0896921DA8B527BED9F015478BE335E6155AEB73E82414CB94A1924CD2CE844D8A6EA1EF7FCA62744911EDCEE9569C22D22ED41CA6879E258E37EFFDF9DD36B638C40A663E1E42B79B93BE49438DF99EF317BDC63F5710B867087A6FCD5B9FCB0900F022FE97CE32F58B457C3CA448F42F2DB4B8A145362C1A2D16BD360B454FC2E405F3F99C74D0D3A8E8F4D7255A0AA5BBAE2C69446C17AAA09CB7B4E3A468AE20E1B32645734D7912EAAAE3C1B99A74F263711118EA385DAE19544A2B760BDF96369F0E8B55D0693D1DD1BBA602DF4861042559F933D3173AE3028ABC82D0DE8DF379F6A842B4BAFAD77255173142A151C7E7C85A3B62571A5778CEF29D89E0B111C79CCD45479C8D7E619B7D9A0BAF28F2573C74588C3FB88AB348CB623C3537FFCE75E673A62E5ABE3D5E543805F43EBEE4AB8D919D6D0EBC60FC77A4743BED4C9071351DA0BFE5B98D281DACD4F2043460707506BB125BC720D20E5D3AFE7B80A5C05BA73028B15EA89B991EB6F8605F4A8B4D7D9C0264B472E1FB1492D96CD583983EC8254F410C0DCA573564D86CDA82A287CADF7414C9DAB8E23554CADCA2043DFFDAF225D97B194076252CD96EA0366D11C665F6032352B5B9616491071424D3378BA16BA9CF45BF52311082132427B82DAE90F4C1E0F55BE923211520867BB7DA2B69A3ED61D1B033E3A0E8E05336213D51F1D168B4A6DB01BFEC73B654A77F9DD3C801C4F0524C1AD7B27CA549634182B8033305CC60EC6A46FAE4D6793F5A2BE16064BDBCABB6CA7248EE0F8F9849F8FEB058163766D5942E01DE531A84B4DEC3844F13573E0E2924B977236D50F98328A48392BB20AAD3157B5E672EF9AC84CB53E1FB1FD4A1F46953C6EE478E62AD5CD7D6A2936E2E01F3C52459390CF1492C09C8737A7E16B3EC4A6A4719A5D922C4B21A909FDB3DA8B860CACC33EDC6A3ADA56A918DE2F04C168ABF966A30B8E95E27515BA13B9FCE6FB6AD0770FD983301F7A6F3597DD5AD70DB583876DBAB14E6493B0C4FB96BB8A12ED9D3CEE33586050D275DF430CCC22605B7DEEB1A5AA9DF9D0D30AFF233D9F724126A3B0CA4F015A51C545FAECB9398A0D924CE707B6456DB05B6E33247D7579638808952D05934E8F1E62AFB80B60FD455667C8857CAB5CEA144AA39BF516C75F95612E89AFCB19F583A1739D6A562C95E4EDA7C987E466258272F9AAB5E9A32674181C4FF27B736D01E00E8A90F95611B04D14EAEB6908B117A77A3AF58B7FC8EB88759AE96A25749323259C4BB67714DE5EE79ED49B11788EA66A329292C572F27A7D368FA0E6A9C3C107B3A1E2EF1FE96905E32EAFEF8F9F38C6D5FC73B1C42DD9B348D0E566E35BC6BBB69F6DA3D28FFFE1E296E8D15C906F202A30E9F97360352BAA28AD8EABE391D0C3D51861143798A5C1C581D729701E9974FD51D27F01C4600E62369762450B9A6D2BD789FADE7CA3015AEE54FAF04FB7E07440827A476E6A9CF987E2C7A267D9A2390DBF2A482F141A66EF2B76F1DCE5A89760BFA94FBA0B9A7385A404845620AD31A5080718D45A7B2502D1A472FA2E306B7247378E0C126E7B3FF6EE4966DF26D0606CC7E437F61C496A5B377B9D2E02E8291C01A8ACEAE78F92B9E46937CEC4ED33BF767156C586F7D6A50C3954E32AF202F89C37C32A369EFCC9181C245D8918A6445A7F9C2B09DB12E14ED9E7D0923E552B22B3DAD63BB0B96F2946C455ECA373C858A549E309268FAEFDE9E58514EE00CA215901F651034ADE6F34F36D79C7EC73AA3C5F5218563FD4353E4DBC25E36D59E04996C32B579F89D8B8C458B3E81C4C243BC714736D9EEB8A49AA81EE8D7E29C76827D8704F8457BDAE98D74F0CF13E4EE30180D83E5F6B94FDC6E981153E7346F7174D099D3278A93C381154CAFE83E3E92010A421133E0A56107CA893D523E500F35FDBFA58D4FD3DE2091024E3455F5EBE33032A764F74ED6A44B7B23382D0314FF66AADD238083F803C40DC1DCFB73EDA4FD09043799D6CE3A9F423065971D150808C5BA002752ABB069179EAFD4C0F9822B47BE409984891F51680F2F3EAD2BB1737AC980804E43E9F16D8A7127D12F15E27029E718F2F4C626A7E3337B34721384882F834F1AC13BC51E2C01654E397A4783028B46AC4CC455C266A62E22E0B7B03806B04BA806FA1B42D2829482C165168ACB63C030A4833753EFE2682FC6A2B5B72497FA3823C780A2229043D22C2E813648FD416726E2CDA57C961AC48324FAF6899F22A92AB481F501F8FBC07C97EEAF9654FA082F56B51BDC193265DB5296809CC375AE7DD012FFF4B821619C3A1ECB412BBFC87678EE12A6D00C61DF08ADB84D24558C62025B89BCA7884AD92BC264A90D0C7D8D6CA0632984351F747204E91B6230749351447C39A4D7D6BB65D864DB15E2B29E9B07CEEBC4B0FD89DE8CA1BFFB9F22FF867D42DDACFCF67D7B548CFE2DC435F5F4E28B89D9F36127B2448C5CB832C31357D1992B6242529FAC39FF36E3DFFC9E72485486D39C2CA9577D299429C9B23D57A6832460FBBA1B1F2C6A9817637D9CD6D2CE06C4EEDF7138E383D996491F5A77A90AB4E6341C2A3D68E020FBAED4E326CE7F5CB9DEBE9F98A3BF04510604152B9B776E529FEFA4253E8E2224D0F3CDFF9EB868473249ABB3BBC6EEA7D91A7AE0414D061AA1E2C6F73233C7896543BBC9C9B1984D60019E17B2D404C0F7907F739B6BA0AAF160A0C685BBE96171951795C59EBFC42A3D31F04F3A280876F3927F5F8F1B52D60D5F3338106F17B2CA29F7FBEAC85E3EAA1BDA90EDDF0C3A8CE849AE0054B4B8A43914DBAB120FA981687EBB93F86D871A80A5FAA9D104B1760EAC765DD06A40237B8B59AA810F58B80D88EC6F2ACCCBCE6575D79AD27ADC17931A97014A4AE9E4CF36A1FEADBFBEC8D291989F5DEF7921110A90415D87CC90CF1062395909807C44A78DF6E5EE6D7A9D53BEC0E7458D5BE2320DD1ADB428D21260C38D7E63D48A995BEC56B5409CB156776455592F19A066757F0A4B499CF57DE9071EB7A2AF31EC9D26661FFB1828A81DCC1998F51DBA54D77FBE46AA4E2056E680A1414A267F2EAF63E4E1124FD5BF1897A3D87FE4CB10F8DD9062C8E63C1F8EA8E840A6948FA4380F51E9A125D257AE21CF5FEE5FA799691F04237F06E63F5EDF3894A1A3DDCB8C1108D7FB5F922BF4092C7530F3D0F3FE9B1EA93D00676F074589042A272A1AAB9CC6B882CC99E9E286A73B95D97801AE2A0E0DD5EA39288E41FC4362FE2561F26975181A5FFF73CA6E8C548B7BC56450B64879229B383CB80A303E76D6AC7FE5DA0D2BCF67C323A3389291BA0F89EDC0C389E255F531CB10594F9A3E6267D1DFA957EA152E944BBBB93F0549685C3AF76C0BB2B00CC93AB2E638343F98C95BA5A107A22E7DA478505020E68D2AC7EC0B16099ADEC56B5A136F115F0799768E7022D75FB032D98CB308A78CA650ADC63DB8F619F168D4B6988068A8067E949E109728E633F80F87F7D80563EBA074D9BAB26A9B68FE99343209353B2B8988C93009300DB859CF4C833F7E81D39A37C27D585BD4CFBFB2B97F64345C89ABE7579C77B6A7B44BC13543893B2BEFBCA6E9C5F30807C0AE7B8B20A321DFDE72CF9F2E4E112085C8CC5DB77F1D2AC64021ABC2F7F621DF3178168085F3DCC9E4840FDAE31CEB56B276DAD5E3B05385454CDEB9BC4F2AFEC947320743996F6AE0CFF072FD8C35563B31F319D12853A70CD3A27D73443BA21CD20827E52D8BDFF027F74C6FC5C8065A44916372290F9793112D90A8B17EB409FC461CE4064622DC2457A630FD509D6B6F149DF310F0E2ED01084414EDA1D0745329FBC7FBA5191611F5884896C2D47B3C7FF1732F685812329316D3B420363C003A5841E2FE3E1CE0AAC5D10596675B2C3FF8314A87DE0E2191B76C237751D33329C0442B6B5BE96BC49EDA8D9E053E90C32EAA5717D9022C4335063C14B1AB80C659B4142AE493C4D525EDBB0D13B478B1539194D8477320BADC938CFB565EA4D43F27957CA90CD1E2DB16BF4CF80E639928C61F675E8FFD358037DB60E66D374C9C986AEDC9942F59907FDA2FF3C3EC279B2026899974E64A476064CDD12B3154FD097CDB209B09CAAA242280ECA6601E1EAE1EE44BE3D1093208E43C19B16A14821B3D8E46D9371D61267D496DEA0757078CAA09671AB160DA8FBC04941843C2F3297F0F917197CB7521CC2F968B067B1F1A779676C8A3AC6484309A40A35AF1793A1DBA4B117A60715543B224CA07526D7F212F3B42FFE97575FA2A78FD4319D61DA7D9C299905010DAB908642C8A486E15E0FC0CB55A1C1082163D84436BB84D55641C3AD1C6E76881E88A738901BEC3E67336D7332FB033E4D4351BE58444A6038733ABCFDD13DF91FBC8ADD39FA81DB3A4BC2206C458FDD2391986DC71BC90F594C3E16B15957545E5AD8D8002C9A7F2C0E6E9A503ED2775734D8D6154B9980193B26850FA7E664DB9206B37DB212A3E737BB7877E7C15623C77C0F2C4E3BAF911B5EDFFC3E2ADDEB599F944B87E319DA99C4ECC7082B437206AA0A29CC6EC44D8AA94248AED8D5CB8F5C27383AD9C30890EF5399AC5C09A686AB57DE89FD584776340D26C70E47EB6EEA5A7273C1319F0B581342DFDC42C2B7DEB6DEAB7CCADC8E19A5128F5C317C01C4319A9A083C06F209F555358DC49D944F07B28952BC2498545744705BC072DDA8FCE16D3A8FB2838AED160431F6621D57B5BF44D5CD2CFFC72D5808CA52BD5993FFFD60449C488C52D45CF0E65EDB96DB64703820C5C6F99886E51ABD70C29194189F20E95DB575E2EBC37904650CC011EFCD13E7800B64F42B4FA35F0CA432150A3472BAC9C7DDA9F03A8EC012C6FADEA8E22434C5A27D676D2AA62BF1901A99EB3780E6F66B5BC739DE2792F5472D3255386C552524F27BA7F65A42207DC109980A47FFAC69B7401ACC031E072A33684AFEFF5823E7AECD23D85F891EEE58251C02FFFA51A11D638BD2DE72712AC9984AA4ED5594B2AAA42833393AF1EDEA34501F9531ABADE285471070F73C659326001F9652976495402B9C949324477C44A0DDB45E1EACC8D6A1D6E99A4BA9F0D3631CCDFA898B2D174B727DC6C9B7DB9F9858963A54A0E42F0B6DC3354E2CCECD34BD56EDA08B31E8CCCDDDDFCAC970ED70AE42F70B026AB3981FC4C3F72808255C66C90CF2E04FFCDB23EB83A0025FE69F49F5E2858D7EEA4C4FC41B5AB60557FE99A573741B0A13B9F27E5894BB46BC9242CD794FB95FC3C789F4151C2AF92BE279A4F7E5E2B52D274642C6286DD2AA0A9752698F364D17EC00161F9D91789A87C52A082B4467303BBDE19AAE8779FEDA96928807E4FD562177C05C6DCA44FE268FA54E167460662AF9B4E278BF5D0368062F65B2B95956C2B373F90E94D389AC16DDEE000091F234E2FA3F843A22605063BB7702A76C7B5C5C975DF969ECBD33403C760A1AC60F4F730EDF02D6B22BE6326961BF04BB3C9D5FAFDD4895E2A74B98A95CB2B24F7A6EC7D1BCEA409C58F9E7F037CC49734322B171F2EB836A7DDB4417E204A54D2D538B57DFDCC991026B137B2B843C2B60360AD4A9EF2054E6CDD18978BE2DC26F1A1ABD38E743809926280C87356B87226002C2D6F65162B80369532B8A042981A2DD3C9BA73C1D56A49DCAAA3532C95836876FB36F03FD9E7736200C2AEE2115A0AF4C1B831AD95632209DCE36A8F7C7B19B863EC998CA3140F841BA6DA9850B90B460EA71EF0E393AB7647DE5517EB2AEF06D3D5211CF7754DF26B57824BE2B3596C41CA98C1D4990E584C7E51ADAAEFB96E54BAD52564EA3335821C177DB36C7B454AE099C40F9DF30BB6929A7F35A37DD67E97E94F0CA38DE8DFAC71EBA5A855DA5FFEC541C65D5802505C1D181A082B082B15791559950043149D2001B3AB2FAE5E228B409B6B93D0418966952BD9AE941B0E2B7FCFF5B981A5ED51869C27275064BC5352964EFF8A4945261F5CEB6C224F55C0C18EBF5E703D7C89DFCAEF5C04390E58B02D6F10A80BDD36013AA0BCCE2C813C2CAD6CBD31CBCE84D67E24E118ABB6E785142F131EC60846AE5F6E49CB10061079F2172FA2F8A4F98D3C1AE446CC01AA277DE0A34ADAEB9C5D509234164CFE19D0BE1CEF78CCA7953DDCB411080019F8EE3BD1B6F61FC880119F41268CB4436D1373C702ECB52872E63AC55798B61F5202BBA14963C134F658607874BD410454467FA548B5104D7ED2C8F7B7D6745A2066C4FCA30253811094777C5038CB4621E6A7E2D341D3ECCFE943DAFCD8BE1A02ABC790225B878B455334DC70344A20B7BEBB148FE4ACE4D24DCBC34F59CBBEF5BB75D0E3D5378212BF0629E6FF7D7AEB9AB86AF9B95BF0BCFA52747A6BE292EF1FA7282250669CA799AFC8B0E5CA0A33A3B675158203B1B5FE8BCDECA03893E4C518386888DA17D2ABDC4C532D89752CCF2500FD416E497E2C79E6154F6545AFEECB4EEFAF95FFA7E5BF682A71782EB104436426D2F480DD5781B094E0ECC91F14CD7782485F980ED92CD62A25CA00773A8565397FB94E5789CFD13B88BF4F7958643F850B4553E5AEBEDA1B09737DF7E657C4F4F0095EFCB1F4375179673168E2B5E12729E7F2EACA4C61178EDBA53E55F38224A690FE1D1FE242013BA438CE39F6CC84ACBEAFD633DBED3FAEF61C731A5E5E3642CBA81115546A9CBF69D171B1BD7C282377EB23651D94B13DEFBC3DA65B2A21708626F380F078D4DF9473D86D8EFA47812EC6AD1D001C517E70D65D1BD726F5D27B21E44D1A8FFCAAE05863B106A1CB653C920CA40815B980944A9593E3FE9F7C566A55C95D7408C2537FBAD0202E3609D1FD95AE6401D5132AEA1B24EF1ED4D0CA4454309217E62AB0D56E27DA6E1ADAFC4B2542CCCF0AFB1077AFBBE9A74D86D2EAA57E6BCFF1F01E16D8880D545D935B861B6DAAE4FE5F7E0FA1FB480EEB9E0B18408D49F6C9881071540B20BC53F74359CE3E66667B6CCAF31D37475706D015C625775ECBFE0315CA27892797FCE9A8C17D5B2EA2DBFA6CB2F4109DBA76495A2109DA1F6060FB519AB3B2571A0778F80D7EF8A59B0E7FFC840C117502784608BF549126D2C3AC1DDD25930A948E84F893F2563B5FCADD5BCD423FCF3BAE994390BF8A9E0B664B1DECCEEC8D2636BD50DFB0AD84B9CAE3A78D814B1800C90F91B02094FC45C9FE9EAEAB78D67FF512788AECBA9889DF9EC794B545E7F46D44D4C5BAD812E57012EC36ABC488B6DDE6E61E09DCBECB33F7AFEC27DD20F603C6DACB8EFE8011F8FED09D6DFE2F57544EA216DADBE9A7E35A267F02A1730645B312853D01D853EA4CF7CA562B53E435FD1696525BBBF74BED86D58C8C1EA5BD38C7A4BA38867E28CFC984F4B7FE8C51E320CAFFF70A89E360A5A48BD380E3DD04E497D8EECC68BF769810E75582E2BABFDC607B9D7CB08C8E5C5CF9143EAFBB9E951B54659DC25FB596767C109C9728BFEC1AF0D725E537D1A0C7A962D07062A2DEE99005E0CFCBCA73F2541A015FAF3FF18C00572733A65E95CB0E25F15A8D92CC3DB321771A32E343EEE7CEA41E7E050EBF6074913E6A2745BE2D8A72F09A0BB173975093F8CD15B97B9739697AE1450597FC750012FF7183BA97D43D110956FFAA934AE26CDE0F354D43D537EBAF1EC37384C3CD10453F885B0EEEDC605D44B4B8E5282B9EA7AA8F929D192B78C069F17A1FFC8B60DFCA445FE025860916CDCEADA136ECBF1D8C3F8195C1987E2A417BCF56E3AE9092B41EA92892218492D4F785E70CE8B8A86D27EE268B8A9121E18AAA0F79D272CB8D8B705F5829DCE806C283A2530450AE02A366882E858DDE895F47A3F97D0F50EC75825139F02FD778ACB193DF4CD476D50DA1DC9C0B88734802EA3726689FB7EB3FB95934591FA98D077CEDEB62C86FF7109DEFE75B640E836CFFFC270BC4EFCA46BA1F3326B34533F5D9362960F40C9A83AC59EF95A037D1129016116A922BA10AF96D3E9B6667DC1FC8A6022EF6CE31F65776F7B1B1C7A5C25EC5D916BE0DE01874C7EF167564CA059717E5FEC17F1B7A9595BC2735FC42F19245109D5C4CE3A3C10BF4D030B0EA1B5EA7F7CCA340C0B6CC972490653AF5C1692C95E8104E630F8CDA6865AAC9ADB2F3C916EF34DF295C7057E3A4A27353A82C1A0E26933B60A0582226EAA8C95322ED60115EE35DFE2C67C2A0EEC1775406173FBE4020FBD655E356E7A75C301CBA85496CDE55C3A0348C3F3566462017A35178B615D86CA6FC2E95C42BD9F57523A862716743F9745F7F7D94F8D642A7812975AE093D3D6B03A452B9D3CEC62E87C7B8EF8CAEF2A12E2EDD41537AC6F8D3BB545C562DF208873EF2E84CEF851EF90D78E5E52376E9F3D31D90F0153A25F0E244C82C78A9CD0842950EE0E6E83916BB1EC8EC2929C6BFBE6B37ECD03A46A1BFD79C4CC37E2E935A8BFDE33A7DDC5E2417B99D8AE23F40EE3085BB0AB22CC6B446163CE4FA28397D745D2AE1787E746F89EF574F9F874AAA1E4F41A08526B7044918CEEE8F67DDDD021C80EE79C908A11F78435A608F8B415CA90BBCB0A637A8A1879BBA9C8C2217BC6B4B4892AED6B92F2C72310DCF77CD45703B69C9FE197FFC6D750BD7C2AFE19B80CE2D2DAAA95764D01A268BCC0A01033D8AD950D1E0A91C0D23AD45E0C23B2323E59DDD9414EDB93EB8D472249D723139B0B7BF373EE228EDFEE20422D319FD628C4AE17F48065A6839A30522E74736BC9A7AA49E2B96ED4096FE5A6DEBF2BB2C6A8D4149484BDCA72FBE4EC85BB9F74BA3C6BF040CD17F0E62FBF3AFEB2DBFE2FE2742B7113CC083E20CE75BE474CD43672EEBAB6588E6CC48650023B3E5F5FC472CA3C02E52A9A685C55B65BA4DE81B5EA41E4F8DA345F3F873A942B8209B7E9B4AC9AABDE03A02F2A4EE0614AC737111A5522F038F4EE650E1A62332883A098D62EF4C619DA66CB79EA9045EF490BC13155056457CDC1ABE11DA659EBBB86D4C65FD788BAAFB63750C83882D3E3AA8DDF4FAC059BBFF4CD13F632E2E3D9F2A2BED619170105D3C3A1C74D30BDA055B9F49B8C2E10248E246DCB263238C7866260F21D3221E5A079FA919223C31679A8161EB8731990167EB0A5DF7D2F3E419DC0B661196996F0677FC7079BC84FD7F86C662B414B32F5FFBCF52EBC64DC0995855A476663C8D79927125A95204B7DBC03E2319C67F284FEBAB21AF9FAC080D6A23CEB1678724D4B33A4FE7AEEAA0EF7559B72DDD42B4D59DA000BDDEA308229457CD87E89B96B9FE86B7C3B3A8AACD7595606AE6E8AE8C2217327190897F5783333B0FC5B9F3F926BAC1C5F7E97137F8514758DEFBDB0819BB8458351B1DEF6A993794B15A033E5DA1D5D3ABA96C640A15437DB462CCDE7FC3AB43773482A31D36EDFA144906CFC12F916D88317897C3AFA45F5849B5335D06425D44A36092109861FCAD4B4633AFB1D93F0BA7BCFD99E79AC7989E7D69850D4053DB6CF8B2845A40C1B1F8C7CE8EB862B25D27347DDB77975F0776319A25291CBF56B67A4BD17025AA6B68755CA852A64A7CC5045B8A43264EE411DBF2902FF97008A6E5A1892351084A685A345D1B9A00D811E412547DF0369BA4BF248A22C1F187774054A39AE935E85A0C1FDBE735FAF9AD2EF8029CACC6D049BF7749F721CF2DCB985D34F9735D285E46C6B564138BE25F17D48C27AEBCCE3AC244F1E2749169955899B37235DE9593389613F2F87F29367C0B6184B77E7B433AF37B008EB1236DCACDE6DB03FEDD65C85B070DD65A24EE1B130D0FB30204DD927A3F67F90CC77F7D02EC7D8AA9A4EB2926413DAA653FC5D74243B72E655B4398A43BEFF8BC497D685CB67572AC63574FFE630DB5AC62B6DB8432588DFBFCB26A72C7D365F688CC7E78B66C84FCD7872B279F9A56A372C320B6D499C2AB40DEDD6524E63AE350E315CF1F0092E482F25690629FA5313D88863312820C2E8A86EA4080970A53F2E454600977B77526863C56B44ED891D7DB6A7ED67E25DA1C26DA8F86A50605DEB9ED9DDD414FF27F03536CED6532162C9233EE24B30111A2158ED18DFAA0E2127B2839C5B598534D4CEFA7AD210710C5704504A746BB82D5F21DD478E8FE192375984C20ABF0A38FE6B93BB4A087DE60C1F571BE7479A55096A746047FECD715647A1959E926150982926A243B823B3393F7787D102BB3DEF3A9D7E3A53355DB385C966F0A64016BDBCE9426AC02BA58555646EBDDDA6D0891EAFCD3435C277D420C579BD7D2FD22FFBDC81DCE9F975E64009BAEAE306180258DD52A2E2744B22E37D59692398030DFF88E1F13A531A548864DE8B73C368B35F0DEDD97382819DBD5C12B3CF45159BF0B5834D988A3F875B96924425B056BA291B89BEA75288AD3530B52EC7BB2BDF9B07A5484005099DC44D2243BE8875AC9CF100A6FE061A673F83D3B1CB0E11681A2C7701E76840C26FD08831B879054BD0089CB76C2696869541A13FF740A35C132C149B6886024806AA261BC5731BFBC2DFB8C7831A33D8E04E6399B9F301E8043CC9B30412480CA1F49CF26EF1E31763CB3FCF9E3749A1D35B0AACE5F27B0AFB71ADAFF6F3A6E1DBFB9CB5ED01B94E5C88E406344AF6CB4E2E68445505B3C3829D19392DCBEE17C9C1F9D5116C4224D83AA845EF1C7D6CB140F487CE9CA109994F95036ACC9D8F58235E9F65E07FE475C567A44F394F383603CF2DCBBCA1981B42393139FAFC6B92FDFD3C983AA4BE75FE6C6829C644C1A5309927D2C740CB3E4003EFED9D5634E7013C22FD0C5DBFC492F68F4A14AA2543FFAFB398E151B895208CA74A58F5CE1EC96ED5BF61BE5150BADB9FD5C627C4510F0F3698D0411031B6E54B7739E5DD56EA087EED59CF2781B20AF9D81F85F4FD26712E8EA2FE579E10651A553CF699ED72F9DA5BD0E2EC1486FCCA705B93A0DD80047D1A28434E0BC7B664B8CA74554B27E91C36E4E1D3F883E76CF1BD23D8149A9D84B179FA656F3F739E5F9954960F7F39B3DABC6B963EAB7F861E7C367A9C886AA38ADA79342CADC7397D721B2C7E161792A2CFC2EFF0304AC5147FB3034F37C257A3FDB08AFAB1336BF64690BE1C8F58054AF171734CC0EED6138462664F2D064BA26A3807E0D0B6576457B543F23B0E0A1E069C59CBD5D6DF654DCE7B00A3FF25D5577DB7C0BF1270B9683E8E1C036A2AA6CF0C70B4D6147A33B267B9F5A3E2CA94FD685BB21392C35C39D50476F4EA66F92C54E141D432ACE18AF3979AA4F87B3F4F24B8B51BA1FB2E20EED038876003D6370F47C013530B136441BF7E5FF373128F50F36AE411643FE32BB79BF04EFDB9AE37D5D101DBD5100C555F76C049A8CF09440ADE0AF17227D77DAE629F2BA250B1DDA583931C86F9722A61D69118F91EB4483F3BD5EFC2D29BBE83924EDA342A56FA36317F7629B9A6AA7E9392A6679391F63B419B5FF9F295B9A03CB66EF9CC47BE9D0E4379F03F87D2E2E5CEF724916E51CEA8FEC3675D68FD2D7DA15CE0C0E9788AC5808AC6637F04836CC05022A8791141995F0CEFC6B1F480D5108FB64B1DF8EB191E6AAD890433997495B65DA2A9AF1F3BDAC29243AAFDC38F7FE47A01C7BD867312C0110CE17C5BC221BC2845BB6E23E50BCBD365F8D3497F9506515E72ECD9088AF9E64FA5D46B0D19B7C8DE76A9CD5F43C139CE989195C647DE44F54FFE9BFEB3CDA2BDA1ED9BBF47942D8CD45496C51EBFA23896FA089440574A82723A6B283A801B2795D17AD6BFA31FD5553AC0A8747DCD959ABF30CCBBB2DE3D42DA0618EA1AE9A0728361522BF45BB290713E709EC300DABE9379D6710C3C12DE3EF3771B7F5B3ED4413E9305219F1B7AFB6D50C5F10E472BC892754AA70A700B19C67AF4811479699158127A6B0B48E7464C2DEECB261C0C45EFF0B994F1068274B71237A717B5D8139606029770B928FC28C4958C12C71303E04E2C0D5178A674FA9CB4665AC10C5EC8F670B9F40602C8E2B7EDE5AFF98019CAB87D43E96B2949133A46B11544BEE3A74AD745E4C0118058E5896956F2DE4D286342AA3B1F4B309CE23886694B4C99197637120CC2D6D803F6D1210C38D4A2C85A33AEC06C21F98C955509B06D35A542E0EAC6E82154E77AE513A24CAC25B09E4CBDA1F8327A29C9E742E38BB4386C9C981FCC35D79304F73123D46A1836F3598DA8F0C909292024B5403982D28CF10B00FE5E9ECF3E314345C926D9BF8BEE70344DBAA90FAC96D406BC058CA8ACB5C9945A41A1F15F9A88310677DB1F7A074B4FA7D946DA9CA3D1EC08B90A0E05E09AFBA672498C1A948769CBE7E83FDA86BFDD07AFD4CF9F51084949768D56B4B8FB38738547B96207C932EB7D26418644D8E67FFB1DADB90CB5C239C5E4A3D8F98719D27719D2968B80F9302BAFD34C84EDF1EC8C490A6802B7E97AB2598AF6DFDF3032B4DAB1CEA21CC69C6465F331911ED66557B609137EEC72AAA0EF79AB8B182EDA840BA328053C5513C3762B380B17B52C8DD02F4579A9A9A87416EDF95338699484AA14541E8A0F10C2E62C1BCA8A812905E530D6E38F98523E364F1150AC91789F4F815A59C766954C4339E35A91316542AC8BD8EEE3A6978E9CB53858E8CB6572A3EAD0EBB4F4BA6C688B9C73CAB0CD9A7776E286F1ABDD6DB8935F9363BEF53FFFDB6A9983A53512D8D02579267FFFDE2E2CB8191243D8F4F2E05D0B4C014DDE23A87E137E570DEAEB086CD3BD961548D135713CF506F5AFCFBD94C179036A7B2973251942786878BE5448FE2E9216127194E6389AF5DA23FA761BF0983ED74B3D8212E3EFD79293860FC28507AF1CB65A2F4D125EB17622CC372D3FBF022096574AB4234B4D05439778937744D7A1C3969B0AAE1271182B52526E22864616186A3ADB55E978E7E48DA18BDF7F59F3EE041124344B03A43718668AD25B3034132A1BECA92037E6A4B633647C0058ACF1432782CE221A5F4AC35E617085981B570072CB4C9562DE7CA698B9C9B47FDD3FADB02DD20844D3D34741986F4159106F8602561164582A8F9BCE911EC0C977FBE68268EC500C8D429FEBDEF6DA545CCC456D3FE63720B114A4381A305519573B4546D11120E74FAC57E43FBB61DE16A054664582D12CB98B4D75008814FE66824674B813B6DFE10CF02AE045F87F727A5A0BD555C2388697EDE2164ECFED142670BACF50E34F5F58AF10648BBBDCA5944AC85B364D0DC9AB20CB49846DEE5E842ABBFCBDA2A3FF2C861FB5DB7FE8EE7C90DE2052F5E0F0A6456EC0B571D33E31287C4E13325CDCD814493724AE0458C76C8E68D4815F94D5C972774700DF5DF2873A8732DCB1039EC2F7C98BD286CEAD4B930C0869957D697A8443770265BB978EA53C99BA9E3229C7DE8AC4F77987FE1AB0EB29B6A71B6B3B45D3287F5AAA7D4C87FE3A24DC64398875FFA096F01B177CE2EC7965E681C984C4C7FA2C49616ABCAE4C9F87C108D82A5B7A279B41352FC67A665ECAD139B9CA2206CB64C3DCCDADC3295FDC022901A54E73CF3F37FCFD378CB579DBAA9127459AB2605783F7665F565B1D739DDD76983CF8A034C38AFF4A044D82B6D2B984C85F846BF9F64F892D4348F0AFD6AB77A527E01F7CB24D1C7906BFC96FED1B03DD50D9202E6A483E338C06A3DE8AB094B5181B2F397D262E106F97EE5E59D2F97AC8E0EA41024F392E11CE3EB118845BB0E270CF7C2AEA74FC86D9D7A79194505580391E3C847D4D3BCDEA0D4D1AD82E09696AF2644E3F4BA9F0D1C34BB84A0C13F7BA229B2E3493644E1E421C10A521C46543FB72FFA3C5FDC6F56D020CE68E353BB46B8E389E818EB923E5CF266ACF2CEED3A03C0EE542E961E58DCFAADF02F7CF8F98EB16964BA75BEE7073F13348AF24B1A8ABB3839837AA19BA44467730FFE788BB0092A9A0ADCB63E51DD38EE63FED8C2B45255B14CE8D9E996C4FBE0DDF18337D29FB472727A530E0A04907EF6A3AB4064D3327D4F5B436335AD0E95ABEFCE72C2BDF7C053A5EA65FCE164BE315161E5A7AB1D52BCB25A0A289381976963C7B172C9D42FAF038BA683E4CE6F9C8458E085A8821B3D9580E86D8D0910200D10E930E83030102E852C8608EB52D40AF91AD4451AFA83B753ABF04150C83BE3C3F90FF68F6F5CF99D4E59FA3AFE1497CB448290661F5C227E61801DDB19154C16F92B5179385BBAC27EF8145EC93ECA761F442E0E51D30E997C8343DE3B57AEECDC801DDAF8E62F0657CC176B468D762D4446390E5B69A93526296D75FE5427894C4950FCA00837FED09167E9DF8B441C07693D4199FF918D673E948FF2C275ED930A61053A58CA6107EC914CBBA346EC6158785525898BCC488EBE1103A7680AE4C29D9A7F7565ADB11F388405A8D762FBA7529E36674E127FACFCC065F763407ED5B671E251AB075BDA5AD58424B5467CFA429D0F9947E996A4229A455BA188D758B2625EBBEAB13417DBC65FCC96667E00259AACDF063BB2D328916B8FF5F57A9D2B523BE02D63B5D0B37B90DE6280593011C6B802B16BD8D43A32AF1BC27FADC85B252146339D556F0E7360356BD5853CBED5D8BFA5A7B728D5867F5C698E5B62331ABD12A0A6726A87BA0CD42B63C620F02FC84F0FB47BE7936F1EAFA0F291574B279905509040DE306B6C69269EBC568A275E4DF860112CAEACF960F6B2F9960DB14DCE0CFB4A209CA4EF085385BD9D633AA43D3C340945D0D7BE454E304F35A6B8684F6EB89F82E03816CF1FD40ECA01B50AB23E9D641B7A5011E96D888EF7FB28C96C09F719C18CA7EC3918B1504B9D5B67733B28F4E2E36C4CBF4B3CCEA305B012003704E592D372A16A34262E46338C8823A19717C7E17EB9EC71180AF17BD8964A803746F837F60B29881932F3D48E7105627332AF357FC513D07D5BA346E1CFB67355A9F172945917B397B7158CB077A36A02664D53CEA1C1AC8CE322D9839DC4171292F7BD96AC795FA5FEB9385F8DF992E28A888960B0982DEC271E280A6B548EB90FDDDAFBE194EE9D4CFCA883A0F52F0797BAFF0CD8C4AAACAF950B71A4629C7208948FB4A0EC3438CF60525B988C6D6048B3D0A83CFE634C8C071C5EABDD0A34D169A3E472A9006BE1ED86B5EAEAD0C1DD80684FAC96D93F61033D3E334715E93FFA418890872FCBD8C51F772770319AA503AFD798E1E342FB4241A6BD9F088D38ABEB35331280CA8372DAD7871C79632F031C99F79314FF91EA349850CAB057EAD3B46DCDF21EBF173B02D9BF4DBDAEB2FC1795755A9B162D9F0B472CAC458B11F89DFA22564C60D3733212644CB876CDF3FC3103BAC41FEEE349AA9B3B70EB967D76F656151230A42D0AA94E39B7BC122F8B52E1F859CDF64074686711294C9C0DDDDDFD1C1FBB027D0DFB3C49A7A91ADE49136F5A8FF06597A1B6BF7033690B23870A5A584506C36FC51AD57D9492A7D1AF15A7F0FFE6156223B6BA23B763FEDB72B9B700A3FE2180ABE6A992919FDA7311D4CCB6FFA63AE5FDA3A7077272FA5CEE89AA6508F044CE48AED32A6FCAD55D81D6147F2436882F8EF136876CB72F035D496F57A833CE576EC8E7F2AC41432DBA4C1E955956F0A6FBE9544DCD5ACBF415CCED2527F99CFBA16ADBD1EBBDD8973E74ED59B5AE9BADB0CF589FCE92E96A26E37A15EE38448A8B7860F0BC332A949DADA31D3890B952E84E586D9556021C4E91FDBA42330619FEDA0688A148A91C52BA5F9282B30C78C371DA6D17D1231F9B0AA16F10842315531DA5F27F2A268B844E28E2FD263602AB41892FC17AB4EA0C62C0F16E7B1AE67C29931A99782FCEA2BF98AF8E9ACB05237AC1CC264991358A5E2F949171868007E29D0FD66E66E360C11C49EECA3343F1BCD6F0CE5C0AAD1289658AB09E314519345A65A78748B4D53DF49822012DA193AE7939BE6CB61761E25FF18C09C28958C8AA8F459B22CF734ACD4881C508DA42A5BB15552027A26FA78573DFDA406C8A2D2D4EF3858736B261E16D63F3FA52138F17E0D8A194E44D8466E441C0BAFA1E6735D9F23B2D79719C41BFB7E5875AFDB0D4D4BFD492A84F7266D100A54064150CCDDC30914A4320D83F35205BAAA3782CD546090668C24831D4F63E8E4AC50A744339A6A27E9F17E649C75A7C3FF3F65E1EF7C9D0EE27C7936F37418AC9CD57FBDA3020F7600D4F03E5D4C1C50EC8C9B2E375B255941A339543A9643A133FD5CF2EDE1FC645E10DD10357001E6B3067772683DF740D03E1986C3D34E00735CB57F97AAC7C7F7AB43E181D74925DDA672B868288119B57E92BE4512C6138A73E85CB060E7C69A064B82B2E00A726197A2B7AF13C17CA3F703F556BAA038B2D8473B83672588CA32BE2DDA358A87DF1D1286B72266A421BFADE5AA8957B29233603CD721D2B1B1482C564E7DCA876F06A202B272A26215D638618B1D676B726F365A2A64457AC663A21313BD0D673B4AEF63CEA8FAFAB106FA1D5E82700C701A530221B16AFDB6ECFF08C69EE478BA9D93BE4FC4B808A3908CFEBE5710DCA1242A26E9C435AFED075098E231902BD15076F1CFD487645E2CCBCAE59759B1A20BD5360580243DF785A676498FDFF57ED1F3793755A22E5CC4B408839A86231498C87857856FF2C24564377EE8152C617B01E4FDF9D1C8505C2CCDA63E74050F0C0B7D3AFFA0F6624D9789A87772C952472241A7DEA73D51C57D1B63948E72839F2DF9BDC5C3F3F145C133F389E438A47DC1CE35D4A57B6B73CC2DA8EE3ECFA342A1AE4B352FC3DB491D5E3B7F1FBB8B7BFA96FCC44F883684F6794224EBA4E09C0D53D463C71ACA050AC14F599830D86BF57FA4171EA194F0FA9B11FFBC2F987A0C29634938BF474B2F69C09913E0B9E4AEB4DB858E9DACD2742383E494464051EF1FDD15E0D45EF5CE9B659AB48131F0C22858AF3A642E1E6DD24520C7563E6F82B3071718FAE73EA22B190C626F93F642DE87C851F75316257EFB81267A3827081C7170832AED3591288F83FCA223831F1B397BC963887477EF7C4D2EB4BD9CF0093FD1D3D22A0FF4C27B8C1E5CCD082CF2E3920B463F1FFFBFD7DD52D835168C10A5D6DEC2A9B4B70BE569F00338D638C94B7286DC8AC65559937FCD74CF62D6D4F3FAA29C3B806751CA324BB6C700E1B898219421FC9A784EA786AD704F92CBBA7D6BE289C4CC564C53684B05DDC558FF4F754D8C1A2D859BE3A0AE2F19582F53E8B1C64E3CC5FBFB9071727EC96F2F62CB9C2F979BA53C7CACBD7321A00C2050A56CB675D24A638963A77247210A31224E4E239F1B4E4EB8DF76FFA8D97AEF7BA84779B737589CC38F5CDB79B14E56D600F03518A0866C31EEB4EF7B3BECD6C1679FF4DA4D0D669F9731CC0F49B70164D77884CC4FE0BB3F11E7A7EF3DFD62CDE86E88867A14AD58AB55718997E76FAF61EEB289127D02AD6790BF684417FF0904A6E0F45F5FE3D97D867A9A2498C34A3C601B93E4A84C3413BFF4C89EB062C3B7D410A71AAA7D7AD8D1A5C5F7BC565BDA417619C84616819D476FA458E50B222EB2237B4F3035E5865CA961A01C84D08D7663EF5399BE836D80C8040F084927A1B6B1019D4A0728F5E8CF716C905A8E7EF9ECA9016AE43A4A626ECDFEE1927BD6E07B3EAD5A50764313F0A697D435A766166911C2C750DA06D136703CD4439AC664C85603896D8331885C318272CF8E7AE7AF68C8F1E58744C5C5C616CCAB4E5803EEB66E5E03F496B64073C82F0731E2F784D442728E7E03513F2775DB055C3D32D6CD3D3A6CE8766D5E37B29629E0421A1AF74493E9D2728B466DE8DB172E9469DF6E94696A150A8E65A95EED80EA8BA04D8932AC8085E5954E5CA9EF36A2599A770C1D40B72EE6907A8E21140407D8A1786BE9D76357A5BFD141CAB61EA9A18E7EAB92D169EB8D0BF07ADB9CF51D255CC5FE4CB568A9F288640903350CF529F2147F50FD728414D0A3785A31F8C60FFB92ED6821BF62A53880F7823943D48E097D37BB55BAF4B781FA95C4B80F4E394C901FCC623BC146304174D4F1DB1C421C92ED5937ED810C50E845A042342380F418B49464AA5CF3FF178C4B77857E5C1710DCB467574F9BEF8E8899897DD440DF9ABFF35A2A747C5D9639D182C69774120D40B1DFCA41C15AFBDE0FF8187FDE2FA5A0E8DF158377DFC9A0208E98976A9BAA5DFE8B7A0436409F68F1D56EAD337BC2E3675C57E5F883A88FA1B7E82EDB76C8ACD257017068C0E37742194C7820E2A744517E1CA48BAD02946DA49DE582037F4569A09775710118B7EC6D6E7D6F3D69E007A1312EA94FE106591782CF99EA8D8E0CB8E17AFFF91658E61B6FB9F828CD77E01C4AA20DC8B7D9A73AC6350BC71EF7BBF90484C8DBECF5074397A16C6C6E74C33DA1F3FAC6DEE4AFFF715BF46005CFF894095F4119A7CD71CD7BBA87E4922471FF10111B00D77F9D383B0508BE75DB56A859B27B918A4C3F8937C132F3035EDEAC40B4DB20CB6B26B591957EA8F32980E2927FE8112573F349691354D79A70A2D3C6F560B78196ADFB17F515CAF2733189321CE3AF8E719A240CD92A423AB14F2D39E5411B157226BCC7465CED22F20417A9F1C6C863C8AD53E4C9EB66242A726F5019B2A690CE3E5FA68148CA0F48FD807E56731B4E4D9005A58E1B9114E8A9FBAB8AE7DC03EA463ED22807E9F177A1F719B5ED2CE9C6B5DB3205C045C628E653D2341A5FFF635AEC4B8368EC562A2275FAE682D2B40C5A2E0116AB3519310E3E4EE5C405E1C9F63AAF51B5768941F76951DB8F85511FEF9652292C55B8AE4B8DFE286026907B34072203F370F26E9AF28A005C42D29EB646B95FE7D216DEDCE6DB9DCA929CE6610C3C9D26D9ED7DE5E0F4074FFC14535273FBB90D18C9301ECDD38C35D15A81B35416D90DD5546CCED76228E2D3A6FC185E89E2D70D8F1B787F607ECA737EE4120D94190EF379533AF1DAB00077B056D62BDF9AC0E66D72D1E5F4BED78CE76E94A4AA819273F815F7B9515A06B09BDBB56AB55015EE4DC63238440C6EC24249092B018D6F1A1B1C04CBEE9F2426AA4B4ABBB9CB59A00638A9C92F8E00CF759DC43A59B5F507555BD01403055100ED64DC5C5FB355DE7DF12E84536EB6E6352FEF809455E60144E342983CCA636DA50B8269B92C86CEA54FC1DD3666CF6E0772947A764711D741F6C8601CA0651F1F43D3CE5C4D8A0591E3996DBB311021CBFE4D3326F8F9E484E244A82DC9768755F450E66B963DE9FE558FF3B2595A6A2667812D2E70A852079E2DB240BDDFAF5", valid: true }, { alg: "SLH-DSA-SHAKE-128f", pk: "5CBF4862CF2ECB81FAAC1C97386A55F9F69252C787434C04CB58F9097CF956AE", message: "AC82AB4543FB98F5DC3A5AC9AC18E74C9127A7DE09C5AD7F4EA228A4B5A451E710D17A4FDC17879371E90E4B9DBC731EACA65A19D7ABCD26D1875DCA8E09DEEB86F886203794F2EC417F8AD7EC7E07AC6DB7AE948FD7E096F2B1E3CE04C812FBC0FACAA469E0D55B3AEAF1B742BFD8B4556193A1059EE5509CEF010CEF2CD73237CC96C4335C0E0158B33275287D85F3BED2FBDBFB4AC756BEFE0177E22E0E6D5F1935C7B29687503D8EEBCCF5A44E9E66E33BFD99364C6C94495ABBAD4B8F4480281A771BEBD6FAD0941247B65BA019B9AFC271738F957A9150B3899057E54FD5A22895BE084D2855AE8D2FB1DDBD48D3EB13939A65E7A9BDD88069142CA95DC3C32474A37305CC425CD75A38535311BAC8B53AB5A912FA17CC09C4D590842D09C58204EF77108825C83DAD60FE75C69C55F99959B22346C714ECB4FC2B957F0A3858AE19EF67B3610EECD8EFDA0F038005EF6A0F8F6562749BF4562B719712A12D877001F6CC8CBF0828BF1497E2BC6B1725933E37AC92A85AA4E57C26BC89CE0170D1967A1BA6982DA1BC210EBC1881707DE7FB651412FE1EEA1C9D64BA61C549CDD0B0632CE8FF21F95249ABB09376414A368881D39BD22035C3631AC79280EA67D1A1325ACCA70569CE01E73234E24D3764F73B4C2D1B6F030A30D4EE69EFFB397BE092E0AEA64271D4AFEE0BD62B66975184B78DBA66486482E0010F19D919BC0DBD5E9A799FBB1C85F6B2757FF2E40B3FEDC882AC08F7D97A0C8069C2C76886246DFEBA37A58519076396B140C271034AC3D781603E2A0B779540FFB9C37F1CA7F338F1F52FCF166F28C0D6146E6FBA0C392C42E40F795D5EF3E907BCF442C83AAB20AF7D7D3C7706BB91DA9B89FF619CFCF3FC8BBAC7C8A2B56E32A7D6D200035B6014D00BB7FF35B8FDACD81C13CD2690DD8EF546249ABFF0BB357D722F036769F6AE5626F27A8AE942AF5586B95DEBECA5D6DA396AFA0AB63AC28542E878675232927AFEB9CB67B7C75F402E51F9B3407766EA97569AFC70AC10F15A31524882DDA6806D9E62528F6E30D3666BB6C72B1CB79431FB44F8B3FF18600C5BD6E89BC6ABE41824D0F80B98E5DC4E4DFB890C1C4C301AED0F2EC2BEA53D966DEA754A7F2162F4C3E3784DD182402906B7583DAFCEF6D12067BC28A0A7FB9D1DC98DD90FE206A63838DA131E5081AA37CE69BA425B60FBC3852D86C79A2D9DF6969D532C78F870729B980FC9BA564DED84C3CD45F234BB1CBA5108537841D048A3CD749E6F2FFB9CAFAD76167DB5158D80FE086B7541C40B3CC25B73951F1F11AE8C7ED0E4CEEC8D2F4387B63FF7DF15C59D7398537FD5229D596C5CBC2AE03663B60D5CCBDB2BF3975CEB4A646164A91E179E765683C8BCE949AB0FC283E91A8EEB18A4A0FE2D6414C91B1B3BBE6C49682FE0A5446F227C5AAE5BF93F3FBDB2772709D0AACDD8FEBDE3E578FF226A4442EA4F8036604197BBC37178FDEB47F9421B3EA603AE33B8AF16068607DE3FCB2758E4863800CDB6CD0C7FDE858815C369EC573FEE929C2771888004170FA43BA2F60112AFB0E5995A2D38A0D6A440301B1D95AB19E2C2286A93371E9A28E306AC5583C6B831E1FE977021B1BA07BAA8A61B2DFB15519025BDB94390AF7D0A7CDFF3A7904DE74B4818ABFCAA0880E1AE23E69CA5A4C3F954E5D1AD047AFAAA941B29319CB6DE8F43C0D2BE0FA576F76ABDBE8A591225A6118F5E6EDD2A0B1BD7BBA120FFEA9F6DAE40AECB4BD489B254AED81095D165363C291C3C238CCFF18B1D939957CAA543CD53", context: "", signature: "ECF9B3A2EA0409B1460835252F4491B0E352465AE4FA9B999C9D7B912D1AAC6A34CA4D5013A8C4967E8334DF84B3B62614822E2123C52A009526B747810CA381591D68CC50795643DEF3E4FDC239F9E578FDD492EDE5064A4CA40A357535FA8F59E018B33F1BDB1F03B9AE680A1A36ECFCF6369DC35D7397BA80558926D79D03072FD3E6E75D061684628B6C806A4180423AFEDBD83885C0D150713D86449D76E9B0E648E92BA4076F844BC8FA8B16554449901ADADD4BADC911A3024676CACB1418D4AB2952047DFE9A3636D419864406BACF3BC6C5B6E3CC7AB22E4F07E921FCB07CF30B11C91703D6E673A74C1C885C0EA13EA7A5769973B7C59562A2AC4DE5F1270D4CCAEEF2A4E656C38EAE80455C58AB2BE69370FBFBAD22A781A6EDA6F7CDFE4190C86C205F645676B0497619742B4E6F36346BE8CBC9A29DB6834215CE88E31E4A1DB638C0E390158ED5E5AA93A7767D5580E672D61432A65C920237B329D58043C73F2335A2162BBC1730112507667ABD2D43171F45AD80E16DBC9DB7A9C57A430D4388FA3E58697FA1399BC6C45C991C264249D809B5CCDA6108E666CB932BA9897380D06591E3BE9BA1825BF520ACD67F3B2D15AD0DC86722657649E97939C1469B2EB6170BE7C9A4F309FB4B1A4D568404132CA1BF90A8B8871999812C837AFA29BE26FEDD567C2D197597958FBB62D68A6D5F1F56CAAFC18537B139D94DD95BC99A309E1896F6F0C4C47598DF571EDD5353F6C335FDCA4C082B2C1E253CCDC81B3CA5EA0F3CBC64BCD119351A22AA0F23DBCC72AF2AEB252084D331AEAE468913370018C764871A4755AEEDEFE36BEC31DBA830D6E44FAC1BA630A46C1E3BB423EBDD13B354C34D105D47A7E90B667C0AE52DB27F58B0CF298C40AEBDF288A03B566A4770FD7B317404DFC194C885221C31FE7BBEE4FE8C2BDCEB4D36552E3B9BF599DC1707B136372B39D0697F0D5E3BF06A9E15F50B7C2A05FAC1E7ECBD82B9E26FDBA528C780C05CFB6FD3CD951DD37598AAB5BEBDD14A039812041A023BFEBBA2479DC64FEEFF0A83864D95E7D91843A5A1A5E7E3BD880C3CADEC6C5C07FB639BC535618E68CEA3200FEAC06C2C4BC96EA86AB4BC750CF932393BAB08082C9DF5AEA0CEF02564F7A2693FEB90346ED50942D7236904178D6416584722EA6B630D5F1AA7DB7A536C8F523172CF0FC366A005579B0D90423905E9DCBAF1B5D3CD443D03D2975951997FB70FA8F84F545AFF7D2B422FD99E5EAB2BD12060982A432A6B84FFC9C4A6B401C660E0BE866967C9510AB84B9517B5B154F6072C9EA08C28911353B404320E687ED5816C7EDAEC2701ACA1DB6655A71BEA483C8A1BC6921FE0AF6DC0780835883645F841F58A680B18574C76E121794304DEBC8C20DA0E475896CED48D391FDB62D8C515EAED740D9AE4CA204F0F9221E2119AF21DEA9FC01956ECCAD2AA83CF073DB2498470CA18F74696016C7E36DD287F2DC19CAC184CB0F44D7A30DB7704EF0308A2EC28DCFD94C93A2F3F0363327CBF469354BB8B21B3C0029266F1EE56250F7D9FEF53156511DB71B083E26BB2A4C53300A9AA5373F7F1C0ADD0309B66270F14FD4C6B189A71893B8200D7B80365050013E5EFDFA2445F0FBAC74F98A68EAF456BF212E9150080A1DA200CF9F4B28CE32CD524D0FBDB8CF503F62DA41FB47C9F7B3DCDD66A8F91546747143BF93B8CDB3A4B83C02379AACABC64C7936718CBC67A39B169DE9BDA6F4F6218A06FF8505B922459CBB227F950B0AD044D3616C9AD885D63C999C55B3E9E70F6666CACA7E23939E259EBD0F7FCAAA6ED526D4C1BCB36C3D5399A986F83345AA41E04267306F67A06FEE620A42AB1F91C1195DC7ED56A37FB8E6744661DFDCA437AEF592132F1FB2A1FF88E910CDC2992F5A59806ABCF52D3AEBAA1C146020E8B70CBE8163D6AB57087494B12937F324A6325E04CE3F16598DDD9AD02BEAEF793243C902F0D95E8830A48770F361532FDB933324282A9533049C0449D1BA6598E66E0A0074B486E8C5505D366D7FD520E43CF5720EE1ACD13B484D9E76271FC40B27235A3C85276F6D9D2BD67C7BDDA890256313389FC26AD0C00958EC3A964C8749A599F082C034A92F6B2E38B0404490B850858E7D43F7C7987E9C4F28B84586C0C0A186DE795A8133D16B558DF17F8AC7E9D47B08261C31CBF3E7544426C7BF70017E8B580EF6DD54E6CCFC1D48C65932A0E87A725A066233B4AC9897F6C0776E424E5BA62882AE8DE5D7358F679A0BA82FE93692142C95B925F28D506DC58CFBB5E65735E8D6E703318E8049D8C8CD95A6DF47CFB20C4A19FB214C733538CCDCAC9EA1D1C9C9FF6E1157093102273AA59C2C4F426F4CDD057C8EF6B7D0CEB9AA32547BB577503321752B31D3CA86C87C6A3334CC2BE70F92979054A03BBFAC372069BE5B989DF78929DAF8C5C51BE047242405EC182E85858273DDCB3CE088A1DAD498375352C73E3898C4896F1006B27E558BD8E182E4457D273F59DE89720F06044975D5CE68FDA5995721B006DB62AE9687D772E2B07B1CE57B367B9B7DFDCF6AED2C42C74B759F582061FA8BA1EF90B2FE84D4BA7CCF00F5D0F9528928B129F877E6AF6AAE22FC43F00378AECB4132B1474FB159E81ED1BD324091CE8B211E3AE84C39C5C0C19D701F25C0071D471C6C47120B123A3F68A13798D4206FBCBFBFE331A732910C7470459DA8323E8F60C9B91375D4743050CDA17B3AC59D2B6BD44013A28A6E0FE8184A2B93B6BE985594EFAC8CFD6F1DC85E7B2E648D2F7529E9D7A0ED0DD666543B23EAECCB90CCDF0395FEEB1D197EAC474DB735B84EAD4513BBB474F2F269EDFE1B5357750C92355D7EA23B212ECEB57AF578D7A8964B11FA484EAE8A2A2ADC1A7CE917CA93ABFEBBCFD49F6AA11CB7D243CDCF2E1069F535223A498EEDCEDBC2AC92B72B3C5897B445EE37DF7AF3B0A5AFFD74689192A57DCF81B65352E41D50CFA9CE05E7BD2318DDDB3127379FCD1F554E27CA4D624A7EFA10A0F2C7DBAFD1D82E56BBEFB3CA15E02902ED8A6F43D12B1BB2F76B2B33DB0CE330F4A75F95435F3193D66E458044337073A9EB01EBDAC25BC8613C451F92D3925DC70A47279C3A238073980EC36E88DBBA00CF7DE451A3521B781FC276919AF9792695B4903E5C20583E12BED99D96941CFE1AF1E0E0C1A3BC84E351B301AC6541FD928FBF22C13F4112980ECAAA7285DFB7D582786AB44BEBBF0CD6BF692F96BAC9B5C4E87660D4DA1AE9CCE5272D327F051A4BCED44D0F671170D85DA2245976A4BF43CDBABE4F51995252787A6F7DA8BD960ECEC5A818F2D3AEE5A975ADFEC3D61719359A1043DCA63DB85C5DACEC2589648AD35EA37277A1B763DAD9EEDBAE34F4EE1A37C856133AB115EF4680C80AB40699588B461C4373F74DF336DE77F0F5AB947AC92A9241D655D931E4F2884E73BACFC4A7E71AEADAB00AFE3FF070C346CB5414F9E0769A425E4C0FF42703ABBD4953650D7D0BEF7C8392091575A0A3809516AE8BB944903F979578D5868DA9B913B04E1D13004D6588B4C2A0DC6EB0819ADA2601C7E5F276D40D2D803B8C02287C6134AE2D4A2089406512D42281814CBEED6364581865B6FD20AFBEE86A7BD26C1778A13F0FE17D6007C8CC3FE84854F625EECD7C3E5E94A16D6506E18169C905E0B01C9B6170F2B1F652E305313624E7BB756C5777B8EDC3F4EB865B53DA07FE157245A37F64B216B3197FA0E923AF23F0458C78D676E192ED45C0E171A04623E59F8E209226E5D693F3179D751921F834138545A23A76D04E592B045B941DDF9918D602780D2E3AD7A570DEBD8B40AF65BA1F94DEA9B965290639699C3F19C4573E9928F153205CD65069386DD3BD2117199AB15670E98D1EFF47B6F11CD4DA30BB829F4C3B95B244B616C7F222A36A81C9CB63A6246D150D3C0C0DF8C7784965A15131B87E0E1971BB7DA7775DFAEB1D550A9837E1AC73885F60DEB806AC310164656BDCAF78FB24E4ACEB73E41C418AF2205DC53237169A12A07910A07083B8412647E79D5393659F76BB9FEF4D7421CF5B6F71229CED123E5430AAA2ED617CAABD274347890723D1F7FDF808267269148EDD484460B1F538476FCF7DD40182463BAA3A881374806EC123F43B43DD6C64ED714F9CEF0C7462BA23D17FC62750DB599BF5DADC8093CD4A0906C19956FF0192BCDF198AA6706186AB5D83D86C3BFC166413BDEDCA509720B53E98B05DF5C793D66624DCB7626CBC45489EC5980A66E9B007B4EF912EE3DEBD18F28678138758BBF70076E3D333F2BECDFF672315F0BD2B53B9CA215C31A5C51CD3A2AA0791F5A246593F01DA47C63FB510F9F03DC7591615D88BE84B916979765C8B2C92AE4E532935A361C5EA499D8A34F8AD96378126FDC7A6741F575D83941AB5C0BCA64C8DC67261380D3A87E3398912EA7E220330FF644DB7C9DA3768C1AA88C89155465C6B425C9E80753E66244D90ECFCE01F64D3B206F830D345F0C3161EFB3A82AE6379139AB05CD2DA99DEB999E28E6E8933D2DB7862DA54D3021733E205FE1C1B99EE301CAC61E4FAA93F10CB4794E656A4979B7DE4E143B7A39D8600C1D738F8EF2F2719B71B78CF441110ABEC9750C723155C3FD3A217AAEA61AD285A78213447B5FE4CF6009C0441679636E6320F9C96A2E93D4627BFBD79814F27261958CE21525C06E5E3FB45C2AA254913FB08D4BD212691BC1A405DD428040CC94238868D7FFE256F425509C655B6ABB1815990450F030098F1D39D920546952E844DBCFAA526AB84DC26F6BAFF7E83451F36183AC78BE7712E09F582F7873D50EC51DDC8305487C04C7AC82B7BE3B764A945F66BE244830A21BF25F38C9F40C7612837C55499C03B15341FFB5B9BBBDDC64F99C748CCF68E47550C79B95084930CBBD1535F5C7D66A498C7211AB4D12F21ED7CCC6E5CFA2413638CD1E3FC8AF7C1F8041D4A0CA2F022DE420AB8EC8168093B833ECE62089EDBCC3194036A5B1C190D82B5E5989D0B7A6E43F1F4653F8BFB7B216860709393291D12EBA80BDC4C76D2A86E46087998791BF040983D2C09CE23D4DEC95E51EE1F258E0B21BCF19A6A6AF32B5A1CD2F43F40209D2F35E8F05ADFF1D7BB2B587CDAB9882A3F64FDB8B3E355AC0473C6442CA9E52D1D611F9D579CAE8E868105AAAB17CB8D4335164CF0CDD33A80D816B654F7D420FBBA77A5D7BC1D43AFD7A52EDBE1E137C0458A7CEDE9719651CB35961DFDAF4D16D1CC3E8D74BD7789615B330C9925706164BEDFFB53C7710FF106B5D848B0B53CDF2BA195D63CCD226D84EA3589B5DC592DF55EE45E312A94A33B7AEBEBE718F8DCCCA491E7BAF286F77BE78F7DFA601D5D98D8AE65297BDC7AD1CE9005F784E9DA7B6FD68457D1E9A918484897C691995ADFA5424EB17C158092DF198806348A426FA3EAF5C28706F5DF79D5EFDF9D7971C3E167E7156F630B9C337D033D46491E54EFC9DDA95689D3E8BCA50494350A93C59E4A7C5D300341B3FFB38B6213F6FE28CD45910B4339DFFE0F8B5F19FBAB92833595EA6F4D82BFA9677FB72808EEC74D720713859DFF07CDF947AA312D00D57376F02C8B0FAD31F9142DCFE79932798C17330D14B636AE7394D1B87BA1F7337CE13396944725083D1046F25B8C039780F8CE2AB5B04720C39B4C9EA311B8B334D668E3FAE5E8CA16D85E27BB4BD06BFA62F93A22C895EDD2EDE85A5D8757D79564FA39D46EAB4344B7A86E50FB1CF5A51653E9ECAA229701EAC68D30106FBCBA2EA11E3607BCB46420993800078D2ED07D98AECCD1EDB282A3294F0BF4C920F097FB332600B274A8A12632501CFB4D8182E472A89DB9DFDDCB279FF7D693822AB24EEB52AB3577A83F497AB9C1D473B544A112DE71357980132C2BBC9A13D18C2D92F8EB3794A3690A8FE08236EE913FADEEBA67688FBBE1B2072E32AFE0B55A80FC0A465BA779FCCAC6C316F4F65840E382CF710178AC5E77CF429310927808933317E6B439C3F243005BC73BAD7B24F087BE0831B0FBD7DA6484FE1CEDA469D2C2647DF2E9E04320A2A4E2BD9E074C938AC04A6CCB2E0458F95599880448BAD954A633D9E2E6B0A6400C36CA4C0E6E2BF9C8C65D41C52B3B73B2FBF8B40E9623F60272756B004BA91C510C376A37684A4DD51A0A86F0491915069CBDB003EA83436B385DBA3572D331CDF577C8651A6B094BB71B22AB2F1C5AE2C086E8062BC715326D923600467A53D8ACE193E7CC93A028AAFD52C6FD553E245CE299B1FF54CFDF4B72EC7FBD06DC732EDB0DE7B3814CDAE541625A73629AAB4C75A25B8DFBA4ACE0F939CFD8737617AA3A4877F55030093370C9D12318D3BF2FF9687ED69CAA3D4BA97C306F1BB52E1BCA194E7397D8DDB775D6CE4D4F2DB99F25A7CA489B2D0909EA5B5237299B45A39B87815B2E184B0A423F43CC5FF5A86BC176EAE84D070B93E967CB1DB6E6B21E8804B0B9065DAA01664C9C72A2C9282438C7431B0148DD31149ADFC2E941922B647B70017D34E340B0FB8EA39844B6693D6184C39920AA29D6743D505CD2A2636A70922AFC90E60FAC3A3C22582A4633EB2F840E87001685DE1EE10351D75D046D9C9986CE34976EF8FC1F7209ECA48A6B040DA23A1756CE9023A9E093C68F2E36C1744A19EF38AD2277257CF076599044696051CB01C30D27228108089EF78BDEDC14B14900225316004FDAEFE2C698E3F6884DA32CC80C32A53B5ED6D3EE61E1D8CD9730F885DD690F2671AD91B8AFAF9A09AABD2D14C4DC8AE2747D72A8A9EEA831111ECBE29514339000FEA4F535AD64655B08DD070214937BFE3D3878A0FF1848B09B80382C672499D59E5872EF8521748F3AEE37FF1852D3B809CE4FDFDD2F2DA9996B430A7B41E711F9D4A7474375409DE8A97459ED707DBDF921913560E74BB3047EBE05DFC689F912FF1E0746A5D3269CDC4C936D3C7563E650FA8A5DDD6B704AFAB775ACB05B3EC4BDF30C86437448DE370258BBE5F1E118182429EC5125FA8AB734CACE8292B355DE77DC25EDBC029C3BED659C75A109E3C13D14D342564A9402DD4F380C5FC2B022A575E0789A46CD51AAE4A28D1CB66FA95E73B036143A13B0DED06B6FAC2C9CBCB2BBBFED64A89B7D15B885FD73D7B60D33CAB8BE2E3432B9E77C0AB473ABDB521A64F71F55EAA761AF7D360124CE6D8CF432AFE3B93FA3CC0EA802ABD208EA04641F6D8A5DC0D8582C8753FDF1ECA32FDD1DBA015ED99F69BEA144A62C5B59D823B12167A27B84FC19966FB192BA14D4A790E3DCBADB3813021DD2539D0CEF9416E796BEE848C4F585E30494A3A52720EA025EFD5A6685058003E19453A508CA957A5730763BD213DD3347F8EF09BEBE1B7EB02425C9C730699BB58C73EBB69BC695B0E8987712D0ACE009336262BCE33296EBAB16472CD79D17CE897853A791FEC61981AE0C715FCFB97D8C4969F6929AE415954EE8975603F94CBF57B656543B384B71DA54C7165B430FA23CF5BB50156F6069E8D7DC133CC8C6F94C529691BE774A5AE0BC153D55149519449C44A4BEC084698C50A750D64E62180F4EEDAC211CD031C1FE4D13F659DDB3EB99027763849A64A5930698A99E88E790826113077807CDBCB743E5BAE45DE73EB633E59C96DB2FB616727BBD98C86E2DAC62C9AEF38463CDF4398041AEC11D9A8B10144FB59716B4B2411AE6EE2996A9E218D52FD2708FB666D2CF37F2181D425B2058EF145D28044B137E674A03E3ACAB9F69512088A432A8557D6DE242E1EA781952AB489B39AA2C98AE3D8986855F77B4D60C1FD2012D274714727F40C370EDF5B8DA113C40173F8741DD7BA22972DDB2B36B999B66C8D161FB7237755BD8BA0DF91CB477010DDD63F61056A13F3728334446ECC54D3110B88562E5D7109D72B451284AD9AC58D6497A50D5335AAB57DA2A2A4F3325E29AF81CA647F968779E04E76DF568C22C87068DF24537442F972E85287D1E67087250B3D2AC96E6CE5E8E2C7DFE1DDB452DF08B7E17D292FE104D818D1B3B134139C23BAA37CF5036BAFF9A15C8AAEC72CB130D7546CCDC123A245B5D02FB6CC3FBCC333E1B098E95DDD37FD18A04DCCBDB5E9D82E54E02B06C5796FAAA31232E415B12B0EDEB6DDAC9020A9C3A453351169396C5BA08CB689D601B86AF39D7C1B7AA429D0E1A6975D64B8D8A08A01D6C8531C31DB58F971FC9F7AC2EC9AFD814C0116343EDE02AFB102403CCC19B1F7687544911F2886B2E58B114CCEF38431E0B899456007CB900B0E7EDC9543ACB70A7ADD38FE70C3D0AD115C847168FD432C17D9484CB2BBD24E650E2A9215F223125E4B48C3429D1D53893D9303A0AC87966DD503AF39441DC35922DCFA76A5F29F27FC585C2D24861C67F22808CEB3531B114941743B0EAA9BAF1A916B19103DB5CE82C5D5EBC4BF595A19A644AA7094ED34BBAD8F3CE155D53714649A46D106EB227D4F4968D47845D7D38F5F59440B01FCC8DE749C53909E730C413DD62DF72293D9FD5A70352DA1BCA23069AA9FC1E35E39E8C31FCEA510B75090705BBFCBC7D10F390AD9200E97D8B52811D4A79CAFC7CF37F636B26B8D85266AA1EB30A0406244B3D01D2820BE12EEBFDF213DF042FB9B6DE4302C761935F6B6E29D22CD922A5E93B93BF8FA97E24F6CCC910A2171D242634776D8DD43A64925C4A69DA6FA2FEDBC625317F52ABC5248DC4B588BF218DE0C7B3B87F0AE1CBBA1D17678447FBE52084C2BB99D2EE8369F4CCB7E835E0DBB9F5A092F9B96FA910804B71156E50E4A0855C8B2426D65FDEDD1433F5ABB4C28757857ECD479EC68C08AC508B411B41D77815C8C5BA4D289911C356094460089A75428493CF9C4E298EA9149F0B0A8CFC4CDBCADCE1625F5F9FB74673366BB4F9BEC657A441FE2C44652C868E6EC49B32CD9E01AF50D010690B22906ADAB136586FA5570E3BA9F83A8FFA2EECD43EE0F299C78D8EA889BE59496AEEA062BF9E6959C2A1CFC34E6F18BE4ED39537AE34B3B44D5A60128205FB9CCBD672498060CA10362C4633DC1CCF6AD3CE2000D9A04212AB6E06618D538238FAFEA7824ACE63F0CDE4E5680B99B2CB46E4737DA8989252B8FD053C80D70B928608C9CD791F446FB848EB1D5191AB1B5325177F36FDCA2E68A6992D686EE618DF4A32F2707C40EA9A50C13F7351C8360FBC1D7B01BC2D7114D249F5503CA11E30FB74C1CBAB080ED154102F42F1C7FCCC58F6BD4FCA52318CDB19B0E194D97A548DA26662C4D60AEA2A30FEB0D06A4BE032389662266BE950E7E3C2C10C823BAC7C12C60752762B5F3264382889F7F33F8AE333E3603B78AE782B3B847EA8CBB755164AA0A1CE1D9CF5001E6EB8C834C6F2373131F40B43450A8113870B6D01539E886F7F98E1E52C642087591D865B22715221DDFCDCC0EED4B1CA9D57EAB8ED61DA3D3CA2F6AACEA7BE7314B28F0260FA7EBF053FF46FC445D8B858A20E284A2D99C21220267D4D681EA6DF575C1DA7F194D699D8D01571333589DAE9A61729A1C5C21EC14C1A66A5C56513703CB43009487DECD504E333C75C83E90FD3CB1D9FD05D2A9B64F499976DC061252C883A4BFC7A74E97CC3778003C58C2F70C643A4F8569CCCC28463C7E8ACEE3434CBE6FC62826231AF6F6C482B27A5C98B7A42AF50A85F17311F32B5F542070503CE14231A0A754DAF753FE01FD5DBF4856F9E2BBC4075D7FE93147354FCFBBD790B6ABC2D7EE715314F7B40F3179F1C4CC26B13D06A9A96F6E713D5761E697B469D97A866077EF4058FE08FCA1F37DC307D0C180BD491016EF1C5109DC4AF9D1E4121537456C68B3ED4F1815744458E374E15D37E829D7622B5B0AB3D416B7D92A45A48E2F7561D2CE188BBE9CB73D62528EED3607F8A0DE76022D1D9683E805F12642ED059EE66CC188F98980C12A65C57532601F89C71E95DE7A06E552E92FB6934F6B19EEAC613316DABEC811446CBA2FEB79483628C81BCED57F6277385872593B301C4E697F50AC870614AF0C1057B881174CBEDE5E0B85DE278282FF556CD9ABF51ECA9B965C87739EF372A3EDAF5BAA9008923CD2A4E5DDA7760560E652D944012B647BBBD50E02C3A2FA8744492AB3266780DA9A60D3D0A36E8EB3564E2274C712A9203D102A3DBD29936C49E67F3AF07775E21332003F7C130D2D51408726269F10A7287F3887AC7A0F5FC2915EB48E0478BDA0FD73F965C3132FEFE3713D2759288F114ABE15AC06C91573A51D6A1A76065C15B781EBA209015A15894A8CC9C6CAFAC4E99A92FDB27612616D8016E5AD0C69118CFAAC7550D3CB8156B5F1731E3E0F9A93DA01D5CE622C6616ADAD533001120F05EBF545422B3B323CEA212A735B639BF279B2591CA9061D494D68D7F1BBAA876A342704C4804B8000AF3D4416A427E0A8857C7421B93EA5A8B672A83D4B310924A25B0C28C14D43D64D65A077E45A28F852DBF5340E0F7533C4ECAC7AB87FFF4B5E765A3C8ED5DFF2E3E2625C2CE86DA801E341D5F4D2507CC21DAB9577E8EE4194B31FF08289D8DB312EC30E03082ADEE63333A2B4373E6C227A890520648E5E74CB603C9E4EECE69233BE3582DD047D60B61606F58DEFFD387A5C4AF4797C362DD6C36C94A02966020F8FD3AA3794919BFF734C7A02E3ABF3C49E4F56DF29D10E718555158EA579E241BE4FF2B2297938A92B116620773D3DD791DA608717B216B6594FE6912E2DF015FD760D8A2B98AA12CE891A349B6048B4CB06EED230048CF5AE646AAA988CEB9787143EAECD70B2B86E4B64E325E522DD3D466B02110907CCCF066B990E5CC4A35DBB9694B8EEAED0800EC38D5ED864EECF4BEF7DB8842E64B13E0D726B380ED7FA1D54F0E1C81BF4394313FE9130208524E48D94E71A22CB1EEC4782AE124F9F6E7EF7F384771F3BAD0A2B407F1416FFC7246000550F2386B97CD30187941930A59AFA7852BFFCC3F4B903E42EF2FD29865DF46B0A546FA37651CD0EB029DA44ACFE9D81A5973260F2AF2641DB85F2ACDB7D078302F186D78AC9D6AA368A83C9B8E4337DA885F6951BFCF457144229C5E3B96D3EB3BC2AF37391CABEC6BA80D1F06CC591637E9663CC288A2C73698C69F9B762FA63298EB978BBB3B2819634A80282B07E9F4C70589402BB589C99AB9504696861CC65F64B8317C5ED91E66A9327EFAF77AF5103E42522E67480F1BE65BFFB7BCCF6873627403F8F9B741F78BBDD07D8513971B84CED02B9D39CB3672EE3512B89C266D3994252AE1B56775BCC18876CD18A174A872538367238015E0E78947FF420DB9B293D520497C4B3D38A43827095BBDCED8AEF052539A54AF33A13092ECFC2B427DEB878B68163A6F523E56048B9B26D9ADE6C5BC3CA88C8AA99C4B6336CAD785E22672F52B238DCD92B453214969A1BC6EABC5119DEAFB10CF6AFD5F6FE5138017678E2FFD8FAF51A6B7ED7785404AD0CA00D2F7AE5B6DC0AF836A8D8779E6A8469568F6DF246ACED099CF06906228497A6781D86624FA6877B42AABD8A3B3E494AC4670C5D715D60A69B22DB9C76DF6C8E16683FBD18EDAE2F89BD22B11272FA0E993FC6A60B59A073BBDB786D48DA9B4C0CBD07BEAD28587088AFA31082949B7E913277D3D6D73D2B3FE2C16B75AD8ECB72C68C061869A239EDCF4980D01ECFCD0C596FECD24A044CCA61F870BFAB41D69E3B0A92165169DD0C1F6EA84D1EA72006FE58CA699C3E6245471C9054AFB397787364BB4E684BA36C0F30128FBC856BFA0761CED723614CA010D8B7DB54A7D289F6B6F7558A89F65AEB05143E8567986F2254B7A60D847F31B3B43AB3DBC58AE6EAD3C37B8C3C358B1F4AECE79699DF12820EA7A41B9A00CAF86850B19A9E5D87BE742BBC533AEE48AEE291DD8E616BD0179847D5A02C07B8E4C211A3DB97D4D15439C4E57FCCDFB46ABBB7701FBD06E0C1DF1A0EA867A596DE7C1E31798A2498CF7EF742ED41081AACC436791258A1AE6A5E23398B7CD5908EDC90B49AAF6D6228A68D45506A581B0AF9937D7473E582B3FC55A3791E2BE5B91BAA606AF72B220CD0926CEBD45E74BB7AC07D5E9E7D4D5930D3AEEBB1AF5DAAD22C2007461B88581F1ACFFF0369B366EC57FC8B187D9B67E33CA18DD70A55CE04680977028CF4862E07FE5233B1632731D6BFACA3DAB0ECB99D4485CB49400F851C2D95601CB091C7C91C34F645DAB53A1B88F6F2466B00CD034906EFCE3D80F65F26FC96BB2A9B8E124E16CBB10B9D10F384644AE8EA3C64C22376325B7A910C343098111D6434E3A1FDF7CE148C0AB9990602AC8162FCE93709CAE7EEDB87C0FF243DE1C0EBF6BFF68D9331119F8151D0855E767FECA16A0BAB22D18908B667004CDDA3CD14FC5330FFEF8E7907C277918749C8EF7F7F49842457EA9FABB92E53BBFE9AFEFD396E3948E31D046C7521605DA0106BF8A48A94FB4B36F16CA3695888ACE97409A852B35A06993A8A142ADFAE536B428CEC61D7A156348A945FF039CFDAE7421FB84C9DAFA27EB9AA7D4B97E63D1B1742E51A18F48B0BA9981524FADFE32F711451E4FF40BF73D394F375A0E4B61E2A07C67152BBD15EC503158BBAF34FB067D59B01ECB625E6160135C5CA4AE75F03B047DD72CA5C26615144543E96BEA3259AE6681BA1EB05AD1DBB7EB65D23490C537090903FDC9123D9B6C60F4C294EFE0EBCF778B7058D5458F02E98A062F102DEFEBF1E6250AF691979B49E26CB930590A315EEABC85A95551E99A4815C25F9127015C54281D30E840713FE1AF3D3154B57BA754B04FD0572EE56459EBFFB8895A37FD633F8D861E10D6BF7ABC1EE046FAD6AA65C5ED89962667C03C27940899BDE69A02F1F5468985441C1D77E8AF2CA3AFBEDFD2C303AD225FAEBA30AEBB9F219CF2D7CBDEF5C4DDACD6650B21758A0F33B0DBF70D0B0E26C30FF8B83A687AB505EB806CCBD1450423F9CBC9CFCCA4103B694D643E33C3742C49ADA15AA4FDB1DD4E020360B3587F282B3DFEBD39E5944465D04A5068AEA1B18C3B40AD79C909C68F92F9BD24478EBE4032B929E16B1B62CA65381639C17BE1F8E33D19F247899736EAA380366E9ED4F648A9F4066D8949D687F78186E76195A6E0FB7842FC83C775D7143DDDAC12E85F5D0469E5D7C0B8A31CE9E4B539180DF2B20DD74FB17D26255265A044EEA3173167608B07AA2B2318167045708A59734F693D4E8523D7FAC1F2BA16BDA6804D2D6876B045A1F4A8DD145378EF886E15976155E7443D9851ABC4E49E8F526523E8DB98DDEDFB2561EC2720C869BFB01ADC83E02D6E3FE6B09A0524323CC508BA881B44BFEE45BC7D37E45DF7D262A8CE49B0291DD821EDA2262DD465C889938B273F3131CBB9C657565E08AFAB0CFE35E4936AD8783D7945561F9CFD940E3095396277126F049AA78A97B235E402ED5BF136C8CECF34CB71D0881F1E95D6EF47296A39F00E45DF8B57E027B458DB33E36209356DFC7CA03A73185F73CF8EBB7EEBB36C33CAE19D7763ECA7E48B2EBA1FF4D0055854017733BA9E03EB43F9D0BAF68A6056389E9F37C4DB5BDA37746D47AA5E32519A9501DB88EEC09048C1AB765DFB6270402E7209700D1FDB377082786FC71DD6E98B6A9E1037D5FB5E6D5DE995DBB07D78C918E0F31FCFA77842E26DECA29712C2C3628396204961916966DC468CE828DFEA962AED5238784AA49F7E2D4192E20B80DD5B2B48DC386638B7CAA94E87D87C857738EE77ECA937CB678AD70BD2FE07CC4ECD1596EDD14DB3F3883D8685FD88AFEDE87B9A2C5D0683031E1BDC19DEA9E37044B12CFD4A4ADC239CF19733286B32CAB40221D236A48D1354D9205B74E0C73D81787819C78B452D8A5FF0B3762CF76D53731691996DA21E2B947C0DE6FE31126D67A0B7A1C2EC24ED4CA3DD70893821DAA00244048716FDB84950A6AB0D6B97FD9B2ABA2EB02DA8FDD8FE681B7F50959396C83E85B8972BAD5415F50201E155302402B282DC77C132DCD7942E6700F55E86221BCF0B657FC527251DF06C883466EEF32A68F455873C117C928EE12937060734A9EFBDFB14F01C1E2217E6759ADD33B1A81C6E8D85A041C5467054DD70575C16368D96C0283DCB476F536CC3FEBF215C175740F0A3D81D7CB76E6CBACFC16BE1C2DF96D10A4F56925BEAAAB0126666885B6D9A62CA4ABE7B1F37826DE903D59287224B269AD02F821CB8CA4009D14408B0F838265ABACF77B8B1BEB5242E01C4E3543F15F47792D2BE392B02DA64FCDCC0F4599DCDBAFEBE7562454475413F722814D6C4CD6B803040E2705C35FE354BCF92C8E19FB27EE487195D445C39EA0718EC60676BE08592B3C7AA094753DE161CA74767CF1524CCD07AB9FA06F8BB85D89D70CA90D01627469E33AA4AAAE0DAB3E0462F0B9126F13C512AA9DBB5D5154B13D2BD0D17CAA755549701F03BCBAA75C00B5600183D050C10E8DA308F1415BC5D454F93D00A4458D6E61823C1D9AB43FFBCD60A1F0BD4AEAEC3C18933028A81DE305BAE9AD7DF54C757B2E878F96057A486ABF663A2207C5B66AFBF1362FCAB5A1B79A206A2EA76B5D5BC9D3EC758AFA60143AA3D19791D7081749A31762F87913DE4B2E721FB2AE5748292AEAA5A8F50F266560A4D06F85FB5BCDBAABCC291965A83F6F2D30A663AC178380311F8F4D596DF0190ED9D131AF82B68F70BE6B24D6249B4A41C9B67655519F5F8117046FFF0B5783EB2A5DE5B99E4EEB5D627B8059D16B0C518E1A6E761BCECCAE8CB67712CA0D4D45E6A6F8F2B44CC8E3666E2C56ABF89F1A41B9E2AF93D3EF0200BEB20E20D0562A650CEBADD5402DD3D344CDB6BE7069FC19D20ACF89558E0ED457138E5E83B02D8C7A4EA18372CCDEBFA477B9EE194AFF90D239EF7B9C3DBD8FF33C5A76DA24B08E86B5F7C6AA53688D9AA0C5A6592364D4D6A68239C63CF5B2140EE8EA2CAD09E74C5B82CAB9B9AAACA42EECBB22019142A3CBBAE5BC7D31FB3BA8419BBE6B302E8876A2B339B693E1731242FF19A116E69A1E0A21E0A50C7B28FB710A3B77374B63634B152449B9D8B4DF1E0370F380456524B47817938BE8D0D6CCF9223F8DE0618134BEDED31B8374AADA8EEE1C0C18C45A0EC01DFF412BF8A2B143EACF82F9F2388B2F14EE9A3FB85E906E2B49B9388F90A890A94C6F87EC4881A6091DC2ACFAD62C521A7BB5D1FF10D94E07F46D608029C3EB4768266BC9B7FB798922931F3CB3FB799717CC3FD36CCB5B01AEBE89DA77188A0BA453B8A25C35CB7A724E3469E0C1770DE250DE1A421AFCBE11FD884A8C46E83D7E80C1EA1E36E2BB4CB3FE53EE81650982BFC4821A15AC9F4AC1445DFB0541C1861553CCAFD5CFC0AF7A4B112CA6F89A3A060B2D71691D70CBA212EDCC30A8E609ED783DFFB9409C0778A47515E46B1B611A0E36B2582D57BA3A701D22A7720D620348128558045BAC6BE062DED9584CF53B87517E9D91CE1CE2D82F37E30ECB5950C914B34F8DE6DC1D4969E364EF3AF686814160143F1346FD0C3239D75AAA5FD4B5E4D9F9B571521054BE5FBBA8278564A9A759EE39B5A0D88575838BA3AD0D2153AA97B7434CF0FC212D1F60A749AB9A542FBD9A648A524AF3EABB89F06048B79EFD543AA04EF89EA743D2385E3F92A97F6EAF90D501FF429002E7DCE43658372F2B61D96C9F555DD2360ADEBECA8C972A231212A94093C9DDEABDFE40C6D46854FFB8110174A408DC2D183886F303CCE58F3A30F3A062AA2C00BDDE578E448DC38606DE57FFC235E03455858BD9ED5BDACCAA60B4615715BA2D00C7AB3F8B3560907728436438EC91EE9ED34951630AC311A197887DD885586F3FF9CD73EBA5514AE180BA9BC8F3AD5641F7BD381F485ED3202CC19284324E5E51F44A2796A86F95C4D6DBBACAD498106F95C3DDD3F84C513DD36543A930BFEBCDD618BC1B7742ADF8E64178DAF34A35CBD85C42D922E199F289EE832B6A3CC5296E4C7783CFA6CF38F7CFE0FFD189BF388AFEA1A8DD3BAA0EFF4BDE586142013C6A69C8550655616CAA442D6A1E5B9A85A8B90AECAD97DEDE8E1090AE6346A51604F82001CCF91A7D268160AB93002459568C119CC3F764DD68C229DB716927FEA3D8BD36FB8B8FCC58559C2F967E27C8DAB400ADAF44BDD71FC14DA02DE1A08C431E34A9BDBF31DE11AB14B2B7E415D374A540C5C74710CE808FB51A7471CC85C8327B85A7D3C02367AF5B91D4B1A3E94F35955EF6E7F74BD84300E90945C73BCA157EA4E8F1C9DDF4CC2B05993D247C2444F5F5E2E2C14EFDC809A3D66EDE85B508DAB25A8A2A84D5E2A9B380096EC5C22346E9C5711B1307B1A7DDCE45DCB0461750603DEC0CC8C09EEA976F56321B48C17C0A07DC9D6E809BF1BB69246C79B97816BE76A04DECCFA6C6C50F3012BFF9873591A99E4C5AF2D3C5E163BC43F69CC5B436C91D43749CDA790A54A4C96B9676377A1A481AAA5725083A115EC3982714B87C3FF02AD72C11F51E7071E4846FF1E6C29072F61C007C3A298666DA9A5812D768D6BC620C66AEA09D6974F515F2B5E9261D26AFD42528566F2EACA51776BD3F13734CC015FFFB36FF3D43B643D721F50E46288CE5F207F644A35DDB37D7250507474F1F689F36C93E799C528F0739E656DD41DA508B46E5BE948DAC580D3BAFD23E22820BB6274CCD1CF2E2CC07A0E75A4617BBD314B46DCCD3BD9613D402BA29CDD746573FA3950F864D9BB682CBFEFECB15B647180C39CEB2F45B53986105FB028FB372680830B3761F0CD1CADBA7F7050C553DB3D8D11EEF7E0F03DA01CF40843571896C63CEFFD77F62816F38BD126987AF61CBE7677215B0477BF7DEFC367AC1554D5ED516A3B73F5605F0BA71BFF5C1DEEF4055B631B4F6DE1A33F1EB478F7627DC5D350A7205F6CDDCC17C5FED039777EA52C3F0C2E4779C11CA428E9023737736C4F676352327DB421EE61343C806F48D44D5816C43DC5AEFB51016B5983A2365E7D51BEEA74C12EBC96ABF2CA9B860349A617CC24E70B36AE52CF7BBBE3AB62AF14DF2395FE4D1E825F2E825EC4D1C636BE1F88126681D03D7B9F2626496EF3CB58EA2A75B05CD597F9809333D4C586FE5A0F4D44A711E4140165DD269AE736E1EFFA22D559BDCE68F8605545A86B385540CA5494114CE35F70D4A2DD167933F2CECE61CD49BB7F40D48B11F78A9D3DDED0711A3489D58EEEE3D39E70ADB8B635225592CAA8AFDB19CA851C810BD94CCAD2A3988CA95A412CBCA1C806AC94E5A78B2B7AC613290D0EE29C5AA8C2CAB9F5C52677DEB69215B47032C59C00AC27C054F46450E238D42AE0E6E8BC59EA27E00C139B9D33D58E4641623AC8F3DCA997269FAE7D413D19EA63F3BC40EF034E48D6B9552A2A101407187C6BC41B60BBD1AE11480554737BB33A8CFFFC31C7EC24725BA52547E59F290063332FD3D9DCE97B547FAF55BD04B1B9399B2ECF6DFE484C928EEC7103F7F0403092BBD2F1A3FEDF488F39F0368BE7C05D34C0291DB2705680D00FD85CE67E2E0F2298A3CDFEF07F28C664013108D54EBE0585594D09D95D3034D713753EA26A416ADB2A618D94EAB9F8C4BCA2549EB4652C77C9D5DF4B46DCFB6ADCB58F9724BC3D9920DF80A8E34430128B01AE05F0F16AB60BC3A4962808ABD3BBCA353FC3DE46D131B7D095454EAD4657FFE2B7914B7615EEC6C2B1E61571ABB23167145DD85555A222D95024EBB76593B6D40D89B370DDABA8CA134F224B2E92EDA4CC030F22D3A94E4AE768A1C2DAE186E3AA3A9F28F1760FE088F15F63985379B4C9E7AC20C9E9685B171FB2CAECD502DA4A944ABD052423517D508BA584F9261ADBC4200E0EF2F090AAE119DB96A569EADB27D4F84ADEA70BAD6A3096270AD899A65901BCD298D496DA031AECB36E58804545CED4DE80C22732864896E87C03D958B671296547FB5608B031DC031B6BADF1E459251196089217D1499DC4198A64E64EC3A5D2029C91FD50C4CEA6B6E6BE9588CFD9EFD0614D8BB7003DB2201B0C4B3D599E51DC94906DF8B65C525E3582FC56144509CDC49A31B1149843540F1E6D6DDEE53FA6B5EADB9E95A508EC718A8B7E6984978AC55E14E0E3D91C0E222FCBAA7C7E0DE85D5F7070F5A044E028EB2E8AF89D8B22A4825DCE6AC5546C68F37BFEBE4344796F2BCA4C6877F9C5FB489FBAD8D4C4445787E6C2C04FD67BD6773D71B485ABE6920F270CDA124BFA5F8F08A6373D92AAE4BE294408388F44C2F5A9DE9B899222CD3B639480C7CA7C6B7E323789C4790ED0049C8AEA08C21D932512FBB6530F9E6EF63C4D35867B0DDFAD86D011404DB30CE3233CE24F52D1B08ECBFE1FBCE062B012981C4B02C00AEC63C650D052FA9448D1BA447F9A898A7C433F2374C25DCE19B781D32115E22618F9356780ADF6349A06B1153CA800711EAE50C9B2DA6F4C2946390ECDB05391EA4D20AEBDE3CC4B316847516C54FC480E3E3EBFE45C7DAE6CD481F96504DA3873ECC1384530C5B889FB51060921F42FACD96D86EEEC6B6631C645EE29CC9CBAFB1887CADF57D03933651AD69E7512F60E1DDD4B9C3B363B65890791183D15DBAB1DA734122826F4D998070DC5164F93B6CE17DA55706A7CE5F2E9AD9E2AB82C86EC4E9984EC34B40352D0F4EEDA6A42399E26BC2362D86F1371CC6ECD9031F1795B6F2F5D8690693885E2D9E7973433D6CB428CA4DBA2F8FE42678609214F03EF01A7F475AD81741B40161C57BFA8A731D0A39A49550FCE0B4826AC3B1724E0FA7C750629C3E48B059F9AA227FA1E9E97E9322D63614A3B14E0DADF449503D1CEE53E5061ADAE1DE3B36A412A533014E4BE62A3CA9047191157D007704155C87403CB7E8441398EA7DB41C355C9E9EA616FD95EEE53763FB5EDC56A3FA68F5807279BEBC05B1443EE013EDD8F3E5FC0C6FA592CEBF2034095A2DE64B573321375AA3F6DDACB0236DE0F163405861DF13300F4A36EED292F3D4EE6DBAD454645D54BE635F30360BABBA731729750E05F61EBCACAE9E835B90249421C7C8210A0573867DCF783F091DDE846A85E63AD9C2E428982AB2517558DFD825FE7BD067E1782DB978224C415941889A719F47BC1BDEB0993E57CD34B218BD8D3AC16604980A977EB616578CF0DF7FC67D5BD337D945A68DAE12AC536166CE522425E58FD1420CD1B2A67B5E62029EC4579C0819AD569AC9D171CCD0F2FEC61030A94B4EE3C586853C8B2E6177D0120C495A7440EC36A07E97469818D1952F23EB5FFF11569664DEAC3914B4869498A6FE61E8F0D01967EA2F9D251D3299CACA236394BF7111B51849B2CC1391EEF79B5A417EADB813ECD1CE686A7FBE01E7CCB4F3B904071B0A8588B25F71F7A5438151D5903CD00C21B72032F2CE4AE04ED0AFB481C3439FA57BA481D3E969A03C329912FD381F4D1F46DB064C5425B69903773E632BB1C8C0875EFBB5F0F6938A4ABE586CC2CB3F87B20ECE3DD602EA9B08E29E3F135318C39599C2275089299C907062B59934E1CA62048B584E968A0A871C1A13F8D4CCB82090C6AD65F62CFA496511B1DFB050BC8592D05E54B2F8C67DE1058B6205019664B37DF6E4C4C87CA82D7ABFF764F0C7FBB49CADBD74008F757F9FA17967B13911DA13A8E6D1E04228EFB466A1399B22FA8710070B32BC336E5CEC523B1427603F935D6262F57F81617CAD9F1A6241957487608F126FC2AC45ED4617FD155E07B72EAEA181BA1459DAE979B0CD941ED0C78C099B7AA5959466643BF0BC32F70ED065245F11D2830D3E9BB64CF86FBFABC5FA479D4B131A35439AAF17E94C54B83B06761C6262019071BBEAD339EB899D6B913ED723680FA750A917F22AF4B24AF4F3F10FD7611F17590BF5362AD57E71BA565C2F7D8336D534A76A1422AE27FC07C10797429B7D985A188D887DFBF627C873D519259F8699192B5D3CD0E5AB92FDBE6E74D7A113FD89D4408DF3A873C595C5E39CBD5CABB613544D0F3A3F5D9C87E8CD6FE47E43051D5A1FA3A7F7CD44F0352886F219F1927D6A08FE99F8997D5475FC136CA6A5F63AB5F2DAEFA425C076A09FBABC857A4ABE77E415C6408D9A40E9534275061B482B971B6DF484D3750487F04B5B4559D969CA3EFD08547A37BBF434A18AE8197AF8FE804DE3FE6327BF65B86F852E75C19C7E5DB49E281A8931EE62E041A6A224527DF9005406CCF8F8BEBDDC366968CAC05A058CEFE1229D6D72DA4113261EEF4B60F3432B111CF4B90797460DF5F0ADC96E285F9DB26BD184027E1FF815F45C08F06B44CA8913900B480058276DB59227594CCC686C4427B04A1595108A73BCFE6018187860AC4275A12D41444839BDD1FAD867F7F2602696F22BB2872C24113B9ACDAC7E196254BA5161ED1337F619B163EA570F0DA4B22AB554877DDDCB26AFA71E6B9FF204405547C9403852077AA8C5CFF7FD4D81C1A8EF1DC888AFE9AC8199830EB77782EAA0C2BAA887944E692945BDA443184382D2FB9D8DD86B9F2D773B353E1D2CE523E0353F88EA2D67828E669AE7F3D55B51743F7DE687F92BA4AB4F2807691771DB3C218A79587675CE19C8ACD605354AA9105F32C785C9CDF7DD7EC2F8F787E4BF631898E76925C8541B32D668CB17175858D50C95FC365B31D38520B8197DB37E48C8D9EB7BB09FDA2D9F54FD93C28CD712C9145B00CD112F33BFC56A8016310F4FCA64AB72EC7C8E3C4A1A0DECF1BACB0771772E098ABAE05CD84CCD18CC398FF39E7EA90CFB460227306BF3F61F0CBD52580906EBA32D6A7EA5A90075CF0E11CF8543FCB08B13F0B8D82E51B06FD905388504F28156996F70BBA349FB7215DC6F9ED176CB59C6EE2E15BF11B895E49D9EAC564DF9F787ADB5D10562CBCA578E5965840A59BFF31CE23CC265EC37484F6CF1D0AFC6B6AD6F84879E35919DBFEC0C475E4783427F173AC808CB2F4832DDE4395E1F8D5D265DF9645DB4CB8C7C6D5F6BA2A6C18FA0368EF978FD9FE3CCADD36C8BD7CDBDAEA028A184821CD0DDE7E169EB14627F975CB0D6FA952F3FA5AD295A782807830CF1805FE4B66C7B36725AF5B9E8C225B5C0D606DBCAF1A032236A3074DB46068A6C72AE6FCD8FB8E41ECCA2D996158075614B41AADDE58ABC8F28C65C3D24D3645F8CB6B4FB60CF31E04FBF58C69E564D311CF478DDFCA4A5683760A28099B96469AAB23D3B489948CF340759516C6A3B47A0E1C42A49931E5DD0AB2B43EB47E7A95366407CDAD14A5B7F8A3CCFBCA3194BFE842282D69C5FFBA669EB94346967FD4C09372E9361E6A4A49A7FED2D9E763E22354E76C6A9DD3ED893651643B1BAE5E42E0580E7A0E26E7F4EE7FB7B17AC953831D8F33C91958BE52BF1F9AAB26B12D5EC7910D8DA68C7A385DA1F3DFF65E7D5C4DF73A9E656D1856770CB185360CE5E9350B78C35A0117BBC52FAD587A5CE14EFAEAD9358C924A43F5CCE340B1467090575BDCEDDCEDF4D7BBB2A5D327B0157C90CC242C293AF11AB3DDC7ED96DA04D19D1FEC998E2B756F2D4055F7501A9A8D0EC3585B6A724EC8650549A28EBE75CDF484B51E23CA15CFBE4FEC4D5554582BEC36717C0DF559F4994B017713C37811B0A42A48C9C48A226D70A2F049289888A22A98F4528D14D2CE782502491227EF909FA53331D4AA3046793B950C885D593E79BF7E39C78FB683C6AA43DD0FA1B1FFA4BC40352DB84BCE5332CCEB3BF461AC66801F68916087DAA4D39E7F06C7E07C7A07E8E1FB96F960DFA223292F40F5F57EA4D87D8081EB718F09D3C43D00578BA0C289640AE1387616EA83FBE676DFC824855E627DB5669B0FAB45D1E94B892EE3AEF7395597CE6025D30DF8D1E95BA3F9BBD96D6D3EAB37C95FD0CFA44FF2C97ECE783C7B9DA26C004E436EFFB57DA3CFC0CA270841EFD797AFC354275B425606D5880B4FF7B00E3D5FA175B119330E8CF80B24692F4ED01B8E7369C736FB08F6623B6805BC4A8E17A91D2879DC6DDF73DCBEB398E77BEF5CFBF74AA2A210007CFCCACC869B3E576EE484C5ECCF9B56FCA2B9467B7865FE61FF10E429FDE7ED2186F69123AC2921488FD9CF014476B3E716DFD8C62B0CEB80869A2C543D050618216AA8A648A40CFF56540398C12BB73FEDD8EC99324636A6F4F95B8ED64E1A5B64687DEAA685E25CCD60386B2ADC7B61E24CB06F6A695E136819D8DE257F6A6CDC06E05FE32D3ADCF4E01F964E6CF23980F209607CF9AF60D7298911A48FEFDBDF3CACCD5FAF0ECC40B9B7EBF847C7AA08B461D82DA541BC70FD66CA9B1154FFAF52678D33B6F7BFC99F190DFD4CC129E358C89ED3865FF136682B65F330292C4C60E6C234244996C8DD688F6F5E841737EDA8388E3BCB14EFE62C9C435B5187FAEE29FECED87DE9716DAD7B75D4A05DEAF578B52367F4AA7647DA6D786FFF31D6BD5DB97C68D8E2183A7C13923D8226FC71880EF96611798B0933E6686BCA7FDD1615B8FD74E778E176F6F4AB9CB98BB6565ACE79C89A9F578984E51B8AAF855945FC8206D108791942969CD10B484499148EC4366063D8AB141F58D7E8DF859E0557F84B9B0BDD8ED4B2E66449E56E0C1F780F8627364CB752FEBA6BF1E512683D574D6997D2E83D9AADCEDB405B818A3FC73610D0364D6EA60405C896C79E3931BEDA6F66780122EB02EEF44988E60C3882E2969BF24876C1DA908611B07C03D69FA9971053AF6E96637CD762C3EE8DCA1D6C5D916A962089A6D3EE2A18DD26B10ED3D82D276BF2CD39A64CACBDB17301B296295E6A100E16A22D99C20FBC333B2C2BB0245376F5AA8D28A542BF1C0C84F0932DD7F8A7EEBB08B490F6641020BE07FC0C6951CC637A5ED9760180A22FA7F38DFBB04C06A177AA95EFEFEABD8D4D495062D8F290EF8C3773959A50363190E87D2C06CEE21A33CDFBDBE7CC2B97DE56539832652ABBB9DEC3C6688B1E1F60BF5BEDDD5D8FAAF65741D704E7150B0E6C25B690E8CFF2CB6C41A34C23C958A94566B0118F7CD9DD08AB34E3EAADBCFAA22278004C49A944B5C55C6AE23F090E7A54D9CBAA0B0C17D9CBD47470267971911FAACB8B69069E8500BF4BD56F9A9BBA339DF1B95ADCC4C89C6EF23CA8E276379AD0699DC31B7947D2AF63DAC788EE38FAB6307DF023DC8ABC42F5E0A4B16EF2FD1EF57ACBCD94359694620581E7D20E366192B0DDB171906F195C80B0F0BC6513E4FEFA803C42E9019AB42B1133D6210632E8C9329209A70A0F9695142AA67D1C3E6FF44B080850FBE359531D44E9EFFBE06F89634DFC1F59B47B34176FAE5E7E7FADEC886F1520FAD0E100B460A97EE0BD8CD0A2CAB891CDC4E6AFF661F5336C5F72687477C1ECA8E3A65A0F76B006E5BCFD0E60EAA15696AD6C1FC40470B2678599EFCC3DC76940FA7AE4D6454200DF1FF9CA468F9F7C4838D7B9ED18165C01B2F5856A1A832EAAA31E3233576E2D8A2157B00BA89EC7B1B11EB4D0C56B25A43D902E3DD1259B95F7DAD16AB87A3FE6D3AB530F9B6D7AF5ECC0866C17AA862B4F4B0F6F694E00B33CDD90C365B6DA07BE03EE9FD298C2BC46FA0FBE7BD0D7E0620604D4CCB8D988CC14B1493A0646676EADA2856924CBD50500919B7BD1C019E12B1D1E29829550944D531983BEAA19EFEA36212C81355F27B004C3A8009FE5054418B4C5C7D63379EBE4B04A377E26402888156EC3041E7F3DC93B3A3BC0273BB17DEFB8CA23FFFEE834824F33A6D4C5B0F1E7AB40323CC6C343DBE03AC957746C16E52EF2A87E5C3EF865A73D8732F0E591C5433F8459739DB78191C56B54EB8C79056AEE386659A0E73018816C0A89A4FCFF14929A04C41E27DF56B84503A5B4CCEAF31920FD147FC322997B25911B907C491AF993627D8189F8F292E54A8B468BC8F34FE5A68F232E485A9E3E67314F1B0179757EEFA6088F702FF6D84691C99EBD9D2F0DDC3A40BED34FEBC6B765622A714C68956C0C3850FECC2D15EE49E28AC6CCD2FF88228420780A8B7B7DB24700A781CF72C2FBB69F5554D6172BC6EBC6D7226C8D17AD0B96234BA5DCF8336EB4CE000E413859A41877E36BB204FEA19BC2F00060D295C587A988CE1E6B258E344F43E0A284A092D9F9785DC4EB7B9308260B42CDD5093314856D0CF50E72D5088F97FC30B32492ED0263F8BF2C74E4B1D277DDD02679381459C053EB4C1ED10E9273DDB99", valid: false }], source: "NIST ACVP-Server gen-val/json-files (FIPS 203/204/205), first vector of each group" };
  }
});

// packages/quantum-shield/src/selftest.ts
function selftest(p) {
  const r = { provider: p.label, passed: 0, failed: [], skipped: [] };
  const check = (name, fn) => {
    try {
      if (fn()) r.passed++;
      else r.failed.push(name);
    } catch (e) {
      r.failed.push(`${name}: ${e.message}`);
    }
  };
  for (const t of selftest_vectors_default.mlkemKeyGen) check(`${t.alg} keyGen`, () => hex(p.keygen(t.alg, unhex(t.d + t.z)).publicKey) === t.ek.toLowerCase());
  for (const t of selftest_vectors_default.mldsaKeyGen) check(`${t.alg} keyGen`, () => hex(p.keygen(t.alg, unhex(t.seed)).publicKey) === t.pk.toLowerCase());
  for (const t of selftest_vectors_default.mldsaSigVer) check(`${t.alg} sigVer (${t.valid ? "valid" : "invalid"})`, () => p.verify(t.alg, unhex(t.pk), unhex(t.message), unhex(t.signature), unhex(t.context)) === t.valid);
  for (const t of selftest_vectors_default.slhSigVer) check(`${t.alg} sigVer (${t.valid ? "valid" : "invalid"})`, () => p.verify(t.alg, unhex(t.pk), unhex(t.message), unhex(t.signature), unhex(t.context)) === t.valid);
  for (const alg of ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"])
    check(`${alg} encaps/decaps round trip`, () => {
      const k = p.keygen(alg);
      const e = p.encapsulate(alg, k.publicKey);
      return hex(p.decapsulate(alg, k.privateKey, e.ciphertext)) === hex(e.sharedSecret);
    });
  return r;
}
var init_selftest = __esm({
  "packages/quantum-shield/src/selftest.ts"() {
    "use strict";
    init_selftest_vectors();
    init_types2();
  }
});

// packages/quantum-shield/src/mcp/schema.ts
function validate(s, v, at = "arguments") {
  const out = [];
  const t = s.type;
  if (t) {
    const okType = t === "object" ? typeof v === "object" && v !== null && !Array.isArray(v) : t === "array" ? Array.isArray(v) : t === "integer" ? typeof v === "number" && Number.isInteger(v) : t === "number" ? typeof v === "number" && Number.isFinite(v) : typeof v === t;
    if (!okType) return [`${at} must be ${t === "integer" ? "an integer" : `a${t === "object" || t === "array" ? "n" : ""} ${t}`}`];
  }
  if (s.const !== void 0 && v !== s.const) out.push(`${at} must be ${JSON.stringify(s.const)}`);
  if (s.enum && !s.enum.includes(v)) out.push(`${at} must be one of ${s.enum.map((e) => JSON.stringify(e)).join(", ")}`);
  if (typeof v === "number") {
    if (s.minimum !== void 0 && v < s.minimum) out.push(`${at} must be >= ${s.minimum}`);
    if (s.maximum !== void 0 && v > s.maximum) out.push(`${at} must be <= ${s.maximum}`);
  }
  if (typeof v === "string") {
    if (s.minLength !== void 0 && v.length < s.minLength) out.push(`${at} must have at least ${s.minLength} character(s)`);
    if (s.maxLength !== void 0 && v.length > s.maxLength) out.push(`${at} must have at most ${s.maxLength} characters`);
    if (s.pattern && !new RegExp(s.pattern).test(v)) out.push(`${at} has an invalid format`);
  }
  if (Array.isArray(v)) {
    if (s.minItems !== void 0 && v.length < s.minItems) out.push(`${at} must have at least ${s.minItems} item(s)`);
    if (s.maxItems !== void 0 && v.length > s.maxItems) out.push(`${at} must have at most ${s.maxItems} items`);
    if (s.items) v.forEach((x, i) => out.push(...validate(s.items, x, `${at}[${i}]`)));
  }
  if (t === "object" && typeof v === "object" && v !== null) {
    const o2 = v;
    for (const r of s.required ?? []) if (o2[r] === void 0) out.push(`${at}.${r} is required`);
    for (const [k, x] of Object.entries(o2)) {
      const ps = s.properties?.[k];
      if (ps) out.push(...validate(ps, x, `${at}.${k}`));
      else if (s.additionalProperties === false) out.push(`${at}.${k} is not a known parameter`);
    }
  }
  return out;
}
var init_schema = __esm({
  "packages/quantum-shield/src/mcp/schema.ts"() {
    "use strict";
  }
});

// packages/quantum-shield/src/mcp/protocol.ts
function createMcpServer(info, tools, o2 = {}) {
  const byName = new Map(tools.map((t) => [t.name, t]));
  if (byName.size !== tools.length) throw new Error("duplicate tool name");
  const ok = (id2, result) => ({ jsonrpc: "2.0", id: id2, result });
  const fail = (id2, code, message, data) => ({ jsonrpc: "2.0", id: id2, error: { code, message, ...data === void 0 ? {} : { data } } });
  async function callTool(params, ctx) {
    const tool = typeof params.name === "string" ? byName.get(params.name) : void 0;
    if (!tool) return { error: `Unknown tool: ${String(params.name)}` };
    const args = params.arguments === void 0 ? {} : params.arguments;
    const problems = validate(tool.inputSchema, args);
    const asResult = (r) => ({
      content: [{ type: "text", text: r.text }],
      ...r.data ? { structuredContent: r.data } : {},
      isError: !!r.isError
    });
    if (problems.length) return { result: asResult({ text: `Invalid arguments for ${tool.name}:
- ${problems.join("\n- ")}`, isError: true }) };
    try {
      return { result: asResult(await tool.run(args, ctx)) };
    } catch (e) {
      const known = e instanceof ToolError || e?.name === "TargetError" || e?.name === "ApplyError";
      if (!known) o2.onToolError?.(tool.name, e);
      return { result: asResult({ text: known ? e.message : `${tool.name} failed: ${e?.message ?? String(e)}`, isError: true }) };
    }
  }
  async function handleOne(msg, ctx) {
    if (!isObj(msg) || msg.jsonrpc !== "2.0") return fail(isObj(msg) && validId(msg.id) ? msg.id : null, ERR.invalidRequest, "Invalid JSON-RPC 2.0 message");
    if (msg.method === void 0 && ("result" in msg || "error" in msg)) return null;
    if (typeof msg.method !== "string") return fail(validId(msg.id) ? msg.id : null, ERR.invalidRequest, "method must be a string");
    const isNotification = !("id" in msg);
    if (isNotification) return null;
    if (!validId(msg.id)) return fail(null, ERR.invalidRequest, "id must be a string or number");
    const id2 = msg.id;
    const params = msg.params === void 0 ? {} : msg.params;
    if (!isObj(params)) return fail(id2, ERR.invalidParams, "params must be an object");
    switch (msg.method) {
      case "initialize": {
        const asked = typeof params.protocolVersion === "string" ? params.protocolVersion : "";
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(asked) ? asked : LATEST_PROTOCOL_VERSION;
        return ok(id2, {
          protocolVersion,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: info.name, title: info.title, version: info.version },
          ...info.instructions ? { instructions: info.instructions } : {}
        });
      }
      case "ping":
        return ok(id2, {});
      case "tools/list":
        return ok(id2, {
          tools: tools.map((t) => ({ name: t.name, title: t.title, description: t.description, inputSchema: t.inputSchema, annotations: { title: t.title, ...t.annotations } }))
        });
      case "tools/call": {
        const r = await callTool(params, ctx);
        return r.error ? fail(id2, ERR.invalidParams, r.error) : ok(id2, r.result);
      }
      default:
        return fail(id2, ERR.methodNotFound, `Method not found: ${msg.method}`);
    }
  }
  return {
    info,
    tools,
    /** Handle one parsed JSON-RPC message (or a legacy batch array). Returns null when there is nothing to send back. */
    async handle(msg, ctx = {}) {
      if (Array.isArray(msg)) {
        if (!msg.length) return fail(null, ERR.invalidRequest, "Empty batch");
        const out = (await Promise.all(msg.map((m) => handleOne(m, ctx)))).filter((r) => r !== null);
        return out.length ? out : null;
      }
      return handleOne(msg, ctx);
    },
    /** Parse raw text then handle it; parse failures become a JSON-RPC parse error. */
    async handleText(text, ctx = {}) {
      let msg;
      try {
        msg = JSON.parse(text);
      } catch {
        return fail(null, ERR.parse, "Parse error");
      }
      return this.handle(msg, ctx);
    }
  };
}
var SUPPORTED_PROTOCOL_VERSIONS, LATEST_PROTOCOL_VERSION, ERR, ToolError, isObj, validId;
var init_protocol = __esm({
  "packages/quantum-shield/src/mcp/protocol.ts"() {
    "use strict";
    init_schema();
    SUPPORTED_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
    LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0];
    ERR = { parse: -32700, invalidRequest: -32600, methodNotFound: -32601, invalidParams: -32602, internal: -32603 };
    ToolError = class extends Error {
      constructor(message) {
        super(message);
        this.name = "ToolError";
      }
    };
    isObj = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
    validId = (v) => typeof v === "string" || typeof v === "number" && Number.isFinite(v);
  }
});

// packages/quantum-shield/src/mcp/tools-shared.ts
function where(f) {
  const l = f.location;
  if (!l) return "";
  return l.file ? `${l.file}${l.line ? `:${l.line}` : ""}` : l.host ? `${l.host}${l.port ? `:${l.port}` : ""}` : "";
}
function slimFinding(f) {
  const { references: _r, ...rest } = f;
  if (rest.location?.snippet && rest.location.snippet.length > 300) rest.location = { ...rest.location, snippet: rest.location.snippet.slice(0, 300) + "\u2026" };
  if (rest.evidence && rest.evidence.length > 500) rest.evidence = rest.evidence.slice(0, 500) + "\u2026";
  return rest;
}
function reportData(r, maxFindings = 40) {
  const findings = r.findings.slice(0, maxFindings).map(slimFinding);
  return {
    tool: `${r.tool} ${r.version}`,
    kind: r.kind,
    subject: r.subject,
    generatedAt: r.generatedAt,
    policy: r.policy,
    profile: r.profile,
    grade: r.grade,
    ...r.pq ? { postQuantumKeyExchange: r.pq } : {},
    summary: r.summary,
    findings,
    findingsTruncated: r.findings.length > findings.length ? r.findings.length - findings.length : 0,
    fixes: r.fixes.map((f) => ({ id: f.id, file: f.file, title: f.title, fixability: f.fixability, changes: f.changes, requires: f.requires, findingIds: f.findingIds, validator: f.validator })),
    cryptoAssets: r.assets.length,
    ...r.errors?.length ? { unreadableFiles: r.errors.slice(0, 20) } : {},
    context: r.context
  };
}
function reportText(r, maxFindings = 40) {
  const lines = [];
  lines.push(`## ${r.subject} \u2014 grade ${r.grade.grade} (${r.grade.score}/100)`);
  lines.push(`Policy ${r.policy}; data shelf-life ${r.profile.dataShelfLifeYears} years. Scanned by ${r.tool} ${r.version} at ${r.generatedAt}.`);
  if (r.pq) lines.push(`Post-quantum key exchange: **${r.pq.status.replace(/-/g, " ")}**${r.pq.group ? ` (${r.pq.group})` : ""}. ${r.pq.detail}`);
  lines.push(r.context);
  if (!r.findings.length) lines.push("\nNo findings.");
  else lines.push(`
### Findings (${r.findings.length}${r.findings.length > maxFindings ? `, showing ${maxFindings}` : ""})`);
  for (const f of r.findings.slice(0, maxFindings)) {
    const w = where(f);
    lines.push(`- **${SEV[f.severity]}** ${f.title}${w ? ` \u2014 \`${w}\`` : ""} [${f.id}]`);
    if (f.severity !== "info") {
      lines.push(`  ${f.plain}`);
      lines.push(`  \u2192 ${f.recommendation}${f.fixability !== "manual" ? ` (${f.fixability} fix${f.fixId ? ` ${f.fixId}` : ""})` : ""}`);
    }
  }
  const s = r.summary;
  lines.push(`
${s.total} issue(s): ${s.bySeverity.critical} critical, ${s.bySeverity.high} high, ${s.bySeverity.medium} medium, ${s.bySeverity.low} low. ${s.auto} auto-fixable, ${s.assisted} assisted, ${s.manual} manual.`);
  if (r.fixes.length) lines.push(`${r.fixes.length} reviewable fix proposal(s): ${r.fixes.map((f) => `${f.id} (${f.file})`).join(", ")}. Show them with propose_fixes before applying anything.`);
  if (r.errors?.length) lines.push(`${r.errors.length} file(s) could not be analysed.`);
  return lines.join("\n");
}
function lookupAlgorithm(q) {
  const n = norm(q);
  const hit = BY_NORM.get(n) ?? (ALIASES[n] ? CATALOG[ALIASES[n]] : void 0);
  if (hit) return { match: hit, suggestions: [] };
  const suggestions = Object.values(CATALOG).filter((a) => n.length >= 2 && (norm(a.id).includes(n) || n.includes(norm(a.id)))).map((a) => a.id).slice(0, 8);
  return { suggestions };
}
function websiteTool(scan, extra = "") {
  return {
    name: "scan_website",
    title: "Scan a public website's TLS for post-quantum readiness",
    description: "Read-only TLS check of a PUBLIC website: negotiates a normal TLS handshake (no exploitation, no load) and reports whether hybrid post-quantum key exchange (X25519MLKEM768 etc.) is negotiated, the certificate's signature/key algorithms, TLS versions, legacy ciphers and HSTS, with a 0-100 grade and plain-language fixes. Private, loopback and internal addresses are refused." + extra,
    inputSchema: {
      type: "object",
      properties: {
        target: { type: "string", minLength: 1, maxLength: 300, description: 'Hostname or URL, optionally with :port, e.g. "example.com" or "https://example.com:8443".' },
        shelf_life_years: shelfLifeProp,
        policy: policyProp,
        max_findings: maxFindingsProp
      },
      required: ["target"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    async run(a) {
      const r = await scan(a.target, argShelf(a), argPolicy(a));
      return { text: reportText(r, a.max_findings), data: reportData(r, a.max_findings) };
    }
  };
}
function osvResult(findings, queried) {
  const text = findings.length ? `OSV.dev: ${findings.length} known vulnerability record(s) across ${queried} package version(s):
` + findings.slice(0, 60).map((f) => `- **${SEV[f.severity]}** ${f.title}${where(f) ? ` \u2014 \`${where(f)}\`` : ""}
  \u2192 ${f.recommendation}`).join("\n") : `OSV.dev: no known vulnerabilities for the ${queried} package version(s) checked.`;
  return { text, data: { source: "OSV.dev", queried, findings: findings.map(slimFinding) } };
}
var SERVER_NAME, SERVER_TITLE, HOMEPAGE, PAPER_DOI, shelfLifeProp, policyProp, maxFindingsProp, argShelf, argPolicy, SEV, norm, ALIASES, BY_NORM, STATUS_TEXT, explainAlgorithmTool, SHARED_INSTRUCTIONS;
var init_tools_shared = __esm({
  "packages/quantum-shield/src/mcp/tools-shared.ts"() {
    "use strict";
    init_catalog();
    init_types();
    init_protocol();
    SERVER_NAME = "quantum-shield";
    SERVER_TITLE = "PROJECT486 Quantum Shield";
    HOMEPAGE = "https://project486.org/shield";
    PAPER_DOI = "https://doi.org/10.5281/zenodo.24811691";
    shelfLifeProp = {
      type: "integer",
      minimum: 0,
      maximum: 100,
      description: "How many years the protected data must stay confidential (drives harvest-now-decrypt-later urgency). Default 10."
    };
    policyProp = {
      type: "string",
      enum: ["nist", "cnsa2"],
      description: "Algorithm policy: nist (FIPS 203/204/205 + NIST IR 8547 timeline, default) or cnsa2 (NSA CNSA 2.0 reference check \u2014 not a certification)."
    };
    maxFindingsProp = { type: "integer", minimum: 1, maximum: 500, description: "Maximum findings to return (default 40, most severe first)." };
    argShelf = (a) => a.shelf_life_years ?? 10;
    argPolicy = (a) => a.policy === "cnsa2" ? "cnsa2" : "nist";
    SEV = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", info: "INFO" };
    norm = (s) => s.toUpperCase().replace(/[^A-Z0-9]/g, "");
    ALIASES = {
      KYBER: "ML-KEM-768",
      KYBER512: "ML-KEM-512",
      KYBER768: "ML-KEM-768",
      KYBER1024: "ML-KEM-1024",
      MLKEM: "ML-KEM-768",
      DILITHIUM: "ML-DSA-65",
      DILITHIUM2: "ML-DSA-44",
      DILITHIUM3: "ML-DSA-65",
      DILITHIUM5: "ML-DSA-87",
      MLDSA: "ML-DSA-65",
      SPHINCS: "SLH-DSA",
      SPHINCSPLUS: "SLH-DSA",
      SLHDSA: "SLH-DSA",
      EDDSA: "Ed25519",
      CURVE25519: "X25519",
      ECDHE: "ECDH",
      P256: "ECDSA",
      SECP256R1: "ECDSA",
      PRIME256V1: "ECDSA",
      SHA1: "SHA-1",
      SHA2: "SHA-256",
      TRIPLEDES: "3DES",
      TDES: "3DES",
      DESEDE: "3DES",
      AES: "AES-256",
      AESGCM: "AES-256",
      CHACHA20: "ChaCha20-Poly1305",
      DIFFIEHELLMAN: "DH",
      FFDH: "DH",
      RSA2048: "RSA",
      RSA3072: "RSA",
      RSA4096: "RSA"
    };
    BY_NORM = /* @__PURE__ */ new Map();
    for (const a of Object.values(CATALOG)) {
      BY_NORM.set(norm(a.id), a);
      BY_NORM.set(norm(a.name), a);
    }
    STATUS_TEXT = {
      "quantum-vulnerable": "Broken by a large quantum computer (Shor's algorithm). Plan migration.",
      "quantum-weakened": "Weakened by Grover's algorithm; acceptable at sufficient key size.",
      "quantum-resistant": "Considered resistant to known quantum attacks.",
      hybrid: "Classical + post-quantum combined: stays secure if either part holds.",
      "classically-broken": "Already insecure today, independent of quantum computing. Replace now.",
      "not-applicable": "Not applicable."
    };
    explainAlgorithmTool = {
      name: "explain_algorithm",
      title: "Explain a cryptographic algorithm's quantum status",
      description: "Look up a cryptographic algorithm (e.g. RSA, ECDSA, secp256k1, Ed25519, X25519, AES-128, SHA-1, ML-KEM-768, ML-DSA-65, SLH-DSA, X25519MLKEM768) and return its post-quantum status, NIST category and the recommended replacement. Offline catalog lookup; nothing is sent anywhere.",
      inputSchema: {
        type: "object",
        properties: { name: { type: "string", minLength: 1, maxLength: 80, description: 'Algorithm name, e.g. "RSA", "Kyber", "secp256k1".' } },
        required: ["name"],
        additionalProperties: false
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      async run({ name }) {
        const { match, suggestions } = lookupAlgorithm(name);
        if (!match) {
          return {
            text: `"${name}" is not in the Quantum Shield catalog.${suggestions.length ? ` Did you mean: ${suggestions.join(", ")}?` : ""}`,
            data: { found: false, query: name, suggestions },
            isError: false
          };
        }
        const a = match;
        const facts = [a.nistLevel ? `NIST security category ${a.nistLevel}` : "", a.classicalBits ? `${a.classicalBits}-bit classical security` : "", a.oid ? `OID ${a.oid}` : "", a.curve ? `curve ${a.curve}` : ""].filter(Boolean);
        return {
          text: [
            `**${a.name}** (${a.primitive}) \u2014 ${a.quantum.replace(/-/g, " ")}`,
            STATUS_TEXT[a.quantum],
            a.note,
            facts.length ? facts.join("; ") + "." : "",
            a.replacement ? `Recommended replacement: ${a.replacement}.` : ""
          ].filter(Boolean).join("\n"),
          data: { found: true, algorithm: a }
        };
      }
    };
    SHARED_INSTRUCTIONS = `${SERVER_TITLE} ${TOOL.version} finds cryptography that a future quantum computer can break (RSA, ECC, classical TLS key exchange), plus already-weak crypto (SHA-1, MD5, 3DES, old TLS), and helps migrate to NIST post-quantum standards (ML-KEM FIPS 203, ML-DSA FIPS 204, SLH-DSA FIPS 205, hybrid X25519MLKEM768 TLS).
Rules: report only what the tools return \u2014 never invent findings, grades or "protected" claims. A good grade means these checks found no known issues, not that a system is quantum-proof.
More: ${HOMEPAGE} \xB7 paper ${PAPER_DOI}`;
  }
});

// packages/quantum-shield/src/mcp/tools-local.ts
import { promises as fs3 } from "node:fs";
import * as path3 from "node:path";
async function realRoots(roots) {
  const out = [];
  for (const r of roots) {
    const real = await fs3.realpath(path3.resolve(r)).catch(() => {
      throw new Error(`root folder not found: ${r}`);
    });
    if (!(await fs3.stat(real)).isDirectory()) throw new Error(`root is not a folder: ${r}`);
    out.push(real);
  }
  if (!out.length) throw new Error("at least one root folder is required");
  return out;
}
function localTools(o2) {
  const roots = o2.roots;
  const rootList = roots.map((r) => `\`${r}\``).join(", ");
  async function resolveDir(p) {
    const abs = path3.resolve(roots[0], p ?? ".");
    const real = await fs3.realpath(abs).catch(() => {
      throw new ToolError(`path not found: ${p ?? "."}`);
    });
    if (!roots.some((r) => inside(r, real))) throw new ToolError(`path ${p} is outside the folders this server may access (${rootList}). Restart the server with --root <folder> to allow another folder.`);
    return real;
  }
  async function resolveOut(p, base) {
    const abs = path3.resolve(base, p);
    const parent = await fs3.realpath(path3.dirname(abs)).catch(() => {
      throw new ToolError(`folder not found for ${p}`);
    });
    const target = path3.join(parent, path3.basename(abs));
    if (!roots.some((r) => inside(r, target))) throw new ToolError(`output ${p} is outside the allowed folders (${rootList})`);
    const st = await fs3.lstat(target).catch(() => null);
    if (st?.isSymbolicLink()) throw new ToolError(`refusing to write through a symlink: ${p}`);
    return target;
  }
  let busy = Promise.resolve();
  const exclusive = (fn) => {
    const run = busy.then(fn, fn);
    busy = run.catch(() => void 0);
    return run;
  };
  async function scanDir(dir, a, save) {
    const { files, skipped, truncated } = await readProject(dir);
    if (!files.length) throw new ToolError(`no readable files in ${dir}`);
    const r = await scanProject(files);
    const report = buildReport({
      kind: "project",
      subject: dir,
      findings: r.findings,
      assets: r.assets,
      fixes: r.fixes,
      profile: profileFromShelfLife(argShelf(a)),
      policy: argPolicy(a),
      stats: { ...r.stats, skippedByWalker: skipped, truncated },
      errors: r.errors
    });
    if (save && (await fs3.stat(dir)).isDirectory() && !o2.readOnly) {
      await fs3.mkdir(path3.join(dir, ".quantum-shield"), { recursive: true });
      await fs3.writeFile(path3.join(dir, ".quantum-shield", "last-scan.json"), JSON.stringify({ ...report, fixes: report.fixes.map(({ after: _a, ...rest }) => rest) }, null, 2));
    }
    return report;
  }
  const pathProp = { type: "string", maxLength: 1e3, description: `Project folder (absolute, or relative to ${roots[0]}). Default: ${roots[0]}.` };
  const common = { shelf_life_years: shelfLifeProp, policy: policyProp };
  const tools = [];
  tools.push(websiteTool(async (target, shelf, policy2) => {
    const d = await scanTls(target, { allowPrivate: false, http: true });
    const a = assessTls(d);
    return buildReport({ kind: "website", subject: `${d.host}:${d.port}`, findings: a.findings, assets: a.assets, pq: a.pq, tls: d, profile: profileFromShelfLife(shelf), policy: policy2 });
  }, o2.allowHostScan ? " For internal servers use scan_host." : ""));
  tools.push({
    name: "scan_project",
    title: "Scan a local project for quantum-vulnerable cryptography",
    description: "Scan source code (10 languages), server configs (nginx, Apache, HAProxy, sshd, OpenSSL, Caddy), dependency manifests and key/certificate files in a local folder for quantum-vulnerable or weak cryptography. Runs entirely on this machine; secrets in snippets are redacted. Returns a graded report and the ids of reviewable fix proposals. Saves the result to <folder>/.quantum-shield/last-scan.json so verify_project can compare later.",
    inputSchema: { type: "object", properties: { path: pathProp, ...common, max_findings: maxFindingsProp }, additionalProperties: false },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(a) {
      const r = await scanDir(await resolveDir(a.path), a, true);
      return { text: reportText(r, a.max_findings), data: reportData(r, a.max_findings) };
    }
  });
  tools.push({
    name: "propose_fixes",
    title: "Show reviewable fix proposals (diffs) \u2014 changes nothing",
    description: "Generate the proposed changes for a scanned project as unified diffs (e.g. enable X25519MLKEM768 / mlkem768x25519-sha256, drop legacy TLS and ciphers, replace SHA-1/MD5). Nothing is written. ALWAYS show the diffs (and any 'requires' notes) to the user and get their explicit approval before calling apply_fixes.",
    inputSchema: {
      type: "object",
      properties: {
        path: pathProp,
        fix_ids: { type: "array", items: { type: "string", maxLength: 80 }, maxItems: 100, description: "Only these fix ids (default: all)." }
      },
      additionalProperties: false
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(a) {
      const dir = await resolveDir(a.path);
      const r = await scanDir(dir, {}, false);
      let fixes = r.fixes;
      if (a.fix_ids?.length) {
        const want = new Set(a.fix_ids);
        fixes = fixes.filter((f) => want.has(f.id));
        const missing = [...want].filter((id2) => !fixes.some((f) => f.id === id2));
        if (missing.length) throw new ToolError(`unknown fix id(s): ${missing.join(", ")}. Current ids: ${r.fixes.map((f) => f.id).join(", ") || "none"} (ids change when a file changes).`);
      }
      if (!fixes.length) return { text: "No automatic fix proposals for this project. Manual findings are listed by scan_project.", data: { fixes: [] } };
      let patch = combinedPatch(fixes);
      const truncated = patch.length > MAX_DIFF_CHARS;
      if (truncated) patch = patch.slice(0, MAX_DIFF_CHARS) + "\n\u2026 (diff truncated; request fewer fix_ids)";
      const text = [
        `${fixes.length} proposed change(s) in ${dir} \u2014 nothing has been modified.`,
        ...fixes.map((f) => `- **${f.id}** ${f.title} \u2014 \`${f.file}\` [${f.fixability}]${f.changes.length ? `
  ${f.changes.join("; ")}` : ""}${f.requires.length ? `
  requires: ${f.requires.join("; ")}` : ""}`),
        "",
        "```diff",
        patch.trimEnd(),
        "```",
        "Apply only after the user approves: apply_fixes with these fix_ids (backup, validation and automatic rollback included)."
      ].join("\n");
      return {
        text,
        data: { folder: dir, fixes: fixes.map((f) => ({ id: f.id, file: f.file, title: f.title, fixability: f.fixability, changes: f.changes, requires: f.requires, validator: f.validator, baseSha256: f.baseSha256, diff: f.diff })), diffTruncated: truncated }
      };
    }
  });
  if (!o2.readOnly) {
    tools.push({
      name: "apply_fixes",
      title: "Apply approved fixes (backup + validation + automatic rollback)",
      description: "Write the fix proposals the USER HAS REVIEWED AND APPROVED. Before writing, every file is checked against the reviewed content hash and backed up to <folder>/.quantum-shield/backups/<id>; after writing, configs are validated (nginx -t, sshd -t, haproxy -c, apachectl, or validate_cmd) and everything is rolled back automatically if validation fails. Then the project is re-scanned and compared. Does not reload or restart any service. Undo with rollback.",
      inputSchema: {
        type: "object",
        properties: {
          path: pathProp,
          fix_ids: { type: "array", minItems: 1, maxItems: 100, items: { type: "string", maxLength: 80 }, description: "Exact fix ids from propose_fixes that the user approved." },
          validate_cmd: { type: "string", maxLength: 500, description: "Optional validation command; {file} is replaced with the changed file's path. Must exit 0 for the change to be kept." }
        },
        required: ["fix_ids"],
        additionalProperties: false
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
      run: (a) => exclusive(async () => {
        const dir = await resolveDir(a.path);
        const before = await scanDir(dir, {}, false);
        const want = new Set(a.fix_ids);
        const fixes = before.fixes.filter((f) => want.has(f.id));
        const missing = [...want].filter((id2) => !fixes.some((f) => f.id === id2));
        if (missing.length) throw new ToolError(`fix id(s) not found: ${missing.join(", ")}. The file may have changed since review \u2014 run propose_fixes again and show the new diff to the user.`);
        const res = await applyFixes(dir, fixes, { validate: true, validateCmd: a.validate_cmd, reason: `MCP apply_fixes (${fixes.map((f) => f.id).join(", ")})` });
        const validation = res.validation.map((v) => ({ file: path3.relative(dir, v.file) || v.file, status: v.status, command: v.command, output: v.output?.slice(0, 2e3) }));
        if (!res.ok) {
          return {
            text: `Nothing was changed: ${res.error}${res.backupId ? `
Backup kept at .quantum-shield/backups/${res.backupId}.` : ""}`,
            data: { applied: false, rolledBack: res.rolledBack, backupId: res.backupId, validation, error: res.error },
            isError: true
          };
        }
        const after = await scanDir(dir, {}, true);
        const cmp = compareReports(before, after);
        const skipped = validation.filter((v) => v.status === "skipped");
        return {
          text: [
            `Applied ${res.applied.length} file change(s). Backup id: **${res.backupId}** (undo: rollback with this id).`,
            ...validation.map((v) => `- validation ${v.status}: ${v.file}${v.command ? ` (${v.command})` : ""}${v.status !== "passed" && v.output ? ` \u2014 ${v.output.split("\n")[0]}` : ""}`),
            `Verify: ${cmp.resolved.length} resolved, ${cmp.remaining.length} remaining, ${cmp.introduced.length} new; grade ${cmp.gradeBefore.grade} \u2192 ${cmp.gradeAfter.grade}.`,
            skipped.length ? "Some files could not be validated on this machine \u2014 test them on the server (e.g. nginx -t) before reloading." : "",
            "No service was reloaded or restarted."
          ].filter(Boolean).join("\n"),
          data: {
            applied: true,
            backupId: res.backupId,
            files: res.applied.map((f) => ({ file: f.file, sha256Before: f.sha256Before, sha256After: f.sha256After })),
            validation,
            verify: { resolved: cmp.resolved.map((f) => f.title), remaining: cmp.remaining.length, introduced: cmp.introduced.map((f) => f.title), gradeBefore: cmp.gradeBefore, gradeAfter: cmp.gradeAfter }
          }
        };
      })
    });
    tools.push({
      name: "rollback",
      title: "Restore files from a Quantum Shield backup",
      description: "Restore every file of a backup created by apply_fixes (checksums verified). Refuses if a file was edited after the fix unless force is true. Call list_backups to see ids.",
      inputSchema: {
        type: "object",
        properties: { path: pathProp, backup_id: { type: "string", minLength: 1, maxLength: 80, pattern: "^[A-Za-z0-9-]+$" }, force: { type: "boolean", description: "Overwrite files that changed after the fix was applied." } },
        required: ["backup_id"],
        additionalProperties: false
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
      run: (a) => exclusive(async () => {
        const dir = await resolveDir(a.path);
        const r = await rollback(dir, a.backup_id, { force: !!a.force });
        return { text: `Restored ${r.restored.join(", ")} from backup ${a.backup_id} (checksums verified).`, data: { restored: r.restored, backupId: a.backup_id } };
      })
    });
  }
  tools.push({
    name: "list_backups",
    title: "List Quantum Shield backups",
    description: "List backups created by apply_fixes in a project, newest first.",
    inputSchema: { type: "object", properties: { path: pathProp }, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(a) {
      const list = await listBackups(await resolveDir(a.path));
      const items = list.map((m) => ({ id: m.id, createdAt: m.createdAt, files: m.files.map((f) => f.file), rolledBackAt: m.rolledBackAt ?? null, reason: m.reason ?? null }));
      return { text: items.length ? items.map((m) => `- **${m.id}** ${m.createdAt} \u2014 ${m.files.join(", ")}${m.rolledBackAt ? ` (rolled back ${m.rolledBackAt})` : ""}`).join("\n") : "No backups.", data: { backups: items } };
    }
  });
  tools.push({
    name: "verify_project",
    title: "Re-scan and compare with the previous scan",
    description: "Re-scan a project and compare with the last saved scan (from scan_project or apply_fixes): which findings were resolved, which remain, and whether anything new appeared.",
    inputSchema: { type: "object", properties: { path: pathProp }, additionalProperties: false },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(a) {
      const dir = await resolveDir(a.path);
      const prev = await fs3.readFile(path3.join(dir, ".quantum-shield", "last-scan.json"), "utf8").catch(() => null);
      if (!prev) throw new ToolError(`no previous scan for ${dir}; run scan_project first`);
      const before = JSON.parse(prev);
      const after = await scanDir(dir, { shelf_life_years: before.profile?.dataShelfLifeYears, policy: before.policy }, true);
      const cmp = compareReports(before, after);
      const line = (f) => `${f.title}${where(f) ? ` \u2014 \`${where(f)}\`` : ""}`;
      return {
        text: [
          `Verify ${dir}: ${cmp.resolved.length} resolved, ${cmp.remaining.length} remaining, ${cmp.introduced.length} new; grade ${cmp.gradeBefore.grade} (${cmp.gradeBefore.score}) \u2192 ${cmp.gradeAfter.grade} (${cmp.gradeAfter.score}).`,
          ...cmp.resolved.slice(0, 30).map((f) => `- resolved: ${line(f)}`),
          ...cmp.introduced.slice(0, 30).map((f) => `- NEW: ${line(f)}`)
        ].join("\n"),
        data: { resolved: cmp.resolved.map(line), introduced: cmp.introduced.map(line), remaining: cmp.remaining.length, gradeBefore: cmp.gradeBefore, gradeAfter: cmp.gradeAfter }
      };
    }
  });
  if (!o2.readOnly) {
    tools.push({
      name: "generate_cbom",
      title: "Write a CycloneDX 1.6 cryptographic bill of materials",
      description: "Inventory every cryptographic algorithm, protocol, key and certificate found in a project and write it as a CycloneDX 1.6 CBOM JSON file (default <folder>/cbom.cdx.json).",
      inputSchema: {
        type: "object",
        properties: {
          path: pathProp,
          output_file: { type: "string", maxLength: 1e3, description: "Where to write the CBOM (relative to the project folder). Default cbom.cdx.json." },
          overwrite: { type: "boolean", description: "Replace an existing file. Default false." }
        },
        additionalProperties: false
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      async run(a) {
        const dir = await resolveDir(a.path);
        const out = await resolveOut(a.output_file ?? "cbom.cdx.json", dir);
        if (!a.overwrite && await fs3.stat(out).catch(() => null)) throw new ToolError(`${out} already exists; pass overwrite: true to replace it`);
        const { files } = await readProject(dir);
        const r = await scanProject(files);
        const bom = toCycloneDx(r.assets, { subjectName: path3.basename(dir) });
        await fs3.writeFile(out, JSON.stringify(bom, null, 2));
        const counts = {};
        for (const c2 of bom.components) {
          const t = c2.cryptoProperties?.assetType ?? "other";
          counts[t] = (counts[t] ?? 0) + 1;
        }
        return { text: `CycloneDX 1.6 CBOM with ${bom.components.length} components written to ${out} (${Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(", ") || "no components"}).`, data: { file: out, components: bom.components.length, byAssetType: counts } };
      }
    });
  }
  tools.push({
    name: "check_dependencies",
    title: "Check a project's dependencies on OSV.dev",
    description: "Read dependency manifests/lockfiles in a local project and look up the exact versions on OSV.dev. Only ecosystem, package name and version are sent \u2014 never source code.",
    inputSchema: { type: "object", properties: { path: pathProp }, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    async run(a) {
      const { files } = await readProject(await resolveDir(a.path));
      const r = await scanProject(files);
      const q = osvQueries(r.assets);
      if (!q.length) return { text: "No pinned dependency versions found to look up.", data: { queried: 0, findings: [] } };
      return osvResult(await queryOsv(q), q.length);
    }
  });
  if (o2.allowHostScan) {
    tools.push({
      name: "scan_host",
      title: "Scan an authorized server (TLS + SSH), including internal hosts",
      description: "TLS and SSH post-quantum readiness check of a server, including private/internal addresses. ONLY use on systems the user owns or has written permission to test, and only after the user has said so in this conversation. Read-only handshakes; no exploitation.",
      inputSchema: {
        type: "object",
        properties: {
          host: { type: "string", minLength: 1, maxLength: 255 },
          ports: { type: "array", items: { type: "integer", minimum: 1, maximum: 65535 }, minItems: 1, maxItems: 20, description: "Default [443]. 22/2222 are checked as SSH." },
          user_confirmed_authorization: { type: "boolean", const: true, description: "Must be true: the user confirmed they own or are authorized to test this host." },
          ...common
        },
        required: ["host", "user_confirmed_authorization"],
        additionalProperties: false
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      async run(a) {
        const ports = a.ports ?? [443];
        const findings = [];
        const assets = [];
        let pq2;
        let tls2;
        for (const p of ports) {
          const t = `${a.host.includes(":") && !a.host.startsWith("[") ? `[${a.host}]` : a.host}:${p}`;
          try {
            if (p === 22 || p === 2222) {
              const s = assessSsh(await scanSsh(t, { allowPrivate: true }));
              findings.push(...s.findings);
              assets.push(...s.assets);
            } else {
              const d = await scanTls(t, { allowPrivate: true, http: p === 443 || p === 8443 });
              const r2 = assessTls(d);
              findings.push(...r2.findings);
              assets.push(...r2.assets);
              pq2 ??= r2.pq;
              tls2 ??= d;
            }
          } catch (e) {
            findings.push({ id: "QS-HOST-ERROR", title: `Could not scan port ${p}`, severity: "info", category: "protocol", quantum: "not-applicable", plain: e.message, recommendation: "Check host and port.", fixability: "manual", location: { host: a.host, port: p } });
          }
        }
        const r = buildReport({ kind: "host", subject: a.host, findings, assets, pq: ports.length === 1 ? pq2 : void 0, tls: ports.length === 1 ? tls2 : void 0, profile: profileFromShelfLife(argShelf(a)), policy: argPolicy(a) });
        return { text: reportText(r), data: reportData(r) };
      }
    });
  }
  tools.push(explainAlgorithmTool);
  tools.push({
    name: "pqc_status",
    title: "Post-quantum crypto support on this machine",
    description: "Report whether this machine's Node.js/OpenSSL supports ML-KEM, ML-DSA and SLH-DSA natively, and optionally run the NIST ACVP known-answer self-test for both providers (native OpenSSL and the pure-JS @noble/post-quantum fallback).",
    inputSchema: { type: "object", properties: { run_selftest: { type: "boolean", description: "Also run the known-answer tests (a few seconds)." } }, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(a) {
      const n = nativeSupport();
      const lines = [
        `Native (OpenSSL): ${n.ok ? "available" : "unavailable"} \u2014 Node.js ${n.node}, OpenSSL ${n.openssl}${n.ok ? "" : ` (${n.reason})`}`,
        `Pure JS: ${nobleProvider.label} \u2014 ${nobleProvider.assurance}`,
        `Algorithms: ${ALL_PQ_ALGS.join(", ")}`
      ];
      const results = [];
      if (a.run_selftest) {
        const provs = [nobleProvider];
        if (n.ok) provs.unshift((await Promise.resolve().then(() => (init_native(), native_exports))).nativeProvider);
        for (const p of provs) {
          const r = selftest(p);
          results.push({ provider: r.provider, passed: r.passed, failed: r.failed });
          lines.push(`${r.failed.length ? "FAIL" : "PASS"} ${r.provider}: ${r.passed} known-answer tests passed${r.failed.length ? `, ${r.failed.length} failed` : ""}`);
        }
      }
      return { text: lines.join("\n"), data: { native: n, noble: { label: nobleProvider.label, assurance: nobleProvider.assurance }, algorithms: ALL_PQ_ALGS, selftest: results }, isError: results.some((r) => r.failed.length > 0) };
    }
  });
  return tools;
}
function localInstructions(o2) {
  return `Local mode: tools read ${o2.readOnly ? "" : "and write "}only inside ${o2.roots.join(", ")}.
Workflow \u2014 SCAN \u2192 FIX \u2192 VERIFY:
1. scan_project (or scan_website for a public site) and explain the findings in plain language.
2. propose_fixes and SHOW the diff and any "requires" notes to the user. Do not apply anything the user has not approved.
3. apply_fixes with the approved fix_ids (backup + validation + automatic rollback), then report the verify result and the backup id. Never claim a service was reloaded \u2014 it is not.
4. rollback with the backup id if the user wants to undo.${o2.allowHostScan ? "\nscan_host is only for systems the user has said they own or are authorized to test." : ""}
Version ${TOOL.version}.`;
}
var MAX_DIFF_CHARS, inside;
var init_tools_local = __esm({
  "packages/quantum-shield/src/mcp/tools-local.ts"() {
    "use strict";
    init_types();
    init_report();
    init_risk();
    init_inventory();
    init_assess_tls();
    init_assess_ssh();
    init_code();
    init_fix();
    init_osv();
    init_tls_scan();
    init_ssh_scan();
    init_fs_walk();
    init_apply();
    init_native();
    init_noble();
    init_types2();
    init_selftest();
    init_protocol();
    init_tools_shared();
    MAX_DIFF_CHARS = 6e4;
    inside = (root, p) => p === root || p.startsWith(root.endsWith(path3.sep) ? root : root + path3.sep);
  }
});

// packages/quantum-shield/src/mcp/stdio.ts
var stdio_exports = {};
__export(stdio_exports, {
  runStdioServer: () => runStdioServer
});
async function runStdioServer(o2, io = {}) {
  const stdin = io.stdin ?? process.stdin;
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  console.log = console.info = console.debug = (...a) => void stderr.write(a.map(String).join(" ") + "\n");
  const roots = await realRoots(o2.roots);
  const server = createMcpServer(
    { name: SERVER_NAME, title: SERVER_TITLE, version: TOOL.version, instructions: `${SHARED_INSTRUCTIONS}
${localInstructions({ ...o2, roots })}` },
    localTools({ ...o2, roots }),
    { onToolError: (t, e) => void stderr.write(`[quantum-shield] ${t}: ${e?.stack ?? e}
`) }
  );
  stderr.write(`[quantum-shield] MCP server ${TOOL.version} on stdio \u2014 folders: ${roots.join(", ")}${o2.readOnly ? " (read-only)" : ""}${o2.allowHostScan ? " \u2014 scan_host enabled" : ""}
`);
  const send = (m) => {
    if (m !== null) stdout.write(JSON.stringify(m) + "\n");
  };
  const pending = /* @__PURE__ */ new Set();
  let buf = "";
  const onLine = (line) => {
    if (!line.trim()) return;
    const p = server.handleText(line).then(send).catch((e) => void stderr.write(`[quantum-shield] internal error: ${e?.stack ?? e}
`)).finally(() => pending.delete(p));
    pending.add(p);
  };
  stdin.setEncoding?.("utf8");
  return new Promise((resolve3) => {
    stdin.on("data", (chunk) => {
      buf += chunk.toString();
      let i;
      while ((i = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, i).replace(/\r$/, "");
        buf = buf.slice(i + 1);
        onLine(line);
      }
      if (buf.length > 16 * 1024 * 1024) {
        stderr.write("[quantum-shield] message too large; dropped\n");
        buf = "";
      }
    });
    stdin.on("end", async () => {
      if (buf.trim()) onLine(buf);
      while (pending.size) await Promise.allSettled([...pending]);
      resolve3(0);
    });
  });
}
var init_stdio = __esm({
  "packages/quantum-shield/src/mcp/stdio.ts"() {
    "use strict";
    init_types();
    init_protocol();
    init_tools_shared();
    init_tools_local();
  }
});

// packages/quantum-shield/src/cli.ts
init_types();
init_report();
init_risk();
init_inventory();
init_assess_tls();
init_assess_ssh();
init_code();
init_fix();
init_osv();
init_asn1();
init_types2();
init_tls_scan();
init_ssh_scan();
init_fs_walk();
init_apply();
import { parseArgs } from "node:util";
import { promises as fs4 } from "node:fs";
import * as path4 from "node:path";
import * as readline from "node:readline/promises";

// packages/quantum-shield/src/node/provider.ts
init_native();
init_noble();
function pqcProvider(which2 = "openssl") {
  if (which2 === "noble") return nobleProvider;
  const s = nativeSupport();
  if (!s.ok) throw new Error(`${s.reason} Or pass --provider noble to use the pure-JavaScript implementation (not independently audited).`);
  return nativeProvider;
}

// packages/quantum-shield/src/cli.ts
init_native();
init_noble();
init_selftest();
var TTY = process.stdout.isTTY && !process.env.NO_COLOR;
var c = (code) => (s) => TTY ? `\x1B[${code}m${s}\x1B[0m` : s;
var bold = c(1);
var dim = c(2);
var SEVC = { critical: c(31), high: c(31), medium: c(33), low: c(36), info: c(2) };
var UsageError = class extends Error {
};
var HELP = `${TOOL.name} ${TOOL.version} \u2014 post-quantum readiness: SCAN \u2192 FIX \u2192 VERIFY

Usage:
  quantum-shield scan web <host[:port]>          TLS / certificate / hybrid-PQ check of a public website
  quantum-shield scan code <dir>                 source, configs, dependencies, keys (local only)
  quantum-shield scan host <host> --ports 443,22 --i-am-authorized
                                                 TLS + SSH check of servers you are authorized to test
  quantum-shield fix <dir> [--apply] [--yes] [--only <fix-id,...>] [--validate-cmd "<cmd {file}>"]
                                                 review proposed changes; --apply writes them with backup,
                                                 validation and automatic rollback
  quantum-shield rollback <dir> [<backup-id>] [--list] [--force]
  quantum-shield verify <dir>                    re-scan and compare with the last saved scan
  quantum-shield verify web <host> --baseline <report.json>
  quantum-shield cbom <dir> [--out cbom.json]    CycloneDX 1.6 cryptographic bill of materials
  quantum-shield report <report.json> --format md|html [--out file]
  quantum-shield osv <dir>                       look up dependency vulnerabilities on OSV.dev
                                                 (sends package names + versions only)
  quantum-shield pqc info | keygen | sign | verify | encap | decap   (see: quantum-shield pqc --help)
  quantum-shield selftest                        NIST ACVP known-answer tests for the PQC providers
  quantum-shield mcp [--root <dir>]... [--read-only] [--allow-host-scan]
                                                 Model Context Protocol server on stdio for AI coding agents
                                                 (Grok Build, Claude Code, Cursor\u2026); tools only touch --root
                                                 folders (default: current folder)

Common options:
  --json                 machine-readable output       --out <file>    write report (json/md/html by extension)
  --shelf-life <years>   how long your data must stay confidential (default 10)
  --policy nist|cnsa2    algorithm policy (default nist; cnsa2 = CNSA 2.0 reference check, not a certification)
  --fail-on <severity>   exit 1 if a finding at/above this severity exists (CI)
  --no-save              do not store the scan in <dir>/.quantum-shield/last-scan.json
`;
var PQC_HELP = `quantum-shield pqc \u2014 ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205)

  pqc info
  pqc keygen --alg <ML-KEM-768|ML-DSA-65|SLH-DSA-SHA2-128s|...> --out <prefix>   \u2192 <prefix>.key (0600), <prefix>.pub
  pqc sign   --key <file.key> --in <file> --out <file.sig> [--context <text>]
  pqc verify --pub <file.pub> --in <file> --sig <file.sig> [--context <text>]
  pqc encap  --pub <file.pub> --out <ct.bin> --secret-out <ss.bin>
  pqc decap  --key <file.key> --in <ct.bin> --secret-out <ss.bin>
  --provider openssl|noble   default openssl (Node.js >= 24.7 / OpenSSL 3.5); noble = pure JS, not independently audited
Keys are PKCS#8 / SPKI PEM compatible with OpenSSL 3.5 (openssl pkey -in <prefix>.key -text).`;
function parse2() {
  try {
    return parseArgs({
      allowPositionals: true,
      strict: true,
      options: {
        json: { type: "boolean" },
        out: { type: "string" },
        format: { type: "string" },
        "shelf-life": { type: "string" },
        policy: { type: "string" },
        "fail-on": { type: "string" },
        "no-save": { type: "boolean" },
        quick: { type: "boolean" },
        "allow-private": { type: "boolean" },
        "i-am-authorized": { type: "boolean" },
        ports: { type: "string" },
        apply: { type: "boolean" },
        yes: { type: "boolean", short: "y" },
        only: { type: "string" },
        "validate-cmd": { type: "string" },
        "no-validate": { type: "boolean" },
        list: { type: "boolean" },
        force: { type: "boolean" },
        baseline: { type: "string" },
        patch: { type: "string" },
        alg: { type: "string" },
        key: { type: "string" },
        pub: { type: "string" },
        in: { type: "string" },
        sig: { type: "string" },
        context: { type: "string" },
        "secret-out": { type: "string" },
        "print-secret": { type: "boolean" },
        provider: { type: "string" },
        root: { type: "string", multiple: true },
        "allow-host-scan": { type: "boolean" },
        "read-only": { type: "boolean" },
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "v" }
      }
    });
  } catch (e) {
    console.error(`error: ${e.message}
Run quantum-shield --help`);
    process.exit(2);
  }
}
var { values: o, positionals: pos } = parse2();
var profile = () => {
  const y = o["shelf-life"] === void 0 ? 10 : Number(o["shelf-life"]);
  if (!Number.isFinite(y) || y < 0 || y > 100) throw new UsageError("--shelf-life must be a number of years (0-100)");
  return profileFromShelfLife(y);
};
var policy = () => {
  const p = o.policy ?? "nist";
  if (p !== "nist" && p !== "cnsa2") throw new UsageError("--policy must be nist or cnsa2");
  return p;
};
var failOn = () => {
  const f = o["fail-on"];
  if (!f) return null;
  if (!["critical", "high", "medium", "low", "info"].includes(f)) throw new UsageError("--fail-on must be critical|high|medium|low|info");
  return f;
};
function where2(f) {
  const l = f.location;
  if (!l) return "";
  return l.file ? `${l.file}${l.line ? `:${l.line}` : ""}` : l.host ? `${l.host}:${l.port}` : "";
}
function printReport(r) {
  if (o.json) return console.log(JSON.stringify(r, null, 2));
  console.log(`
${bold(`${r.subject}`)}  grade ${bold(r.grade.grade)} (${r.grade.score}/100)  ${dim(`policy ${r.policy}, data shelf-life ${r.profile.dataShelfLifeYears}y`)}`);
  if (r.pq) console.log(`post-quantum key exchange: ${bold(r.pq.status.replace(/-/g, " "))}${r.pq.group ? ` (${r.pq.group})` : ""}
${dim(r.pq.detail)}`);
  console.log(dim(r.context));
  const shown = r.findings;
  if (!shown.length) console.log("\nNo findings.");
  for (const f of shown) {
    console.log(`
${SEVC[f.severity](f.severity.toUpperCase().padEnd(8))} ${f.title}  ${dim(where2(f))}`);
    if (f.severity !== "info") {
      console.log(`         ${f.plain}`);
      console.log(`         \u2192 ${f.recommendation}${f.fixability !== "manual" ? dim(`  [${f.fixability} fix${f.fixId ? ` ${f.fixId}` : ""}]`) : ""}`);
    }
  }
  console.log(`
${r.summary.total} issue(s): ${r.summary.auto} auto-fixable, ${r.summary.assisted} assisted, ${r.summary.manual} manual.${r.fixes.length ? ` Review fixes: quantum-shield fix <dir>` : ""}`);
  if (r.errors?.length) console.log(dim(`${r.errors.length} file(s) could not be analysed: ${r.errors.slice(0, 3).map((e) => `${e.file} (${e.error})`).join("; ")}`));
}
async function writeOut(r, file) {
  const ext2 = path4.extname(file).toLowerCase();
  const body = ext2 === ".md" ? toMarkdown(r) : ext2 === ".html" || ext2 === ".htm" ? toHtml(r) : JSON.stringify(r, null, 2);
  await fs4.writeFile(file, body);
  console.error(dim(`report written to ${file}`));
}
async function finish(r) {
  printReport(r);
  if (o.out) await writeOut(r, o.out);
  const t = failOn();
  return t && r.findings.some((f) => atLeast(f.severity, t)) ? 1 : 0;
}
async function scanWeb(target, allowPrivate = false) {
  const d = await scanTls(target, { allowPrivate: allowPrivate || !!o["allow-private"], quick: !!o.quick });
  const a = assessTls(d);
  return buildReport({ kind: "website", subject: `${d.host}:${d.port}`, findings: a.findings, assets: a.assets, pq: a.pq, tls: d, profile: profile(), policy: policy() });
}
async function scanCode(dir) {
  const { files, skipped, truncated } = await readProject(dir);
  if (!files.length) throw new UsageError(`no readable files in ${dir}`);
  process.stderr.write(dim(`scanning ${files.length} files\u2026
`));
  const r = await scanProject(files);
  const report = buildReport({ kind: "project", subject: path4.resolve(dir), findings: r.findings, assets: r.assets, fixes: r.fixes, profile: profile(), policy: policy(), stats: { ...r.stats, skippedByWalker: skipped, truncated }, errors: r.errors });
  if (!o["no-save"] && (await fs4.stat(dir)).isDirectory()) {
    await fs4.mkdir(path4.join(dir, ".quantum-shield"), { recursive: true });
    await fs4.writeFile(path4.join(dir, ".quantum-shield", "last-scan.json"), JSON.stringify({ ...report, fixes: report.fixes.map(({ after: _a, ...rest }) => rest) }, null, 2));
  }
  return report;
}
async function confirm(q) {
  if (o.yes) return true;
  if (!process.stdin.isTTY) throw new UsageError("refusing to apply without confirmation; re-run interactively or pass --yes after reviewing the diff");
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const a = (await rl.question(`${q} [y/N] `)).trim().toLowerCase();
  rl.close();
  return a === "y" || a === "yes";
}
async function cmdFix(dir) {
  const report = await scanCode(dir);
  let fixes = report.fixes;
  if (o.only) {
    const ids = new Set(o.only.split(","));
    fixes = fixes.filter((f) => ids.has(f.id));
    if (!fixes.length) throw new UsageError(`no fix with id ${o.only}`);
  }
  if (!fixes.length) {
    console.log("No automatic fixes for this project. Manual findings: quantum-shield scan code " + dir);
    return 0;
  }
  for (const f of fixes) {
    console.log(`
${bold(f.id)}  ${f.title}  ${dim(f.file)}  ${dim(`[${f.fixability}]`)}`);
    for (const ch of f.changes) console.log(`  \u2022 ${ch}`);
    for (const rq of f.requires) console.log(`  ${c(33)("requires:")} ${rq}`);
    console.log(f.diff.split("\n").map((l) => l.startsWith("+") && !l.startsWith("+++") ? c(32)(l) : l.startsWith("-") && !l.startsWith("---") ? c(31)(l) : dim(l)).join("\n"));
  }
  if (o.patch) {
    await fs4.writeFile(o.patch, combinedPatch(fixes));
    console.log(dim(`patch written to ${o.patch} (apply with: git apply ${o.patch})`));
  }
  if (!o.apply) {
    console.log(`
${fixes.length} change(s) proposed. Nothing was modified. To apply with backup + validation + automatic rollback:
  quantum-shield fix ${dir} --apply`);
    return 0;
  }
  if (!await confirm(`Apply ${fixes.length} change(s) to ${new Set(fixes.map((f) => f.file)).size} file(s)?`)) {
    console.log("Cancelled. Nothing was modified.");
    return 0;
  }
  const res = await applyFixes(dir, fixes, { validate: !o["no-validate"], validateCmd: o["validate-cmd"], reason: "quantum-shield fix --apply" });
  for (const v of res.validation) console.log(`validation ${v.status === "passed" ? c(32)("passed") : v.status === "failed" ? c(31)("failed") : c(33)("skipped")}: ${path4.relative(path4.resolve(dir), v.file) || v.file} ${dim(v.command ?? "")}${v.status !== "passed" && v.output ? `
  ${v.output.split("\n").slice(0, 6).join("\n  ")}` : ""}`);
  if (!res.ok) {
    console.error(c(31)(`
${res.error}`));
    if (res.backupId) console.error(dim(`backup kept at .quantum-shield/backups/${res.backupId}`));
    return 2;
  }
  console.log(`
${c(32)("applied")} ${res.applied.length} file(s). Backup: ${bold(res.backupId)}  (undo: quantum-shield rollback ${dir} ${res.backupId})`);
  const after = await scanCode(dir);
  const cmp = compareReports(report, after);
  console.log(`verify: ${cmp.resolved.length} resolved, ${cmp.remaining.length} remaining, ${cmp.introduced.length} new; grade ${cmp.gradeBefore.grade} \u2192 ${cmp.gradeAfter.grade}`);
  if (res.validation.some((v) => v.status === "skipped")) console.log(c(33)("Some files could not be validated here \u2014 test the configuration on the server before reloading it."));
  return 0;
}
async function readPem(file, kind) {
  const t = await fs4.readFile(file, "utf8");
  const m = t.match(/-----BEGIN (PRIVATE KEY|PUBLIC KEY)-----([\s\S]*?)-----END \1-----/);
  if (!m) throw new UsageError(`${file}: no PEM ${kind === "key" ? "PRIVATE KEY" : "PUBLIC KEY"} block`);
  const der = b64decode(m[2]);
  if (kind === "key") {
    const d2 = decodePkcs8(der);
    return { alg: d2.alg, bytes: d2.privateKey };
  }
  const d = decodeSpki(der);
  return { alg: d.alg, bytes: d.publicKey };
}
async function cmdPqc(sub) {
  if (!sub || o.help) {
    console.log(PQC_HELP);
    return sub ? 0 : 2;
  }
  const prov = () => pqcProvider(o.provider === "noble" ? "noble" : "openssl");
  const ctx = o.context !== void 0 ? new TextEncoder().encode(o.context) : void 0;
  const need = (k) => {
    const v = o[k];
    if (typeof v !== "string") throw new UsageError(`--${k} is required`);
    return v;
  };
  switch (sub) {
    case "info": {
      const n = nativeSupport();
      console.log(`native (OpenSSL): ${n.ok ? c(32)("available") : c(33)("unavailable")} \u2014 Node.js ${n.node}, OpenSSL ${n.openssl}${n.ok ? "" : `
  ${n.reason}`}`);
      console.log(`noble (pure JS):  available \u2014 ${nobleProvider.label}
  ${nobleProvider.assurance}`);
      console.log(`algorithms: ${ALL_PQ_ALGS.join(", ")}`);
      return 0;
    }
    case "keygen": {
      const alg = need("alg");
      if (!isPqAlg(alg)) throw new UsageError(`unknown --alg ${alg}. One of: ${ALL_PQ_ALGS.join(", ")}`);
      const out = need("out");
      const k = prov().keygen(alg);
      await fs4.writeFile(`${out}.key`, toPem("PRIVATE KEY", encodePkcs8(alg, k.privateKey)), { mode: 384, flag: o.force ? "w" : "wx" });
      await fs4.writeFile(`${out}.pub`, toPem("PUBLIC KEY", encodeSpki(alg, k.publicKey)), { flag: o.force ? "w" : "wx" });
      console.log(`${alg} key pair written: ${out}.key (mode 0600), ${out}.pub \u2014 ${prov().label}`);
      return 0;
    }
    case "sign": {
      const { alg, bytes } = await readPem(need("key"), "key");
      if (isKem(alg)) throw new UsageError(`${alg} is a KEM, not a signature algorithm`);
      const sig = prov().sign(alg, bytes, new Uint8Array(await fs4.readFile(need("in"))), ctx);
      await fs4.writeFile(need("out"), sig);
      console.log(`${alg} signature (${sig.length} bytes) written to ${o.out}`);
      return 0;
    }
    case "verify": {
      const { alg, bytes } = await readPem(need("pub"), "pub");
      if (isKem(alg)) throw new UsageError(`${alg} is a KEM, not a signature algorithm`);
      const ok = prov().verify(alg, bytes, new Uint8Array(await fs4.readFile(need("in"))), new Uint8Array(await fs4.readFile(need("sig"))), ctx);
      console.log(ok ? c(32)(`valid ${alg} signature`) : c(31)("INVALID signature"));
      return ok ? 0 : 1;
    }
    case "encap": {
      const { alg, bytes } = await readPem(need("pub"), "pub");
      if (!isKem(alg)) throw new UsageError(`${alg} is not a KEM`);
      const r = prov().encapsulate(alg, bytes);
      await fs4.writeFile(need("out"), r.ciphertext);
      await fs4.writeFile(need("secret-out"), r.sharedSecret, { mode: 384 });
      console.log(`${alg} ciphertext (${r.ciphertext.length} bytes) \u2192 ${o.out}; shared secret (32 bytes) \u2192 ${o["secret-out"]} (mode 0600)${o["print-secret"] ? `
${hex(r.sharedSecret)}` : ""}`);
      return 0;
    }
    case "decap": {
      const { alg, bytes } = await readPem(need("key"), "key");
      if (!isKem(alg)) throw new UsageError(`${alg} is not a KEM`);
      const ss = prov().decapsulate(alg, bytes, new Uint8Array(await fs4.readFile(need("in"))));
      await fs4.writeFile(need("secret-out"), ss, { mode: 384 });
      console.log(`shared secret (32 bytes) \u2192 ${o["secret-out"]} (mode 0600)${o["print-secret"] ? `
${hex(ss)}` : ""}`);
      return 0;
    }
    default:
      throw new UsageError(`unknown pqc command ${sub}
${PQC_HELP}`);
  }
}
async function main() {
  if (o.version) return console.log(TOOL.version), 0;
  const [cmd, a1, a2] = pos;
  if (!cmd || o.help && cmd !== "pqc") {
    console.log(HELP);
    return cmd ? 0 : 2;
  }
  switch (cmd) {
    case "scan": {
      if (a1 === "web" && a2) return finish(await scanWeb(a2));
      if (a1 === "code" && a2) return finish(await scanCode(a2));
      if (a1 === "host" && a2) {
        if (!o["i-am-authorized"]) throw new UsageError("host scans require --i-am-authorized: only scan systems you own or have written permission to test");
        const ports = (o.ports ?? "443").split(",").map((p) => Number(p.trim()));
        if (ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535) || ports.length > 20) throw new UsageError("--ports: up to 20 ports, e.g. 443,8443,22");
        const findings = [];
        const assets = [];
        let pq2;
        let tls2;
        for (const p of ports) {
          const t = `${a2.includes(":") && !a2.startsWith("[") ? `[${a2}]` : a2}:${p}`;
          try {
            if (p === 22 || p === 2222) {
              const s = assessSsh(await scanSsh(t, { allowPrivate: true }));
              findings.push(...s.findings);
              assets.push(...s.assets);
            } else {
              const d = await scanTls(t, { allowPrivate: true, quick: !!o.quick, http: p === 443 || p === 8443 });
              const r = assessTls(d);
              findings.push(...r.findings);
              assets.push(...r.assets);
              pq2 ??= r.pq;
              tls2 ??= d;
            }
          } catch (e) {
            findings.push({ id: "QS-HOST-ERROR", title: `Could not scan port ${p}`, severity: "info", category: "protocol", quantum: "not-applicable", plain: e.message, recommendation: "Check host and port.", fixability: "manual", location: { host: a2, port: p } });
          }
        }
        return finish(buildReport({ kind: "host", subject: a2, findings, assets, pq: ports.length === 1 ? pq2 : void 0, tls: ports.length === 1 ? tls2 : void 0, profile: profile(), policy: policy() }));
      }
      throw new UsageError("usage: quantum-shield scan web <host> | scan code <dir> | scan host <host> --ports \u2026 --i-am-authorized");
    }
    case "fix":
      if (!a1) throw new UsageError("usage: quantum-shield fix <dir> [--apply]");
      return cmdFix(a1);
    case "rollback": {
      if (!a1) throw new UsageError("usage: quantum-shield rollback <dir> [<backup-id>] [--list]");
      const list = await listBackups(a1);
      if (o.list || !a2) {
        if (!list.length) console.log("No backups.");
        for (const m of list) console.log(`${bold(m.id)}  ${m.createdAt}  ${m.files.map((f) => f.file).join(", ")}${m.rolledBackAt ? dim(`  (rolled back ${m.rolledBackAt})`) : ""}`);
        if (!a2 && list.length) console.log(dim(`
restore with: quantum-shield rollback ${a1} <backup-id>`));
        return 0;
      }
      const r = await rollback(a1, a2, { force: !!o.force });
      console.log(`${c(32)("restored")} ${r.restored.join(", ")} from backup ${a2} (checksums verified)`);
      return 0;
    }
    case "verify": {
      if (a1 === "web" && a2) {
        if (!o.baseline) throw new UsageError("verify web needs --baseline <report.json> from an earlier `scan web --out report.json`");
        const before2 = JSON.parse(await fs4.readFile(o.baseline, "utf8"));
        const after2 = await scanWeb(a2);
        const cmp2 = compareReports(before2, after2);
        printReport(after2);
        console.log(`
verify vs ${o.baseline}: ${cmp2.resolved.length} resolved, ${cmp2.remaining.length} remaining, ${cmp2.introduced.length} new; grade ${cmp2.gradeBefore.grade} \u2192 ${cmp2.gradeAfter.grade}`);
        for (const f of cmp2.resolved) console.log(`  ${c(32)("resolved")} ${f.title}`);
        for (const f of cmp2.introduced) console.log(`  ${c(31)("new")} ${f.title}`);
        if (o.out) await writeOut(after2, o.out);
        return 0;
      }
      if (!a1) throw new UsageError("usage: quantum-shield verify <dir>");
      const prevFile = path4.join(a1, ".quantum-shield", "last-scan.json");
      const before = JSON.parse(await fs4.readFile(prevFile, "utf8").catch(() => {
        throw new UsageError(`no previous scan at ${prevFile}; run: quantum-shield scan code ${a1}`);
      }));
      const after = await scanCode(a1);
      const cmp = compareReports(before, after);
      console.log(`verify: ${c(32)(`${cmp.resolved.length} resolved`)}, ${cmp.remaining.length} remaining, ${cmp.introduced.length ? c(31)(`${cmp.introduced.length} new`) : "0 new"}; grade ${cmp.gradeBefore.grade} \u2192 ${cmp.gradeAfter.grade}`);
      for (const f of cmp.resolved) console.log(`  ${c(32)("resolved")} ${f.title} ${dim(where2(f))}`);
      for (const f of cmp.introduced) console.log(`  ${c(31)("new")} ${f.title} ${dim(where2(f))}`);
      return cmp.introduced.some((f) => f.severity !== "info") ? 1 : 0;
    }
    case "cbom": {
      if (!a1) throw new UsageError("usage: quantum-shield cbom <dir> [--out cbom.json]");
      const { files } = await readProject(a1);
      const r = await scanProject(files);
      const bom = toCycloneDx(r.assets, { subjectName: path4.basename(path4.resolve(a1)) });
      const out = o.out ?? "cbom.cdx.json";
      await fs4.writeFile(out, JSON.stringify(bom, null, 2));
      console.log(`CycloneDX 1.6 CBOM with ${bom.components.length} components written to ${out}`);
      return 0;
    }
    case "report": {
      if (!a1) throw new UsageError("usage: quantum-shield report <report.json> --format md|html [--out file]");
      const r = JSON.parse(await fs4.readFile(a1, "utf8"));
      const fmt = o.format ?? (o.out ? path4.extname(o.out).slice(1) : "md");
      const body = fmt === "html" ? toHtml(r) : fmt === "md" ? toMarkdown(r) : fmt === "json" ? JSON.stringify(r, null, 2) : null;
      if (body === null) throw new UsageError("--format must be md, html or json");
      if (o.out) await fs4.writeFile(o.out, body);
      else console.log(body);
      return 0;
    }
    case "osv": {
      if (!a1) throw new UsageError("usage: quantum-shield osv <dir>");
      const { files } = await readProject(a1);
      const r = await scanProject(files);
      const q = osvQueries(r.assets);
      console.error(dim(`querying OSV.dev for ${q.length} package version(s) (names and versions only)\u2026`));
      const f = await queryOsv(q);
      return finish(buildReport({ kind: "project", subject: `${path4.resolve(a1)} (OSV.dev)`, findings: f, assets: [], profile: profile(), policy: policy() }));
    }
    case "pqc":
      return cmdPqc(a1);
    case "mcp": {
      const { runStdioServer: runStdioServer2 } = await Promise.resolve().then(() => (init_stdio(), stdio_exports));
      return runStdioServer2({ roots: o.root?.length ? o.root : [process.cwd()], allowHostScan: !!o["allow-host-scan"], readOnly: !!o["read-only"] });
    }
    case "selftest": {
      let failed = 0;
      const runs = [nobleProvider];
      const n = nativeSupport();
      if (n.ok) runs.unshift((await Promise.resolve().then(() => (init_native(), native_exports))).nativeProvider);
      else console.log(c(33)(`native provider skipped: ${n.reason}`));
      for (const p of runs) {
        const r = selftest(p);
        failed += r.failed.length;
        console.log(`${r.failed.length ? c(31)("FAIL") : c(32)("PASS")} ${r.provider}: ${r.passed} known-answer tests passed${r.failed.length ? `, ${r.failed.length} failed:
  ${r.failed.join("\n  ")}` : ""}`);
      }
      return failed ? 1 : 0;
    }
    default:
      throw new UsageError(`unknown command ${cmd}

${HELP}`);
  }
}
main().then(
  (code) => process.exit(code),
  (e) => {
    if (e instanceof UsageError || e?.name === "TargetError" || e?.name === "ApplyError" || e?.code === "ERR_PARSE_ARGS_UNKNOWN_OPTION") console.error(c(31)(`error: ${e.message}`));
    else console.error(c(31)(`error: ${e?.stack ?? e}`));
    process.exit(2);
  }
);
/*! Bundled license information:

@noble/curves/utils.js:
  (*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) *)

@noble/post-quantum/utils.js:
@noble/post-quantum/_crystals.js:
@noble/post-quantum/ml-kem.js:
@noble/post-quantum/ml-dsa.js:
@noble/post-quantum/slh-dsa.js:
  (*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) *)
*/
