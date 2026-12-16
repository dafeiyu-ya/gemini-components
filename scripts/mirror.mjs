#!/usr/bin/env node
// 全量镜像上游官方与社区组件（每组件最新兼容构建）到自有仓库并用自有 Ed25519 私钥重新签名。
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { pipeline } from "node:stream/promises";

const TARGET_REPO = process.env.TARGET_REPO || "dafeiyu-ya/gemini-components";
const UPSTREAM_PUBKEY = crypto.createPublicKey(
  "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA4u1V3UuRVZgXwqXXQaQIBaefPf2PCGqKqvsna9Pgzzs=\n-----END PUBLIC KEY-----\n"
);
const EXPECTED_OWN_PUB_B64 = "NBfL8MAgOn8QjKt8ez1LowyMa5To/je+0CMtyQCDEhE=";

const UPSTREAM = {
  official: {
    index: "https://github.com/greyoak111/cccodroid/releases/download/components/components.json",
    mirror: "https://cccodroid.net/components/official/components.json",
    dlMirror: "https://dl.cccodroid.net/components/official",
    releaseTag: "official",
    releaseTitle: "Official Components Mirror",
  },
  community: {
    index: "https://github.com/greyoak111/cccodroid-components/releases/download/index/components.json",
    mirror: "https://cccodroid.net/components/community/components.json",
    dlMirror: "https://dl.cccodroid.net/components/community",
    releaseTag: "community",
    releaseTitle: "Community Components Mirror",
  },
};

function verCmp(a, b) {
  const x = String(a || "").split("."), y = String(b || "").split(".");
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (parseInt(x[i], 10) || 0) - (parseInt(y[i], 10) || 0);
    if (d) return d;
  }
  return 0;
}

async function fetchBuf(url, tries = 3) {
  let lastErr;
  for (let i = 0; i < tries; i++) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(60_000) });
      if (!r.ok) throw new Error(`HTTP ${r.status} for ${url}`);
      return Buffer.from(await r.arrayBuffer());
    } catch (e) {
      lastErr = e;
      await new Promise((res) => setTimeout(res, 1500 * (i + 1)));
    }
  }
  throw lastErr;
}

async function fetchVerifiedUpstreamIndex(cfg) {
  let body, usedUrl;
  for (const u of [cfg.index, cfg.mirror]) {
    try {
      body = await fetchBuf(u, 3);
      usedUrl = u;
      break;
    } catch (e) {
      console.warn(`fetch failed (${u}): ${e.message}`);
    }
  }
  if (!body) throw new Error(`cannot fetch index for ${cfg.releaseTag}`);
  const sigBuf = await fetchBuf(usedUrl + ".sig", 3);
  const sig = Buffer.from(sigBuf.toString("utf8").trim(), "base64");
  if (sig.length !== 64 || !crypto.verify(null, body, UPSTREAM_PUBKEY, sig)) {
    throw new Error(`upstream signature verify failed for ${usedUrl}`);
  }
  console.log(`✓ verified upstream ${cfg.releaseTag} index from ${usedUrl} (${body.length} bytes)`);
  return JSON.parse(body.toString("utf8"));
}

function buildTagMap(indexes) {
  const map = new Map();
  for (const idx of indexes) {
    for (const entry of Object.values(idx.components || {})) {
      for (const b of entry.builds || []) {
        if (b && b.base && b.baseTag && !map.has(b.base)) map.set(b.base, b.baseTag);
      }
    }
  }
  return map;
}

function pickLatestBuild(entry, tagMap) {
  const builds = Array.isArray(entry?.builds) ? entry.builds : [];
  if (!builds.length) return null;
  const ranked = builds.map((b, idx) => ({
    b,
    idx,
    tag: b.baseTag || tagMap.get(b.base) || "",
  }));
  ranked.sort((x, y) => {
    if (x.tag !== y.tag) {
      if (!x.tag) return 1;
      if (!y.tag) return -1;
      const d = verCmp(y.tag.replace(/^devkit-/, ""), x.tag.replace(/^devkit-/, ""));
      if (d) return d;
    }
    if (x.b.version !== y.b.version) {
      const d = verCmp(y.b.version || "", x.b.version || "");
      if (d) return d;
    }
    return x.idx - y.idx;
  });
  const picked = { ...ranked[0].b };
  if (!picked.baseTag && ranked[0].tag) picked.baseTag = ranked[0].tag;
  return picked;
}

function gh(args) {
  return execFileSync("gh", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

function ensureReleaseAndAssets(tag, title) {
  try {
    const out = gh(["release", "view", tag, "--repo", TARGET_REPO, "--json", "assets"]);
    const j = JSON.parse(out);
    const map = new Map();
    for (const a of j.assets || []) map.set(a.name, Number(a.size || 0));
    return map;
  } catch {
    console.log(`Creating release ${tag}...`);
    gh(["release", "create", tag, "--repo", TARGET_REPO, "--title", title, "--notes", `Signed component mirror (${tag})`]);
    return new Map();
  }
}

async function downloadAndVerify(urls, destPath, expectedSha256, expectedBytes) {
  let lastErr;
  for (const url of urls) {
    for (let attempt = 1; attempt <= 3; attempt++) {
      try {
        const r = await fetch(url, { signal: AbortSignal.timeout(300_000) });
        if (!r.ok || !r.body) throw new Error(`HTTP ${r.status}`);
        const hash = crypto.createHash("sha256");
        let gotBytes = 0;
        const ws = fs.createWriteStream(destPath);
        const reader = r.body.getReader();
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          const buf = Buffer.from(value);
          gotBytes += buf.length;
          hash.update(buf);
          if (!ws.write(buf)) await new Promise((res) => ws.once("drain", res));
        }
        await new Promise((res, rej) => ws.end((e) => (e ? rej(e) : res())));
        const sha = hash.digest("hex");
        if (expectedBytes && gotBytes !== expectedBytes) {
          throw new Error(`size mismatch: got ${gotBytes} expected ${expectedBytes}`);
        }
        if (expectedSha256 && sha !== expectedSha256) {
          throw new Error(`sha256 mismatch: got ${sha} expected ${expectedSha256}`);
        }
        return gotBytes;
      } catch (e) {
        lastErr = e;
        try { fs.unlinkSync(destPath); } catch {}
        console.warn(`  retry ${attempt} failed for ${url}: ${e.message}`);
        await new Promise((res) => setTimeout(res, 2000 * attempt));
      }
    }
  }
  throw lastErr || new Error("download failed");
}

function loadSigningKey() {
  const pem = process.env.INDEX_SIGNING_KEY;
  if (!pem || !pem.includes("PRIVATE KEY")) throw new Error("missing INDEX_SIGNING_KEY env");
  const priv = crypto.createPrivateKey(pem);
  const pubDer = crypto.createPublicKey(priv).export({ type: "spki", format: "der" });
  const rawPub = pubDer.subarray(pubDer.length - 32).toString("base64");
  if (rawPub !== EXPECTED_OWN_PUB_B64) {
    throw new Error(`signing key pubkey mismatch: got ${rawPub} expected ${EXPECTED_OWN_PUB_B64}`);
  }
  console.log(`✓ loaded signing key (pubkey ${rawPub})`);
  return priv;
}

async function runPool(items, concurrency, worker) {
  let next = 0;
  const errs = [];
  const runners = Array.from({ length: concurrency }, async () => {
    while (next < items.length) {
      const idx = next++;
      try { await worker(items[idx], idx); }
      catch (e) { errs.push({ item: items[idx], err: e }); }
    }
  });
  await Promise.all(runners);
  if (errs.length) {
    for (const x of errs) console.error(`FAILED ${x.item.id}/${x.item.asset}: ${x.err.message}`);
    throw new Error(`${errs.length} component(s) failed`);
  }
}

async function main() {
  const privKey = loadSigningKey();
  const [offIdx, comIdx] = await Promise.all([
    fetchVerifiedUpstreamIndex(UPSTREAM.official),
    fetchVerifiedUpstreamIndex(UPSTREAM.community),
  ]);
  const tagMap = buildTagMap([offIdx, comIdx]);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "comp-mirror-"));

  try {
    for (const [kind, srcIdx] of [["official", offIdx], ["community", comIdx]]) {
      const cfg = UPSTREAM[kind];
      const existing = ensureReleaseAndAssets(cfg.releaseTag, cfg.releaseTitle);
      const outComps = {};
      const tasks = [];

      for (const [id, entry] of Object.entries(srcIdx.components || {})) {
        if (id === "openai-bridge") continue; // retired
        const picked = pickLatestBuild(entry, tagMap);
        if (!picked || !picked.url || !picked.sha256) {
          console.warn(`skip ${kind}/${id}: no valid build`);
          continue;
        }
        const asset = picked.asset || path.posix.basename(new URL(picked.url).pathname);
        const mirrorUrl = `${cfg.dlMirror}/${asset}`;
        const targetUrl = `https://github.com/${TARGET_REPO}/releases/download/${cfg.releaseTag}/${asset}`;
        tasks.push({
          id,
          asset,
          urls: [picked.url, mirrorUrl],
          sha256: picked.sha256,
          bytes: Number(picked.bytes || 0),
          releaseTag: cfg.releaseTag,
          existingSize: existing.get(asset) || 0,
        });
        outComps[id] = {
          ...entry,
          builds: [{ ...picked, asset, url: targetUrl, compat: true }],
        };
      }

      const totalMb = (tasks.reduce((a, t) => a + t.bytes, 0) / 1048576).toFixed(1);
      console.log(`\n=== Mirroring ${kind}: ${tasks.length} components (~${totalMb} MB) ===`);

      await runPool(tasks, 3, async (t, i) => {
        if (t.existingSize > 0 && t.bytes > 0 && t.existingSize === t.bytes) {
          console.log(`[${i + 1}/${tasks.length}] skip existing ${t.asset} (${(t.bytes / 1048576).toFixed(1)} MB)`);
          return;
        }
        const localFile = path.join(tmpDir, t.asset);
        console.log(`[${i + 1}/${tasks.length}] download ${t.asset} (${(t.bytes / 1048576).toFixed(1)} MB)...`);
        await downloadAndVerify(t.urls, localFile, t.sha256, t.bytes);
        console.log(`[${i + 1}/${tasks.length}] upload ${t.asset}...`);
        gh(["release", "upload", t.releaseTag, localFile, "--repo", TARGET_REPO, "--clobber"]);
        try { fs.unlinkSync(localFile); } catch {}
      });

      const outIndex = {
        schema: srcIdx.schema || 1,
        source: TARGET_REPO,
        generated: new Date().toISOString(),
        mirroredFrom: kind === "official" ? "greyoak111/cccodroid" : "greyoak111/cccodroid-components",
        components: outComps,
      };
      const rawJson = Buffer.from(JSON.stringify(outIndex, null, 1) + "\n", "utf8");
      const sigB64 = crypto.sign(null, rawJson, privKey).toString("base64");
      const pubKey = crypto.createPublicKey(privKey);
      if (!crypto.verify(null, rawJson, pubKey, Buffer.from(sigB64, "base64"))) {
        throw new Error("self-verify failed");
      }
      const idxPath = path.join(tmpDir, "components.json");
      const sigPath = path.join(tmpDir, "components.json.sig");
      fs.writeFileSync(idxPath, rawJson);
      fs.writeFileSync(sigPath, sigB64 + "\n");
      gh(["release", "upload", cfg.releaseTag, idxPath, sigPath, "--repo", TARGET_REPO, "--clobber"]);
      console.log(`✓ published signed ${cfg.releaseTag}/components.json (${Object.keys(outComps).length} components)`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
