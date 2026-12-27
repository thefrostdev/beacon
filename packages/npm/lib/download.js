"use strict";

const fs = require("fs");
const http = require("http");
const https = require("https");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");
const { expectedChecksum, verifyFileChecksum } = require("./checksum");
const { locateBinary, defaultInstallDir } = require("./locate");
const {
  detectPlatform,
  releaseAssetName,
  bareAssetName,
  binaryName,
  homeDir,
} = require("./platform");
const { packageVersion } = require("./version");

const REPO = "thefrostdev/beacon";
const USER_AGENT = "beacon-firewall-npm";

function releaseBase(version) {
  return "https://github.com/" + REPO + "/releases/download/v" + version;
}

function fetchBuffer(url, redirectsLeft) {
  const remaining = redirectsLeft == null ? 5 : redirectsLeft;
  return new Promise((resolve, reject) => {
    const client = url.startsWith("https:") ? https : http;
    const req = client.get(
      url,
      { headers: { "User-Agent": USER_AGENT, Accept: "*/*" } },
      (res) => {
        const status = res.statusCode || 0;
        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume();
          if (remaining <= 0) {
            reject(new Error("too many redirects while fetching " + url));
            return;
          }
          const next = new URL(res.headers.location, url).toString();
          resolve(fetchBuffer(next, remaining - 1));
          return;
        }
        if (status !== 200) {
          res.resume();
          reject(new Error("download failed (" + status + "): " + url));
          return;
        }
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => resolve(Buffer.concat(chunks)));
        res.on("error", reject);
      }
    );
    req.on("error", reject);
  });
}

function writeFile(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, data);
}

function extractArchive(archivePath, destDir, platformInfo) {
  fs.mkdirSync(destDir, { recursive: true });
  const info = platformInfo || detectPlatform();
  if (info.osName === "windows") {
    const result = spawnSync("tar", ["-xf", archivePath, "-C", destDir], {
      encoding: "utf8",
    });
    if (result.status !== 0) {
      throw new Error("could not unpack " + archivePath + ": " + (result.stderr || result.stdout || "tar failed"));
    }
    return;
  }
  const result = spawnSync("tar", ["-xzf", archivePath, "-C", destDir], {
    encoding: "utf8",
  });
  if (result.status !== 0) {
    throw new Error("could not unpack " + archivePath + ": " + (result.stderr || result.stdout || "tar failed"));
  }
}

function findFile(root, fileName) {
  const stack = [root];
  while (stack.length) {
    const current = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (_err) {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) stack.push(full);
      else if (entry.isFile() && entry.name === fileName) return full;
    }
  }
  return null;
}

function copyBinary(src, dest) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.copyFileSync(src, dest);
  if (process.platform !== "win32") fs.chmodSync(dest, 0o755);
}

async function downloadRelease(options) {
  const opts = options || {};
  const env = opts.env || process.env;
  if (env.BEACON_SKIP_DOWNLOAD === "1") {
    throw new Error("beacon-core was not found and downloads are disabled (BEACON_SKIP_DOWNLOAD=1).");
  }

  const info = detectPlatform();
  const version = String(opts.version || env.BEACON_VERSION || packageVersion()).replace(/^v/, "");
  const fetchFn = opts.fetchBuffer || fetchBuffer;
  const base = releaseBase(version);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "beacon-firewall-"));

  try {
    const sumsBuf = await fetchFn(base + "/SHA256SUMS.txt");
    const sumsText = sumsBuf.toString("utf8");

    let asset = releaseAssetName(version, info);
    let archivePath = path.join(tmp, asset);
    try {
      const assetBuf = await fetchFn(base + "/" + asset);
      writeFile(archivePath, assetBuf);
    } catch (err) {
      const bare = bareAssetName(version, info);
      if (!bare) throw err;
      asset = bare;
      archivePath = path.join(tmp, asset);
      const assetBuf = await fetchFn(base + "/" + asset);
      writeFile(archivePath, assetBuf);
    }

    const expected = expectedChecksum(sumsText, asset);
    if (!expected) {
      throw new Error("SHA256SUMS.txt has no entry for " + asset + ". Nothing was installed.");
    }
    const actual = verifyFileChecksum(archivePath, expected);

    const unpack = path.join(tmp, "unpack");
    let coreSrc;
    let appSrc = null;
    if (asset.endsWith(".tar.gz") || asset.endsWith(".zip")) {
      extractArchive(archivePath, unpack, info);
      coreSrc = findFile(unpack, binaryName(info));
      appSrc = findFile(unpack, "beacon-app" + info.exe);
    } else {
      coreSrc = archivePath;
    }
    if (!coreSrc || !fs.existsSync(coreSrc)) {
      throw new Error("beacon-core was not found inside " + asset + ".");
    }

    const installDir = opts.installDir || defaultInstallDir(env);
    const coreDest = path.join(installDir, binaryName(info));
    copyBinary(coreSrc, coreDest);
    copyBinary(coreSrc, path.join(homeDir(), ".beacon", binaryName(info)));
    if (appSrc && fs.existsSync(appSrc)) {
      copyBinary(appSrc, path.join(installDir, "beacon-app" + info.exe));
    }

    return {
      version,
      asset,
      checksum: actual,
      binary: coreDest,
      installDir,
    };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

async function ensureBinary(options) {
  const opts = options || {};
  const found = locateBinary(opts.env || process.env);
  if (found) return { binary: found, downloaded: false };
  const installed = await downloadRelease(opts);
  return { binary: installed.binary, downloaded: true, install: installed };
}

module.exports = {
  REPO,
  releaseBase,
  fetchBuffer,
  downloadRelease,
  ensureBinary,
  extractArchive,
  findFile,
};
