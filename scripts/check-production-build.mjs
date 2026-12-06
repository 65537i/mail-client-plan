import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import path from "node:path";

const root = process.cwd();
const tree = spawnSync(
  "cargo",
  [
    "tree",
    "--manifest-path",
    "src-tauri/Cargo.toml",
    "--locked",
    "-e",
    "features",
  ],
  { cwd: root, encoding: "utf8" },
);
assert.equal(tree.status, 0, tree.stderr);
assert(!tree.stdout.includes("tauri-plugin-wdio"), "production dependency graph contains WDIO");
assert(!tree.stdout.includes('tauri feature "devtools"'), "production dependency graph enables Tauri devtools");

const releaseBuild = spawnSync(
  "cargo",
  ["build", "--release", "--locked", "--bin", "mail-client"],
  { cwd: root, encoding: "utf8" },
);
assert.equal(releaseBuild.status, 0, releaseBuild.stderr || releaseBuild.stdout);

const config = JSON.parse(
  await readFile(path.join(root, "src-tauri/tauri.conf.json"), "utf8"),
);
assert.deepEqual(config.app.security.capabilities, ["default"]);
assert.notEqual(config.app.withGlobalTauri, true);
assert(
  config.app.windows.every((window) => window.devtools !== true),
  "production Tauri window configuration enables Web Inspector",
);

const capability = JSON.parse(
  await readFile(path.join(root, "src-tauri/capabilities/default.json"), "utf8"),
);
assert(
  capability.permissions.every((permission) => !permission.startsWith("wdio:")),
  "production capability grants WDIO permissions",
);
assert(
  capability.permissions.every(
    (permission) => permission !== "allow-secret-store-probe",
  ),
  "production capability grants a test-only app command",
);

assert(
  capability.permissions.every(
    (permission) => permission !== "allow-search-messages",
  ),
  "default capability grants search_messages before the feature is enabled",
);

const binaryName = process.platform === "win32" ? "mail-client.exe" : "mail-client";
const binary = await readFile(path.join(root, "target/release", binaryName));
for (const marker of [
  "mail.db",
  "TAURI_WEBDRIVER_PORT",
  "MAIL_CLIENT_REQUIRE_SECRET_STORE",
  "tauri-plugin-wdio-webdriver",
  "wdioTauri",
  "security-test-",
  "com.example.mailclient.security-test",
  "synthetic@example.invalid",
  "SYNTHETIC-PASSWORD",
]) {
  assert(!binary.includes(marker), `production binary contains development/test marker: ${marker}`);
}

console.log("Production build excludes WebDriver/Web Inspector, test-only capability grants/credential fixtures, and global Tauri API.");
