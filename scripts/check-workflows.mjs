import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const expectedVersion = "1.7.12";
const repositoryRoot = fileURLToPath(new URL("../", import.meta.url));
const localBinary = join(repositoryRoot, ".tools", "actionlint", "actionlint.exe");
const binary = existsSync(localBinary) ? localBinary : "actionlint";
const version = spawnSync(binary, ["-version"], {
  cwd: repositoryRoot,
  encoding: "utf8",
});

if (version.error?.code === "ENOENT") {
  console.error(
    `actionlint ${expectedVersion} is not installed. On Windows, run pnpm run setup:actionlint:windows.`,
  );
  process.exitCode = 1;
} else if (version.error) {
  throw version.error;
} else if (version.status !== 0) {
  console.error(version.stderr.trim() || `actionlint -version exited with ${version.status}.`);
  process.exitCode = 1;
} else {
  const actualVersion = version.stdout.trim().split(/\r?\n/, 1)[0];
  if (actualVersion !== expectedVersion) {
    console.error(`actionlint ${expectedVersion} is required; found ${actualVersion || "unknown version"}.`);
    process.exitCode = 1;
  } else {
    const result = spawnSync(binary, ["-color"], {
      cwd: repositoryRoot,
      stdio: "inherit",
    });
    if (result.error) {
      throw result.error;
    }
    process.exitCode = result.status ?? 1;
  }
}
