import assert from "node:assert/strict";
import test from "node:test";
import {
  buildProcmonExactPathConfig,
  describeExactPathConfig,
  parseProcmonConfig,
} from "../../scripts/windows-procmon-config.mjs";

const canary = "C:\\work\\a\\mc-canary.png";
const control = "C:\\work\\a\\mc-control.png";

test("AC-05: generated PMC round-trips exactly two Path-is-Include rules with drop filtered events", () => {
  const config = buildProcmonExactPathConfig([canary, control]);
  assert.deepEqual(describeExactPathConfig(config, canary, control), {
    rows: 2, canary: 1, control: 1, exact: 2, drop: true,
  });
  assert.deepEqual([...parseProcmonConfig(config).keys()], [
    "DestructiveFilter", "FilterRules", "HighlightRules",
  ]);
});

test("AC-05: PMC byte layout matches the documented record format", () => {
  const config = buildProcmonExactPathConfig([canary]);
  // DestructiveFilter record: size 16 + 36 name bytes + 4 data bytes.
  assert.equal(config.readUInt32LE(0), 16 + 36 + 4);
  assert.equal(config.readUInt32LE(4), 0x10);
  assert.equal(config.readUInt32LE(8), 16 + 36);
  assert.equal(config.readUInt32LE(12), 4);
  assert.equal(config.readUInt32LE(52), 1);
});

test("AC-05: PMC writer rejects empty, relative, and NUL-containing paths", () => {
  assert.throws(() => buildProcmonExactPathConfig([]), TypeError);
  assert.throws(() => buildProcmonExactPathConfig(["relative.png"]), TypeError);
  assert.throws(() => buildProcmonExactPathConfig(["C:\\a\0b"]), TypeError);
  assert.throws(() => parseProcmonConfig(Buffer.from([1, 2, 3])), /Truncated/);
});
