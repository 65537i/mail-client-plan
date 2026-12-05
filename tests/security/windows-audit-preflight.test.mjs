import assert from "node:assert/strict";
import test from "node:test";
import { assertElevatedAdministratorProbe } from "../../scripts/windows-audit-preflight.mjs";

test("Windows file-access audit accepts a verified elevated Administrator token", () => {
  assert.doesNotThrow(() =>
    assertElevatedAdministratorProbe({ status: 0, stdout: "elevated" }),
  );
});

test("Windows file-access audit rejects a non-elevated token", () => {
  assert.throws(
    () => assertElevatedAdministratorProbe({ status: 0, stdout: "not-elevated" }),
    /requires an elevated Administrator session/,
  );
});

test("Windows file-access audit rejects failed or malformed privilege evidence", () => {
  assert.throws(
    () => assertElevatedAdministratorProbe({ status: 1, stdout: "elevated" }),
    /Unable to verify/,
  );
  assert.throws(
    () => assertElevatedAdministratorProbe({ status: 0, stdout: "true" }),
    /invalid evidence/,
  );
  assert.throws(
    () => assertElevatedAdministratorProbe({ status: null, stdout: "", error: new Error("timeout") }),
    /Unable to verify/,
  );
});
