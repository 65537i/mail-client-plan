export function assertElevatedAdministratorProbe(result) {
  if (result.error || result.status !== 0 || typeof result.stdout !== "string") {
    throw new Error("Unable to verify elevated Windows Administrator privileges");
  }

  const evidence = result.stdout.trim();
  if (evidence === "not-elevated") {
    throw new Error("Windows Process Monitor file-access audit requires an elevated Administrator session");
  }
  if (evidence !== "elevated") {
    throw new Error("Windows Administrator privilege check returned invalid evidence");
  }
}
