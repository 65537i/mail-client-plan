import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";

async function invokeSearch(request) {
  return browser.executeAsync((request, done) => {
    window.__TAURI__.core
      .invoke("search_messages", { request })
      .then((result) => done({ ok: result }))
      .catch((error) => done({ rejected: error }));
  }, request);
}

const expectDenied = process.env.MAIL_CLIENT_EXPECT_SEARCH_DENIED === "1";

(expectDenied ? describe.skip : describe)("Phase 07: search_messages IPC", () => {
  const accountId = `wdio-${randomUUID()}`;

  it("returns a bounded, empty result for an account with no messages", async () => {
    const outcome = await invokeSearch({ accountId, query: "東京会議" });
    assert.deepEqual(outcome, {
      ok: { ids: [], nextCursor: null, truncated: false },
    });
  });

  it("rejects invalid input with a structured error that names only the field", async () => {
    for (const [request, field] of [
      [{ accountId, query: "東京会議", limit: 201 }, "limit"],
      [{ accountId, query: "東京会議", cursor: "-1" }, "cursor"],
      [{ accountId: "", query: "東京会議" }, "accountId"],
      [{ accountId, query: "x".repeat(257) }, "query"],
    ]) {
      const outcome = await invokeSearch(request);
      assert.deepEqual(outcome, {
        rejected: { code: "invalid_request", field },
      });
    }
  });

  it("requires a folder scope for one- and two-character queries", async () => {
    const outcome = await invokeSearch({ accountId, query: "東" });
    assert.deepEqual(outcome, { rejected: { code: "scope_required" } });
  });

  it("refuses unknown request fields and raw SQL-shaped extras", async () => {
    const outcome = await invokeSearch({
      accountId,
      query: "東京会議",
      sql: "SELECT * FROM message_meta",
    });
    assert.match(outcome.rejected, /unknown field `sql`/);
    assert.equal(outcome.ok, undefined);
  });
});

(expectDenied ? describe : describe.skip)("Phase 07: search_messages without its capability", () => {
  it("is rejected by the ACL before reaching the command", async () => {
    const outcome = await invokeSearch({ accountId: "a", query: "東京会議" });
    assert.equal(outcome.ok, undefined);
    assert.match(String(outcome.rejected), /not allowed|denied/i);
  });
});