import assert from "node:assert/strict";
import test from "node:test";
import {
  appendBoundedWindowsFilterOutput,
  describeWindowsFilterDiagnostics,
  reloadedFilterUiEvidencePattern,
  reloadedFilterNativeEvidencePattern,
  windowsFilterOutputLimit,
} from "../../scripts/windows-filter-diagnostics.mjs";

test("AC-05: foreground context exposes only fixed desktop and target classifications", () => {
  const raw = "PROC_MON_FILTER_FOREGROUND_CONTEXT=phase:main;interactive:true;session:same;caller-input:true;visible:true;enabled:true;minimized:false;foreground:other-process";
  assert.equal(describeWindowsFilterDiagnostics(raw), `; foreground-context=${raw.split("=")[1]}`);
  for (const invalid of [
    `${raw};title=private`,
    raw.replace("phase:main", "phase:private"),
    raw.replace("session:same", "session:123"),
    raw.replace("caller-input:true", "caller-input:private"),
    raw.replace("foreground:other-process", "foreground:private"),
    raw.replace("visible:true", "visible:1"),
  ]) {
    assert.equal(describeWindowsFilterDiagnostics(invalid), "");
    const retained = appendBoundedWindowsFilterOutput("x".repeat(9000), `\n${invalid}\n${"y".repeat(9000)}`);
    assert.equal(describeWindowsFilterDiagnostics(retained), "");
  }
  const retained = appendBoundedWindowsFilterOutput("x".repeat(9000), `\n${raw}\n${"y".repeat(9000)}`);
  assert.ok(retained.length <= windowsFilterOutputLimit);
  assert.equal(describeWindowsFilterDiagnostics(retained), describeWindowsFilterDiagnostics(raw));
  assert.ok(describeWindowsFilterDiagnostics(raw.replace("phase:main", "phase:reload_main")).includes("phase:reload_main"));
});

test("AC-05: target input and foreground menu context is complete, allowlisted, and retained", () => {
  const legacy = "PROC_MON_FILTER_FOREGROUND_CONTEXT=phase:main;interactive:true;session:same;caller-input:true;visible:true;enabled:true;minimized:false;foreground:other-process";
  for (const input of ["true", "false", "unavailable"]) {
    for (const menu of ["true", "false", "unavailable"]) {
      const raw = `${legacy};target-input:${input};foreground-menu:${menu}`;
      assert.equal(describeWindowsFilterDiagnostics(raw), `; foreground-context=${raw.split("=")[1]}`);
      const retained = appendBoundedWindowsFilterOutput("x".repeat(9000), `\n${legacy}\n${raw}\n${"y".repeat(9000)}`);
      assert.ok(retained.length <= windowsFilterOutputLimit);
      assert.equal(describeWindowsFilterDiagnostics(retained), describeWindowsFilterDiagnostics(raw));
    }
  }
  for (const invalid of [
    `${legacy};target-input:true`,
    `${legacy};target-input:true;foreground-menu:false;request:private`,
    `${legacy};foreground-menu:false`,
    `${legacy};target-input:private;foreground-menu:false`,
    `${legacy};target-input:true;foreground-menu:123`,
    `${legacy};target-input:true;foreground-menu:false;title=private`,
  ]) {
    assert.equal(describeWindowsFilterDiagnostics(invalid), "");
    const retained = appendBoundedWindowsFilterOutput("x".repeat(9000), `\n${invalid}\n${"y".repeat(9000)}`);
    assert.equal(describeWindowsFilterDiagnostics(retained), "");
  }
  for (const raw of [
    `${legacy};target-input:true;foreground-menu:false;request:zero`,
    `${legacy};target-input:true;foreground-menu:false;request:nonzero`,
    "PROC_MON_FILTER_FOREGROUND_CONTEXT=phase:main;request:not-called",
  ]) {
    const retained = appendBoundedWindowsFilterOutput("x".repeat(9000), `\n${raw}\n${"y".repeat(9000)}`);
    assert.equal(describeWindowsFilterDiagnostics(retained), `; foreground-context=${raw.split("=")[1]}`);
  }
});

test("AC-05: native reload evidence requires complete post-reload two-row four-column shape", () => {
  const raw = "PROC_MON_FILTER_NATIVE_RULES=phase:reloaded;state:ready;rows:2;columns:4;path:2;is:2;include:2;exact-shape:2;unclassified:0;truncated:false";
  const evidence = describeWindowsFilterDiagnostics(raw).slice(2);
  assert.match(evidence, reloadedFilterNativeEvidencePattern);
  for (const invalid of [
    raw.replace("phase:reloaded", "phase:initial"),
    raw.replace("state:ready", "state:partial"),
    raw.replace("rows:2", "rows:3"),
    raw.replace("columns:4", "columns:3"),
    raw.replace("path:2", "path:1"),
    raw.replace("is:2", "is:1"),
    raw.replace("include:2", "include:1"),
    raw.replace("exact-shape:2", "exact-shape:1"),
    raw.replace("unclassified:0", "unclassified:1"),
    raw.replace("truncated:false", "truncated:true"),
    `${raw};name=private`,
    "",
  ]) {
    assert.doesNotMatch(describeWindowsFilterDiagnostics(invalid).slice(2), reloadedFilterNativeEvidencePattern);
  }
  const retained = appendBoundedWindowsFilterOutput(`${"x".repeat(9000)}\n${raw}\n`, "y".repeat(9000));
  assert.ok(retained.length <= windowsFilterOutputLimit);
  assert.match(describeWindowsFilterDiagnostics(retained).slice(2), reloadedFilterNativeEvidencePattern);
});

test("AC-05: accessible popup diagnostics retain only bounded command and state classifications", () => {
  const line = "PROC_MON_FILTER_ACCESSIBLE_POPUP=command:drop;state:none;items:12;matches:1;checked:on";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; accessible-popup=command:drop;state:none;items:12;matches:1;checked:on",
  );
  const absent = "PROC_MON_FILTER_ACCESSIBLE_POPUP=command:export;state:absent;items:0;matches:0;checked:unavailable";
  assert.ok(describeWindowsFilterDiagnostics(`${line}\n${absent}`).includes("command:export;state:absent"));
  for (const invalid of [
    `${line};name=private`,
    line.replace("command:drop", "command:private"),
    line.replace("state:none", "state:private"),
    line.replace("items:12", "items:65"),
    line.replace("matches:1", "matches:2"),
    line.replace("checked:on", "checked:unavailable"),
    absent.replace("items:0", "items:1"),
  ]) {
    assert.equal(describeWindowsFilterDiagnostics(invalid), "");
  }
  const captured = appendBoundedWindowsFilterOutput("x".repeat(9000), `\n${line}\n`);
  assert.ok(captured.length <= windowsFilterOutputLimit);
  assert.ok(describeWindowsFilterDiagnostics(captured).includes("accessible-popup="));
});

test("AC-05: export timeout observations distinguish missing dialogs from failed inspection", () => {
  const line = "PROC_MON_FILTER_SAVE_RESULT=phase:export-timeout;foreground:procmon-main;same-process-dialogs:0;other-process-windows:1;buttons:save:0;cancel:0;yes:0;no:0;ok:0;retry:0;close:0;truncated:false";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; config-save-result-export-timeout=foreground:procmon-main;same-process-dialogs:0;other-process-windows:1;buttons:save:0;cancel:0;yes:0;no:0;ok:0;retry:0;close:0;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_SAVE_RESULT_FAILED=phase:export-timeout"),
    "; config-save-result-export-timeout=unavailable",
  );
  assert.equal(describeWindowsFilterDiagnostics(line.replace("windows:1", "windows:33")), "");
  assert.equal(describeWindowsFilterDiagnostics(`${line};name=private`), "");
  assert.equal(describeWindowsFilterDiagnostics("PROC_MON_FILTER_SAVE_RESULT_FAILED=phase:private"), "");
});

test("AC-05: bounded output retains verified native toolbar evidence", () => {
  const marker = "PROC_MON_FILTER_NATIVE_TOOLBAR_COMMAND="
    + "state:ready;toolbars:1;items:1;matches:1;truncated:false";
  const captured = appendBoundedWindowsFilterOutput(
    `${"x".repeat(9000)}\n${marker}\n`,
    "y".repeat(9000),
  );
  assert.ok(captured.includes(marker));
  assert.ok(
    describeWindowsFilterDiagnostics(captured).includes(
      "filter-native-toolbar-command=state:ready;toolbars:1;items:1;matches:1;truncated:false",
    ),
  );
});

test("AC-05: native toolbar metadata diagnostics retain only bounded exact-label counts", () => {
  const marker = "PROC_MON_FILTER_NATIVE_TOOLBAR_METADATA="
    + "toolbars:1;buttons:2;labels:2;matches:1;enabled-matches:1;enabled:true;read:none";
  const captured = appendBoundedWindowsFilterOutput(
    `${"x".repeat(9000)}\n${marker}\n`,
    "y".repeat(9000),
  );
  assert.ok(captured.includes(marker));
  assert.ok(
    describeWindowsFilterDiagnostics(captured).includes(
      "filter-native-toolbar-metadata=toolbars:1;buttons:2;labels:2;"
        + "matches:1;enabled-matches:1;enabled:true;read:none",
    ),
  );
  const ambiguous = marker
    .replace("matches:1", "matches:2")
    .replace("enabled-matches:1", "enabled-matches:2")
    .replace("read:none", "read:ambiguous-match");
  assert.ok(
    describeWindowsFilterDiagnostics(ambiguous).includes(
      "matches:2;enabled-matches:2;enabled:true;read:ambiguous-match",
    ),
  );
  for (const invalid of [
    marker.replace("buttons:2", "buttons:65"),
    marker.replace("labels:2", "labels:3"),
    marker.replace("enabled-matches:1", "enabled-matches:2"),
    marker.replace("enabled:true", "enabled:false"),
    marker.replace("read:none", "read:C:\\private"),
    `${marker};label=private`,
  ]) {
    assert.equal(describeWindowsFilterDiagnostics(invalid), "");
  }
});

test("AC-05: Windows filter diagnostics retain only allowlisted UIA and native menu state", () => {
  const output = [
    "PROC_MON_FILTER_MENU_STATE=enabled:true;offscreen:false;keyboard-focusable:true",
    "PROC_MON_FILTER_MENU_PATTERNS=expand-collapse:true;invoke:false",
    "PROC_MON_FILTER_COMMAND_PATTERNS=invoke:true;selection-item:false",
    "PROC_MON_FILTER_COMMAND_ACTIVATION=invoke-pattern",
    "PROC_MON_FILTER_DROP_MENU_STATE=owner-same-process:true;enabled:true;offscreen:false",
    "PROC_MON_FILTER_DROP_MENU_MATCH=items:11;matches:1",
    "PROC_MON_FILTER_DIALOG_DESKTOP_RESET_OWNER=procmon-main",
    "PROC_MON_FILTER_DIALOG_RESET_TREE=Button>Pane>Window",
    "PROC_MON_FILTER_DIALOG_DISCOVERY=embedded-window",
    "PROC_MON_FILTER_DIALOG_LAYOUT=combos:3;edits:1",
    "PROC_MON_FILTER_PATH_EDIT=enabled:true;offscreen:false;read-only:false;value-pattern:true",
    "PROC_MON_FILTER_DROP_PATTERN=toggle:true",
    "PROC_MON_FILTER_DROP_PATTERN=invoke:false",
    "PROC_MON_FILTER_DROP_PATTERN=selection-item:false",
    "PROC_MON_FILTER_DROP_ITEM_STATE=enabled:true;offscreen:false;keyboard-focusable:true;item-status:off;help-text:other",
    "PROC_MON_FILTER_DROP_ITEM_BACKEND=framework:Win32;native-window-handle:false;menu-window-handle:true",
    "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:19;matches:1;read-failure:none;readable:true;checked:off",
    "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:after-invoke;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:19;matches:1;read-failure:none;readable:true;checked:on",
    "PROC_MON_FILTER_FOCUS_OWNER=after-command-invoke;owner:procmon-main",
    "PROC_MON_FILTER_MENU_TREE=MenuItem:Filter>MenuBar:MenuBar>Window:ProcessMonitor",
    "PROC_MON_FILTER_MENU_FOCUS=failed-COMException",
  ].join("\n");
  assert.equal(
    describeWindowsFilterDiagnostics(output),
    "; menu-state=enabled:true;offscreen:false;keyboard-focusable:true"
      + "; menu-patterns=expand-collapse:true;invoke:false"
      + "; filter-command-patterns=invoke:true;selection-item:false"
      + "; drop-filter-menu-state=owner-same-process:true;enabled:true;offscreen:false"
      + "; drop-filter-menu-match=items:11;matches:1"
      + "; filter-command-activation=invoke-pattern"
      + "; filter-dialog-desktop-reset-owner=procmon-main"
      + "; filter-dialog-discovery=embedded-window"
      + "; filter-dialog-layout=combos:3;edits:1"
      + "; filter-path-edit=enabled:true;offscreen:false;read-only:false;value-pattern:true"
      + "; drop-filter-pattern-toggle=true"
      + "; drop-filter-pattern-invoke=false"
      + "; drop-filter-pattern-selection-item=false"
      + "; drop-filter-item-state=enabled:true;offscreen:false;keyboard-focusable:true;item-status:off;help-text:other"
      + "; drop-filter-item-backend=framework:Win32;native-window-handle:false;menu-window-handle:true"
      + "; drop-native-menu-state=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:19;matches:1;read-failure:none;readable:true;checked:off"
      + "; drop-native-menu-state=observation:after-invoke;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:19;matches:1;read-failure:none;readable:true;checked:on"
      + "; filter-dialog-reset-tree=Button>Pane>Window"
      + "; focus-owner-after-command-invoke=procmon-main"
      + "; menu-tree=MenuItem:Filter>MenuBar:MenuBar>Window:ProcessMonitor"
      + "; menu-focus=failed-COMException",
  );
});

test("AC-05: Windows filter diagnostics identify focused-window dialog discovery", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_DIALOG_DISCOVERY=focused-window",
    ),
    "; filter-dialog-discovery=focused-window",
  );
});

test("AC-05: Windows filter diagnostics identify native top-level dialog discovery", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_DIALOG_DISCOVERY=native-top-level-window",
    ),
    "; filter-dialog-discovery=native-top-level-window",
  );
});

test("AC-05: Windows filter diagnostics retain bounded focused-window ownership and layout counts", () => {
  const scan = "PROC_MON_FILTER_DIALOG_FOCUS_SCAN="
    + "windows:2;owned:2;handled:2;native-owned:2;distinct-runtime-id:1;"
    + "reset:2;max-combos:0;max-edits:0";
  assert.equal(
    describeWindowsFilterDiagnostics(scan),
    "; filter-dialog-focus-scan=windows:2;owned:2;handled:2;native-owned:2;"
      + "distinct-runtime-id:1;reset:2;max-combos:0;max-edits:0",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(scan.replace("owned:2", "owned:3")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_NATIVE_TOOLBAR_COMMAND="
        + "state:ready;toolbars:1;items:2;matches:1;truncated:false",
    ),
    "; filter-native-toolbar-command=state:ready;toolbars:1;items:2;matches:1;truncated:false",
  );
  for (const invalid of [
    "state:ready;toolbars:65;items:2;matches:1;truncated:false",
    "state:ready;toolbars:1;items:65;matches:1;truncated:false",
    "state:ready;toolbars:1;items:1;matches:2;truncated:false",
    "state:ready;toolbars:1;items:1;matches:1;truncated:true",
  ]) {
    assert.equal(
      describeWindowsFilterDiagnostics(
        `PROC_MON_FILTER_NATIVE_TOOLBAR_COMMAND=${invalid}`,
      ),
      "",
    );
  }
  const accessibleToolbarLine = "PROC_MON_FILTER_ACCESSIBLE_TOOLBAR_COMMAND="
    + "toolbars:1;items:4;labels:1;matches:1;enabled:true;"
    + "default-action:true;read:none";
  assert.equal(
    describeWindowsFilterDiagnostics(accessibleToolbarLine),
    "; filter-accessible-toolbar-command=toolbars:1;items:4;labels:1;matches:1;"
      + "enabled:true;default-action:true;read:none",
  );
  for (const invalid of [
    accessibleToolbarLine.replace("toolbars:1", "toolbars:65"),
    accessibleToolbarLine.replace("items:4", "items:65"),
    accessibleToolbarLine.replace("labels:1", "labels:2"),
    accessibleToolbarLine.replace("read:none", "read:C:\\private"),
  ]) {
    assert.equal(describeWindowsFilterDiagnostics(invalid), "");
  }
  assert.equal(
    describeWindowsFilterDiagnostics(`${scan};path=C:\\private\\mail`),
    "",
  );
});

test("AC-05: Windows shortcut diagnostics retain only classified GUI focus ownership", () => {
  const output = [
    "PROC_MON_FILTER_SHORTCUT_GUI_FOCUS=phase:before;available:true;active:procmon-main;focus:procmon-other",
    "PROC_MON_FILTER_SHORTCUT_GUI_FOCUS=phase:after;available:true;active:procmon-main;focus:none",
    "PROC_MON_FILTER_SHORTCUT_GUI_FOCUS=phase:before;available:false;active:unavailable;focus:unavailable",
    "PROC_MON_FILTER_SHORTCUT_GUI_FOCUS=phase:after;available:true;active:unavailable;focus:procmon-main",
    "PROC_MON_FILTER_SHORTCUT_GUI_FOCUS=phase:after;available:false;active:unavailable;focus:procmon-main",
  ].join("\n");
  assert.equal(
    describeWindowsFilterDiagnostics(output),
    "; filter-shortcut-gui-focus=before;available:true;active:procmon-main;focus:procmon-other"
      + "; filter-shortcut-gui-focus=after;available:true;active:procmon-main;focus:none"
      + "; filter-shortcut-gui-focus=before;available:false;active:unavailable;focus:unavailable"
      + "; filter-shortcut-gui-focus=after;available:true;active:unavailable;focus:procmon-main",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_SHORTCUT_GUI_FOCUS=phase:before;available:false;active:unavailable;focus:procmon-main",
    ),
    "",
  );
});

test("AC-05: shortcut input diagnostics classify only bounded native input results", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_SHORTCUT_INPUT=state:sent;events:4;release-events:0",
    ),
    "; filter-shortcut-input=state:sent;events:4;release-events:0",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_SHORTCUT_INPUT=state:target-mismatch;events:0;release-events:0",
    ),
    "; filter-shortcut-input=state:target-mismatch;events:0;release-events:0",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_SHORTCUT_INPUT=state:incomplete;events:1;release-events:2",
    ),
    "; filter-shortcut-input=state:incomplete;events:1;release-events:2",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_SHORTCUT_INPUT=state:sent;events:3;release-events:0",
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_SHORTCUT_INPUT=state:sent;events:4;release-events:0;path=C:\\private",
    ),
    "",
  );
});

test("AC-05: Windows focused-window diagnostics retain only native root ownership classes", () => {
  const output = [
    "PROC_MON_FILTER_FOCUS_NATIVE_ROOT=after-filter-dialog-shortcut;root:procmon-other",
    "PROC_MON_FILTER_FOCUS_NATIVE_ROOT=after-command-invoke;root:procmon-main",
    "PROC_MON_FILTER_FOCUS_NATIVE_ROOT=after-save-enter;root:procmon-other",
    "PROC_MON_FILTER_FOCUS_NATIVE_ROOT=after-filter-dialog-shortcut;root:C:\\private",
  ].join("\n");
  assert.equal(
    describeWindowsFilterDiagnostics(output),
    "; focus-native-root-after-filter-dialog-shortcut=procmon-other"
      + "; focus-native-root-after-command-invoke=procmon-main",
  );
});

test("AC-05: Windows native menu diagnostics retain bounded command counts only", () => {
  const line = "PROC_MON_FILTER_NATIVE_MENU=source:main;"
    + "state:ready;menus:3;items:18;event:1;filter:1;filter-command:1;drop:0;invalid-handles:0;unreadable:0";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; filter-native-menu=state:ready;menus:3;items:18;event:1;filter:1;"
      + "filter-command:1;drop:0;invalid-handles:0;unreadable:0",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("state:ready", "state:partial").replace("unreadable:0", "unreadable:1"),
    ),
    "; filter-native-menu=state:partial;menus:3;items:18;event:1;filter:1;"
      + "filter-command:1;drop:0;invalid-handles:0;unreadable:1",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("source:main", "source:all-top-level")
        .replace("state:ready", "state:partial")
        .replace("items:18", "items:0")
        .replace("event:1", "event:0")
        .replace("filter:1", "filter:0")
        .replace("filter-command:1", "filter-command:0")
        .replace("unreadable:0", "unreadable:1"),
    ),
    "; filter-native-menu-all-top-level=state:partial;menus:3;items:0;event:0;filter:0;"
      + "filter-command:0;drop:0;invalid-handles:0;unreadable:1",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("source:main", "source:focused-root"),
    ),
    "; filter-native-menu-focused-root=state:ready;menus:3;items:18;event:1;filter:1;"
      + "filter-command:1;drop:0;invalid-handles:0;unreadable:0",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("source:main", "source:all-top-level"),
    ),
    "; filter-native-menu-all-top-level=state:ready;menus:3;items:18;event:1;filter:1;"
      + "filter-command:1;drop:0;invalid-handles:0;unreadable:0",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("items:18", "items:257"),
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("invalid-handles:0", "invalid-handles:4"),
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(`${line};name=C:\\private`),
    "",
  );
});

test("AC-05: Windows native window diagnostics retain consistent bounded counts", () => {
  const line = "PROC_MON_FILTER_NATIVE_WINDOWS="
    + "state:ready;windows:3;main:1;other:2;visible:2;menus:0;truncated:false";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; filter-native-windows=windows:3;main:1;other:2;visible:2;menus:0;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("main:1", "main:2"),
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("windows:3", "windows:257").replace("other:2", "other:256"),
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(`${line};handle=0x1234`),
    "",
  );
});

test("AC-05: Procmon top-level window diagnostics retain only bounded class and style categories", () => {
  const line = "PROC_MON_FILTER_NATIVE_TOPLEVEL="
    + "windows:4;visible:2;enabled:1;main:1;dialog:0;popup:1;toolbar:0;list:0;"
    + "button:0;other:0;unavailable:0;style-popup:1;style-child:0;"
    + "style-standard:1;style-unavailable:0";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; filter-native-toplevel=windows:4;visible:2;enabled:1;main:1;dialog:0;"
      + "popup:1;toolbar:0;list:0;button:0;other:0;unavailable:0;"
      + "style-popup:1;style-child:0;style-standard:1;style-unavailable:0",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(line.replace("enabled:1", "enabled:3")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(line.replace("style-popup:1", "style-popup:0")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(`${line};title=C:\\private`),
    "",
  );
});

test("AC-05: Windows native window UIA diagnostics require consistent bounded counts", () => {
  const line = "PROC_MON_FILTER_NATIVE_WINDOW_UIA="
    + "visible-other:2;inspected:2;owned:2;distinct-runtime-id:2;reset:1;"
    + "max-combos:0;max-edits:0;read-failures:0;truncated:false";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; filter-native-window-uia=visible-other:2;inspected:2;owned:2;"
      + "distinct-runtime-id:2;reset:1;max-combos:0;max-edits:0;"
      + "read-failures:0;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(line.replace("owned:2", "owned:3")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(line.replace("max-combos:0", "max-combos:1000")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(`${line};hwnd=0x100`),
    "",
  );
});

test("AC-05: Windows accessible menu diagnostics retain exact bounded label counts", () => {
  const line = "PROC_MON_FILTER_ACCESSIBLE_MENU="
    + "state:ready;windows:4;readable:4;unreadable:0;items:28;event:4;"
    + "filter:3;filter-command:1;truncated:false";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; filter-accessible-menu=state:ready;windows:4;readable:4;unreadable:0;"
      + "items:28;event:4;filter:3;filter-command:1;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("state:ready", "state:partial")
        .replace("readable:4", "readable:3")
        .replace("unreadable:0", "unreadable:1")
        .replace("items:28", "items:20")
        .replace("event:4", "event:0")
        .replace("filter:3", "filter:0")
        .replace("filter-command:1", "filter-command:0"),
    ),
    "; filter-accessible-menu=state:partial;windows:4;readable:3;unreadable:1;"
      + "items:20;event:0;filter:0;filter-command:0;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(line.replace("items:28", "items:257")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(`${line};name=C:\\private`),
    "",
  );
});

test("AC-05: Windows raw UIA diagnostics retain bounded control-type counts only", () => {
  const line = "PROC_MON_FILTER_RAW_UIA="
    + "source:main;state:ready;nodes:18;windows:2;panes:6;combos:3;edits:1;"
    + "buttons:2;menus:0;menu-items:0;other:4;truncated:false";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; filter-raw-uia=source:main;state:ready;nodes:18;windows:2;panes:6;"
      + "combos:3;edits:1;buttons:2;menus:0;menu-items:0;other:4;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("source:main", "source:visible-other")
        .replace("state:ready", "state:partial"),
    ),
    "; filter-raw-uia=source:visible-other;state:partial;nodes:18;windows:2;"
      + "panes:6;combos:3;edits:1;buttons:2;menus:0;menu-items:0;other:4;"
      + "truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RAW_UIA=source:main;state:truncated;nodes:512;"
        + "windows:2;panes:6;combos:3;edits:1;buttons:2;menus:0;"
        + "menu-items:0;other:498;truncated:true",
    ).startsWith("; filter-raw-uia=source:main;state:truncated;nodes:512;"),
    true,
  );
  assert.equal(
    describeWindowsFilterDiagnostics(line.replace("other:4", "other:3")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(`${line};name=C:\\private`),
    "",
  );
});

test("AC-05: native child diagnostics retain bounded class counts only", () => {
  const line = "PROC_MON_FILTER_NATIVE_CHILDREN="
    + "source:visible-other;state:ready;windows:5;combos:1;edits:1;buttons:1;"
    + "dialogs:0;toolbars:0;lists:0;statics:1;other:1;unreadable:0;truncated:false";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; filter-native-children=source:visible-other;state:ready;windows:5;"
      + "combos:1;edits:1;buttons:1;dialogs:0;toolbars:0;lists:0;statics:1;"
      + "other:1;unreadable:0;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("state:ready", "state:truncated").replace("truncated:false", "truncated:true"),
    ).includes("filter-native-children=source:visible-other;state:truncated"),
    true,
  );
  assert.equal(
    describeWindowsFilterDiagnostics(line.replace("windows:5", "windows:6")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_NATIVE_CHILDREN=source:main;state:root-mismatch;"
        + "windows:0;combos:0;edits:0;buttons:0;dialogs:0;toolbars:0;lists:0;"
        + "statics:0;other:0;unreadable:0;truncated:false",
    ),
    "; filter-native-children=source:main;state:root-mismatch;windows:0;"
      + "combos:0;edits:0;buttons:0;dialogs:0;toolbars:0;lists:0;statics:0;"
      + "other:0;unreadable:0;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_NATIVE_CHILDREN=source:main;state:root-mismatch;"
        + "windows:1;combos:0;edits:0;buttons:0;dialogs:0;toolbars:0;lists:0;"
        + "statics:0;other:0;unreadable:0;truncated:false",
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(`${line};class=private-window-class`),
    "",
  );
});

test("AC-05: native child UIA diagnostics retain only owner-checked control-type counts", () => {
  const line = "PROC_MON_FILTER_NATIVE_CHILD_UIA="
    + "source:visible-other;state:ready;candidates:12;mapped:12;combos:0;edits:0;"
    + "buttons:0;windows:0;panes:12;other:0;unreadable:0;truncated:false";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; filter-native-child-uia=source:visible-other;state:ready;candidates:12;"
      + "mapped:12;combos:0;edits:0;buttons:0;windows:0;panes:12;other:0;"
      + "unreadable:0;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("state:ready", "state:partial")
        .replace("mapped:12", "mapped:11")
        .replace("panes:12", "panes:11")
        .replace("unreadable:0", "unreadable:1"),
    ).includes("filter-native-child-uia=source:visible-other;state:partial"),
    true,
  );
  assert.equal(
    describeWindowsFilterDiagnostics(line.replace("mapped:12", "mapped:13")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(`${line};name=private-label`),
    "",
  );
});

test("AC-05: native child pattern diagnostics retain supported-pattern counts only", () => {
  const line = "PROC_MON_FILTER_NATIVE_CHILD_PATTERNS="
    + "source:visible-other;state:ready;candidates:12;mapped:12;value:1;"
    + "selection:4;selection-item:0;expand-collapse:4;invoke:6;toggle:0;"
    + "pattern-errors:0;unreadable:0;truncated:false";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; filter-native-child-patterns=source:visible-other;state:ready;"
      + "candidates:12;mapped:12;value:1;selection:4;selection-item:0;"
      + "expand-collapse:4;invoke:6;toggle:0;pattern-errors:0;unreadable:0;"
      + "truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("state:ready", "state:partial")
        .replace("mapped:12", "mapped:11")
        .replace("selection:4", "selection:3")
        .replace("pattern-errors:0", "pattern-errors:1")
        .replace("unreadable:0", "unreadable:1"),
    ).includes("filter-native-child-patterns=source:visible-other;state:partial"),
    true,
  );
  assert.equal(
    describeWindowsFilterDiagnostics(line.replace("value:1", "value:13")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(`${line};pattern=private`),
    "",
  );
});

test("AC-05: native control diagnostics retain bounded class and fixed-label counts only", () => {
  const line = "PROC_MON_FILTER_NATIVE_CONTROLS="
    + "source:visible-other;state:ready;combos:4;path-options:1;operator-options:1;"
    + "include-options:1;edits:1;readable-edits:1;buttons:6;reset:1;add:1;ok:1;"
    + "cancel:1;remove:1;lists:1;list-items:0;read-failures:0;truncated:false";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; filter-native-controls=source:visible-other;state:ready;combos:4;path-options:1;"
      + "operator-options:1;include-options:1;edits:1;readable-edits:1;buttons:6;"
      + "reset:1;add:1;ok:1;cancel:1;remove:1;lists:1;list-items:0;"
      + "read-failures:0;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(line.replace("state:ready", "state:partial"))
      .includes("filter-native-controls=source:visible-other;state:partial"),
    true,
  );
  for (const invalid of [
    line.replace("path-options:1", "path-options:5"),
    line.replace("readable-edits:1", "readable-edits:2"),
    line.replace("add:1", "add:7"),
    line.replace("list-items:0", "list-items:257"),
    line.replace("state:ready", "state:ready").replace("truncated:false", "truncated:true"),
    `${line};text=private-path`,
  ]) {
    assert.equal(describeWindowsFilterDiagnostics(invalid), "");
  }
});

test("AC-05: native dialog candidate diagnostics allowlist gate classifications", () => {
  const line = "PROC_MON_FILTER_NATIVE_DIALOG_CANDIDATE="
    + "state:rejected;gate:list-columns";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; filter-native-dialog-candidate=state:rejected;gate:list-columns",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(line.replace("list-columns", "private-text")),
    "",
  );
  const errorLine = "PROC_MON_FILTER_NATIVE_DIALOG_CANDIDATE="
    + "state:error;gate:fixed-options;exception:invalid-operation";
  assert.equal(
    describeWindowsFilterDiagnostics(errorLine),
    "; filter-native-dialog-candidate=state:error;gate:fixed-options;"
      + "exception:invalid-operation",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(errorLine.replace("invalid-operation", "private-text")),
    "",
  );
});

test("AC-05: native rule diagnostics retain exact four-column row counts only", () => {
  const line = "PROC_MON_FILTER_NATIVE_RULES="
    + "phase:reloaded;state:ready;rows:2;columns:4;path:2;is:2;include:2;exact-shape:2;"
    + "unclassified:0;truncated:false";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; filter-native-rules=phase:reloaded;state:ready;rows:2;columns:4;path:2;is:2;include:2;"
      + "exact-shape:2;unclassified:0;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      line.replace("state:ready", "state:partial")
        .replace("exact-shape:2", "exact-shape:1")
        .replace("unclassified:0", "unclassified:1"),
    ).includes("filter-native-rules=phase:reloaded;state:partial"),
    true,
  );
  for (const invalid of [
    line.replace("columns:4", "columns:3"),
    line.replace("exact-shape:2", "exact-shape:1"),
    line.replace("rows:2", "rows:65"),
    line.replace("include:2", "include:3"),
    line.replace("truncated:false", "truncated:true"),
    `${line};path=C:\\private`,
  ]) {
    assert.equal(describeWindowsFilterDiagnostics(invalid), "");
  }
});

test("AC-05: Windows filter diagnostics omit arbitrary names and exception details", () => {
  const output = [
    "PROC_MON_FILTER_MENU_STATE=enabled:yes;offscreen:false;keyboard-focusable:true",
    "PROC_MON_FILTER_MENU_PATTERNS=expand-collapse:yes;invoke:false",
    "PROC_MON_FILTER_MENU_TREE=MenuItem:C:\\private\\mail",
    "PROC_MON_FILTER_MENU_FOCUS=failed-SecretException",
  ].join("\n");
  assert.equal(describeWindowsFilterDiagnostics(output), "");
});

test("AC-05: reloaded Windows filter rule summaries retain bounded counts only", () => {
  const summary = "PROC_MON_FILTER_RELOADED_RULES="
    + "rows:2;canary:1;control:1;path:2;is:2;include:2;unclassified:0";
  assert.equal(
    describeWindowsFilterDiagnostics(summary),
    "; reloaded-filter-rules=rows:2;canary:1;control:1;path:2;is:2;include:2;unclassified:0",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_RELOADED_RULES=rows:65;canary:1;control:1;path:2;is:2;include:2;unclassified:0",
      "PROC_MON_FILTER_RELOADED_RULES=rows:2;canary:1;control:1;path:3;is:2;include:2;unclassified:0",
      "PROC_MON_FILTER_RELOADED_RULES=rows:2;canary:1;control:1;path:2;is:2;include:2;unclassified:0;path=C:\\private\\mail",
    ].join("\n")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(`${summary}\r`),
    "; reloaded-filter-rules=rows:2;canary:1;control:1;path:2;is:2;include:2;unclassified:0",
  );
});

test("AC-05: reload window diagnostics retain only bounded process state", () => {
  const summary = "PROC_MON_FILTER_WINDOW_SCAN="
    + "stage:reload;phase:enumerate-uia-windows;process-exited:false;"
    + "root-windows:2;uia-owned-windows:0;"
    + "main-handle:unavailable;foreground-owner:other";
  assert.equal(
    describeWindowsFilterDiagnostics(summary),
    "; reload-window-scan=phase:enumerate-uia-windows;process-exited:false;"
      + "root-windows:2;uia-owned-windows:0;"
      + "main-handle:unavailable;foreground-owner:other",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_WINDOW_SCAN=stage:reload;phase:wait;process-exited:false;root-windows:2;uia-owned-windows:3;main-handle:unavailable;foreground-owner:other",
      "PROC_MON_FILTER_WINDOW_SCAN=stage:reload;phase:wait;process-exited:false;root-windows:10000;uia-owned-windows:0;main-handle:unavailable;foreground-owner:other",
      "PROC_MON_FILTER_WINDOW_SCAN=stage:reload;phase:private;process-exited:false;root-windows:2;uia-owned-windows:0;main-handle:unavailable;foreground-owner:other",
      "PROC_MON_FILTER_WINDOW_SCAN=stage:reload;phase:wait;process-exited:false;root-windows:2;uia-owned-windows:0;main-handle:unavailable;foreground-owner:other;handle=0x1234",
    ].join("\n")),
    "",
  );
});

test("AC-05: reloaded filter UI diagnostics retain only bounded control counts", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RELOADED_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;rows:2;truncated:false",
    ),
    "; reloaded-filter-ui=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;rows:2;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RELOADED_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;dialog-window-rows:2;other-window-rows:8;unscoped-rows:1;rows:2;truncated:false",
    ),
    "; reloaded-filter-ui=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;dialog-window-rows:2;other-window-rows:8;unscoped-rows:1;rows:2;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RELOADED_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;dialog-window-rows:12;other-window-rows:8;unscoped-rows:1;combo-option-rows:4;rule-containers:1;rule-row-candidates:2;rule-container-unclassified-rows:0;rows:2;truncated:false",
    ),
    "; reloaded-filter-ui=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;dialog-window-rows:12;other-window-rows:8;unscoped-rows:1;combo-option-rows:4;rule-containers:1;rule-row-candidates:2;rule-container-unclassified-rows:0;rows:2;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_RELOADED_UI=items:1025;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;rows:2;truncated:false",
      "PROC_MON_FILTER_RELOADED_UI=items:34;lists:35;data-grids:0;tables:0;list-items:2;data-items:0;rows:2;truncated:false",
      "PROC_MON_FILTER_RELOADED_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;rows:65;truncated:false",
      "PROC_MON_FILTER_RELOADED_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;rows:2;truncated:false;name=C:\\private\\mail",
      "PROC_MON_FILTER_RELOADED_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;dialog-window-rows:35;other-window-rows:0;unscoped-rows:0;rows:2;truncated:false",
      "PROC_MON_FILTER_RELOADED_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;dialog-window-rows:34;other-window-rows:1;unscoped-rows:0;rows:2;truncated:false",
      "PROC_MON_FILTER_RELOADED_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;dialog-window-rows:2;other-window-rows:8;unscoped-rows:1;rows:2;truncated:false;name=C:\\private\\mail",
      "PROC_MON_FILTER_RELOADED_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;dialog-window-rows:12;other-window-rows:8;unscoped-rows:1;combo-option-rows:13;rule-containers:1;rule-row-candidates:2;rule-container-unclassified-rows:0;rows:2;truncated:false",
      "PROC_MON_FILTER_RELOADED_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;dialog-window-rows:12;other-window-rows:8;unscoped-rows:1;combo-option-rows:4;rule-containers:33;rule-row-candidates:2;rule-container-unclassified-rows:0;rows:2;truncated:false",
      "PROC_MON_FILTER_RELOADED_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;dialog-window-rows:12;other-window-rows:8;unscoped-rows:1;combo-option-rows:4;rule-containers:1;rule-row-candidates:2;rule-container-unclassified-rows:11;rows:2;truncated:false;name=C:\\private\\mail",
    ].join("\n")),
    "",
  );
});

test("AC-05: reloaded rule shape diagnostics retain only consistent bounded counts", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RELOADED_ROW_SHAPE=rows:26;distinct:26;duplicates:0;list-items:0;data-items:26;include:2;exclude:24;path-field:2;process-field:0;operation-field:0;other-field:0;unknown-field:24",
    ),
    "; reloaded-filter-row-shape=rows:26;distinct:26;duplicates:0;list-items:0;data-items:26;include:2;exclude:24;path-field:2;process-field:0;operation-field:0;other-field:0;unknown-field:24",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_RELOADED_ROW_SHAPE=rows:65;distinct:65;duplicates:0;list-items:0;data-items:65;include:2;exclude:63;path-field:2;process-field:0;operation-field:0;other-field:0;unknown-field:63",
      "PROC_MON_FILTER_RELOADED_ROW_SHAPE=rows:2;distinct:1;duplicates:0;list-items:0;data-items:2;include:2;exclude:0;path-field:2;process-field:0;operation-field:0;other-field:0;unknown-field:0",
      "PROC_MON_FILTER_RELOADED_ROW_SHAPE=rows:2;distinct:2;duplicates:0;list-items:1;data-items:0;include:2;exclude:0;path-field:2;process-field:0;operation-field:0;other-field:0;unknown-field:0;name=C:\\private\\mail",
    ].join("\n")),
    "",
  );
});

test("AC-05: filter-row clearing diagnostics retain bounded selection counts", () => {
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_RULE_CLEAR=rows:26;multi-select:true",
      "PROC_MON_FILTER_RULE_SELECTION=selected:26;expected:26",
      "PROC_MON_FILTER_REMOVE=buttons:1;enabled:true",
      "PROC_MON_FILTER_RULES_REMAINING=rows:0",
      "PROC_MON_FILTER_RULE_RESET=removed:26;remaining:0",
    ].join("\n")),
    "; filter-rule-clear=rows:26;multi-select:true"
      + "; filter-rule-selection=selected:26;expected:26"
      + "; filter-rule-remove=buttons:1;enabled:true"
      + "; filter-rules-remaining=0"
      + "; filter-rule-reset=removed:26;remaining:0",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RULE_SELECTION_FAILURE=phase:add;row:2;completed:1;expected:26",
    ),
    "; filter-rule-selection-failure=phase:add;row:2;completed:1;expected:26",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RULE_SELECTION_FAILURE=phase:selection-set;row:0;completed:26;expected:26",
    ),
    "; filter-rule-selection-failure=phase:selection-set;row:0;completed:26;expected:26",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_RULE_CLEAR=rows:65;multi-select:true",
      "PROC_MON_FILTER_RULE_SELECTION=selected:27;expected:26",
      "PROC_MON_FILTER_REMOVE=buttons:17;enabled:true",
      "PROC_MON_FILTER_RULES_REMAINING=rows:65",
      "PROC_MON_FILTER_RULE_RESET=removed:65;remaining:0",
      "PROC_MON_FILTER_RULE_RESET=removed:1;remaining:1",
      "PROC_MON_FILTER_RULE_SELECTION_FAILURE=phase:add;row:65;completed:64;expected:65",
      "PROC_MON_FILTER_RULE_SELECTION_FAILURE=phase:C:\\private;row:2;completed:1;expected:26",
      "PROC_MON_FILTER_RULE_SELECTION_FAILURE=phase:selection-set;row:0;completed:25;expected:26",
    ].join("\n")),
    "",
  );
});

test("AC-05: native filter shape diagnostics retain only bounded column counts", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_NATIVE_SHAPE=expected-columns:4;actual-columns:3",
    ),
    "; filter-native-shape=expected-columns:4;actual-columns:3",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_NATIVE_SHAPE=expected-columns:4;actual-columns:4",
    ),
    "; filter-native-shape=expected-columns:4;actual-columns:4",
  );
  for (const invalid of [
    "PROC_MON_FILTER_NATIVE_SHAPE=expected-columns:4;actual-columns:0",
    "PROC_MON_FILTER_NATIVE_SHAPE=expected-columns:4;actual-columns:9",
    "PROC_MON_FILTER_NATIVE_SHAPE=expected-columns:4;actual-columns:C:\\private",
  ]) {
    assert.equal(describeWindowsFilterDiagnostics(invalid), "");
  }
});

test("AC-05: reloaded Drop Filtered Events state accepts only a safe enum", () => {
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_RELOADED_DROP=checked:on",
      "PROC_MON_FILTER_RELOADED_DROP=checked:off",
      "PROC_MON_FILTER_RELOADED_DROP=checked:unavailable",
      "PROC_MON_FILTER_RELOADED_DROP=checked:C:\\private\\mail",
    ].join("\n")),
    "; reloaded-drop-filtered-events=on",
  );
});

test("AC-05: Windows filter diagnostics retain the non-focusable menu route", () => {
  const output = [
    "PROC_MON_FILTER_MENU_STATE=enabled:true;offscreen:false;keyboard-focusable:false",
    "PROC_MON_FILTER_MENU_PATTERNS=expand-collapse:true;invoke:false",
    "PROC_MON_FILTER_MENU_FOCUS=skipped-not-keyboard-focusable",
  ].join("\n");
  assert.equal(
    describeWindowsFilterDiagnostics(output),
    "; menu-state=enabled:true;offscreen:false;keyboard-focusable:false"
      + "; menu-patterns=expand-collapse:true;invoke:false"
      + "; menu-focus=skipped-not-keyboard-focusable",
  );
});

test("AC-05: Windows filter diagnostics retain safe focused-control observations", () => {
  const output = [
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-open;type:MenuItem;name:FilterCommand;offscreen:false;keyboard-focusable:true;tree=MenuItem:FilterCommand>Menu:Other>Window:ProcessMonitor",
    "PROC_MON_FILTER_MENU_ITEMS=after-open;count:2;truncated:false;items=MenuItem:FilterCommand:true:false:false,MenuItem:DropFilteredEvents:true:false:false",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-open;type:MenuItem;name:FileMenu;offscreen:false;keyboard-focusable:true;tree=MenuItem:FileMenu>Menu:Other>Pane:Other",
    "PROC_MON_FILTER_MENU_ITEMS=after-open;count:2;truncated:false;items=MenuItem:SaveFilterCommand:true:false:true,MenuItem:Other:true:false:true",
    "PROC_MON_FILTER_MENU_ITEMS=after-home;count:1;truncated:false;items=MenuItem:C:\\private\\mail:true:false:true",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-home;type:Text;name:C:\\private\\mail;offscreen:false;keyboard-focusable:true;tree=Text:Other",
    "PROC_MON_FILTER_FOCUSED_CONTROL=filter-command;type:MenuItem;name:FilterCommand;offscreen:false;keyboard-focusable:true;tree=MenuItem:FilterCommand>Menu:Other",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-enter;focused:none",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-invoke;type:Window;name:ProcessMonitor;offscreen:false;keyboard-focusable:false;tree=Window:ProcessMonitor",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-invoke;type:Button;name:Other;offscreen:false;keyboard-focusable:true;tree=Button:Other>Window:ProcessMonitor",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-invoke;type:Text;name:C:\\private\\mail;offscreen:false;keyboard-focusable:true;tree=Text:Other",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-command-invoke;type:Window;name:ProcessMonitor;offscreen:false;keyboard-focusable:false;tree=Window:ProcessMonitor",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-filter-dialog-shortcut;type:Pane;name:Other;offscreen:false;keyboard-focusable:false;tree=Pane:Other>Window:ProcessMonitor",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-reload-menu-invoke;type:MenuItem;name:Filter;offscreen:false;keyboard-focusable:true;tree=MenuItem:Filter>Menu:Other",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-reload-menu-invoke;type:Button;name:C:\\private\\mail;offscreen:false;keyboard-focusable:true;tree=Button:Other",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-reload-menu-expand;type:Button;name:Other;offscreen:false;keyboard-focusable:true;tree=Button:Other>Window:ProcessMonitor",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-reload-menu-select;type:Button;name:Other;offscreen:false;keyboard-focusable:true;tree=Button:Other>Window:ProcessMonitor",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-reload-menu-pointer;type:Menu;name:Filter;offscreen:false;keyboard-focusable:true;tree=Menu:Filter>Window:ProcessMonitor",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-reload-filter-dialog-shortcut;type:Window;name:ProcessMonitor;offscreen:false;keyboard-focusable:false;tree=Window:ProcessMonitor",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-reload-menu-access-key;type:Menu;name:Event;offscreen:false;keyboard-focusable:false;tree=Menu:Event>Window:ProcessMonitor",
    "PROC_MON_FILTER_FOCUSED_CONTROL=after-reload-menu-keyboard-filter;type:Menu;name:Other;offscreen:false;keyboard-focusable:false;tree=Menu:Other>Window:ProcessMonitor",
  ].join("\n");
  assert.equal(
    describeWindowsFilterDiagnostics(output),
    "; focus-after-open=MenuItem:FilterCommand;offscreen:false;keyboard-focusable:true;tree=MenuItem:FilterCommand>Menu:Other>Window:ProcessMonitor"
      + "; menu-items-after-open=count:2;truncated:false;items=MenuItem:FilterCommand:true:false:false,MenuItem:DropFilteredEvents:true:false:false"
      + "; focus-after-open=MenuItem:FileMenu;offscreen:false;keyboard-focusable:true;tree=MenuItem:FileMenu>Menu:Other>Pane:Other"
      + "; menu-items-after-open=count:2;truncated:false;items=MenuItem:SaveFilterCommand:true:false:true,MenuItem:Other:true:false:true"
      + "; focus-filter-command=MenuItem:FilterCommand;offscreen:false;keyboard-focusable:true;tree=MenuItem:FilterCommand>Menu:Other"
      + "; focus-after-enter=none"
      + "; focus-after-invoke=Window:ProcessMonitor;offscreen:false;keyboard-focusable:false;tree=Window:ProcessMonitor"
      + "; focus-after-invoke=Button:Other;offscreen:false;keyboard-focusable:true;tree=Button:Other>Window:ProcessMonitor"
      + "; focus-after-command-invoke=Window:ProcessMonitor;offscreen:false;keyboard-focusable:false;tree=Window:ProcessMonitor"
      + "; focus-after-filter-dialog-shortcut=Pane:Other;offscreen:false;keyboard-focusable:false;tree=Pane:Other>Window:ProcessMonitor"
      + "; focus-after-reload-menu-invoke=MenuItem:Filter;offscreen:false;keyboard-focusable:true;tree=MenuItem:Filter>Menu:Other"
      + "; focus-after-reload-menu-expand=Button:Other;offscreen:false;keyboard-focusable:true;tree=Button:Other>Window:ProcessMonitor"
      + "; focus-after-reload-menu-select=Button:Other;offscreen:false;keyboard-focusable:true;tree=Button:Other>Window:ProcessMonitor"
      + "; focus-after-reload-menu-pointer=Menu:Filter;offscreen:false;keyboard-focusable:true;tree=Menu:Filter>Window:ProcessMonitor"
      + "; focus-after-reload-filter-dialog-shortcut=Window:ProcessMonitor;offscreen:false;keyboard-focusable:false;tree=Window:ProcessMonitor"
      + "; focus-after-reload-menu-access-key=Menu:Event;offscreen:false;keyboard-focusable:false;tree=Menu:Event>Window:ProcessMonitor"
      + "; focus-after-reload-menu-keyboard-filter=Menu:Other;offscreen:false;keyboard-focusable:false;tree=Menu:Other>Window:ProcessMonitor",
  );
});

test("AC-05: reloaded MSAA enablement diagnostics retain only checked-state support", () => {
  const output = [
    "PROC_MON_FILTER_MSAA_MENU_ENABLED=observation:after-reload;enabled:true",
    "PROC_MON_FILTER_MSAA_MENU_ENABLED=observation:after-reload;enabled:no",
    "PROC_MON_FILTER_MSAA_MENU_ENABLED=observation:private;enabled:true",
  ].join("\n");
  assert.equal(
    describeWindowsFilterDiagnostics(output),
    "; drop-msaa-menu-enabled=observation:after-reload;enabled:true",
  );
});

test("AC-05: reloaded native menu diagnostics retain the bounded Event Filter path", () => {
  const output = [
    "PROC_MON_FILTER_RELOAD_NATIVE_EVENT=items:13;matches:1;enabled:true;highlighted:false;submenu:true",
    "PROC_MON_FILTER_RELOAD_NATIVE_FILTER=items:5;matches:1;enabled:true;submenu:true",
    "PROC_MON_FILTER_RELOAD_NATIVE_DROP=items:19;matches:1;read-failure:none;readable:true;enabled:true;checked:on",
    "PROC_MON_FILTER_RELOAD_NATIVE_EVENT=items:65;matches:1;enabled:true;highlighted:false;submenu:true",
    "PROC_MON_FILTER_RELOAD_NATIVE_FILTER=items:2;matches:3;enabled:true;submenu:true",
    "PROC_MON_FILTER_RELOAD_NATIVE_DROP=items:19;matches:1;read-failure:none;readable:true;enabled:C:\\private;checked:on",
  ].join("\n");
  assert.equal(
    describeWindowsFilterDiagnostics(output),
    "; reload-native-event=items:13;matches:1;enabled:true;highlighted:false;submenu:true"
      + "; reload-native-filter=items:5;matches:1;enabled:true;submenu:true"
      + "; reload-native-drop=items:19;matches:1;read-failure:none;readable:true;enabled:true;checked:on",
  );
});

test("AC-05: reloaded Event item diagnostics retain only bounded pattern state", () => {
  const output = [
    "PROC_MON_FILTER_RELOAD_EVENT_MENU_ITEM=process:same;items:13;matches:1;enabled:true;offscreen:false;keyboard-focusable:false;invoke:true;expand-collapse:false;selection-item:false",
    "PROC_MON_FILTER_RELOAD_EVENT_MENU_ITEM=process:unavailable;items:12;matches:0;enabled:false;offscreen:false;keyboard-focusable:false;invoke:false;expand-collapse:false;selection-item:false",
    "PROC_MON_FILTER_RELOAD_EVENT_MENU_ITEM=process:other;items:13;matches:1;enabled:false;offscreen:false;keyboard-focusable:false;invoke:false;expand-collapse:false;selection-item:false",
    "PROC_MON_FILTER_RELOAD_EVENT_MENU_ITEM=process:same;items:13;matches:2;enabled:true;offscreen:false;keyboard-focusable:false;invoke:true;expand-collapse:false;selection-item:false",
    "PROC_MON_FILTER_RELOAD_EVENT_MENU_ITEM=process:same;items:257;matches:1;enabled:true;offscreen:false;keyboard-focusable:false;invoke:true;expand-collapse:false;selection-item:false",
    "PROC_MON_FILTER_RELOAD_EVENT_MENU_ITEM=process:same;items:13;matches:1;enabled:C:\\private;offscreen:false;keyboard-focusable:false;invoke:true;expand-collapse:false;selection-item:false",
    "PROC_MON_FILTER_RELOAD_EVENT_MENU_ITEM=process:same;items:13;matches:1;enabled:true;offscreen:false;keyboard-focusable:false;invoke:true;expand-collapse:false;selection-item:false;legacy-ia:false",
  ].join("\n");
  assert.equal(
    describeWindowsFilterDiagnostics(output),
    "; reload-event-menu-item=process:same;items:13;matches:1;enabled:true;offscreen:false;keyboard-focusable:false;invoke:true;expand-collapse:false;selection-item:false"
      + "; reload-event-menu-item=process:unavailable;items:12;matches:0;enabled:false;offscreen:false;keyboard-focusable:false;invoke:false;expand-collapse:false;selection-item:false"
      + "; reload-event-menu-item=process:other;items:13;matches:1;enabled:false;offscreen:false;keyboard-focusable:false;invoke:false;expand-collapse:false;selection-item:false",
  );
});

test("AC-05: reloaded dialog closure diagnostics accept only an exact gate state", () => {
  for (const gate of ["passed", "failed"]) {
    assert.equal(
      describeWindowsFilterDiagnostics(`PROC_MON_FILTER_RELOAD_DIALOG_CLOSED=gate:${gate}\r\n`),
      `; reload-dialog-closed-gate=${gate}`,
    );
  }
  for (const gate of ["unknown", "passed;title:private", "C:\\private"]) {
    assert.equal(
      describeWindowsFilterDiagnostics(`PROC_MON_FILTER_RELOAD_DIALOG_CLOSED=gate:${gate}\n`),
      "",
    );
  }
});

test("AC-05: Windows save-menu diagnostics retain bounded labels, not arbitrary text", () => {
  const output = [
    "PROC_MON_FILTER_MENU_ITEMS=before-save;count:11;truncated:true;items=MenuItem:Other:true:false:true,Other:Other:false:false:false,MenuItem:FilterCommand:true:false:true,MenuItem:Other:true:false:true,MenuItem:Other:true:false:true,MenuItem:SaveFilterCommand:true:false:true,MenuItem:Other:true:false:true,Other:Other:false:false:false",
    "PROC_MON_FILTER_MENU_ITEMS=before-save;count:1;truncated:false;items=MenuItem:C:\\private\\mail:true:false:true",
    "PROC_MON_FILTER_MENU_ITEMS=before-save;count:1;truncated:false;items=MenuItem:ExportConfigCommand:true:false:true",
    "PROC_MON_FILTER_MENU_ITEMS=before-save;unavailable",
  ].join("\n");
  assert.equal(
    describeWindowsFilterDiagnostics(output),
    "; menu-items-before-save=count:11;truncated:true;items=MenuItem:Other:true:false:true,Other:Other:false:false:false,MenuItem:FilterCommand:true:false:true,MenuItem:Other:true:false:true,MenuItem:Other:true:false:true,MenuItem:SaveFilterCommand:true:false:true,MenuItem:Other:true:false:true,Other:Other:false:false:false"
      + "; menu-items-before-save=count:1;truncated:false;items=MenuItem:ExportConfigCommand:true:false:true"
      + "; menu-items-before-save=unavailable",
  );
});

test("AC-05: configuration save diagnostics expose only bounded control counts", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_SAVE_DIALOG_SCAN=windows:2;file-names:0;save-buttons:1",
    ),
    "; config-save-dialog-scan=windows:2;file-names:0;save-buttons:1",
  );
  for (const line of [
    "PROC_MON_FILTER_SAVE_DIALOG_SCAN=windows:20000;file-names:0;save-buttons:1",
    "PROC_MON_FILTER_SAVE_DIALOG_SCAN=windows:2;file-names:C:\\private\\mail;save-buttons:1",
    "PROC_MON_FILTER_SAVE_DIALOG_SCAN=windows:2;file-names:0;save-buttons:1;title:private",
  ]) {
    assert.equal(describeWindowsFilterDiagnostics(line), "");
  }
});

test("AC-05: configuration save timeout classifies UIA window discovery without values", () => {
  const diagnostics =
    "PROC_MON_FILTER_SAVE_DIALOG_DIAGNOSTICS=same-process:1;other-process:1;no-handle:0;main-window:0;disabled:0;offscreen:0;duplicate-handle:0;eligible:1";
  assert.equal(
    describeWindowsFilterDiagnostics(diagnostics),
    "; config-save-dialog-diagnostics=same-process:1;other-process:1;no-handle:0;main-window:0;disabled:0;offscreen:0;duplicate-handle:0;eligible:1",
  );
  for (const unsafe of [
    diagnostics.replace("same-process:1", "same-process:10000"),
    diagnostics.replace("offscreen:0", "offscreen:C:\\private"),
    `${diagnostics};title:private`,
  ]) {
    assert.equal(describeWindowsFilterDiagnostics(unsafe), "");
  }
});

test("AC-05: Windows filter diagnostics retain only snapshot handoff state", () => {
  const output = [
    "PROC_MON_FILTER_FAILURE=InvalidOperationException",
    "PROC_MON_FILTER_SNAPSHOT=writer;element:present;control-type:menu",
    "PROC_MON_FILTER_SNAPSHOT=caller;element:missing;control-type:missing",
    "PROC_MON_FILTER_SNAPSHOT=caller;element:present;control-type:C:\\private\\mail",
  ].join("\n");
  assert.equal(
    describeWindowsFilterDiagnostics(output),
    "; failure-type=InvalidOperationException"
      + "; focus-snapshot-writer=element:present;control-type:menu"
      + "; focus-snapshot-caller=element:missing;control-type:missing",
  );
});

test("AC-05: Windows filter diagnostics retain allowlisted failure stages", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_FAILED_STAGE=wait-filter-menu-popup",
    ),
    "; failed-stage=wait-filter-menu-popup",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_FAILED_STAGE=C:\\private",
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_FAILED_STAGE=verify-filter-menu-item",
    ),
    "; failed-stage=verify-filter-menu-item",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_FAILED_STAGE=wait-filter-dialog-shortcut",
      "PROC_MON_FILTER_FAILED_STAGE=wait-filter-toolbar-popup",
    ].join("\n")),
    "; failed-stage=wait-filter-toolbar-popup",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_FAILED_STAGE=invoke-filter-toolbar-command",
    ),
    "; failed-stage=invoke-filter-toolbar-command",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_TOOLBAR_COMMAND=items:2;matches:1",
      "PROC_MON_FILTER_NATIVE_TOOLBAR_COMMAND=state:ready;toolbars:1;items:1;matches:1;truncated:false",
    ),
    "; filter-toolbar-command=items:2;matches:1",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_TOOLBAR_COMMAND=items:2;matches:1;name=private",
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_MENU_COMMAND=state:candidate;owner:same;enabled:false;offscreen:false;invoke:true",
    ),
    "; filter-menu-command=state:candidate;owner:same;enabled:false;offscreen:false;invoke:true",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_MENU_COMMAND=state:candidate;owner:same;enabled:false;offscreen:false;invoke:true;path=C:\\private",
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_MENU_MAIN=process:same;handle:available;native-process:same;visible:true;enabled:true;control:window",
    ),
    "; filter-menu-main=process:same;handle:available;native-process:same;visible:true;enabled:true;control:window",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_MENU_MAIN=process:same;handle:available;native-process:same;visible:true;enabled:true;control:window;title=private",
    ),
    "",
  );
});

test("AC-05: configuration file wait reports states without file paths or contents", () => {
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_CONFIG_FILE=observation:initial;state:missing",
      "PROC_MON_FILTER_CONFIG_FILE=observation:final;state:ready",
      "PROC_MON_FILTER_CONFIG_FILE=observation:final;state:C:\\private\\mail",
      "PROC_MON_FILTER_CONFIG_FILE=observation:final;state:ready;path:private",
    ].join("\n")),
    "; config-file-initial=missing; config-file-final=ready",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_CONFIG_FILE=observation:final;state:undersized",
    ),
    "; config-file-final=undersized",
  );
});

test("AC-05: reloaded Filter pointer diagnostics expose only verified bounded state", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RELOAD_MENU_POINTER=geometry:valid;point-match:true;input:sent",
    ),
    "; reload-menu-pointer=geometry:valid;point-match:true;input:sent",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RELOAD_MENU_POINTER=geometry:valid;point-match:false;input:sent",
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RELOAD_MENU_POINTER=geometry:invalid;point-match:false;input:not-attempted",
    ),
    "; reload-menu-pointer=geometry:invalid;point-match:false;input:not-attempted",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RELOAD_MENU_POINTER=geometry:valid;point-match:true;input:unknown",
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RELOAD_MENU_POINTER=geometry:valid;point-match:true;input:sent;name=C:\\private",
    ),
    "",
  );
});

test("AC-05: configuration save observations expose states, not paths or dialog text", () => {
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_SAVE_FOCUS=gate:passed"),
    "; config-save-focus-gate=passed",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_SAVE_FOCUS=gate:failed"),
    "; config-save-focus-gate=failed",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_SAVE_FOREGROUND=gate:passed"),
    "; config-save-foreground-gate=passed",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_SAVE_FOREGROUND=gate:failed"),
    "; config-save-foreground-gate=failed",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_SAVE_FILENAME=gate:passed"),
    "; config-save-filename-gate=passed",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_SAVE_FILENAME=gate:C:\\private"),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_SAVE_FINAL_FOREGROUND=gate:passed"),
    "; config-save-final-foreground-gate=passed",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_SAVE_FINAL_FOREGROUND=gate:C:\\private"),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_MAIN_FOREGROUND=gate:passed"),
    "; main-foreground-gate=passed",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_MAIN_FOREGROUND=gate:C:\\private"),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_MAIN_FOREGROUND=gate:passed",
      "PROC_MON_FILTER_MAIN_FOREGROUND=gate:failed",
    ].join("\n")),
    "; main-foreground-gate=failed",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_SHORTCUT_FOREGROUND=gate:passed",
      "PROC_MON_FILTER_MENU_OPEN_FALLBACK=filter-dialog-shortcut",
    ].join("\n")),
    "; filter-shortcut-foreground-gate=passed; filter-menu-open-fallback=filter-dialog-shortcut",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_MENU_SHORTCUT_INPUT=state:sent;events:4;release-events:0",
      "PROC_MON_FILTER_MENU_SHORTCUT_INPUT=state:incomplete;events:2;release-events:2",
    ].join("\n")),
    "; filter-menu-shortcut-input=state:sent;events:4;release-events:0"
      + "; filter-menu-shortcut-input=state:incomplete;events:2;release-events:2",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_MENU_SHORTCUT_INPUT=state:sent;events:3;release-events:0",
      "PROC_MON_FILTER_MENU_SHORTCUT_INPUT=state:sent;events:4;release-events:0;path=C:\\private",
    ].join("\n")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_MENU_OPEN_FALLBACK=filter-dialog-shortcut;path=C:\\private"),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_MAIN_WINDOW=selection:filter-menu-root;root-windows:4;uia-owned-windows:1;main-handle:available;filter-menu:present",
    ),
    "; main-window-selection=filter-menu-root;root-windows:4;uia-owned-windows:1;main-handle:available;filter-menu:present",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_MAIN_WINDOW=selection:filter-menu-root;root-windows:1;uia-owned-windows:2;main-handle:available;filter-menu:present",
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_RELOAD_MAIN_FOREGROUND=gate:passed"),
    "; reload-main-foreground-gate=passed",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_RELOAD_MAIN_FOREGROUND=gate:C:\\private"),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_RELOAD_MENU_PATTERN=invoke:true"),
    "; reload-menu-invoke-pattern=true",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RELOAD_MENU_PATTERNS=expand-collapse:true;selection-item:false;legacy-ia:true;invoke:true",
    ),
    "; reload-menu-patterns=expand-collapse:true;selection-item:false;legacy-ia:true;invoke:true",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_RELOAD_MENU_PATTERNS=expand-collapse:unknown;selection-item:false;legacy-ia:false;invoke:true",
      "PROC_MON_FILTER_RELOAD_MENU_PATTERNS=expand-collapse:true;selection-item:false;legacy-ia:false;invoke:true;name=C:\\private",
    ].join("\n")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_RELOAD_MENU_PATTERN=invoke:false",
      "PROC_MON_FILTER_RELOAD_MENU_PATTERN=invoke:unknown",
      "PROC_MON_FILTER_RELOAD_MENU_PATTERN=invoke:true;name=C:\\private",
      "PROC_MON_FILTER_RELOAD_MENU_KEY=gate:passed",
    ].join("\n")),
    "; reload-menu-invoke-pattern=false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_RELOAD_MENU_SCAN=windows:2;menus:1;visible:1",
    ),
    "; reload-menu-scan=windows:2;menus:1;visible:1",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_PROCESS_MENU_SCAN=windows:2;menus:1;visible:1",
    ),
    "; process-menu-scan=windows:2;menus:1;visible:1",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_PROCESS_DROP_ITEM_SCAN=state:ready;windows:2;items:1;matches:1;enabled:0;offscreen:0",
    ),
    "; process-drop-item-scan=state:ready;windows:2;items:1;matches:1;enabled:0;offscreen:0",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_PROCESS_DROP_ITEM_SCAN=state:ready;windows:129;items:1;matches:1;enabled:1;offscreen:0",
      "PROC_MON_FILTER_PROCESS_DROP_ITEM_SCAN=state:ready;windows:2;items:2;matches:1;enabled:1;offscreen:0",
      "PROC_MON_FILTER_PROCESS_DROP_ITEM_SCAN=state:ready;windows:2;items:1;matches:1;enabled:2;offscreen:0",
      "PROC_MON_FILTER_PROCESS_DROP_ITEM_SCAN=state:ready;windows:2;items:1;matches:1;enabled:1;offscreen:0;path=C:\\private",
    ].join("\n")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_PROCESS_MENU_SCAN=windows:10000;menus:1;visible:1",
      "PROC_MON_FILTER_PROCESS_MENU_SCAN=windows:2;menus:1;visible:2",
      "PROC_MON_FILTER_PROCESS_MENU_SCAN=windows:2;menus:1;visible:1;name=C:\\private",
    ].join("\n")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_RELOAD_EVENT_ITEM=matches:65",
      "PROC_MON_FILTER_RELOAD_EVENT_ITEM=matches:1;name=C:\\private",
      "PROC_MON_FILTER_RELOAD_EVENT_ITEM_ACCESS_KEY=state:recognized;key:AB",
      "PROC_MON_FILTER_RELOAD_EVENT_ITEM_ACCESS_KEY=state:recognized;key:C:\\private",
      "PROC_MON_FILTER_RELOAD_EVENT_ITEM_ACCESS_KEY=state:unavailable;key:E",
      "PROC_MON_FILTER_RELOAD_EVENT_MENU_ACTIVATION=route:unknown;state:sent",
    ].join("\n")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_RELOAD_MENU_SCAN=windows:10000;menus:1;visible:1",
      "PROC_MON_FILTER_RELOAD_MENU_SCAN=windows:2;menus:1;visible:2",
      "PROC_MON_FILTER_RELOAD_MENU_SCAN=windows:2;menus:1;visible:1;name=C:\\private",
    ].join("\n")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_PATH_FOREGROUND=gate:passed\nPROC_MON_FILTER_PATH_FOREGROUND=gate:failed\nPROC_MON_FILTER_PATH=gate:passed\nPROC_MON_FILTER_PATH=gate:passed",
    ),
    "; filter-path-foreground-gates=passed:1,failed:1; filter-path-input-gates=passed:2,failed:0",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_PATH=gate:C:\\private"),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_CONFIG_PATHS=canary:1;control:1",
    ),
    "; config-filter-paths=canary:1;control:1",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_CONFIG_PATHS=canary:C:\\private;control:1",
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_SAVE_RESULT=phase:after-enter;foreground:procmon-main;same-process-dialogs:0;other-process-windows:0;buttons:save:0;cancel:0;yes:0;no:0;ok:0;retry:0;close:0;truncated:false",
    ),
    "; config-save-result-after-enter=foreground:procmon-main;same-process-dialogs:0;other-process-windows:0;buttons:save:0;cancel:0;yes:0;no:0;ok:0;retry:0;close:0;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_SAVE_RESULT=phase:after-wait;foreground:other-process;same-process-dialogs:1;other-process-windows:0;buttons:save:0;cancel:1;yes:1;no:1;ok:0;retry:0;close:0;truncated:false",
    ),
    "; config-save-result-after-wait=foreground:other-process;same-process-dialogs:1;other-process-windows:0;buttons:save:0;cancel:1;yes:1;no:1;ok:0;retry:0;close:0;truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_SAVE_RESULT=phase:after-wait;foreground:C:\\private;same-process-dialogs:0;other-process-windows:0;buttons:save:0;cancel:0;yes:0;no:0;ok:0;retry:0;close:0;truncated:false",
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_SAVE_FOCUS=gate:C:\\private\\mail",
      "PROC_MON_FILTER_SAVE_FOREGROUND=gate:C:\\private\\mail",
      "PROC_MON_FILTER_CONFIG_SAVE=after-invoke;dialog:available;enabled:true;offscreen:false;path:matches;save-enabled:true;save-offscreen:false;save-focusable:true;save-focused:true",
      "PROC_MON_FILTER_CONFIG_SAVE=focus-failed;dialog:available;enabled:true;offscreen:true;path:matches;save-enabled:true;save-offscreen:true;save-focusable:true;save-focused:false",
      "PROC_MON_FILTER_CONFIG_SAVE=foreground-failed;dialog:available;enabled:true;offscreen:false;path:matches;save-enabled:true;save-offscreen:false;save-focusable:true;save-focused:true",
      "PROC_MON_FILTER_CONFIG_SAVE=verify-failed;dialog:available;enabled:false;offscreen:false;path:different;save-enabled:false;save-offscreen:false;save-focusable:false;save-focused:false",
      "PROC_MON_FILTER_CONFIG_SAVE=verify-failed;dialog:unavailable",
      "PROC_MON_FILTER_CONFIG_SAVE=after-invoke;dialog:other-process",
      "PROC_MON_FILTER_CONFIG_SAVE=focus-failed;dialog:C:\\private\\mail",
      "PROC_MON_FILTER_CONFIG_SAVE=verify-failed;dialog:C:\\private\\mail",
      "PROC_MON_FILTER_CONFIG_SAVE=after-invoke;dialog:available;enabled:true;offscreen:false;path:C:\\private\\mail;save-enabled:true;save-offscreen:false;save-focusable:true;save-focused:true",
      "PROC_MON_FILTER_CONFIG_SAVE=verify-failed;dialog:unavailable;title:private",
    ].join("\n")),
    "; config-save-after-invoke=dialog:available;enabled:true;offscreen:false;path:matches;save-enabled:true;save-offscreen:false;save-focusable:true;save-focused:true"
      + "; config-save-focus-failed=dialog:available;enabled:true;offscreen:true;path:matches;save-enabled:true;save-offscreen:true;save-focusable:true;save-focused:false"
      + "; config-save-foreground-failed=dialog:available;enabled:true;offscreen:false;path:matches;save-enabled:true;save-offscreen:false;save-focusable:true;save-focused:true"
      + "; config-save-verify-failed=dialog:available;enabled:false;offscreen:false;path:different;save-enabled:false;save-offscreen:false;save-focusable:false;save-focused:false"
      + "; config-save-verify-failed=dialog:unavailable"
      + "; config-save-after-invoke=dialog:other-process",
  );
});

test("AC-05: Procmon export inventory retains bounded type and header classes only", () => {
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_CONFIG_OUTPUT=phase:before-save;target:missing;target-header:not-file;pmc-count:0;headers:empty:0;short:0;mz:0;xml:0;other:0;other-count:4;truncated:false",
      "PROC_MON_FILTER_CONFIG_OUTPUT=phase:after-invoke;target:missing;target-header:not-file;pmc-count:1;headers:empty:0;short:0;mz:0;xml:1;other:0;other-count:4;truncated:false",
      "PROC_MON_FILTER_CONFIG_OUTPUT=phase:after-wait;target:ready;target-header:xml;pmc-count:1;headers:empty:0;short:0;mz:0;xml:0;other:1;other-count:4;truncated:false",
      "PROC_MON_FILTER_CONFIG_OUTPUT=phase:after-wait;target:C:\\private\\mail;target-header:xml;pmc-count:1;headers:empty:0;short:0;mz:0;xml:0;other:1;other-count:4;truncated:false",
      "PROC_MON_FILTER_CONFIG_OUTPUT=phase:after-wait;target:missing;target-header:other;pmc-count:99;headers:empty:0;short:0;mz:0;xml:0;other:0;other-count:0;truncated:false",
      "PROC_MON_FILTER_CONFIG_OUTPUT=phase:after-wait;target:missing;target-header:not-file;pmc-count:1;headers:empty:0;short:2;mz:0;xml:0;other:0;other-count:0;truncated:false",
      "PROC_MON_FILTER_CONFIG_OUTPUT=phase:after-wait;target:missing;target-header:not-file;pmc-count:1;headers:empty:0;short:0;mz:0;xml:0;other:0;other-count:0;truncated:false;path:private",
    ].join("\n")),
    "; config-output-before-save=target:missing;target-header:not-file;pmc-count:0;headers:empty:0;short:0;mz:0;xml:0;other:0;other-count:4;truncated:false"
      + "; config-output-after-invoke=target:missing;target-header:not-file;pmc-count:1;headers:empty:0;short:0;mz:0;xml:1;other:0;other-count:4;truncated:false"
      + "; config-output-after-wait=target:ready;target-header:xml;pmc-count:1;headers:empty:0;short:0;mz:0;xml:0;other:1;other-count:4;truncated:false",
  );
});

test("AC-05: Windows filter diagnostics omit unknown exception types", () => {
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_FAILURE=SecretException"),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_FAILURE=EntryPointNotFoundException"),
    "; failure-type=EntryPointNotFoundException",
  );
});

test("AC-05: Windows filter diagnostics retain only compiler error codes", () => {
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_COMPILE_ERROR=CS0234",
      "PROC_MON_FILTER_COMPILE_ERROR=CS99999",
      "PROC_MON_FILTER_COMPILE_ERROR=CS0234;C:\\private\\mail",
    ].join("\n")),
    "; filter-compile-error=CS0234",
  );
});

test("AC-05: Windows filter diagnostics retain bounded dialog scan counts", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_DIALOG_SCAN=process-windows:2;non-main-windows:1;reset-control:false",
    ),
    "; filter-dialog-scan=process-windows:2;non-main-windows:1;reset-control:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_DIALOG_SCAN=process-windows:20000;non-main-windows:1;reset-control:false",
    ),
    "",
  );
});

test("AC-05: native filter button foreground diagnostics retain fixed labels only", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_NATIVE_BUTTON_FOREGROUND=label:Reset;gate:passed",
    ),
    "; native-button-foreground=label:Reset;gate:passed",
  );
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_NATIVE_BUTTON_FOREGROUND=label:Other;gate:passed",
      "PROC_MON_FILTER_NATIVE_BUTTON_FOREGROUND=label:Reset;gate:other;path=C:\\private",
    ].join("\n")),
    "",
  );
});

test("AC-05: Windows embedded-dialog diagnostics retain bounded UIA counts only", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_DIALOG_EMBEDDED_SCAN=main-reset:true;windows:2;owned:2;handled:2;distinct-runtime-id:1;reset:2;layout:1;max-items:8;max-combos:3;max-edits:1;max-buttons:2;max-texts:1;max-custom:0;max-panes:2;max-windows:1;max-menus:0;max-menu-items:0;max-toolbars:0;max-other:1;items-truncated:false",
    ),
    "; filter-dialog-embedded-scan=main-reset:true;windows:2;owned:2;handled:2;distinct-runtime-id:1;reset:2;layout:1;max-items:8;max-combos:3;max-edits:1;max-buttons:2;max-texts:1;max-custom:0;max-panes:2;max-windows:1;max-menus:0;max-menu-items:0;max-toolbars:0;max-other:1;items-truncated:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_DIALOG_EMBEDDED_SCAN=main-reset:true;windows:20000;owned:2;handled:2;distinct-runtime-id:1;reset:2;layout:1;max-items:8;max-combos:3;max-edits:1;max-buttons:2;max-texts:1;max-custom:0;max-panes:2;max-windows:1;max-menus:0;max-menu-items:0;max-toolbars:0;max-other:1;items-truncated:false",
    ),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_DIALOG_EMBEDDED_SCAN=main-reset:true;windows:2;owned:2;handled:2;distinct-runtime-id:1;reset:2;layout:1;max-items:8;max-combos:3;max-edits:1;max-buttons:2;max-texts:1;max-custom:0;max-panes:2;max-windows:1;max-menus:0;max-menu-items:0;max-toolbars:0;max-other:1;items-truncated:false;path:C:\\private",
    ),
    "",
  );
});

test("AC-05: Windows filter diagnostics retain safe dialog ownership state", () => {
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_DIALOG_DESKTOP_RESET_OWNER=other-process",
      "PROC_MON_FILTER_DIALOG_RESET_TREE=Button>Pane>Window",
      "PROC_MON_FILTER_FOCUS_OWNER=after-command-invoke;owner:other-process",
      "PROC_MON_FILTER_FOCUS_OWNER=after-filter-dialog-shortcut;owner:procmon-main",
      "PROC_MON_FILTER_FOCUS_OWNER=after-command-invoke;owner:unavailable;reason:COMException",
      "PROC_MON_FILTER_FOCUS_OWNER=after-command-invoke;owner:other-process;reason:C:\\private\\mail",
      "PROC_MON_FILTER_FOCUS_OWNER=after-save-enter;owner:procmon-main",
      "PROC_MON_FILTER_FOCUS_OWNER=after-save-enter;owner:procmon-other",
      "PROC_MON_FILTER_FOCUS_OWNER=after-save-enter;owner:other-process",
      "PROC_MON_FILTER_FOCUS_OWNER=after-save-enter;owner:C:\\private\\mail",
    ].join("\n")),
    "; filter-dialog-desktop-reset-owner=other-process"
      + "; filter-dialog-reset-tree=Button>Pane>Window"
      + "; focus-owner-after-command-invoke=other-process"
      + "; focus-owner-after-filter-dialog-shortcut=procmon-main"
      + "; focus-owner-after-command-invoke=unavailable;reason:COMException"
      + "; focus-owner-after-save-enter=procmon-main"
      + "; focus-owner-after-save-enter=procmon-other"
      + "; focus-owner-after-save-enter=other-process",
  );
});

test("AC-05: Windows filter diagnostics retain bounded command match counts", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_COMMAND_MATCH=items:11;matches:1",
    ),
    "; filter-command-match=items:11;matches:1",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_COMMAND_MATCH=items:10000;matches:1",
    ),
    "",
  );
});

test("AC-05: Windows filter diagnostics reject unsafe Drop menu values", () => {
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_DROP_MENU_STATE=owner-same-process:true;enabled:yes;offscreen:false",
      "PROC_MON_FILTER_DROP_MENU_MATCH=items:10000;matches:1",
      "PROC_MON_FILTER_DROP_MENU_MATCH=items:11;matches:C:\\private\\mail",
    ].join("\n")),
    "",
  );
});

test("AC-05: Windows filter diagnostics reject unknown Drop item patterns", () => {
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_DROP_PATTERN=toggle:true;private-value",
      "PROC_MON_FILTER_DROP_PATTERN=legacy-accessible:true",
      "PROC_MON_FILTER_DROP_PATTERN=invoke:unknown",
      "PROC_MON_FILTER_DROP_ITEM_STATE=enabled:true;offscreen:false;keyboard-focusable:true;item-status:checked;help-text:C:\\private\\mail",
      "PROC_MON_FILTER_DROP_ITEM_BACKEND=framework:C:\\private\\mail;native-window-handle:true;menu-window-handle:true",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:main;menu-window-process:unavailable;gui-thread-info:unavailable;owner-window:unavailable;handle:available;items:1000;matches:1;read-failure:none;readable:true;checked:off",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:1;matches:1;read-failure:none;readable:true;checked:unavailable",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:private;source:main;menu-window-process:unavailable;gui-thread-info:unavailable;owner-window:unavailable;handle:available;items:1;matches:1;read-failure:none;readable:true;checked:on",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:true;items:19;matches:1;read-failure:none;readable:true;checked:off",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:menu-window;menu-window-process:other;gui-thread-info:available;owner-window:available;handle:available;items:19;matches:1;read-failure:none;readable:true;checked:off",
    ].join("\n")),
    "",
  );
});

test("AC-05: Windows native menu diagnostics retain safe owner fallback and unavailable state", () => {
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:unavailable;menu-window-process:same;gui-thread-info:unavailable;owner-window:unavailable;handle:unavailable;items:0;matches:0;read-failure:none;readable:false;checked:unavailable",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:11;matches:1;read-failure:none;readable:true;checked:off",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:menu-window;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:11;matches:1;read-failure:none;readable:true;checked:off",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:menu-owner;menu-window-process:other;gui-thread-info:available;owner-window:available;handle:available;items:11;matches:1;read-failure:none;readable:true;checked:off",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:11;matches:1;read-failure:item-read-failed;readable:false;checked:unavailable",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:2;matches:0;read-failure:none;readable:true;checked:unavailable",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:0;matches:0;read-failure:owner-drawn;readable:false;checked:unavailable",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:0;matches:0;read-failure:invalid-menu-handle;readable:false;checked:unavailable",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:0;matches:0;read-failure:menu-count-invalid;readable:false;checked:unavailable",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:0;matches:0;read-failure:menu-count-failed;readable:false;checked:unavailable",
      "PROC_MON_FILTER_NATIVE_MENU_STATE=observation:after-reload;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:11;matches:1;read-failure:none;readable:true;checked:on",
    ].join("\n")),
    "; drop-native-menu-state=observation:before;source:unavailable;menu-window-process:same;gui-thread-info:unavailable;owner-window:unavailable;handle:unavailable;items:0;matches:0;read-failure:none;readable:false;checked:unavailable"
      + "; drop-native-menu-state=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:11;matches:1;read-failure:none;readable:true;checked:off"
      + "; drop-native-menu-state=observation:before;source:menu-window;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:11;matches:1;read-failure:none;readable:true;checked:off"
      + "; drop-native-menu-state=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:11;matches:1;read-failure:item-read-failed;readable:false;checked:unavailable"
      + "; drop-native-menu-state=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:2;matches:0;read-failure:none;readable:true;checked:unavailable"
      + "; drop-native-menu-state=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:0;matches:0;read-failure:owner-drawn;readable:false;checked:unavailable"
      + "; drop-native-menu-state=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:0;matches:0;read-failure:invalid-menu-handle;readable:false;checked:unavailable"
      + "; drop-native-menu-state=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:0;matches:0;read-failure:menu-count-invalid;readable:false;checked:unavailable"
      + "; drop-native-menu-state=observation:before;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:0;matches:0;read-failure:menu-count-failed;readable:false;checked:unavailable"
      + "; drop-native-menu-state=observation:after-reload;source:menu-owner;menu-window-process:same;gui-thread-info:available;owner-window:available;handle:available;items:11;matches:1;read-failure:none;readable:true;checked:on",
  );
});

test("AC-05: Procmon static dialog text is reduced to bounded allowlisted categories", () => {
  const line = "PROC_MON_FILTER_STATIC_TEXT="
    + "source:visible-other;controls:2;categories:filter,error,permission,filter-error";
  assert.equal(
    describeWindowsFilterDiagnostics(line),
    "; filter-static-text=source:visible-other;controls:2;categories:filter,error,permission,filter-error",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(line.replace("controls:2", "controls:257")),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(line.replace(
      "filter,error,permission,filter-error",
      "filter,filter",
    )),
    "",
  );
  assert.equal(
    describeWindowsFilterDiagnostics("PROC_MON_FILTER_STATIC_TEXT=source:visible-other;controls:1;categories=raw-text"),
    "",
  );
  const captured = appendBoundedWindowsFilterOutput(
    `${"x".repeat(9000)}\n${line}\n`,
    "y".repeat(9000),
  );
  assert.ok(captured.includes(line));
  assert.doesNotMatch(captured, /raw dialog text|window title/i);
});

test("AC-05: Procmon missing snapshot recovery retains only fixed safe evidence", () => {
  const marker = "PROC_MON_FILTER_STARTUP_SNAPSHOT="
    + "state:dismissed;kind:missing-profile-pml;button:unique-enabled-ok";
  assert.equal(
    describeWindowsFilterDiagnostics(marker),
    "; startup-snapshot=state:dismissed;kind:missing-profile-pml;button:unique-enabled-ok",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(marker.replace("missing-profile-pml", "other")),
    "",
  );
  const captured = appendBoundedWindowsFilterOutput(
    `${"x".repeat(9000)}\n${marker}\n`,
    "y".repeat(9000),
  );
  assert.ok(captured.includes(marker));
  assert.doesNotMatch(captured, /C:\\Users\\|\.pml/i);
});

test("AC-05: menu fallback diagnostics retain only bounded process and menu state", () => {
  const output = [
    "PROC_MON_FILTER_MENU_GUI_STATE=process-known:true;same-process:true;gui-info:true;menu-mode:true;owner:1",
    "PROC_MON_FILTER_MENU_GUI_ACCESSIBLE=available:true;failure:no-match;items:0;matches:0;enabled:false;checked:unavailable",
    "PROC_MON_FILTER_MENU_LOOP_WINDOWS=available:true;active-same:true;focus-same:true;capture-same:true;menu-owner-same:true;active-visible:true;focus-visible:true;capture-visible:true;menu-owner-visible:true;active-menu:false;focus-menu:false;capture-menu:false;menu-owner-menu:true;active-class:main;active-parent:none;focus-class:popup;focus-parent:main;capture-class:unavailable;capture-parent:unavailable;menu-owner-class:main;menu-owner-parent:none",
    "PROC_MON_FILTER_MENU_LOOP_ROOTS=available:true;active:main;focus:main;capture:unavailable;menu-owner:main",
    "PROC_MON_FILTER_MENU_LOOP_STYLES=available:true;active:standard;focus:popup;capture:unavailable;menu-owner:standard",
    "PROC_MON_FILTER_NATIVE_TOPLEVEL=windows:4;visible:2;enabled:1;main:1;dialog:0;popup:1;toolbar:0;list:0;button:0;other:0;unavailable:0;style-popup:1;style-child:0;style-standard:1;style-unavailable:0",
    "PROC_MON_FILTER_NATIVE_MENU=source:active-menu-loop;state:ready;menus:1;items:2;event:0;filter:1;filter-command:0;drop:1;invalid-handles:0;unreadable:0",
    "PROC_MON_FILTER_MENU_BAR=object:client;read:none;menu:false;popup-same:true;popup-visible:true;popup-enabled:false",
    "PROC_MON_FILTER_MENU_BAR=object:menu;read:not-available;menu:false;popup-same:false;popup-visible:false;popup-enabled:false",
    "PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:focus;object:menu;available:true;failure:none;nodes:1;items:2;label-matches:1;matches:1;enabled:true;checked:off",
    "PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:focus;object:client;available:true;failure:no-match;nodes:1;items:0;label-matches:0;matches:0;enabled:false;checked:unavailable",
    "PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:focus;object:client;available:true;failure:role-mismatch;nodes:4;items:7;label-matches:1;matches:0;enabled:false;checked:unavailable",
    "PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:capture;object:menu;available:true;failure:no-match;nodes:1;items:0;label-matches:0;matches:0;enabled:false;checked:unavailable",
    "PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:menu-owner;object:client;available:true;failure:duplicate-match;nodes:3;items:4;label-matches:2;matches:0;enabled:false;checked:unavailable",
    "PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:main-after-shortcut;object:client;available:true;failure:no-match;nodes:1;items:7;label-matches:0;matches:0;enabled:false;checked:unavailable",
    "PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:menu-popup;object:menu;available:true;failure:none;nodes:1;items:2;label-matches:1;matches:1;enabled:true;checked:off",
    "PROC_MON_FILTER_MENU_LOOP_UIA=role:focus;available:true;failure:none;items:4;event:1;filter:1;filter-command:0;drop:1;drop-labels:1;drop-menu-items:1;drop-enabled:false",
    "PROC_MON_FILTER_MENU_LOOP_UIA=role:capture;available:true;failure:none;items:1;event:0;filter:0;filter-command:0;drop:1;drop-labels:1;drop-menu-items:1;drop-enabled:true",
    "PROC_MON_FILTER_MENU_LOOP_UIA=role:main-after-shortcut;available:true;failure:none;items:2;event:0;filter:1;filter-command:0;drop:1;drop-labels:1;drop-menu-items:1;drop-enabled:false",
    "PROC_MON_FILTER_MENU_LOOP_UIA=role:menu-popup;available:true;failure:none;items:2;event:0;filter:1;filter-command:0;drop:1;drop-labels:1;drop-menu-items:1;drop-enabled:true",
    "PROC_MON_FILTER_MENU_LOOP_WINDOWS=available:true;active-same:false;focus-same:true;capture-same:true;menu-owner-same:false;active-visible:false;focus-visible:true;capture-visible:true;menu-owner-visible:false;active-menu:false;focus-menu:false;capture-menu:true;menu-owner-menu:false;active-class:unavailable;active-parent:unavailable;focus-class:other;focus-parent:main;capture-class:popup;capture-parent:main;menu-owner-class:unavailable;menu-owner-parent:unavailable",
    "PROC_MON_FILTER_MENU_LOOP_ROOTS=available:true;active:unavailable;focus:main;capture:main;menu-owner:unavailable",
    "PROC_MON_FILTER_MENU_LOOP_STYLES=available:true;active:unavailable;focus:child;capture:popup;menu-owner:unavailable",
    "PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:focus;object:menu;available:true;failure:none;nodes:1;items:1;label-matches:1;matches:1;enabled:true;checked:on;path=C:\\private",
    "PROC_MON_FILTER_MENU_LOOP_UIA=role:focus;available:false;failure:owner-mismatch;items:1;event:1;filter:0;filter-command:0;drop:0;path=C:\\private",
  ].join("\n");
  assert.equal(
    describeWindowsFilterDiagnostics(output),
    "; filter-native-menu-active-menu-loop=state:ready;menus:1;items:2;event:0;filter:1;filter-command:0;drop:1;invalid-handles:0;unreadable:0"
      + "; filter-menu-loop-windows=available:true;active-same:true;focus-same:true;capture-same:true;menu-owner-same:true;active-visible:true;focus-visible:true;capture-visible:true;menu-owner-visible:true;active-menu:false;focus-menu:false;capture-menu:false;menu-owner-menu:true;active-class:main;active-parent:none;focus-class:popup;focus-parent:main;capture-class:unavailable;capture-parent:unavailable;menu-owner-class:main;menu-owner-parent:none"
      + "; filter-menu-loop-roots=available:true;active:main;focus:main;capture:unavailable;menu-owner:main"
      + "; filter-menu-loop-styles=available:true;active:standard;focus:popup;capture:unavailable;menu-owner:standard"
      + "; filter-menu-bar=object:client;read:none;menu:false;popup-same:true;popup-visible:true;popup-enabled:false"
      + "; filter-menu-bar=object:menu;read:not-available;menu:false;popup-same:false;popup-visible:false;popup-enabled:false"
      + "; filter-menu-loop-msaa=role:focus;object:menu;available:true;failure:none;nodes:1;items:2;label-matches:1;matches:1;enabled:true;checked:off"
      + "; filter-menu-loop-msaa=role:focus;object:client;available:true;failure:no-match;nodes:1;items:0;label-matches:0;matches:0;enabled:false;checked:unavailable"
      + "; filter-menu-loop-msaa=role:focus;object:client;available:true;failure:role-mismatch;nodes:4;items:7;label-matches:1;matches:0;enabled:false;checked:unavailable"
      + "; filter-menu-loop-msaa=role:capture;object:menu;available:true;failure:no-match;nodes:1;items:0;label-matches:0;matches:0;enabled:false;checked:unavailable"
      + "; filter-menu-loop-msaa=role:menu-owner;object:client;available:true;failure:duplicate-match;nodes:3;items:4;label-matches:2;matches:0;enabled:false;checked:unavailable"
      + "; filter-menu-loop-msaa=role:main-after-shortcut;object:client;available:true;failure:no-match;nodes:1;items:7;label-matches:0;matches:0;enabled:false;checked:unavailable"
      + "; filter-menu-loop-msaa=role:menu-popup;object:menu;available:true;failure:none;nodes:1;items:2;label-matches:1;matches:1;enabled:true;checked:off"
      + "; filter-native-toplevel=windows:4;visible:2;enabled:1;main:1;dialog:0;popup:1;toolbar:0;list:0;button:0;other:0;unavailable:0;style-popup:1;style-child:0;style-standard:1;style-unavailable:0"
      + "; filter-menu-loop-uia=role:focus;available:true;failure:none;items:4;event:1;filter:1;filter-command:0;drop:1;drop-labels:1;drop-menu-items:1;drop-enabled:false"
      + "; filter-menu-loop-uia=role:capture;available:true;failure:none;items:1;event:0;filter:0;filter-command:0;drop:1;drop-labels:1;drop-menu-items:1;drop-enabled:true"
      + "; filter-menu-loop-uia=role:main-after-shortcut;available:true;failure:none;items:2;event:0;filter:1;filter-command:0;drop:1;drop-labels:1;drop-menu-items:1;drop-enabled:false"
      + "; filter-menu-loop-uia=role:menu-popup;available:true;failure:none;items:2;event:0;filter:1;filter-command:0;drop:1;drop-labels:1;drop-menu-items:1;drop-enabled:true"
      + "; filter-menu-gui-state=process-known:true;same-process:true;gui-info:true;menu-mode:true;owner:1"
      + "; filter-menu-accessible=available:true;failure:no-match;items:0;matches:0;enabled:false;checked:unavailable",
  );
  const captured = appendBoundedWindowsFilterOutput(`${"x".repeat(9000)}\n${output}\n`, "y".repeat(9000));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_GUI_STATE="));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_GUI_ACCESSIBLE="));
  assert.ok(captured.includes("PROC_MON_FILTER_NATIVE_MENU=source:active-menu-loop;"));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_LOOP_WINDOWS="));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_LOOP_ROOTS="));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_LOOP_STYLES="));
  assert.ok(captured.includes("PROC_MON_FILTER_NATIVE_TOPLEVEL="));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:focus;object:menu;"));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:capture;object:menu;"));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:menu-owner;object:client;"));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:main-after-shortcut;object:client;"));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_LOOP_UIA=role:focus;"));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_LOOP_UIA=role:capture;"));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_LOOP_UIA=role:main-after-shortcut;"));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_BAR=object:client;"));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_BAR=object:menu;"));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:menu-popup;"));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_LOOP_UIA=role:menu-popup;"));
  assert.ok(captured.length <= windowsFilterOutputLimit);
  assert.doesNotMatch(captured, /[A-Z]:\\/);
});

test("AC-05: Windows menu-bar diagnostics reject inconsistent and unbounded state", () => {
  const output = [
    "PROC_MON_FILTER_MENU_BAR=object:client;read:not-available;menu:false;popup-same:true;popup-visible:true;popup-enabled:true",
    "PROC_MON_FILTER_MENU_BAR=object:client;read:none;menu:false;popup-same:false;popup-visible:true;popup-enabled:false",
    "PROC_MON_FILTER_MENU_BAR=object:client;read:none;menu:false;popup-same:true;popup-visible:false;popup-enabled:true",
    "PROC_MON_FILTER_MENU_BAR=object:client;read:none;menu:false;popup-same:false;popup-visible:false;popup-enabled:false;path=C:\\private",
  ].join("\n");
  assert.equal(
    describeWindowsFilterDiagnostics(output),
    "; filter-menu-bar-record=object:client;state:inconsistent"
      + "; filter-menu-bar-record=object:client;state:inconsistent"
      + "; filter-menu-bar-record=object:client;state:inconsistent"
      + "; filter-menu-bar-record=object:client;state:unparsed",
  );
  const captured = appendBoundedWindowsFilterOutput(`${"x".repeat(9000)}\n${output}\n`, "y".repeat(9000));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_BAR_DIAGNOSTIC=object:client;state:inconsistent"));
  assert.ok(captured.includes("PROC_MON_FILTER_MENU_BAR_DIAGNOSTIC=object:client;state:unparsed"));
  assert.doesNotMatch(captured, /C:\\private/);
});

test("AC-05: Windows MSAA diagnostics retain only exact, same-process menu state", () => {
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:before;process:same;object:available;items:11;matches:1;read-failure:none;checked:off",
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:after-invoke;process:same;object:available;items:11;matches:1;read-failure:none;checked:on",
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:before;process:same;object:available;items:11;matches:0;read-failure:no-match;checked:unavailable",
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:before;process:unavailable;object:unavailable;items:0;matches:0;read-failure:window-unavailable;checked:unavailable",
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:after-invoke;process:unavailable;object:unavailable;items:0;matches:0;read-failure:window-unavailable;checked:unavailable",
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:before;process:same;object:unavailable;items:0;matches:0;read-failure:object-invalid;checked:unavailable",
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:after-reload;process:same;object:available;items:11;matches:1;read-failure:none;checked:on",
    ].join("\n")),
    "; drop-msaa-menu-state=observation:before;process:same;object:available;items:11;matches:1;read-failure:none;checked:off"
      + "; drop-msaa-menu-state=observation:after-invoke;process:same;object:available;items:11;matches:1;read-failure:none;checked:on"
      + "; drop-msaa-menu-state=observation:before;process:same;object:available;items:11;matches:0;read-failure:no-match;checked:unavailable"
      + "; drop-msaa-menu-state=observation:before;process:unavailable;object:unavailable;items:0;matches:0;read-failure:window-unavailable;checked:unavailable"
      + "; drop-msaa-menu-state=observation:after-invoke;process:unavailable;object:unavailable;items:0;matches:0;read-failure:window-unavailable;checked:unavailable"
      + "; drop-msaa-menu-state=observation:before;process:same;object:unavailable;items:0;matches:0;read-failure:object-invalid;checked:unavailable"
      + "; drop-msaa-menu-state=observation:after-reload;process:same;object:available;items:11;matches:1;read-failure:none;checked:on",
  );
});

test("AC-05: UIA exact-label diagnostics distinguish non-menu items without enabling them", () => {
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_MENU_LOOP_UIA=role:main-after-shortcut;available:true;failure:none;items:0;event:0;filter:0;filter-command:0;drop:0;drop-labels:1;drop-menu-items:0;drop-enabled:false",
    ),
    "; filter-menu-loop-uia=role:main-after-shortcut;available:true;failure:none;items:0;event:0;filter:0;filter-command:0;drop:0;drop-labels:1;drop-menu-items:0;drop-enabled:false",
  );
  assert.equal(
    describeWindowsFilterDiagnostics(
      "PROC_MON_FILTER_MENU_LOOP_UIA=role:focus;available:true;failure:none;items:0;event:0;filter:0;filter-command:0;drop:0;drop-labels:2;drop-menu-items:1;drop-enabled:true",
    ),
    "",
  );
});

test("AC-05: Windows MSAA diagnostics reject inconsistent or unsafe state", () => {
  assert.equal(
    describeWindowsFilterDiagnostics([
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:before;process:other;object:available;items:11;matches:1;read-failure:none;checked:off",
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:before;process:same;object:unavailable;items:0;matches:0;read-failure:none;checked:unavailable",
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:before;process:same;object:available;items:65;matches:1;read-failure:none;checked:off",
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:before;process:same;object:available;items:11;matches:2;read-failure:none;checked:on",
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:before;process:same;object:available;items:11;matches:1;read-failure:duplicate-match;checked:off",
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:private;process:same;object:available;items:11;matches:1;read-failure:none;checked:on",
      "PROC_MON_FILTER_MSAA_MENU_STATE=observation:before;process:same;object:available;items:11;matches:1;read-failure:none;checked:C:\\private\\mail",
    ].join("\n")),
    "",
  );
});

test("AC-05: MSAA diagnostics report invalid accessible-object arguments explicitly", () => {
  const result = describeWindowsFilterDiagnostics([
    "PROC_MON_FILTER_MENU_GUI_ACCESSIBLE=available:false;failure:object-invalid;items:0;matches:0;enabled:false;checked:unavailable",
    "PROC_MON_FILTER_MENU_LOOP_ACCESSIBLE=role:main-after-shortcut;object:client;available:false;failure:object-invalid;nodes:0;items:0;label-matches:0;matches:0;enabled:false;checked:unavailable",
  ].join("\n"));
  assert.equal(
    result.includes("; filter-menu-accessible=available:false;failure:object-invalid;items:0;matches:0;enabled:false;checked:unavailable"),
    true,
  );
  assert.match(
    result,
    /; filter-menu-loop-msaa=role:main-after-shortcut;object:client;available:false;failure:object-invalid;nodes:0;items:0;label-matches:0;matches:0;enabled:false;checked:unavailable/,
  );
});

test("AC-05: Windows filter output retains diagnostics within a strict 8192-character cap", () => {
  const prefix = "x".repeat(3000);
  const snapshot = "PROC_MON_FILTER_SNAPSHOT=caller;element:present;control-type:menu";
  const captured = appendBoundedWindowsFilterOutput(prefix, snapshot);
  assert.equal(captured, `${prefix}${snapshot}`);
  assert.equal(captured.length, prefix.length + snapshot.length);

  const bounded = appendBoundedWindowsFilterOutput(captured, "y".repeat(10_000));
  assert.equal(windowsFilterOutputLimit, 8192);
  assert.equal(bounded.length, windowsFilterOutputLimit);
  assert.ok(bounded.startsWith(prefix));
  assert.ok(bounded.includes("PROC_MON_FILTER_OUTPUT_TRUNCATED=true"));
  assert.ok(bounded.endsWith("y".repeat(100)));
  assert.ok(
    appendBoundedWindowsFilterOutput(bounded, "extra").endsWith("extra"),
  );
});

test("AC-05: truncation preserves mandatory evidence across chunk boundaries within 8192 characters", () => {
  const lines = [
    "PROC_MON_FILTER_CONFIG_PATHS=canary:1;control:1",
    "PROC_MON_FILTER_RELOADED_RULES=rows:2;canary:1;control:1;path:2;is:2;include:2;unclassified:0",
    "PROC_MON_FILTER_RELOADED_UI=items:86;lists:4;data-grids:1;tables:0;list-items:41;data-items:2;dialog-window-rows:43;other-window-rows:0;unscoped-rows:0;combo-option-rows:41;rule-containers:1;rule-row-candidates:2;rule-container-unclassified-rows:0;rows:2;truncated:false",
    "PROC_MON_FILTER_RELOADED_DROP=checked:on",
    "PROC_MON_FILTER_NATIVE_CHILDREN=source:main;state:ready;windows:4;combos:0;edits:0;buttons:1;dialogs:0;toolbars:1;lists:0;statics:1;other:1;unreadable:0;truncated:false",
    "PROC_MON_FILTER_NATIVE_CHILDREN=source:visible-other;state:ready;windows:3;combos:0;edits:0;buttons:0;dialogs:0;toolbars:0;lists:0;statics:1;other:2;unreadable:0;truncated:false",
    "PROC_MON_FILTER_NATIVE_CHILD_UIA=source:main;state:ready;candidates:2;mapped:2;combos:0;edits:0;buttons:1;windows:0;panes:1;other:0;unreadable:0;truncated:false",
    "PROC_MON_FILTER_NATIVE_CHILD_UIA=source:visible-other;state:ready;candidates:12;mapped:12;combos:0;edits:0;buttons:0;windows:0;panes:12;other:0;unreadable:0;truncated:false",
    "PROC_MON_FILTER_NATIVE_CHILD_PATTERNS=source:main;state:ready;candidates:2;mapped:2;value:0;selection:0;selection-item:0;expand-collapse:0;invoke:1;toggle:0;pattern-errors:0;unreadable:0;truncated:false",
    "PROC_MON_FILTER_NATIVE_CHILD_PATTERNS=source:visible-other;state:ready;candidates:12;mapped:12;value:1;selection:4;selection-item:0;expand-collapse:4;invoke:6;toggle:0;pattern-errors:0;unreadable:0;truncated:false",
    "PROC_MON_FILTER_NATIVE_CONTROLS=source:main;state:ready;combos:0;path-options:0;operator-options:0;include-options:0;edits:0;readable-edits:0;buttons:1;reset:0;add:0;ok:0;cancel:0;remove:0;lists:0;list-items:0;read-failures:0;truncated:false",
    "PROC_MON_FILTER_NATIVE_CONTROLS=source:visible-other;state:ready;combos:4;path-options:1;operator-options:1;include-options:1;edits:1;readable-edits:1;buttons:6;reset:1;add:1;ok:1;cancel:1;remove:1;lists:1;list-items:0;read-failures:0;truncated:false",
    "PROC_MON_FILTER_NATIVE_RULES=phase:reloaded;state:ready;rows:2;columns:4;path:2;is:2;include:2;exact-shape:2;unclassified:0;truncated:false",
    "PROC_MON_FILTER_NATIVE_SHAPE=expected-columns:4;actual-columns:3",
    "PROC_MON_FILTER_RULE_CLEAR=rows:2;multi-select:true",
    "PROC_MON_FILTER_RULE_SELECTION=selected:2;expected:2",
    "PROC_MON_FILTER_REMOVE=buttons:1;enabled:true",
    "PROC_MON_FILTER_RULES_REMAINING=rows:24",
    "PROC_MON_FILTER_MENU_GUI_STATE=process-known:true;same-process:true;gui-info:true;menu-mode:true;owner:1",
    "PROC_MON_FILTER_MENU_GUI_ACCESSIBLE=available:true;failure:no-match;items:0;matches:0;enabled:false;checked:unavailable",
  ];
  for (const chunkSize of [1, 7, 64, 4096, 65536]) {
    const stream = `${"x".repeat(9000)}\n${lines.join("\n")}\n${"y".repeat(12000)}\n`;
    let captured = "";
    for (let offset = 0; offset < stream.length; offset += chunkSize) {
      captured = appendBoundedWindowsFilterOutput(captured, stream.slice(offset, offset + chunkSize));
      assert.ok(captured.length <= windowsFilterOutputLimit);
    }
    const diagnostics = describeWindowsFilterDiagnostics(captured);
    assert.ok(diagnostics.includes("; config-filter-paths=canary:1;control:1"));
    assert.ok(diagnostics.includes("; reloaded-filter-rules=rows:2;canary:1;control:1;path:2;is:2;include:2;unclassified:0"));
    assert.ok(diagnostics.includes("; reloaded-drop-filtered-events=on"));
    assert.ok(diagnostics.includes("; filter-native-children=source:main;state:ready"));
    assert.ok(diagnostics.includes("; filter-native-children=source:visible-other;state:ready"));
    assert.ok(diagnostics.includes("; filter-native-child-uia=source:main;state:ready"));
    assert.ok(diagnostics.includes("; filter-native-child-uia=source:visible-other;state:ready"));
    assert.ok(diagnostics.includes("; filter-native-child-patterns=source:main;state:ready"));
    assert.ok(diagnostics.includes("; filter-native-child-patterns=source:visible-other;state:ready"));
    assert.ok(diagnostics.includes("; filter-native-controls=source:main;state:ready"));
    assert.ok(diagnostics.includes("; filter-native-controls=source:visible-other;state:ready"));
    assert.ok(diagnostics.includes("; filter-native-rules=phase:reloaded;state:ready;rows:2;columns:4"));
    assert.ok(diagnostics.includes("; filter-native-shape=expected-columns:4;actual-columns:3"));
    assert.ok(diagnostics.includes("; filter-rule-clear=rows:2;multi-select:true"));
    assert.ok(diagnostics.includes("; filter-rule-selection=selected:2;expected:2"));
    assert.ok(diagnostics.includes("; filter-rule-remove=buttons:1;enabled:true"));
    assert.ok(diagnostics.includes("; filter-rules-remaining=24"));
    assert.ok(diagnostics.includes("; filter-menu-gui-state=process-known:true;same-process:true;gui-info:true;menu-mode:true;owner:1"));
    assert.ok(diagnostics.includes("; filter-menu-accessible=available:true;failure:no-match;items:0;matches:0;enabled:false;checked:unavailable"));
    const ui = diagnostics.split("; ").find(value => value.startsWith("reloaded-filter-ui="));
    assert.match(ui, reloadedFilterUiEvidencePattern);
    assert.equal(captured.length, windowsFilterOutputLimit);
  }
});

test("AC-05: bounded output retains the latest allowlisted failure stage", () => {
  const first = "PROC_MON_FILTER_FAILED_STAGE=wait-filter-dialog-shortcut\n";
  const last = "PROC_MON_FILTER_FAILED_STAGE=wait-filter-toolbar-popup\n";
  const captured = appendBoundedWindowsFilterOutput(
    `${"x".repeat(9000)}\n${first}`,
    `${"y".repeat(9000)}\n${last}`,
  );
  assert.ok(captured.includes(last.trim()));
  assert.equal(
    describeWindowsFilterDiagnostics(captured),
    "; failed-stage=wait-filter-toolbar-popup",
  );
});

test("AC-05: bounded output retains reload restoration gate results", () => {
  const foreground = "PROC_MON_FILTER_RELOAD_MAIN_FOREGROUND=gate:passed\n";
  const dialog = "PROC_MON_FILTER_RELOAD_DIALOG_CLOSED=gate:failed\n";
  const captured = appendBoundedWindowsFilterOutput(
    "x".repeat(9000),
    `\n${foreground}${dialog}${"y".repeat(9000)}`,
  );
  assert.ok(captured.includes(foreground.trim()));
  assert.ok(captured.includes(dialog.trim()));
  assert.ok(
    describeWindowsFilterDiagnostics(captured).includes(
      "; reload-main-foreground-gate=passed; reload-dialog-closed-gate=failed",
    ),
  );
  assert.equal(captured.length, windowsFilterOutputLimit);
});

test("AC-05: retained mandatory evidence does not preserve unsafe values or upgrade failed gates", () => {
  const captured = appendBoundedWindowsFilterOutput(
    `${"x".repeat(4000)}\nPROC_MON_FILTER_CONFIG_PATHS=canary:C:\\private;control:1\n`
      + "PROC_MON_FILTER_RELOADED_DROP=checked:off\n",
    "y".repeat(12000),
  );
  assert.equal(captured.length, windowsFilterOutputLimit);
  assert.ok(!captured.includes("C:\\private"));
  assert.ok(describeWindowsFilterDiagnostics(captured).includes("; reloaded-drop-filtered-events=off"));
  assert.ok(!describeWindowsFilterDiagnostics(captured).includes("; reloaded-drop-filtered-events=on"));
});

test("AC-05: parsed UI evidence accepts supported complete shapes but not incomplete or arbitrary data", () => {
  for (const extra of [
    "",
    ";dialog-window-rows:2;other-window-rows:0;unscoped-rows:0",
    ";dialog-window-rows:2;other-window-rows:0;unscoped-rows:0;combo-option-rows:0;rule-containers:1;rule-row-candidates:2;rule-container-unclassified-rows:0",
  ]) {
    const line = `PROC_MON_FILTER_RELOADED_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0${extra};rows:2;truncated:false`;
    const parsed = describeWindowsFilterDiagnostics(line).slice(2);
    assert.match(parsed, reloadedFilterUiEvidencePattern);
    assert.doesNotMatch(parsed.replace("truncated:false", "truncated:true"), reloadedFilterUiEvidencePattern);
    assert.doesNotMatch(parsed.replace(";rows:2;", ";rows:1;"), reloadedFilterUiEvidencePattern);
    assert.doesNotMatch(`${parsed};private:path`, reloadedFilterUiEvidencePattern);
  }
});

test("AC-05: initial UI snapshots cannot substitute for reloaded evidence", () => {
  const initial = "PROC_MON_FILTER_INITIAL_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;rows:2;truncated:false";
  const reloaded = "PROC_MON_FILTER_RELOADED_UI=items:34;lists:1;data-grids:0;tables:0;list-items:2;data-items:0;rows:2;truncated:false";
  assert.equal(describeWindowsFilterDiagnostics(initial), "");
  const captured = appendBoundedWindowsFilterOutput(
    `${"x".repeat(9000)}\n${initial}\n${reloaded}\n`,
    "y".repeat(12000),
  );
  assert.ok(captured.length <= windowsFilterOutputLimit);
  assert.equal(
    describeWindowsFilterDiagnostics(captured),
    describeWindowsFilterDiagnostics(reloaded),
  );
});
