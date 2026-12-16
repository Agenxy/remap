// SPDX-License-Identifier: GPL-3.0-or-later
import { AppBridge } from "./bridge.ts";
import {
  asMappings,
  asRecord,
  asString,
  classifyOutcome,
  type DashboardState,
  envelopeOf,
  isErrorResult,
  type JsonRecord,
} from "./model.ts";
import { announce, applyHostContext, render, SizeReporter, setNotice } from "./render.ts";

const state: DashboardState = {
  status: null,
  list: null,
  maintenance: null,
  outcome: null,
  hostContext: {},
};
let hostCanCall = false;
let tornDown = false;
let bridge: AppBridge;
const sizes = new SizeReporter((width, height) => {
  bridge?.notify("ui/notifications/size-changed", { width, height });
});

const accept = (result: unknown): void => {
  const envelope = envelopeOf(result);
  if (envelope === null) return;
  const data = asRecord(envelope.data);
  if (isErrorResult(result, data)) {
    const error = data ?? envelope;
    const summary = asString(error.message) ?? "The Remap operation failed.";
    state.outcome = { kind: "error", summary, data: error };
    setNotice(summary, true);
    draw();
    return;
  }
  if (isStatus(data) || isList(data)) {
    acceptRegistryState(envelope, data);
  } else {
    const summary = asString(envelope.summary) ?? "Remap returned a result.";
    state.outcome = { kind: classifyOutcome(envelope.data), summary, data: envelope.data };
    setNotice(summary, false);
    adoptReceiptRegistry(data);
  }
  draw();
};

// A commit receipt carries the registry counts read at its own revision, so a
// panel the host opened for that one result can show them without calling a
// tool. Counts from another revision, or older than what the panel holds, are
// not adopted.
const adoptReceiptRegistry = (data: JsonRecord | null): void => {
  const registry = asRecord(data?.registry);
  if (!isStatus(registry)) return;
  const revision = resultDataRevision(registry);
  if (revision === null || revision !== resultDataRevision(data)) return;
  const held = resultDataRevision(state.status) ?? resultDataRevision(state.list);
  if (held !== null && revision < held) return;
  state.status = registry;
  state.maintenance = asRecord(registry.maintenance);
  if (resultDataRevision(state.list) !== revision) state.list = null;
};

const isStatus = (data: JsonRecord | null): data is JsonRecord =>
  typeof data?.mapping_count === "number" && typeof data.enabled_count === "number";

const isList = (data: JsonRecord | null): data is JsonRecord =>
  data !== null && Array.isArray(data.mappings);

const acceptRegistryState = (envelope: JsonRecord, data: JsonRecord): void => {
  const revision = resultDataRevision(data);
  const status = isStatus(data);
  const other = status ? state.list : state.status;
  const otherRevision = resultDataRevision(other);
  if (revision !== null && otherRevision !== null && revision < otherRevision) {
    setNotice("Skipped an older update.", false);
    return;
  }
  if (status) {
    state.status = data;
    state.maintenance = asRecord(data.maintenance);
  }
  if (isList(data)) state.list = { ...data, mappings: asMappings(data.mappings) };
  if (revision !== otherRevision) {
    if (status) state.list = null;
    else state.status = null;
  }
  state.outcome = null;
  setRegistryStateNotice(asString(envelope.summary) ?? "Up to date.");
};

const setRegistryStateNotice = (fallback: string): void => {
  const maintenance = state.maintenance;
  if (maintenance === null) {
    setNotice(fallback, false);
    return;
  }
  const message = asString(maintenance.message) ?? "Retention maintenance is blocked.";
  const hint = asString(maintenance.hint);
  setNotice(
    hint === null
      ? `${message} New mutations are blocked.`
      : `${message} New mutations are blocked. ${hint}`,
    true,
  );
};

const draw = (): void => render(state, sizes);

const mergeHostContext = (update: unknown): void => {
  const incoming = asRecord(update) ?? {};
  const oldStyles = asRecord(state.hostContext.styles) ?? {};
  const newStyles = asRecord(incoming.styles) ?? {};
  const variables = {
    ...(asRecord(oldStyles.variables) ?? {}),
    ...(asRecord(newStyles.variables) ?? {}),
  };
  state.hostContext = {
    ...state.hostContext,
    ...incoming,
    styles: { ...oldStyles, ...newStyles, variables },
  };
  applyHostContext(state.hostContext);
  sizes.schedule();
};

const handleNotification = (method: string, params: unknown): void => {
  if (method === "ui/notifications/tool-result") accept(params);
  if (method === "ui/notifications/tool-cancelled") {
    const reason = asString(asRecord(params)?.reason);
    const summary =
      reason === null
        ? "The request was cancelled. It may still have taken effect; refresh before trying again."
        : `The request was cancelled (${reason}). It may still have taken effect; refresh before trying again.`;
    state.outcome = { kind: "cancelled", summary, data: null };
    setNotice(summary, false);
    draw();
  }
  if (method === "ui/notifications/host-context-changed") mergeHostContext(params);
  if (method === "ui/resource-teardown") {
    tornDown = true;
    hostCanCall = false;
    sizes.stop();
    refreshButton().disabled = true;
  }
};

bridge = new AppBridge(handleNotification);

const refresh = async (): Promise<void> => {
  if (tornDown) return;
  if (!hostCanCall) {
    setNotice("This app can't refresh the panel itself. Ask your agent to run remap_list.", false);
    return;
  }
  const button = refreshButton();
  button.disabled = true;
  setNotice("Loading…", false);
  try {
    await refreshCoherentSnapshot();
  } catch (error) {
    setNotice(error instanceof Error ? error.message : "The registry could not be read.", true);
  } finally {
    button.disabled = tornDown;
  }
};

const refreshCoherentSnapshot = async (): Promise<void> => {
  let last: [unknown, unknown] = [null, null];
  for (let attempt = 0; attempt < 3; attempt += 1) {
    last = await readSnapshot();
    const failed = last.find(toolFailed);
    if (failed !== undefined) {
      accept(failed);
      return;
    }
    const revisions = last.map(resultRevision);
    if (revisions[0] !== null && revisions[0] === revisions[1]) {
      accept(last[0]);
      accept(last[1]);
      setRegistryStateNotice("Up to date.");
      announce("Remap registry refreshed");
      return;
    }
    if (revisions.includes(null)) break;
  }
  const statusRevision = resultRevision(last[0]);
  const listRevision = resultRevision(last[1]);
  const newest =
    statusRevision !== null && statusRevision > (listRevision ?? -1) ? last[0] : last[1];
  accept(newest);
  setRegistryStateNotice("Mappings changed while loading. Showing the latest.");
};

const readSnapshot = async (): Promise<[unknown, unknown]> => {
  const status = await bridge.call("tools/call", { name: "remap_status", arguments: {} });
  const list = await bridge.call("tools/call", {
    name: "remap_list",
    arguments: { limit: 64, include_disabled: true },
  });
  return [status, list];
};

const resultRevision = (result: unknown): number | null => {
  return resultDataRevision(asRecord(envelopeOf(result)?.data));
};

const resultDataRevision = (data: JsonRecord | null): number | null => {
  const revision = data?.revision;
  return typeof revision === "number" && Number.isSafeInteger(revision) ? revision : null;
};

const toolFailed = (result: unknown): boolean => {
  const data = asRecord(envelopeOf(result)?.data);
  return isErrorResult(result, data);
};

const refreshButton = (): HTMLButtonElement =>
  document.getElementById("refresh") as HTMLButtonElement;

const validateInitializeResult = (value: unknown): JsonRecord => {
  const result = asRecord(value);
  if (result === null) {
    throw new Error("This app is not compatible with the Remap panel.");
  }
  const hostInfo = asRecord(result?.hostInfo);
  const valid =
    asString(result?.protocolVersion) === "2026-01-26" &&
    asString(hostInfo?.name) !== null &&
    asString(hostInfo?.version) !== null &&
    asRecord(result?.hostCapabilities) !== null &&
    asRecord(result?.hostContext) !== null;
  if (!valid) throw new Error("This app is not compatible with the Remap panel.");
  return result;
};

refreshButton().addEventListener("click", () => void refresh());
draw();

const initialize = async (): Promise<void> => {
  try {
    const response = await bridge.call("ui/initialize", {
      appInfo: { name: "remap-dashboard", version: "1" },
      appCapabilities: { availableDisplayModes: ["inline", "fullscreen"] },
      protocolVersion: "2026-01-26",
    });
    const initialized = validateInitializeResult(response);
    hostCanCall = asRecord(asRecord(initialized?.hostCapabilities)?.serverTools) !== null;
    mergeHostContext(initialized?.hostContext);
    bridge.notify("ui/notifications/initialized");
    sizes.start();
    setNotice(
      hostCanCall ? "Loading…" : "Connected. Ask your agent to list your Remap mappings.",
      false,
    );
    if (hostCanCall) await refresh();
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "The Remap panel could not connect to this app.";
    setNotice(message, true);
  }
};

void initialize();
