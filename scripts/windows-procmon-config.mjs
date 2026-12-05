// Minimal Process Monitor .pmc writer/reader for the exact-path audit filter.
// The layout follows the record format documented by procmon-parser (eronnen/procmon-parser).
const pathColumn = 40071;
const relationIs = 0;
const actionInclude = 1;
const recordHeaderSize = 0x10;
const maxPathUtf16Units = 32_767;

function utf16z(text) {
  return Buffer.from(`${text}\0`, "utf16le");
}

function u32(value) {
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32LE(value);
  return buffer;
}

function record(name, data) {
  const nameBytes = utf16z(name);
  const headerAndName = recordHeaderSize + nameBytes.length;
  return Buffer.concat([
    u32(headerAndName + data.length),
    u32(recordHeaderSize),
    u32(headerAndName),
    u32(data.length),
    nameBytes,
    data,
  ]);
}

function rulesData(values) {
  const rules = values.map((value) => {
    const valueBytes = utf16z(value);
    return Buffer.concat([
      u32(pathColumn),
      u32(relationIs),
      Buffer.from([actionInclude]),
      u32(valueBytes.length),
      valueBytes,
      u32(0),
      u32(0),
    ]);
  });
  return Buffer.concat([Buffer.from([1]), u32(values.length), ...rules]);
}

export function buildProcmonExactPathConfig(paths) {
  if (!Array.isArray(paths) || paths.length === 0) {
    throw new TypeError("At least one exact path is required");
  }
  for (const value of paths) {
    if (
      typeof value !== "string" || value.length === 0 ||
      value.length > maxPathUtf16Units || value.includes("\0") ||
      !/^[A-Za-z]:\\/.test(value)
    ) {
      throw new TypeError("Exact paths must be bounded absolute Windows drive paths");
    }
  }
  return Buffer.concat([
    record("DestructiveFilter", u32(1)),
    record("FilterRules", rulesData(paths)),
    record("HighlightRules", rulesData([])),
  ]);
}

export function parseProcmonConfig(buffer) {
  const records = new Map();
  let offset = 0;
  while (offset < buffer.length) {
    if (buffer.length - offset < recordHeaderSize) throw new Error("Truncated PMC record header");
    const size = buffer.readUInt32LE(offset);
    const headerAndName = buffer.readUInt32LE(offset + 8);
    const dataSize = buffer.readUInt32LE(offset + 12);
    if (
      buffer.readUInt32LE(offset + 4) !== recordHeaderSize ||
      headerAndName < recordHeaderSize + 2 || size !== headerAndName + dataSize ||
      offset + size > buffer.length
    ) {
      throw new Error("Invalid PMC record");
    }
    const nameBytes = buffer.subarray(offset + recordHeaderSize, offset + headerAndName);
    const name = nameBytes.toString("utf16le").replace(/\0$/, "");
    records.set(name, buffer.subarray(offset + headerAndName, offset + size));
    offset += size;
  }
  return records;
}

export function parseProcmonRules(data) {
  if (data.length < 5 || data[0] !== 1) throw new Error("Invalid PMC rules");
  const count = data.readUInt32LE(1);
  let offset = 5;
  const rules = [];
  for (let index = 0; index < count; index += 1) {
    if (data.length - offset < 17) throw new Error("Truncated PMC rule");
    const column = data.readUInt32LE(offset);
    const relation = data.readUInt32LE(offset + 4);
    const action = data[offset + 8];
    const valueLength = data.readUInt32LE(offset + 9);
    const valueEnd = offset + 13 + valueLength;
    if (valueLength < 2 || valueEnd + 8 > data.length) throw new Error("Invalid PMC rule value");
    const value = data.subarray(offset + 13, valueEnd).toString("utf16le").replace(/\0$/, "");
    rules.push({ column, relation, action, value });
    offset = valueEnd + 8;
  }
  if (offset !== data.length) throw new Error("Trailing PMC rule data");
  return rules;
}

export function describeExactPathConfig(buffer, canaryPath, controlPath) {
  const records = parseProcmonConfig(buffer);
  const rules = parseProcmonRules(records.get("FilterRules") ?? Buffer.alloc(0));
  const exact = rules.filter((rule) =>
    rule.column === pathColumn && rule.relation === relationIs && rule.action === actionInclude);
  const canary = exact.filter((rule) => rule.value === canaryPath).length;
  const control = exact.filter((rule) => rule.value === controlPath).length;
  const drop = records.get("DestructiveFilter")?.readUInt32LE(0) === 1;
  return { rows: rules.length, canary, control, exact: exact.length, drop };
}
