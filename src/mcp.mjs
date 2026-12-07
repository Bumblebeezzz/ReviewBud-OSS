#!/usr/bin/env node
import { inspectCertificate } from "./attest.mjs";
import { loadPolicy } from "./evaluate.mjs";
import { encode, hasKeys, MAX_BYTES, readBounded } from "./format.mjs";

const PROTOCOLS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const TOOL = {
  name: "inspect_certificate",
  description: "Validate a signed ReviewBud certificate against the operator's fixed trusted policy",
  inputSchema: {
    type: "object",
    properties: { certificate: { type: "string", description: "Compact certificate envelope JSON" } },
    required: ["certificate"],
    additionalProperties: false,
  },
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
};

function server(policy) {
  let phase = "new";
  return request => {
    const id = request?.id;
    const error = (code, message, errorId = id ?? null) => ({ jsonrpc: "2.0", id: errorId, error: { code, message } });
    const respond = result => ({ jsonrpc: "2.0", id, result });
    if (request?.jsonrpc !== "2.0" || typeof request.method !== "string"
      || (id !== undefined && typeof id !== "string" && !Number.isSafeInteger(id))) {
      return error(-32600, "Invalid Request", null);
    }
    if (id === undefined) {
      if (phase === "initializing" && request.method === "notifications/initialized") phase = "ready";
      return;
    }
    if (request.method === "initialize" && phase === "new") {
      const protocol = request.params?.protocolVersion;
      if (typeof protocol !== "string") return error(-32602, "Protocol version required");
      phase = "initializing";
      return respond({
        protocolVersion: PROTOCOLS.includes(protocol) ? protocol : PROTOCOLS[0],
        capabilities: { tools: {} },
        serverInfo: { name: "reviewbud-oss", version: "0.1.0" },
      });
    }
    if (request.method === "ping") return respond({});
    if (phase !== "ready") return error(-32002, "Server is initializing");
    if (request.method === "tools/list") return respond({ tools: [TOOL] });
    if (request.method !== "tools/call") return error(-32601, "Method not found");

    const args = request.params?.arguments;
    if (request.params?.name !== TOOL.name || !hasKeys(args, ["certificate"]) || typeof args.certificate !== "string") {
      return error(-32602, "Expected inspect_certificate with a certificate string");
    }
    try {
      const receipt = inspectCertificate(policy, Buffer.from(args.certificate));
      return respond({ content: [{ type: "text", text: JSON.stringify(receipt) }] });
    } catch {
      return respond({ isError: true, content: [{ type: "text", text: "Certificate rejected" }] });
    }
  };
}

async function start(policy) {
  const dispatch = server(policy);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let parts = [];
  let size = 0;
  // Bound each frame before joining chunks. Stdout contains only protocol responses.
  for await (const chunk of process.stdin) {
    let offset = 0;
    while (offset < chunk.length) {
      const newline = chunk.indexOf(10, offset);
      const end = newline < 0 ? chunk.length : newline;
      const part = chunk.subarray(offset, end);
      size += part.length;
      if (size > MAX_BYTES) throw new Error("MCP frame exceeds 64 KiB");
      parts.push(part);
      if (newline < 0) break;
      let request;
      try {
        request = JSON.parse(decoder.decode(Buffer.concat(parts, size)));
      } catch {
        await write({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      }
      if (request !== undefined) {
        const response = dispatch(request);
        if (response) await write(response);
      }
      size = 0;
      parts = [];
      offset = end + 1;
    }
  }
}

function write(value) {
  return new Promise((resolve, reject) => {
    process.stdout.write(Buffer.concat([encode(value), Buffer.from("\n")]), error => error ? reject(error) : resolve());
  });
}

try {
  if (process.argv.length !== 3) throw new Error("Expected trusted policy path");
  const policy = readBounded(process.argv[2]);
  loadPolicy(policy);
  await start(policy);
} catch {
  process.stderr.write("reviewbud-oss-mcp: startup or transport rejected\n");
  process.exitCode = 2;
}
