import assert from "node:assert/strict";
import test from "node:test";
import { matchesHostPattern, parseSocks5Address, parseTrojanHeader } from "../src/protocol.js";

const password = "a".repeat(56);

function frame(address, port = 443, payload = [1, 2, 3]) {
  const encoded = new TextEncoder().encode(address);
  return new Uint8Array([
    ...new TextEncoder().encode(password), 13, 10, 1, 3, encoded.length, ...encoded,
    port >> 8, port & 255, 13, 10, ...payload,
  ]);
}

test("parses a complete Trojan TCP frame", () => {
  const result = parseTrojanHeader(frame("example.com"), password);
  assert.equal(result.hasError, false);
  assert.equal(result.addressRemote, "example.com");
  assert.equal(result.portRemote, 443);
  assert.deepEqual([...result.rawClientData], [1, 2, 3]);
});

test("rejects truncated and malformed frames without throwing", () => {
  assert.equal(parseTrojanHeader(new Uint8Array(8), password).hasError, true);
  const malformed = frame("example.com");
  malformed[malformed.length - 5] = 0;
  assert.equal(parseTrojanHeader(malformed, password).hasError, true);
});

test("validates SOCKS endpoints", () => {
  assert.deepEqual(parseSocks5Address("user:pass@[2001:db8::1]:1080"), {
    username: "user", password: "pass", hostname: "2001:db8::1", port: 1080,
  });
  assert.throws(() => parseSocks5Address("host:70000"));
});

test("matches wildcard hosts without interpreting regex input", () => {
  assert.equal(matchesHostPattern("cdn.example.com", ["*.example.com"]), true);
  assert.equal(matchesHostPattern("cdnXexample.com", ["*.example.com"]), false);
});
