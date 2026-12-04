const textDecoder = new TextDecoder();

export function parseTrojanHeader(buffer, expectedPassword) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (bytes.byteLength < 66) return fail("invalid data");

  if (bytes[56] !== 0x0d || bytes[57] !== 0x0a) {
    return fail("invalid header format (missing CR LF)");
  }
  if (textDecoder.decode(bytes.subarray(0, 56)) !== expectedPassword) {
    return fail("invalid password");
  }

  const request = bytes.subarray(58);
  if (request.byteLength < 8 || request[0] !== 1) {
    return fail(request[0] === 1 ? "invalid SOCKS5 request data" : "unsupported command, only TCP (CONNECT) is allowed");
  }

  const addressType = request[1];
  let addressIndex = 2;
  let addressLength;
  let address;
  if (addressType === 1) {
    addressLength = 4;
    if (request.byteLength < addressIndex + addressLength + 4) return fail("truncated IPv4 address");
    address = [...request.subarray(addressIndex, addressIndex + addressLength)].join(".");
  } else if (addressType === 3) {
    addressLength = request[addressIndex++];
    if (!addressLength || request.byteLength < addressIndex + addressLength + 4) return fail("truncated domain name");
    address = textDecoder.decode(request.subarray(addressIndex, addressIndex + addressLength));
  } else if (addressType === 4) {
    addressLength = 16;
    if (request.byteLength < addressIndex + addressLength + 4) return fail("truncated IPv6 address");
    const view = new DataView(request.buffer, request.byteOffset + addressIndex, addressLength);
    address = Array.from({ length: 8 }, (_, index) => view.getUint16(index * 2).toString(16)).join(":");
  } else {
    return fail(`invalid addressType is ${addressType}`);
  }

  const portIndex = addressIndex + addressLength;
  const portRemote = (request[portIndex] << 8) | request[portIndex + 1];
  if (portRemote === 0) return fail("invalid port");
  if (request[portIndex + 2] !== 0x0d || request[portIndex + 3] !== 0x0a) {
    return fail("invalid request format (missing CR LF)");
  }

  return {
    hasError: false,
    addressRemote: address,
    portRemote,
    rawClientData: request.slice(portIndex + 4),
    addressType,
  };
}

export function parseSocks5Address(address) {
  if (typeof address !== "string" || !address.trim()) throw new Error("Invalid SOCKS address format");
  const match = address.trim().match(/^(?:(?<username>[^:@]{1,255}):(?<password>[^@]{1,255})@)?(?<hostname>\[[^\]]+\]|[^:]+):(?<port>\d{1,5})$/);
  if (!match) throw new Error("Invalid SOCKS address format");
  const port = Number(match.groups.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid SOCKS address format");
  return {
    username: match.groups.username,
    password: match.groups.password,
    hostname: match.groups.hostname.replace(/^\[|\]$/g, ""),
    port,
  };
}

export function matchesHostPattern(address, patterns) {
  return patterns.some((pattern) => {
    if (pattern === "*" || pattern.toLowerCase() === "all in") return true;
    const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
    return new RegExp(`^${escaped}$`, "i").test(address);
  });
}

function fail(message) {
  return { hasError: true, message };
}
