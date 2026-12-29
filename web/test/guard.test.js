import assert from "node:assert/strict";
import { test } from "node:test";

import { cleanHost, isAddressLeftOut, isPublicAddress, pickAddress } from "../src/guard.js";

test("the name of a public site is accepted", () => {
  for (const [typed, host] of [
    ["example.com", "example.com"],
    ["https://example.com/path", "example.com"],
    ["http://example.com", "example.com"],
    ["  Example.COM.  ", "example.com"],
    ["example.com:443", "example.com"],
    ["https://www.example.co.uk:443/a?b=c#d", "www.example.co.uk"],
    ["xn--bcher-kva.example", "xn--bcher-kva.example"],
  ]) {
    assert.equal(cleanHost(typed), host, typed);
  }
});

test("another port is refused", () => {
  for (const typed of [
    "example.com:8443",
    "example.com:22",
    "example.com:80",
    "example.com:0443",
    "example.com:",
    "https://example.com:8443/",
    "example.com:443:443",
  ]) {
    assert.equal(cleanHost(typed), null, typed);
  }
});

test("what is not the name of a public site is refused", () => {
  for (const typed of [
    "",
    "localhost",
    "intranet",
    "printer.local",
    "db.internal",
    "abc.onion",
    "a.test",
    "a.invalid",
    "a.localhost",
    "1.0.0.10.in-addr.arpa",
    "user@example.com",
    "https://example.com@other.example/",
    "exa mple.com",
    "example.com;id",
    "a..example.com",
    ".example.com",
    "-a.example.com",
    "a_b.example.com",
    "bücher.example",
    "ftp://example.com",
    `${"a".repeat(64)}.example.com`,
    `${"a.".repeat(126)}com`,
    null,
    undefined,
    443,
  ]) {
    assert.equal(cleanHost(typed), null, String(typed));
  }
  assert.equal(cleanHost(`${"a.".repeat(124)}com`)?.length, 251);
});

test("a private address is refused", () => {
  for (const [kind, address] of [
    ["this network", "0.0.0.0"],
    ["this network", "0.1.2.3"],
    ["loopback", "127.0.0.1"],
    ["loopback", "127.255.255.254"],
    ["private", "10.1.2.3"],
    ["private", "172.16.0.1"],
    ["private", "172.31.255.255"],
    ["private", "192.168.1.1"],
    ["link-local", "169.254.169.254"],
    ["carrier NAT", "100.64.0.1"],
    ["carrier NAT", "100.127.255.255"],
    ["multicast", "224.0.0.1"],
    ["reserved", "240.0.0.1"],
    ["broadcast", "255.255.255.255"],
    ["documentation", "192.0.2.1"],
    ["documentation", "198.51.100.1"],
    ["documentation", "203.0.113.1"],
    ["benchmarks", "198.18.0.1"],
    ["protocol assignments", "192.0.0.1"],
    ["unspecified", "::"],
    ["loopback", "::1"],
    ["link-local", "fe80::1"],
    ["unique local", "fc00::1"],
    ["unique local", "fd12::1"],
    ["multicast", "ff02::1"],
    ["documentation", "2001:db8::1"],
    ["documentation", "3fff::1"],
    ["Teredo", "2001::1"],
    ["6to4", "2002:a00:1::1"],
    ["NAT64", "64:ff9b::a00:1"],
    ["NAT64", "64:ff9b::10.0.0.1"],
    ["IPv4-mapped", "::ffff:127.0.0.1"],
    ["IPv4-mapped", "::ffff:a00:1"],
    ["IPv4-mapped", "::ffff:93.184.216.34"],
    ["IPv4-mapped", "0:0:0:0:0:FFFF:7f00:1"],
  ]) {
    assert.equal(isPublicAddress(address), false, `${kind}: ${address}`);
  }
  // What is not an address in its usual form is not a public address either.
  for (const text of [
    "",
    "example.com",
    "127.1",
    "0x7f.0.0.1",
    "010.0.0.1",
    "1.2.3",
    "1.2.3.4.5",
    "256.1.1.1",
    "1.2.3.4:443",
    "[2606:4700::1111]",
    "2606:4700::1111%eth0",
    "2606:4700:::1111",
    "2606::4700::1111",
    "1:2:3:4:5:6:7",
    "1:2:3:4:5:6:7:8:9",
    "1.2.3.4::",
    null,
    undefined,
  ]) {
    assert.equal(isPublicAddress(text), false, String(text));
  }
  for (const address of [
    "93.184.216.34",
    "1.1.1.1",
    "172.32.0.1",
    "100.128.0.1",
    "192.0.1.1",
    "2606:4700::1111",
    "2A00:1450:4007::200E",
    "2606:2800:220:1:248:1893:25c8:1946",
  ]) {
    assert.equal(isPublicAddress(address), true, address);
  }
  // An address is not a name: the form refuses it before any question to DNS.
  const numbers = ["10.0.0.1", "127.0.0.1", "93.184.216.34", "127.1", "0x7f.0.0.1", "2130706433"];
  for (const typed of numbers) {
    assert.equal(cleanHost(typed), null, typed);
  }
  for (const typed of ["::1", "[::1]", "[::1]:443", "[2606:4700::1111]:443", "2606:4700::1111"]) {
    assert.equal(cleanHost(typed), null, typed);
  }
});

test("a name whose DNS answer has a private address is refused", () => {
  const a = (data) => ({ name: "example.com", type: 1, TTL: 60, data });
  const aaaa = (data) => ({ name: "example.com", type: 28, TTL: 60, data });
  const cname = { name: "www.example.com", type: 5, TTL: 60, data: "example.com." };

  assert.equal(pickAddress([cname, a("93.184.216.34"), a("1.1.1.1")]), "93.184.216.34");
  assert.equal(pickAddress([aaaa("2606:4700::1111")]), "2606:4700::1111");
  assert.equal(pickAddress([a("93.184.216.34"), aaaa("2606:4700::1111")]), "93.184.216.34");

  // One private address among public ones is the trick of the address that changes.
  assert.equal(pickAddress([a("93.184.216.34"), a("10.0.0.1")]), null);
  assert.equal(pickAddress([a("10.0.0.1"), a("93.184.216.34")]), null);
  assert.equal(pickAddress([a("93.184.216.34"), aaaa("::1")]), null);
  assert.equal(pickAddress([a("93.184.216.34"), aaaa("::ffff:10.0.0.1")]), null);
  assert.equal(pickAddress([a("169.254.169.254")]), null);
  assert.equal(pickAddress([a("not an address")]), null);

  // Nothing to look at.
  assert.equal(pickAddress([]), null);
  assert.equal(pickAddress([cname]), null);
  assert.equal(pickAddress(undefined), null);
});

test("an address can be left out, in each of its forms", () => {
  const list = "example.com, 93.184.216.34 2606:2800:220:1::5";
  for (const address of ["93.184.216.34", "2606:2800:220:1::5", "2606:2800:220:1:248:1893:25c8:1946"]) {
    assert.equal(isAddressLeftOut(address, list), true, address);
  }
  for (const address of ["93.184.216.35", "2606:2800:220:2::5"]) {
    assert.equal(isAddressLeftOut(address, list), false, address);
  }
  for (const nothing of [undefined, "", "example.com"]) {
    assert.equal(isAddressLeftOut("93.184.216.34", nothing), false);
  }
});
