import { describe, expect, it } from "vitest";
import { classifyIp, classifyIpv4, classifyIpv6 } from "../src/target/ip-classify.js";

describe("classifyIpv4", () => {
  it.each([
    "127.0.0.1",
    "127.255.255.255",
    "10.0.0.1",
    "10.255.255.255",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.0.1",
    "192.168.255.255",
    "169.254.169.254", // cloud metadata
    "169.254.0.1",
    "0.0.0.0",
    "100.64.0.1",
    "192.0.2.1",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "255.255.255.255"
  ])("blocks %s", (ip) => {
    expect(classifyIpv4(ip).blocked).toBe(true);
  });

  it.each(["8.8.8.8", "1.1.1.1", "93.184.216.34", "172.15.255.255", "172.32.0.0"])("allows %s", (ip) => {
    expect(classifyIpv4(ip).blocked).toBe(false);
  });
});

describe("classifyIpv6", () => {
  it.each(["::1", "::", "fc00::1", "fd00::1", "fe80::1", "ff02::1", "2001:db8::1", "100::1"])("blocks %s", (ip) => {
    expect(classifyIpv6(ip).blocked).toBe(true);
  });

  it("blocks IPv4-mapped private addresses (rebinding bypass)", () => {
    expect(classifyIpv6("::ffff:127.0.0.1").blocked).toBe(true);
    expect(classifyIpv6("::ffff:10.0.0.1").blocked).toBe(true);
    expect(classifyIpv6("::ffff:169.254.169.254").blocked).toBe(true);
  });

  it("allows IPv4-mapped public addresses", () => {
    expect(classifyIpv6("::ffff:8.8.8.8").blocked).toBe(false);
  });

  it("blocks 6to4-embedded private addresses", () => {
    // 2002:0a00:0001:: embeds 10.0.0.1
    expect(classifyIpv6("2002:0a00:0001::").blocked).toBe(true);
  });

  it("blocks NAT64-embedded private addresses", () => {
    expect(classifyIpv6("64:ff9b::7f00:1").blocked).toBe(true); // embeds 127.0.0.1
  });

  it("allows a normal public IPv6 address", () => {
    expect(classifyIpv6("2606:4700:4700::1111").blocked).toBe(false); // Cloudflare DNS
  });
});

describe("classifyIp", () => {
  it("dispatches by address family", () => {
    expect(classifyIp("127.0.0.1").family).toBe(4);
    expect(classifyIp("::1").family).toBe(6);
  });

  it("throws for a non-IP string", () => {
    expect(() => classifyIp("not-an-ip")).toThrow();
  });
});
