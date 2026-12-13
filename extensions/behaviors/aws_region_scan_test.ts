/**
 * Unit tests for @dodgy-cloud/aws-region-scan. AWS is replaced by a fake
 * client factory passed through `_clients`; no network calls are made.
 *
 * Addresses come from the documentation ranges (RFC 5737, RFC 3849) and the
 * account ID is AWS's documentation example.
 *
 * @module
 */
import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.19";
import { createModelTestContext } from "jsr:@swamp-club/swamp-testing@0.20261211.92";
import {
  behavior,
  type ClientFactory,
  type ScanClient,
} from "./aws_region_scan.ts";

const ACCOUNT = "111122223333";

type Input = Record<string, unknown>;
type Handler = (input: Input, signal?: AbortSignal) => unknown;

interface Call {
  service: string;
  region: string;
  command: string;
  input: Input;
}

/**
 * Fake AWS. Handlers are keyed `<service>:<region>:<Command>`, with `*` as a
 * region wildcard; a call with no handler fails the test.
 */
class FakeAws implements ClientFactory {
  created: string[] = [];
  destroyed: string[] = [];
  calls: Call[] = [];

  constructor(private handlers: Record<string, Handler>) {}

  ec2(region: string): ScanClient {
    return this.client("ec2", region);
  }

  sts(region: string): ScanClient {
    return this.client("sts", region);
  }

  callsTo(command: string, region?: string): Call[] {
    return this.calls.filter((c) =>
      c.command === command && (region === undefined || c.region === region)
    );
  }

  private client(service: string, region: string): ScanClient {
    const id = `${service}:${region}`;
    this.created.push(id);
    return {
      send: async <T>(
        command: object,
        options?: { abortSignal?: AbortSignal },
      ): Promise<T> => {
        const name = command.constructor.name.replace(/Command$/, "");
        const input = (command as { input?: Input }).input ?? {};
        this.calls.push({ service, region, command: name, input });
        const handler = this.handlers[`${service}:${region}:${name}`] ??
          this.handlers[`${service}:*:${name}`];
        if (!handler) throw new Error(`Unexpected call: ${id} ${name}`);
        return await handler(input, options?.abortSignal) as T;
      },
      destroy: () => {
        this.destroyed.push(id);
      },
    };
  }
}

/** A call that never answers, rejecting only when its signal aborts. */
function hang(_input: Input, signal?: AbortSignal): Promise<never> {
  return new Promise((_, reject) => {
    signal?.addEventListener("abort", () => reject(signal.reason), {
      once: true,
    });
  });
}

/** An AWS-style service error. */
function awsError(name: string, message: string): Error {
  return Object.assign(new Error(message), { name });
}

/**
 * Baseline account: us-east-2 and us-west-2 enabled, af-south-1 not opted in,
 * every enabled region empty. Tests override what they need.
 */
function account(overrides: Record<string, Handler> = {}): FakeAws {
  return new FakeAws({
    "sts:*:GetCallerIdentity": () => ({ Account: ACCOUNT }),
    "ec2:us-east-2:DescribeRegions": () => ({
      Regions: [
        { RegionName: "us-west-2", OptInStatus: "opt-in-not-required" },
        { RegionName: "af-south-1", OptInStatus: "not-opted-in" },
        { RegionName: "us-east-2", OptInStatus: "opt-in-not-required" },
      ],
    }),
    "ec2:*:DescribeNetworkInterfaces": () => ({ NetworkInterfaces: [] }),
    "ec2:*:DescribeVpcs": () => ({ Vpcs: [] }),
    "ec2:*:DescribeAddresses": () => ({ Addresses: [] }),
    ...overrides,
  });
}

interface RunOptions {
  globalArgs?: Record<string, unknown>;
  timeoutSeconds?: number;
  signal?: AbortSignal;
  /** Records from earlier runs, keyed by instance name. */
  stored?: Record<string, Record<string, unknown>>;
}

function setup(fake: FakeAws, options: RunOptions = {}) {
  const test = createModelTestContext({
    globalArgs: {
      homeRegion: "us-east-2",
      label: "test",
      skipRegions: [],
      ...options.globalArgs,
    },
    methodName: "scan",
    ...(options.signal ? { signal: options.signal } : {}),
    ...(options.stored ? { storedResources: options.stored } : {}),
  });
  const run = () =>
    behavior.methods.scan.execute(
      {
        concurrency: 6,
        // Bypasses the schema's minimum so timeout tests finish quickly.
        regionTimeoutSeconds: options.timeoutSeconds ?? 30,
        _clients: fake,
      },
      test.context as never,
    );
  const written = (name: string) =>
    test.getWrittenResources().find((r) => r.name === name)?.data as
      | Record<string, unknown>
      | undefined;
  return { ...test, run, written };
}

Deno.test("finds active regions and records every public address", async () => {
  const fake = account({
    "ec2:us-east-2:DescribeNetworkInterfaces": (input) =>
      input.NextToken === undefined
        ? {
          NetworkInterfaces: [{
            NetworkInterfaceId: "eni-1",
            InterfaceType: "interface",
            Description: "web",
            Attachment: { InstanceId: "i-1" },
            VpcId: "vpc-1",
            SubnetId: "subnet-1",
            AvailabilityZone: "us-east-2a",
            PrivateIpAddresses: [
              {
                PrivateIpAddress: "10.0.0.10",
                Association: {
                  PublicIp: "203.0.113.10",
                  IpOwnerId: "amazon",
                  PublicDnsName: "ec2-203-0-113-10.example.com",
                },
              },
              {
                PrivateIpAddress: "10.0.0.11",
                Association: {
                  PublicIp: "198.51.100.5",
                  AllocationId: "eipalloc-1",
                  IpOwnerId: ACCOUNT,
                },
              },
              { PrivateIpAddress: "10.0.0.12" },
            ],
            Ipv6Addresses: [{ Ipv6Address: "2001:db8::1" }],
          }],
          NextToken: "page-2",
        }
        : {
          NetworkInterfaces: [{
            NetworkInterfaceId: "eni-2",
            InterfaceType: "nat_gateway",
            PrivateIpAddresses: [{ PrivateIpAddress: "10.0.1.5" }],
          }],
        },
  });
  const t = setup(fake);
  await t.run();

  const summary = t.written("summary")!;
  assertEquals(summary.accountId, ACCOUNT);
  assertEquals(summary.label, "test");
  assertEquals(summary.enabledRegions, ["us-east-2", "us-west-2"]);
  assertEquals(summary.disabledRegions, ["af-south-1"]);
  assertEquals(summary.activeRegions, ["us-east-2"]);
  assertEquals(summary.skippedRegions, []);
  assertEquals(summary.erroredRegions, []);

  const east = t.written("region-us-east-2")!;
  assertEquals(east.active, true);
  assertEquals(east.networkInterfaces, 2);
  assertEquals(east.publicNetworkInterfaces, 1);
  assertEquals(t.written("region-us-west-2")!.active, false);
  assertEquals(t.written("region-af-south-1")!.enabled, false);

  // Both pages were read, the second with the token from the first.
  const pages = fake.callsTo("DescribeNetworkInterfaces", "us-east-2");
  assertEquals(pages.map((c) => c.input.NextToken), [undefined, "page-2"]);

  const ips = t.written("public-ips")!;
  assertEquals(ips.regions, ["us-east-2", "us-west-2"]);
  assertEquals(ips.ipv4Count, 2);
  assertEquals(ips.ipv6Count, 1);
  const addresses = ips.addresses as Array<Record<string, unknown>>;
  const auto = addresses.find((a) => a.address === "203.0.113.10")!;
  assertEquals(auto.elasticIpAllocationId, null);
  assertEquals(auto.ipOwnerId, "amazon");
  assertEquals(auto.privateIp, "10.0.0.10");
  assertEquals(auto.instanceId, "i-1");
  assertEquals(auto.region, "us-east-2");
  const elastic = addresses.find((a) => a.address === "198.51.100.5")!;
  assertEquals(elastic.elasticIpAllocationId, "eipalloc-1");
  const v6 = addresses.find((a) => a.address === "2001:db8::1")!;
  assertEquals(v6.family, "ipv6");
  assertEquals(v6.privateIp, null);

  // A disabled region is never contacted, and every client is closed.
  assert(!fake.created.includes("ec2:af-south-1"));
  assertEquals([...fake.destroyed].sort(), [...fake.created].sort());
});

Deno.test("non-default VPCs or Elastic IPs alone make a region active", async () => {
  const fake = account({
    "ec2:us-west-2:DescribeVpcs": (input) =>
      input.NextToken === undefined
        ? { Vpcs: [{ VpcId: "vpc-a" }], NextToken: "more" }
        : { Vpcs: [{ VpcId: "vpc-b" }] },
    "ec2:us-east-2:DescribeAddresses": () => ({
      Addresses: [{ PublicIp: "198.51.100.7", AllocationId: "eipalloc-7" }],
    }),
  });
  const t = setup(fake);
  await t.run();

  assertEquals(t.written("summary")!.activeRegions, ["us-east-2", "us-west-2"]);
  assertEquals(t.written("region-us-west-2")!.nonDefaultVpcs, 2);
  assertEquals(t.written("region-us-east-2")!.elasticIps, 1);
  const vpcCall = fake.callsTo("DescribeVpcs", "us-west-2")[0];
  assertEquals(vpcCall.input.Filters, [{
    Name: "is-default",
    Values: ["false"],
  }]);
});

Deno.test("skipRegions leaves a region unprobed and warns about unknown names", async () => {
  const fake = account();
  const t = setup(fake, {
    globalArgs: { skipRegions: [" US-WEST-2 ", "af-south-1", "xx-nowhere-1"] },
  });
  await t.run();

  assert(!fake.created.includes("ec2:us-west-2"));
  const summary = t.written("summary")!;
  assertEquals(summary.skippedRegions, ["us-west-2"]);
  assertEquals(summary.enabledRegions, ["us-east-2", "us-west-2"]);
  const west = t.written("region-us-west-2")!;
  assertEquals(west.skipped, true);
  assertEquals(west.active, false);
  // A disabled region stays disabled rather than counting as skipped.
  assertEquals(t.written("region-af-south-1")!.skipped, false);
  assertEquals(t.written("public-ips")!.regions, ["us-east-2"]);

  const warnings = t.getLogsByLevel("warning").map((l) => JSON.stringify(l));
  assert(warnings.some((w) => w.includes("xx-nowhere-1")));
  assert(!warnings.some((w) => w.includes("af-south-1")));
});

Deno.test("a failing region is recorded and the rest of the scan carries on", async () => {
  const fake = account({
    "ec2:us-east-2:DescribeAddresses": () => ({
      Addresses: [{ PublicIp: "198.51.100.8" }],
    }),
    "ec2:us-west-2:DescribeVpcs": () => {
      throw awsError("UnauthorizedOperation", "blocked by an SCP");
    },
  });
  const t = setup(fake);
  await t.run();

  const summary = t.written("summary")!;
  assertEquals(summary.activeRegions, ["us-east-2"]);
  const errored = summary.erroredRegions as Array<Record<string, string>>;
  assertEquals(errored.map((e) => e.region), ["us-west-2"]);
  assertStringIncludes(errored[0].error, "UnauthorizedOperation");
  assertStringIncludes(errored[0].error, "blocked by an SCP");
  // Unknown, not empty: an errored region's counts are null, not zero.
  const west = t.written("region-us-west-2")!;
  assertEquals(west.active, null);
  assertEquals(west.networkInterfaces, null);
  assertEquals(west.lastKnownActive, null);
  assertEquals(summary.complete, false);
  assertEquals(summary.assumedActiveRegions, []);
  // Addresses cover only the regions that were read successfully.
  assertEquals(t.written("public-ips")!.regions, ["us-east-2"]);
  assert(t.getLogsByLevel("warning").length > 0);
  assertEquals([...fake.destroyed].sort(), [...fake.created].sort());
});

Deno.test("a region that never answers times out and is recorded", async () => {
  const fake = account({ "ec2:us-west-2:DescribeNetworkInterfaces": hang });
  const t = setup(fake, { timeoutSeconds: 0.05 });
  await t.run();

  const errored = t.written("summary")!.erroredRegions as Array<
    Record<string, string>
  >;
  assertEquals(errored.map((e) => e.region), ["us-west-2"]);
  assertStringIncludes(errored[0].error, "Timed out after 0.05s");
  assertEquals(t.written("region-us-west-2")!.networkInterfaces, null);
  assertEquals(t.written("region-us-west-2")!.active, null);
});

Deno.test("throws without writing when every probed region fails", async () => {
  const fake = account({
    "ec2:*:DescribeNetworkInterfaces": () => {
      throw awsError("AuthFailure", "nope");
    },
  });
  const t = setup(fake);
  const error = await assertRejects(() => t.run(), Error);
  assertStringIncludes(error.message, "Every probed region failed");
  assertEquals(t.getWrittenResources().length, 0);
});

Deno.test("an account-level failure throws a clear error without writing", async () => {
  const fake = account({
    "sts:*:GetCallerIdentity": () => {
      throw awsError("InvalidClientTokenId", "The security token is invalid");
    },
  });
  const t = setup(fake);
  const error = await assertRejects(() => t.run(), Error);
  assertStringIncludes(error.message, "Account-level call in us-east-2 failed");
  assertStringIncludes(error.message, "InvalidClientTokenId");
  assertEquals(t.getWrittenResources().length, 0);
  assertEquals([...fake.destroyed].sort(), [...fake.created].sort());
});

Deno.test("an unreachable home region times out instead of hanging", async () => {
  const fake = account({ "ec2:us-east-2:DescribeRegions": hang });
  const t = setup(fake, { timeoutSeconds: 0.05 });
  const error = await assertRejects(() => t.run(), Error);
  assertStringIncludes(error.message, "Account-level call in us-east-2 failed");
  assertEquals(t.getWrittenResources().length, 0);
});

Deno.test("cancelling the run stops it instead of recording region errors", async () => {
  const controller = new AbortController();
  const fake = account({ "ec2:us-west-2:DescribeNetworkInterfaces": hang });
  const t = setup(fake, { signal: controller.signal });
  const running = t.run();
  setTimeout(() => controller.abort(new Error("cancelled")), 20);
  await assertRejects(() => running);
  assertEquals(t.getWrittenResources().length, 0);
});

for (
  const [name, creds] of [
    ["only an access key", { accessKeyId: "AKIAEXAMPLE" }],
    ["empty keys", { accessKeyId: "", secretAccessKey: "" }],
    ["a session token alone", { sessionToken: "token" }],
    ["whitespace keys", { accessKeyId: " ", secretAccessKey: "\t" }],
    ["an empty session token", {
      accessKeyId: "AKIAEXAMPLE",
      secretAccessKey: "secret",
      sessionToken: "",
    }],
  ] as const
) {
  Deno.test(`refuses incomplete credentials: ${name}`, async () => {
    const fake = account();
    const t = setup(fake, { globalArgs: creds });
    const error = await assertRejects(() => t.run(), Error);
    assertStringIncludes(error.message, "Credential arguments are incomplete");
    assertEquals(fake.calls.length, 0);
  });
}

Deno.test("an errored region that was active last time stays on the list", async () => {
  const fake = account({
    "ec2:us-east-2:DescribeAddresses": () => ({
      Addresses: [{ PublicIp: "198.51.100.8" }],
    }),
    "ec2:us-west-2:DescribeNetworkInterfaces": () => {
      throw awsError("RequestLimitExceeded", "slow down");
    },
  });
  const t = setup(fake, {
    stored: {
      "region-us-west-2": {
        region: "us-west-2",
        enabled: true,
        skipped: false,
        active: null,
        lastKnownActive: true,
        error: "earlier failure",
      },
    },
  });
  await t.run();

  const summary = t.written("summary")!;
  assertEquals(summary.activeRegions, ["us-east-2", "us-west-2"]);
  assertEquals(summary.assumedActiveRegions, ["us-west-2"]);
  assertEquals(summary.complete, false);
  const west = t.written("region-us-west-2")!;
  assertEquals(west.active, null);
  assertEquals(west.lastKnownActive, true);
  const warnings = t.getLogsByLevel("warning").map((l) => JSON.stringify(l));
  assert(warnings.some((w) => w.includes("last successful probe")));
});

Deno.test("history from before lastKnownActive existed is honoured", async () => {
  const fake = account({
    "ec2:us-west-2:DescribeVpcs": () => {
      throw awsError("RequestLimitExceeded", "slow down");
    },
  });
  const t = setup(fake, {
    stored: {
      // The pre-change shape: a successful probe with active true.
      "region-us-west-2": {
        region: "us-west-2",
        enabled: true,
        skipped: false,
        active: true,
        error: null,
      },
    },
  });
  await t.run();
  assertEquals(t.written("summary")!.assumedActiveRegions, ["us-west-2"]);
  assertEquals(t.written("region-us-west-2")!.lastKnownActive, true);
});

Deno.test("a successful probe resets lastKnownActive to what it saw", async () => {
  const fake = account();
  const t = setup(fake, {
    stored: {
      "region-us-west-2": {
        region: "us-west-2",
        enabled: true,
        skipped: false,
        active: true,
        lastKnownActive: true,
        error: null,
      },
    },
  });
  await t.run();
  const west = t.written("region-us-west-2")!;
  assertEquals(west.active, false);
  assertEquals(west.lastKnownActive, false);
  assertEquals(t.written("summary")!.complete, true);
});

Deno.test("an Elastic IP on no interface is recorded once, an associated one is not duplicated", async () => {
  const fake = account({
    "ec2:us-east-2:DescribeNetworkInterfaces": () => ({
      NetworkInterfaces: [{
        NetworkInterfaceId: "eni-1",
        InterfaceType: "interface",
        PrivateIpAddresses: [{
          PrivateIpAddress: "10.0.0.10",
          Association: {
            PublicIp: "198.51.100.20",
            AllocationId: "eipalloc-on",
            IpOwnerId: ACCOUNT,
          },
        }],
      }],
    }),
    "ec2:us-east-2:DescribeAddresses": () => ({
      Addresses: [
        {
          PublicIp: "198.51.100.20",
          AllocationId: "eipalloc-on",
          AssociationId: "eipassoc-1",
          NetworkInterfaceId: "eni-1",
        },
        { PublicIp: "198.51.100.21", AllocationId: "eipalloc-idle" },
      ],
    }),
  });
  const t = setup(fake);
  await t.run();

  assertEquals(t.written("region-us-east-2")!.elasticIps, 2);
  const addresses = t.written("public-ips")!.addresses as Array<
    Record<string, unknown>
  >;
  assertEquals(addresses.map((a) => a.address).sort(), [
    "198.51.100.20",
    "198.51.100.21",
  ]);
  const idle = addresses.find((a) => a.address === "198.51.100.21")!;
  assertEquals(idle.networkInterfaceId, null);
  assertEquals(idle.elasticIpAllocationId, "eipalloc-idle");
  assertEquals(idle.ipOwnerId, ACCOUNT);
  assertEquals(t.written("public-ips")!.ipv4Count, 2);
});

Deno.test("skipping every enabled region writes an empty, complete result", async () => {
  const fake = account();
  const t = setup(fake, {
    globalArgs: { skipRegions: ["us-east-2", "us-west-2"] },
  });
  await t.run();
  const summary = t.written("summary")!;
  assertEquals(summary.activeRegions, []);
  assertEquals(summary.skippedRegions, ["us-east-2", "us-west-2"]);
  assertEquals(summary.complete, true);
  assertEquals(t.written("public-ips")!.regions, []);
  assertEquals(t.written("region-us-east-2")!.networkInterfaces, null);
});

Deno.test("sends valid page sizes and normalises the home region", async () => {
  const fake = account();
  const t = setup(fake, { globalArgs: { homeRegion: " US-EAST-2 " } });
  await t.run();
  assertEquals(t.written("summary")!.homeRegion, "us-east-2");
  for (const call of fake.callsTo("DescribeNetworkInterfaces")) {
    assertEquals(call.input.MaxResults, 1000);
  }
  for (const call of fake.callsTo("DescribeVpcs")) {
    assertEquals(call.input.MaxResults, 1000);
  }
  assertEquals(fake.callsTo("DescribeRegions")[0].input.AllRegions, true);
});

Deno.test("a skipped region carries its last known state forward", async () => {
  const fake = account();
  const t = setup(fake, {
    globalArgs: { skipRegions: ["us-west-2"] },
    stored: {
      "region-us-west-2": {
        region: "us-west-2",
        enabled: true,
        skipped: false,
        active: true,
        lastKnownActive: true,
        error: null,
      },
    },
  });
  await t.run();
  const west = t.written("region-us-west-2")!;
  assertEquals(west.skipped, true);
  assertEquals(west.active, false);
  assertEquals(west.lastKnownActive, true);
  // Skipped means skipped: history never puts it back on the list.
  assertEquals(t.written("summary")!.activeRegions, []);
});

Deno.test("unreadable history is reported, not silently ignored", async () => {
  const fake = account({
    "ec2:us-west-2:DescribeVpcs": () => {
      throw awsError("RequestLimitExceeded", "slow down");
    },
  });
  const t = setup(fake);
  (t.context as { readResource: unknown }).readResource = () =>
    Promise.reject(new Error("datastore offline"));
  await t.run();

  assertEquals(t.written("summary")!.assumedActiveRegions, []);
  assertEquals(t.written("region-us-west-2")!.lastKnownActive, null);
  const warnings = t.getLogsByLevel("warning").map((l) => JSON.stringify(l));
  assert(warnings.some((w) => w.includes("datastore offline")));
});
