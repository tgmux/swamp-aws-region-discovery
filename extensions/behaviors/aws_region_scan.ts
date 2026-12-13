/**
 * Discovers which AWS regions an account actually uses.
 *
 * Lists every region with EC2 `DescribeRegions` (opt-in regions included), and
 * in each enabled region counts network interfaces, non-default VPCs and
 * Elastic IPs. A region with any of them is "active". The resulting
 * `summary.activeRegions` list is meant to drive per-region inventory
 * workflows, so nobody has to remember where things were deployed.
 *
 * The same pass over network interfaces records every public address on them
 * (Elastic and auto-assigned IPv4, and IPv6) in one `publicIps` record per
 * account, with what each address is attached to.
 *
 * Read-only: calls only sts:GetCallerIdentity, ec2:DescribeRegions,
 * ec2:DescribeNetworkInterfaces, ec2:DescribeVpcs and ec2:DescribeAddresses.
 *
 * @module
 */
import { z } from "npm:zod@4";
import {
  DescribeAddressesCommand,
  type DescribeAddressesCommandOutput,
  DescribeNetworkInterfacesCommand,
  type DescribeNetworkInterfacesCommandOutput,
  DescribeRegionsCommand,
  type DescribeRegionsCommandOutput,
  DescribeVpcsCommand,
  type DescribeVpcsCommandOutput,
  EC2Client,
} from "npm:@aws-sdk/client-ec2@3.1177.0";
import {
  GetCallerIdentityCommand,
  type GetCallerIdentityCommandOutput,
  STSClient,
} from "npm:@aws-sdk/client-sts@3.1177.0";

const GlobalArgsSchema = z.object({
  accessKeyId: z.string().meta({ sensitive: true }).describe(
    "AWS access key ID. Wire with a vault.get(...) expression.",
  ).optional(),
  secretAccessKey: z.string().meta({ sensitive: true }).describe(
    "AWS secret access key. Wire with a vault.get(...) expression.",
  ).optional(),
  sessionToken: z.string().meta({ sensitive: true }).describe(
    "AWS session token for temporary credentials.",
  ).optional(),
  homeRegion: z.string().default("us-east-2").describe(
    "Region used for the account-level calls (STS, DescribeRegions).",
  ),
  label: z.string().optional().describe(
    "Free-form account label recorded with the results, e.g. the profile name.",
  ),
  skipRegions: z.array(z.string()).default([]).describe(
    "Region names never to probe, e.g. ones whose endpoints are unreachable from where swamp runs. They are reported as skipped and never count as active.",
  ),
});

type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

const ScanArgsSchema = z.object({
  concurrency: z.number().int().min(1).max(20).default(6).describe(
    "How many regions to probe at once.",
  ),
  regionTimeoutSeconds: z.number().int().min(5).max(600).default(30).describe(
    "Give up on a call after this long. A region that times out is recorded as errored; the account-level calls fail the scan. Stops an unreachable endpoint from stalling it.",
  ),
});

type ScanArgs = z.infer<typeof ScanArgsSchema>;

const RegionSchema = z.object({
  region: z.string(),
  optInStatus: z.string(),
  enabled: z.boolean(),
  skipped: z.boolean(),
  active: z.boolean(),
  networkInterfaces: z.number(),
  publicNetworkInterfaces: z.number(),
  nonDefaultVpcs: z.number(),
  elasticIps: z.number(),
  error: z.string().nullable(),
  scannedAt: z.string(),
});

type RegionResult = z.infer<typeof RegionSchema>;

const PublicAddressSchema = z.object({
  region: z.string(),
  address: z.string(),
  family: z.enum(["ipv4", "ipv6"]),
  privateIp: z.string().nullable(),
  elasticIpAllocationId: z.string().nullable().describe(
    "Set when the address is an Elastic IP; null for auto-assigned public IPv4.",
  ),
  ipOwnerId: z.string().nullable().describe(
    "'amazon' for AWS-owned addresses, otherwise the owning account (BYOIP).",
  ),
  publicDnsName: z.string().nullable(),
  networkInterfaceId: z.string(),
  interfaceType: z.string().nullable().describe(
    "e.g. interface (EC2), nat_gateway, network_load_balancer, lambda.",
  ),
  description: z.string().nullable(),
  instanceId: z.string().nullable(),
  vpcId: z.string().nullable(),
  subnetId: z.string().nullable(),
  availabilityZone: z.string().nullable(),
});

type PublicAddress = z.infer<typeof PublicAddressSchema>;

const PublicIpsSchema = z.object({
  accountId: z.string(),
  label: z.string().nullable(),
  regions: z.array(z.string()).describe(
    "Regions whose interfaces were read successfully; addresses cover exactly these.",
  ),
  ipv4Count: z.number(),
  ipv6Count: z.number(),
  addresses: z.array(PublicAddressSchema),
  scannedAt: z.string(),
});

const SummarySchema = z.object({
  accountId: z.string(),
  label: z.string().nullable(),
  homeRegion: z.string(),
  enabledRegions: z.array(z.string()),
  disabledRegions: z.array(z.string()),
  activeRegions: z.array(z.string()),
  skippedRegions: z.array(z.string()),
  erroredRegions: z.array(z.object({ region: z.string(), error: z.string() })),
  scannedAt: z.string(),
});

interface Credentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

/** Explicit keys when both halves are given, otherwise the default chain. */
function credentialsFrom(g: GlobalArgs): Credentials | undefined {
  if (g.accessKeyId && g.secretAccessKey) {
    return {
      accessKeyId: g.accessKeyId,
      secretAccessKey: g.secretAccessKey,
      ...(g.sessionToken ? { sessionToken: g.sessionToken } : {}),
    };
  }
  if (g.accessKeyId || g.secretAccessKey) {
    throw new Error(
      "Set both accessKeyId and secretAccessKey, or neither to use the default AWS credential chain.",
    );
  }
  return undefined;
}

/** The slice of an AWS SDK client the scan uses. */
export interface ScanClient {
  /** Send a command; `T` is the command's output type. */
  send<T>(
    command: object,
    options?: { abortSignal?: AbortSignal },
  ): Promise<T>;
  /** Release the client's connections. */
  destroy(): void;
}

/** Builds the clients a scan uses. Tests pass stubs through `_clients`. */
export interface ClientFactory {
  /** EC2 client for a region. */
  ec2(region: string): ScanClient;
  /** STS client for a region. */
  sts(region: string): ScanClient;
}

/** What EC2Client and STSClient have in common, as far as the scan cares. */
interface SdkClient {
  send(
    command: never,
    options?: { abortSignal?: AbortSignal },
  ): Promise<unknown>;
  destroy(): void;
}

function wrap(client: SdkClient): ScanClient {
  return {
    send: <T>(command: object, options?: { abortSignal?: AbortSignal }) =>
      // The SDK's overloads can't be expressed generically; the caller names
      // the output type of the command it sends.
      client.send(command as never, options) as Promise<T>,
    destroy: () => client.destroy(),
  };
}

function sdkClients(credentials?: Credentials): ClientFactory {
  return {
    ec2: (region) =>
      wrap(new EC2Client({ region, credentials, maxAttempts: 5 })),
    sts: (region) => wrap(new STSClient({ region, credentials })),
  };
}

function errorText(e: unknown): string {
  if (e && typeof e === "object") {
    const err = e as { name?: string; Code?: string; message?: string };
    const code = err.Code ?? err.name;
    return code && err.message && !err.message.startsWith(code)
      ? `${code}: ${err.message}`
      : err.message ?? String(code);
  }
  return String(e);
}

/**
 * Walk every network interface in a region: count them, and collect every
 * public address they carry — public IPv4 on the primary and secondary private
 * IPs (Elastic or auto-assigned), plus IPv6 addresses.
 */
async function scanInterfaces(
  client: ScanClient,
  region: string,
  signal?: AbortSignal,
): Promise<
  { total: number; withPublicIp: number; addresses: PublicAddress[] }
> {
  let total = 0;
  let withPublicIp = 0;
  const addresses: PublicAddress[] = [];
  let NextToken: string | undefined;
  do {
    const page = await client.send<DescribeNetworkInterfacesCommandOutput>(
      new DescribeNetworkInterfacesCommand({ MaxResults: 1000, NextToken }),
      { abortSignal: signal },
    );
    for (const eni of page.NetworkInterfaces ?? []) {
      total++;
      const common = {
        region,
        networkInterfaceId: eni.NetworkInterfaceId ?? "",
        interfaceType: eni.InterfaceType ?? null,
        description: eni.Description || null,
        instanceId: eni.Attachment?.InstanceId ?? null,
        vpcId: eni.VpcId ?? null,
        subnetId: eni.SubnetId ?? null,
        availabilityZone: eni.AvailabilityZone ?? null,
      };
      let hasPublic = false;
      for (const p of eni.PrivateIpAddresses ?? []) {
        const a = p.Association;
        if (!a?.PublicIp) continue;
        hasPublic = true;
        addresses.push({
          ...common,
          address: a.PublicIp,
          family: "ipv4",
          privateIp: p.PrivateIpAddress ?? null,
          elasticIpAllocationId: a.AllocationId ?? null,
          ipOwnerId: a.IpOwnerId ?? null,
          publicDnsName: a.PublicDnsName || null,
        });
      }
      for (const v6 of eni.Ipv6Addresses ?? []) {
        if (!v6.Ipv6Address) continue;
        addresses.push({
          ...common,
          address: v6.Ipv6Address,
          family: "ipv6",
          privateIp: null,
          elasticIpAllocationId: null,
          ipOwnerId: null,
          publicDnsName: null,
        });
      }
      if (hasPublic) withPublicIp++;
    }
    NextToken = page.NextToken;
  } while (NextToken);
  return { total, withPublicIp, addresses };
}

async function countNonDefaultVpcs(
  client: ScanClient,
  signal?: AbortSignal,
): Promise<number> {
  let count = 0;
  let NextToken: string | undefined;
  do {
    const page = await client.send<DescribeVpcsCommandOutput>(
      new DescribeVpcsCommand({
        Filters: [{ Name: "is-default", Values: ["false"] }],
        MaxResults: 1000,
        NextToken,
      }),
      { abortSignal: signal },
    );
    count += page.Vpcs?.length ?? 0;
    NextToken = page.NextToken;
  } while (NextToken);
  return count;
}

async function countElasticIps(
  client: ScanClient,
  signal?: AbortSignal,
): Promise<number> {
  // DescribeAddresses is not paginated.
  const page = await client.send<DescribeAddressesCommandOutput>(
    new DescribeAddressesCommand({}),
    { abortSignal: signal },
  );
  return page.Addresses?.length ?? 0;
}

/** Run `fn` over `items` with at most `limit` in flight. */
async function mapPool<T, R>(
  items: T[],
  limit: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from(
    { length: Math.min(limit, items.length) },
    async () => {
      while (next < items.length) {
        const i = next++;
        results[i] = await fn(items[i]);
      }
    },
  );
  await Promise.all(workers);
  return results;
}

/** Behavior type that finds the regions an AWS account has resources in. */
export const behavior = {
  type: "@dodgy-cloud/aws-region-scan",
  version: "2026.12.13.3",
  upgrades: [
    {
      toVersion: "2026.12.13.2",
      description:
        "Add skipRegions (defaults to an empty list, so existing definitions are unchanged)",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.13.3",
      description:
        "Record public IPs in a publicIps resource; global arguments unchanged",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  globalArguments: GlobalArgsSchema,
  resources: {
    summary: {
      description:
        "Account-level result: enabled regions and the active ones to inventory",
      schema: SummarySchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    region: {
      description: "Per-region activity counts",
      schema: RegionSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    publicIps: {
      description:
        "Every public IPv4 (Elastic and auto-assigned) and IPv6 address on the account's network interfaces",
      schema: PublicIpsSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  methods: {
    scan: {
      description:
        "List the account's regions and mark the ones that have network resources",
      arguments: ScanArgsSchema,
      execute: async (
        // `_clients` is for tests only; it is not part of the arguments schema.
        args: ScanArgs & { _clients?: ClientFactory },
        context: {
          globalArgs: GlobalArgs;
          signal?: AbortSignal;
          logger?: {
            info: (msg: string, props?: Record<string, unknown>) => void;
            warning: (msg: string, props?: Record<string, unknown>) => void;
          };
          writeResource: (
            specName: string,
            name: string,
            data: Record<string, unknown>,
          ) => Promise<{ name: string }>;
        },
      ) => {
        const g = context.globalArgs;
        const homeRegion = g.homeRegion ?? "us-east-2";
        const credentials = credentialsFrom(g);
        const clients = args._clients ?? sdkClients(credentials);
        const signal = context.signal;
        const timeoutSeconds = args.regionTimeoutSeconds ?? 30;

        context.logger?.info(
          "Scanning regions for {label} via {homeRegion}",
          { label: g.label ?? "(unlabelled account)", homeRegion },
        );

        // Account-level calls: failures here mean bad credentials or an
        // unreachable home region, so throw. Bounded by the same timeout as a
        // region probe so a dead endpoint can't hang the run.
        const accountSignal = () => {
          const timeout = AbortSignal.timeout(timeoutSeconds * 1000);
          return signal ? AbortSignal.any([signal, timeout]) : timeout;
        };
        const sts = clients.sts(homeRegion);
        const homeEc2 = clients.ec2(homeRegion);
        let accountId: string;
        let described: DescribeRegionsCommandOutput;
        try {
          const identity = await sts.send<GetCallerIdentityCommandOutput>(
            new GetCallerIdentityCommand({}),
            { abortSignal: accountSignal() },
          );
          accountId = identity.Account ?? "unknown";
          described = await homeEc2.send<DescribeRegionsCommandOutput>(
            new DescribeRegionsCommand({ AllRegions: true }),
            { abortSignal: accountSignal() },
          );
        } catch (e) {
          if (signal?.aborted) throw e;
          throw new Error(
            `Account-level call in ${homeRegion} failed (check the credentials and that ${homeRegion} is reachable): ${
              errorText(e)
            }`,
          );
        } finally {
          sts.destroy();
          homeEc2.destroy();
        }
        const regions = (described.Regions ?? [])
          .filter((r) => r.RegionName)
          .map((r) => ({
            name: r.RegionName as string,
            optInStatus: r.OptInStatus ?? "unknown",
          }))
          .sort((a, b) => a.name.localeCompare(b.name));
        const isEnabled = (s: string) =>
          s === "opt-in-not-required" || s === "opted-in";

        const skip = new Set(
          (g.skipRegions ?? []).map((r) => r.trim().toLowerCase()).filter(
            Boolean,
          ),
        );
        const known = new Set(regions.map((r) => r.name));
        for (const name of skip) {
          if (!known.has(name)) {
            context.logger?.warning(
              "skipRegions lists {region}, which this account does not have; check the spelling",
              { region: name },
            );
          }
        }

        context.logger?.info(
          "Account {accountId}: {enabled} of {total} regions enabled",
          {
            accountId,
            enabled: regions.filter((r) => isEnabled(r.optInStatus)).length,
            total: regions.length,
          },
        );

        // Public addresses per successfully scanned region.
        const addressesByRegion = new Map<string, PublicAddress[]>();

        const results: RegionResult[] = await mapPool(
          regions,
          args.concurrency ?? 6,
          async (r) => {
            const enabled = isEnabled(r.optInStatus);
            const base = {
              region: r.name,
              optInStatus: r.optInStatus,
              enabled,
              // Only an enabled region can be skipped; a disabled one stays disabled.
              skipped: enabled && skip.has(r.name),
              active: false,
              networkInterfaces: 0,
              publicNetworkInterfaces: 0,
              nonDefaultVpcs: 0,
              elasticIps: 0,
              error: null as string | null,
              scannedAt: new Date().toISOString(),
            };
            if (!base.enabled || base.skipped) return base;
            const client = clients.ec2(r.name);
            const timeout = AbortSignal.timeout(timeoutSeconds * 1000);
            const regionSignal = signal
              ? AbortSignal.any([signal, timeout])
              : timeout;
            try {
              const [enis, vpcs, eips] = await Promise.all([
                scanInterfaces(client, r.name, regionSignal),
                countNonDefaultVpcs(client, regionSignal),
                countElasticIps(client, regionSignal),
              ]);
              addressesByRegion.set(r.name, enis.addresses);
              return {
                ...base,
                active: enis.total > 0 || vpcs > 0 || eips > 0,
                networkInterfaces: enis.total,
                publicNetworkInterfaces: enis.withPublicIp,
                nonDefaultVpcs: vpcs,
                elasticIps: eips,
              };
            } catch (e) {
              // A cancelled run stops here; it must not look like a region error.
              if (signal?.aborted) throw e;
              // A region denied by an SCP, or whose endpoint can't be reached,
              // shouldn't sink the whole scan; record it and keep going.
              const error = timeout.aborted
                ? `Timed out after ${timeoutSeconds}s (regional endpoint unreachable?)`
                : errorText(e);
              context.logger?.warning("Region {region} failed: {error}", {
                region: r.name,
                error,
              });
              return { ...base, error };
            } finally {
              client.destroy();
            }
          },
        );

        const enabled = results.filter((r) => r.enabled);
        const skipped = enabled.filter((r) => r.skipped);
        const probed = enabled.filter((r) => !r.skipped);
        const errored = probed.filter((r) => r.error !== null);
        if (probed.length > 0 && errored.length === probed.length) {
          throw new Error(
            `Every probed region failed; first error: ${errored[0].error}`,
          );
        }

        const handles = [];
        for (const r of results) {
          handles.push(
            await context.writeResource("region", `region-${r.region}`, r),
          );
        }
        const activeRegions = results.filter((r) => r.active).map((r) =>
          r.region
        );
        handles.push(
          await context.writeResource("summary", "summary", {
            accountId,
            label: g.label ?? null,
            homeRegion,
            enabledRegions: enabled.map((r) => r.region),
            disabledRegions: results.filter((r) => !r.enabled).map((r) =>
              r.region
            ),
            activeRegions,
            skippedRegions: skipped.map((r) => r.region),
            erroredRegions: errored.map((r) => ({
              region: r.region,
              error: r.error as string,
            })),
            scannedAt: new Date().toISOString(),
          }),
        );

        const scannedRegions = [...addressesByRegion.keys()].sort();
        const addresses = scannedRegions.flatMap((r) =>
          addressesByRegion.get(r) ?? []
        );
        handles.push(
          await context.writeResource("publicIps", "public-ips", {
            accountId,
            label: g.label ?? null,
            regions: scannedRegions,
            ipv4Count: addresses.filter((a) => a.family === "ipv4").length,
            ipv6Count: addresses.filter((a) => a.family === "ipv6").length,
            addresses,
            scannedAt: new Date().toISOString(),
          }),
        );

        context.logger?.info(
          "Account {accountId}: active in {count} regions: {regions}",
          {
            accountId,
            count: activeRegions.length,
            regions: activeRegions.join(", ") || "(none)",
          },
        );
        return { dataHandles: handles };
      },
    },
  },
};
