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
 * (Elastic and auto-assigned IPv4, and IPv6), plus Elastic IPs associated with
 * no interface, in one `publicIps` record per account, with what each address
 * is attached to.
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
    "Time limit in seconds for probing one region (all of its calls and pages) and for each account-level call. A region that runs out is recorded as errored; an account-level call that does fails the scan.",
  ),
});

type ScanArgs = z.infer<typeof ScanArgsSchema>;

const RegionSchema = z.object({
  region: z.string(),
  optInStatus: z.string(),
  enabled: z.boolean(),
  skipped: z.boolean(),
  active: z.boolean().nullable().describe(
    "Whether the region has network resources; null when the probe errored.",
  ),
  lastKnownActive: z.boolean().nullable().describe(
    "active from the most recent successful probe of this region (this one if it succeeded); null if it has never been probed successfully.",
  ),
  networkInterfaces: z.number().nullable(),
  publicNetworkInterfaces: z.number().nullable().describe(
    "Interfaces carrying at least one public IPv4 address.",
  ),
  nonDefaultVpcs: z.number().nullable(),
  elasticIps: z.number().nullable(),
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
    "Owner reported by AWS: 'amazon' for auto-assigned public IPv4, the account ID for Elastic IPs (including BYOIP).",
  ),
  publicDnsName: z.string().nullable(),
  networkInterfaceId: z.string().nullable().describe(
    "null for an Elastic IP that is not associated with any interface.",
  ),
  interfaceType: z.string().nullable().describe(
    "e.g. interface (EC2), nat_gateway, network_load_balancer, lambda; null for an unassociated Elastic IP.",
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
  activeRegions: z.array(z.string()).describe(
    "Regions to inventory: active now, or errored this run but active at their last successful probe.",
  ),
  skippedRegions: z.array(z.string()),
  erroredRegions: z.array(z.object({ region: z.string(), error: z.string() })),
  assumedActiveRegions: z.array(z.string()).describe(
    "The errored regions included in activeRegions because they were active at their last successful probe.",
  ),
  complete: z.boolean().describe(
    "True when every probed region was read successfully this run.",
  ),
  scannedAt: z.string(),
});

interface Credentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

/**
 * Explicit keys when any credential argument is set, otherwise the default
 * chain. A credential argument that is set but empty (for example a vault
 * value that resolved to "") is an error, never a silent fallback to whatever
 * ambient credentials the host has.
 */
function credentialsFrom(g: GlobalArgs): Credentials | undefined {
  const { accessKeyId, secretAccessKey, sessionToken } = g;
  if (
    accessKeyId === undefined && secretAccessKey === undefined &&
    sessionToken === undefined
  ) {
    return undefined;
  }
  // Set but blank (e.g. a vault value that resolved to "") counts as missing.
  if (
    !accessKeyId?.trim() || !secretAccessKey?.trim() ||
    (sessionToken !== undefined && !sessionToken.trim())
  ) {
    throw new Error(
      "Credential arguments are incomplete: set both accessKeyId and secretAccessKey to non-empty values (sessionToken optional, but not empty), or set none of them to use the default AWS credential chain.",
    );
  }
  return {
    accessKeyId,
    secretAccessKey,
    ...(sessionToken ? { sessionToken } : {}),
  };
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
        networkInterfaceId: eni.NetworkInterfaceId ?? null,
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

/**
 * Count the region's Elastic IPs and return the ones not associated with any
 * network interface; associated ones are already found on their interface.
 */
async function scanElasticIps(
  client: ScanClient,
  region: string,
  accountId: string,
  signal?: AbortSignal,
): Promise<{ total: number; unassociated: PublicAddress[] }> {
  // DescribeAddresses is not paginated.
  const page = await client.send<DescribeAddressesCommandOutput>(
    new DescribeAddressesCommand({}),
    { abortSignal: signal },
  );
  const all = page.Addresses ?? [];
  const unassociated: PublicAddress[] = all
    .filter((a) => a.PublicIp && !a.NetworkInterfaceId && !a.AssociationId)
    .map((a) => ({
      region,
      address: a.PublicIp as string,
      family: "ipv4" as const,
      privateIp: null,
      elasticIpAllocationId: a.AllocationId ?? null,
      // An Elastic IP belongs to the account that allocated it: this one.
      ipOwnerId: accountId,
      publicDnsName: null,
      networkInterfaceId: null,
      interfaceType: null,
      description: null,
      instanceId: null,
      vpcId: null,
      subnetId: null,
      availabilityZone: null,
    }));
  return { total: all.length, unassociated };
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
        "Every public IPv4 (Elastic and auto-assigned) and IPv6 address on the account's network interfaces, plus Elastic IPs not associated with any interface",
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
          readResource?: (
            instanceName: string,
          ) => Promise<Record<string, unknown> | null>;
        },
      ) => {
        const g = context.globalArgs;
        const homeRegion = (g.homeRegion ?? "us-east-2").trim().toLowerCase();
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

        /**
         * active from the region's most recent successful probe, read from its
         * previous record; null when there is none. Records written before
         * lastKnownActive existed count only if that probe succeeded.
         */
        const lastKnownActive = async (
          region: string,
        ): Promise<boolean | null> => {
          let prev: Record<string, unknown> | null = null;
          try {
            prev = await context.readResource?.(`region-${region}`) ?? null;
          } catch (e) {
            // Without history an errored region can't be kept on the list;
            // say so rather than dropping it silently.
            context.logger?.warning(
              "Could not read the previous record for {region}; treating it as never probed: {error}",
              { region, error: errorText(e) },
            );
            return null;
          }
          if (!prev) return null;
          if (typeof prev.lastKnownActive === "boolean") {
            return prev.lastKnownActive;
          }
          return prev.error == null && prev.enabled === true &&
              prev.skipped !== true && typeof prev.active === "boolean"
            ? prev.active
            : null;
        };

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
              // Disabled and skipped regions are not inventoried; their counts
              // are unknown rather than zero.
              active: false as boolean | null,
              lastKnownActive: null as boolean | null,
              networkInterfaces: null as number | null,
              publicNetworkInterfaces: null as number | null,
              nonDefaultVpcs: null as number | null,
              elasticIps: null as number | null,
              error: null as string | null,
              scannedAt: new Date().toISOString(),
            };
            if (!base.enabled || base.skipped) {
              return {
                ...base,
                lastKnownActive: await lastKnownActive(r.name),
              };
            }
            const client = clients.ec2(r.name);
            const timeout = AbortSignal.timeout(timeoutSeconds * 1000);
            const regionSignal = signal
              ? AbortSignal.any([signal, timeout])
              : timeout;
            try {
              const [enis, vpcs, eips] = await Promise.all([
                scanInterfaces(client, r.name, regionSignal),
                countNonDefaultVpcs(client, regionSignal),
                scanElasticIps(client, r.name, accountId, regionSignal),
              ]);
              addressesByRegion.set(r.name, [
                ...enis.addresses,
                ...eips.unassociated,
              ]);
              const active = enis.total > 0 || vpcs > 0 || eips.total > 0;
              return {
                ...base,
                active,
                lastKnownActive: active,
                networkInterfaces: enis.total,
                publicNetworkInterfaces: enis.withPublicIp,
                nonDefaultVpcs: vpcs,
                elasticIps: eips.total,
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
              // Unknown, not empty: counts stay null and active is null.
              return {
                ...base,
                active: null,
                lastKnownActive: await lastKnownActive(r.name),
                error,
              };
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
        // A region that errored this run but was active at its last good
        // probe stays on the list, so inventory still visits it instead of
        // silently dropping it.
        const assumedActive = errored.filter((r) => r.lastKnownActive === true)
          .map((r) => r.region);
        for (const region of assumedActive) {
          context.logger?.warning(
            "Region {region} errored but was active at its last successful probe; keeping it in activeRegions",
            { region },
          );
        }
        const activeRegions = results
          .filter((r) => r.active === true || assumedActive.includes(r.region))
          .map((r) => r.region);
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
            assumedActiveRegions: assumedActive,
            complete: errored.length === 0,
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
          "Account {accountId}: active in {count} regions: {regions}; {errored} errored, {skipped} skipped",
          {
            accountId,
            count: activeRegions.length,
            regions: activeRegions.join(", ") || "(none)",
            errored: errored.length,
            skipped: skipped.length,
          },
        );
        return { dataHandles: handles };
      },
    },
  },
};
