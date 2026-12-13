/**
 * Discovers which AWS regions an account actually uses.
 *
 * Lists every region with EC2 `DescribeRegions` (opt-in regions included), and
 * in each enabled region counts network interfaces, non-default VPCs and
 * Elastic IPs. A region with any of them is "active". The resulting
 * `summary.activeRegions` list is meant to drive per-region inventory
 * workflows, so nobody has to remember where things were deployed.
 *
 * Read-only: calls only sts:GetCallerIdentity, ec2:DescribeRegions,
 * ec2:DescribeNetworkInterfaces, ec2:DescribeVpcs and ec2:DescribeAddresses.
 *
 * @module
 */
import { z } from "npm:zod@4";
import {
  DescribeAddressesCommand,
  DescribeNetworkInterfacesCommand,
  DescribeRegionsCommand,
  DescribeVpcsCommand,
  EC2Client,
} from "npm:@aws-sdk/client-ec2@3.1177.0";
import {
  GetCallerIdentityCommand,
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
});

type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

const ScanArgsSchema = z.object({
  concurrency: z.number().int().min(1).max(20).default(6).describe(
    "How many regions to probe at once.",
  ),
  regionTimeoutSeconds: z.number().int().min(5).max(600).default(30).describe(
    "Give up on a region after this long and record it as errored. Stops an unreachable regional endpoint from stalling the scan.",
  ),
});

type ScanArgs = z.infer<typeof ScanArgsSchema>;

const RegionSchema = z.object({
  region: z.string(),
  optInStatus: z.string(),
  enabled: z.boolean(),
  active: z.boolean(),
  networkInterfaces: z.number(),
  publicNetworkInterfaces: z.number(),
  nonDefaultVpcs: z.number(),
  elasticIps: z.number(),
  error: z.string().nullable(),
  scannedAt: z.string(),
});

type RegionResult = z.infer<typeof RegionSchema>;

const SummarySchema = z.object({
  accountId: z.string(),
  label: z.string().nullable(),
  homeRegion: z.string(),
  enabledRegions: z.array(z.string()),
  disabledRegions: z.array(z.string()),
  activeRegions: z.array(z.string()),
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

function ec2Client(region: string, credentials?: Credentials): EC2Client {
  return new EC2Client({ region, credentials, maxAttempts: 5 });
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

/** Count network interfaces in a region, and how many carry a public IP. */
async function countInterfaces(
  client: EC2Client,
  signal?: AbortSignal,
): Promise<{ total: number; withPublicIp: number }> {
  let total = 0;
  let withPublicIp = 0;
  let NextToken: string | undefined;
  do {
    const page = await client.send(
      new DescribeNetworkInterfacesCommand({ MaxResults: 1000, NextToken }),
      { abortSignal: signal },
    );
    for (const eni of page.NetworkInterfaces ?? []) {
      total++;
      if (eni.Association?.PublicIp) withPublicIp++;
    }
    NextToken = page.NextToken;
  } while (NextToken);
  return { total, withPublicIp };
}

async function countNonDefaultVpcs(
  client: EC2Client,
  signal?: AbortSignal,
): Promise<number> {
  let count = 0;
  let NextToken: string | undefined;
  do {
    const page = await client.send(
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
  client: EC2Client,
  signal?: AbortSignal,
): Promise<number> {
  // DescribeAddresses is not paginated.
  const page = await client.send(new DescribeAddressesCommand({}), {
    abortSignal: signal,
  });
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
  version: "2026.12.13.1",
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
  },
  methods: {
    scan: {
      description:
        "List the account's regions and mark the ones that have network resources",
      arguments: ScanArgsSchema,
      execute: async (
        args: ScanArgs,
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
        const signal = context.signal;

        // Account-level calls: failures here mean bad credentials, so throw.
        const identity = await new STSClient({
          region: homeRegion,
          credentials,
        }).send(new GetCallerIdentityCommand({}), { abortSignal: signal });
        const accountId = identity.Account ?? "unknown";

        const described = await ec2Client(homeRegion, credentials).send(
          new DescribeRegionsCommand({ AllRegions: true }),
          { abortSignal: signal },
        );
        const regions = (described.Regions ?? [])
          .filter((r) => r.RegionName)
          .map((r) => ({
            name: r.RegionName as string,
            optInStatus: r.OptInStatus ?? "unknown",
          }))
          .sort((a, b) => a.name.localeCompare(b.name));
        const isEnabled = (s: string) =>
          s === "opt-in-not-required" || s === "opted-in";

        context.logger?.info(
          "Account {accountId}: {enabled} of {total} regions enabled",
          {
            accountId,
            enabled: regions.filter((r) => isEnabled(r.optInStatus)).length,
            total: regions.length,
          },
        );

        const results: RegionResult[] = await mapPool(
          regions,
          args.concurrency ?? 6,
          async (r) => {
            const base = {
              region: r.name,
              optInStatus: r.optInStatus,
              enabled: isEnabled(r.optInStatus),
              active: false,
              networkInterfaces: 0,
              publicNetworkInterfaces: 0,
              nonDefaultVpcs: 0,
              elasticIps: 0,
              error: null as string | null,
              scannedAt: new Date().toISOString(),
            };
            if (!base.enabled) return base;
            const client = ec2Client(r.name, credentials);
            const timeoutSeconds = args.regionTimeoutSeconds ?? 30;
            const timeout = AbortSignal.timeout(timeoutSeconds * 1000);
            const regionSignal = signal
              ? AbortSignal.any([signal, timeout])
              : timeout;
            try {
              const [enis, vpcs, eips] = await Promise.all([
                countInterfaces(client, regionSignal),
                countNonDefaultVpcs(client, regionSignal),
                countElasticIps(client, regionSignal),
              ]);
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
        const errored = enabled.filter((r) => r.error !== null);
        if (enabled.length > 0 && errored.length === enabled.length) {
          throw new Error(
            `Every enabled region failed; first error: ${errored[0].error}`,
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
            erroredRegions: errored.map((r) => ({
              region: r.region,
              error: r.error as string,
            })),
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
