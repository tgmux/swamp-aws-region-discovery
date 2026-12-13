# @dodgy-cloud/aws-region-scan

A swamp behavior that works out which AWS regions an account actually has things
in, so region-by-region inventory doesn't depend on someone remembering (or
forgetting) where resources were deployed.

`scan` lists every region with `ec2:DescribeRegions` (opt-in regions included,
with their opt-in status), then in each enabled region counts:

- network interfaces, and how many of them carry a public IP
- non-default VPCs
- Elastic IPs

A region with any of these is **active**. The same pass records every public
address on those interfaces (see `publicIps` below). Network interfaces are the
strongest signal: EC2, load balancers, NAT gateways, VPC endpoints, RDS, and
Lambda/ECS in a VPC all create them. A region holding only the default VPC
counts as unused. Services that live outside a VPC (S3, DynamoDB, SQS, Lambda
without a VPC) are not detected.

## Usage

Create one behavior per account, wiring credentials from a vault:

```sh
swamp behavior create @dodgy-cloud/aws-region-scan region-scan-prod \
  --global-arg 'accessKeyId=${{ vault.get(aws, PROD_AWS_ACCESS_KEY_ID) }}' \
  --global-arg 'secretAccessKey=${{ vault.get(aws, PROD_AWS_SECRET_ACCESS_KEY) }}' \
  --global-arg homeRegion=us-east-2 \
  --global-arg label=prod
swamp behavior run region-scan-prod scan
```

Leave the keys out to use the default AWS credential chain instead.

To leave regions out of the scan, list them in the definition. A skipped region
is never probed, is reported in `skippedRegions`, and never counts as active:

```yaml
globalArguments:
  skipRegions:
    - me-south-1
```

Drive a per-region workflow step from the result:

```yaml
forEach:
  item: region
  in: ${{ data.latest("region-scan-prod", "summary").attributes.activeRegions }}
```

## Global arguments

| Argument                                         | Description                                                                                                                                         |
| ------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `accessKeyId`, `secretAccessKey`, `sessionToken` | Optional credentials (sensitive; use `vault.get`). Set both keys or none; an empty value is an error, never a silent fallback to the default chain. |
| `homeRegion`                                     | Region for the account-level calls. Default `us-east-2`.                                                                                            |
| `label`                                          | Free-form label stored with the results, e.g. a profile name.                                                                                       |
| `skipRegions`                                    | Regions never to probe, e.g. ones unreachable from where swamp runs. Default `[]`.                                                                  |

`scan` takes two arguments:

- `concurrency` (default 6): how many regions to probe at once.
- `regionTimeoutSeconds` (default 30): time limit for probing one region, all of
  its calls and pages included, and for each account-level call. A region that
  runs out is recorded as errored; an account-level call that runs out fails the
  scan.

## Output

- `summary` — `accountId`, `label`, `homeRegion`, `enabledRegions`,
  `disabledRegions`, `activeRegions`, `skippedRegions`, `erroredRegions`,
  `assumedActiveRegions`, `complete`, `scannedAt`.
- `region` (one per region, named `region-<region>`) — opt-in status; enabled,
  skipped and active flags; `lastKnownActive`; the counts above; and any error.
  Counts are `null` when the region was not probed (disabled, skipped) or its
  probe errored, so unknown never reads as empty.
- `publicIps` (one per account, named `public-ips`) — every public address in
  the regions scanned: Elastic and auto-assigned IPv4 and IPv6 on network
  interfaces, plus Elastic IPs not associated with any interface. Each entry has
  the region, `family`, private IP, `elasticIpAllocationId` (null when
  auto-assigned), `ipOwnerId`, public DNS name, and the interface it sits on
  (`networkInterfaceId`, `interfaceType` such as `nat_gateway` or
  `network_load_balancer`, `description`, `instanceId`, `vpcId`, `subnetId`,
  `availabilityZone`; all null for an unassociated Elastic IP). `regions` lists
  exactly the regions the addresses cover; skipped and errored regions are not
  included. Every IPv6 address on an interface is listed, whether or not it is
  routable from the internet.

```sh
swamp data query 'behavior("region-scan-prod") && name == "public-ips"' --select content
```

### Errors

A region that errors (blocked by an SCP, throttled, unreachable) is recorded in
`erroredRegions`, `complete` is false, and the scan carries on. If the region
was active at its last successful probe it stays in `activeRegions` (and is
listed in `assumedActiveRegions`), so an inventory driven by `activeRegions`
still visits it rather than silently dropping it. A region that has never been
probed successfully is left out.

The method fails, without writing anything, if every probed region errors or if
the account-level calls fail.

## Permissions

Read-only. Needs `sts:GetCallerIdentity`, `ec2:DescribeRegions`,
`ec2:DescribeNetworkInterfaces`, `ec2:DescribeVpcs` and `ec2:DescribeAddresses`
— all included in AWS's `ReadOnlyAccess` managed policy.

## Development

Unit tests replace AWS with a fake client factory, so they need no credentials
or network:

```sh
deno test --allow-env --allow-read extensions/behaviors/
```

## License

MIT — see [LICENSE](LICENSE).
