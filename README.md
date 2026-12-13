# @dodgy-cloud/aws-region-scan

A swamp behavior that works out which AWS regions an account actually has
things in, so region-by-region inventory doesn't depend on someone remembering
(or forgetting) where resources were deployed.

`scan` lists every region with `ec2:DescribeRegions` (opt-in regions included,
with their opt-in status), then in each enabled region counts:

- network interfaces, and how many of them carry a public IP
- non-default VPCs
- Elastic IPs

A region with any of these is **active**. Network interfaces are the strongest
signal: EC2, load balancers, NAT gateways, VPC endpoints, RDS, and Lambda/ECS
in a VPC all create them. A region holding only the default VPC counts as
unused. Services that live outside a VPC (S3, DynamoDB, SQS, Lambda without a
VPC) are not detected.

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

To leave regions out of the scan, list them in the definition. A skipped
region is never probed, is reported in `skippedRegions`, and never counts as
active:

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

| Argument | Description |
| --- | --- |
| `accessKeyId`, `secretAccessKey`, `sessionToken` | Optional credentials (sensitive; use `vault.get`). |
| `homeRegion` | Region for the account-level calls. Default `us-east-2`. |
| `label` | Free-form label stored with the results, e.g. a profile name. |
| `skipRegions` | Regions never to probe, e.g. ones unreachable from where swamp runs. Default `[]`. |

`scan` takes `concurrency` (default 6): how many regions to probe at once.

## Output

- `summary` — `accountId`, `label`, `homeRegion`, `enabledRegions`,
  `disabledRegions`, `activeRegions`, `skippedRegions`, `erroredRegions`,
  `scannedAt`.
- `region` (one per region, named `region-<region>`) — opt-in status, enabled,
  skipped and active flags, the counts above, and any error.

A region that errors (for example one blocked by an SCP) is recorded in
`erroredRegions` and the scan carries on; the method fails only if every
enabled region errors, or if the account-level calls fail.

## Permissions

Read-only. Needs `sts:GetCallerIdentity`, `ec2:DescribeRegions`,
`ec2:DescribeNetworkInterfaces`, `ec2:DescribeVpcs` and `ec2:DescribeAddresses`
— all included in AWS's `ReadOnlyAccess` managed policy.

## License

MIT — see [LICENSE](LICENSE).
