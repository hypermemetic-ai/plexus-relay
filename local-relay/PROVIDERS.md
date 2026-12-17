# Managed provider access

An owner can approve a specific provider profile on one other Locus in the
same working group. Each computer independently decides which programs,
projects, models and effort levels it offers. The owner must trust both
computers, their operators, their configured model endpoints and the
programs that will run under the local account.

Sharing is off by default. A computer without an enrollment continues to
use its ordinary harness settings. Selecting a computer or reading a catalog
does not authorize a transfer.

| Account type | What the owner can enable |
| --- | --- |
| Portable API key | Only an explicitly enrolled, provider-approved exportable key. The target must have a vacant slot. The browser carries an envelope sealed to that target. |
| Delegated | Enroll a separate provider-issued grant on each computer. Only the approval travels. Locus does not issue, refresh or revoke provider grants. |
| Native sign-in | Use the provider's sign-in on each computer. Login sessions and device identities stay local. |
| Local or unsupported | Local models use their local configuration. Unsupported combinations remain unavailable. |

## Enroll two computers

1. Register both computers for the owner in the same group. Verify the
   registrations independently. A writable chat alone cannot manage
   profiles. Both ends must allow the owner's authenticated session with
   terminal read and write permissions and a current roster.
2. On each enrolled host, run `locus provider-identity --data DIR` with
   that host's private Locus directory. This creates or reuses a dedicated
   identity and prints its **public** pin. Verify the pins with each operator.
   Keep the private identities on their respective computers.
3. Use the host's secure configuration process to provision
   `dispatch-providers.json` in the same directory. It is a JSON array
   of explicit routes. On Unix use an owner-only regular file (0600)
   in a private directory. The application rejects links and files owned
   by another account. Keep credentials out of tickets, shell arguments,
   logs, source control and public model catalogs.
4. Configure the Dispatch program and its model list on each host with
   the matching provider, profile and access mode. Restart Locus on each
   computer. A changed enrollment blocks further managed operations on
   existing connections until the host loads the new configuration.

| Route fields | Required values |
| --- | --- |
| `id`, `owner`, `group` | One matching route identifier for the pair, the owner's account principal and the working group identifier. Use a distinct route ID per recipient. |
| `host`, `peer`, `peer_key` | This registration's key, the other registration's key and the other computer's verified provider pin. The registrations exchange roles at the other end. |
| `direction`, `method` | Use `source` on the originating host and `target` on the recipient. Both choose the same method, `portable_key` or `delegated`. |
| `provider`, `profile`, `scope` | Matching public aliases and approval scope. Keep these labels free of sensitive data. |
| `version`, `duration` | Matching positive profile revision and maximum approval lifetime in seconds, 60 to 86400. Use a new version for each change of account, key or permissions. |
| `program`, `project`, `models` | The local program key, canonical absolute project directory and nonempty list of allowed model IDs. Each host checks its own local values. |
| `credential` | The protected value supplied through local enrollment. A portable target must omit this field. A delegated target uses its own separate grant. |

The enrollment file is private configuration and can contain a plaintext
credential on the originating host or a delegated host. Protect it and its
backups under local secret-management policy. A portable target persists
only a sealed envelope and approval metadata. A recipient operator that can
read the host's private state or control the program is inside the trust
boundary. A model allowlist governs Dispatch launches and cannot narrow a
static key's permissions at its provider.

## Review and withdraw

In App2, open **Computer**, inspect the destination and choose **Share
provider access**. Check both computers, group, account, scope and duration.
Confirm once. The recipient checks the registered peers, pins, request,
version and authorization. It accepts a new offer for up to 90 seconds.
An uncertain acknowledgement is resolved by reading status with the same
request ID. A repeated request cannot overwrite the current approval.

Check the refreshed model and effort list before choosing **Switch**. An
approved recipient can use its own supported models while the source is
offline, provided both registrations and the grant still qualify.

**Withdraw access** invalidates the target's local approval and drops its
envelope. Further managed turns require valid authorization. An already
running program may still have access. End it if necessary. Rotate a
portable key at the provider and update every authorized enrollment,
including the source, with a fresh version. For delegation, revoke the
recipient grant with the provider. If a computer is unreachable, revoke
or rotate at the provider directly. Local withdrawal, expiry and group
removal cannot invalidate a credential at the issuing provider.
