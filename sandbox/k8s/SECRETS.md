# Secrets the deployment needs

`up.sh` does not create secrets on a real cluster. Whatever keeps your secrets (a
password manager with a cluster integration, an external-secrets operator, a script of
your own) puts them in the cluster as the Secrets below, and `up.sh` checks that every
key the configuration refers to is there before it deploys. The namespaces are made by
the first `up.sh` run, which then stops and lists what is missing.

For a throwaway cluster, `GOOSE_SANDBOX_SECRETS_FROM_FILES=1` makes them from plain
files in `<config>/secrets` instead.

## `goose-router/goose-router-secrets`

One key per file the router configuration names as `/secrets/<key>`. The router reads a
credential file again on every request, so a changed value is used within about a minute
(the time Kubernetes takes to refresh a mounted Secret) without a restart. Nothing but
the router can read this Secret: sandboxes and the parent have no access to the
namespace and no service account token.

| Key | What it is | Where it comes from | Notes |
|---|---|---|---|
| `router-authority-key` | Private key of the router's own certificate authority (`authority_key` in router.toml). Sandboxes and the parent trust the router's HTTPS proxy through it. | Made once for the deployment: `goose-sandbox-router --new-authority-key` prints one. | Read at start only. Replacing it means restarting the router, and running sandboxes stop trusting the proxy. With it, someone inside the cluster network could pose as the router's proxy. |
| `anthropic` | Credential for the subagents' model (route `anthropic`): a Claude subscription token from `claude setup-token`, or an API key if the route injects `x-api-key`. | The account the subagents run on. | The largest spend risk; the route's `limit` caps requests, not money. |
| `gateway-api-key`, `gateway-subscription-key`, `gateway-user` | What the parent's model gateway wants as headers (route `gateway`). | Whoever runs the gateway. | Only if the parent's model sits behind such a gateway. |
| `github-app-key` | Private key (PEM) of a GitHub App installed on the repositories the parent pushes to (`github_app` in a push route). | The app's settings page on GitHub. | The router turns it into one-hour tokens limited to one repository's contents. The key itself can act as the app wherever it is installed. |
| `github` | A GitHub token, where a push route uses `file` and not `github_app`. | A fine-grained token with Contents read/write on those repositories. | Prefer the app. |
| *any other* | A token for another git host's push route, such as the user whose fork receives the work. | That host. | Name it in the route's `inject`. Keep its rights to writing the fork. |

## `goose-parent/goose-serve`

| Key | What it is | Where it comes from | Notes |
|---|---|---|---|
| `GOOSE_SERVER__SECRET_KEY` | The key callers of the parent's ACP server send as `X-Secret-Key`. | Made once: any long random value, such as `openssl rand -hex 32`. | The parent pod holds it, as the server must. It opens nothing but that server. Read at start: restart the parent after changing it. |

## `<client namespace>/goose-serve`

The same key again, in the namespace named as `GOOSE_SANDBOX_CLIENT_NAMESPACE`, for the
pods there that call the ACP server. It must hold the same value as the one above.

## `goose-spawner/goose-spawner-hosts` (optional)

Only where work may run on a named machine (`GOOSE_SANDBOX_HOSTS`). One key per host,
named as the host, holding a random token (`openssl rand -hex 32`). The runner on that
machine holds the same token in a file and proves it without sending it. Without the
Secret the spawner starts and no runner can connect.

## `goose-router/fleet-ssh` (optional)

Only where sandboxes may run commands on other machines (`[ssh]` in the router's
configuration, `GOOSE_SANDBOX_SSH_JOBS`). Nothing but the router can read it.

| Key | What it is | Where it comes from |
| --- | --- | --- |
| `id_fleet` | The private key the machines know, without a passphrase. Shown to the machines only. | Whoever manages the machines. |
| `id_jump` | A private key for the jump host, where one is used. Shown to the jump host only. | Made for this: `ssh-keygen -t ed25519 -N ''`. On the jump host its public half should be allowed to forward to port 22 and nothing else (`restrict,port-forwarding,permitopen="*:22"`). |
| `jump_known_hosts` | The jump host's own host key, as a `known_hosts` line. | Read from the jump host over a connection you already trust. |
| `known_hosts` | Host keys of machines the router has seen. | The router writes it. Delete a line to let a machine whose key changed be trusted anew. |

## What holds no secret

- Sandbox pods: nothing. They reach the router by address and present no credential.
- The spawner: its own service account, which Kubernetes manages.
- `goose-router-config` (ConfigMap): the router configuration. It names upstream
  addresses and an app id, no credentials.
- The code volume: repositories only. The parent can read all of it, so no tokens in
  remote addresses or files there.
