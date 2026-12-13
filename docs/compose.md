# Running Limnos with Docker Compose

The development stack needs Docker with Compose v2 (at least 8 GB of memory), `make`, `git` and Python 3.10 or later. The [quick start](../README.md#quick-start) gets you to a first query; this page explains what runs. For the tests, see [Testing](testing.md).

## Secrets and `.env`

On first run, `make up` writes `deploy/compose/.env` from `.env.example` with a random value for each secret: the PostgreSQL password, the S3 secret key, the Quack token, the gateway's admin token and the first admin's password for the admin panel. It prints only that password, once. `make init` does the same on its own, and on an existing `.env` it fills in only what is missing, keeping every other value. The stack refuses to start while any secret in `.env` is still a `change-me` placeholder.

`make down` stops the stack and deletes its data.

## What runs

`make up` builds the images and starts PostgreSQL, RustFS (S3-compatible storage), two Quack servers, the gateway, one dbt worker, the control plane and the edge.

The edge is a Caddy proxy and the only service with a published port. On `localhost:8443` it serves TLS for both kinds of client: Flight SQL at `grpc+tls://localhost:8443`, and the admin panel at <https://localhost:8443>. Behind it, the gateway reaches the Quack servers over TLS too. All these certificates come from a development certificate authority the stack creates on first start. To have clients trust it, write its certificate to `deploy/compose/ca.pem`:

```bash
make ca
```

The dbt worker is optional: start the stack with `docker compose up -d --scale worker=0` (from `deploy/compose`) and everything else works; runs stay queued until a worker starts. See [dbt](dbt.md).

## Published images

To run released images instead of building them, pull them from the GitHub Container Registry (`ghcr.io/naaico-tech/limnos-quack`, `-gateway`, `-worker` and `-control`, for linux/amd64 and linux/arm64). `LIMNOS_VERSION` picks the release, by default the one this checkout's Helm chart names; `latest` is the newest full release. Images are published only for releases, so a commit on `master` has none. Pass `IMAGES=published` to every `make` command that starts services (`up`, `worker-smoke`, `restore`), or export it. The smoke test images are still built locally.

```bash
make up IMAGES=published
```

## The edge and TLS

The edge sends every Flight SQL call (the gRPC methods under `/arrow.flight.protocol.FlightService/`) to the gateway, and everything else to the admin panel, so one port and one certificate serve both. Docker Compose and the Helm chart use the same `deploy/helm/limnos/files/Caddyfile`. The gateway and the control plane have no published ports of their own.

To serve a real hostname with a Let's Encrypt certificate, set these in `.env` and run `make up`. The hostname's DNS must point at the machine, and port 443 must be reachable from the internet:

```bash
EDGE_HOST=lake.example.com
EDGE_TLS=ops@example.com
EDGE_BIND=0.0.0.0
EDGE_PORT=443
```

`EDGE_TLS` is the rest of Caddy's `tls` directive. An email address requests a certificate from Let's Encrypt. Two paths, as files mounted into the `edge` service, use your own certificate and key. Clients then connect to `grpc+tls://lake.example.com` and <https://lake.example.com> and need no `ca.pem`.
