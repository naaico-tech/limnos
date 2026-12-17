# Control plane and admin panel

The control plane (`control/`, Python with FastAPI) serves the admin panel at <https://localhost:8443>, through the edge: server-rendered pages with no front-end build. It also holds the user and role store and the scheduler. Your browser warns about the development certificate unless you trust `deploy/compose/ca.pem`.

Sign in as `admin` with the password `make up` printed on first run (`CONTROL_ADMIN_PASSWORD` in `.env`), or, if that is empty, with the one-time password printed in `docker compose logs control`. Either way you choose your own password at first sign-in. On Kubernetes, read it from the chart's Secret; see [Kubernetes](kubernetes.md#reaching-the-edge).

## Pages

The sidebar groups the pages by job: SQL, Data, Pipelines, Compute and Admin, and shows only the pages your roles allow. **Go to…** (⌘K, or Ctrl+K) jumps to any page, table, column, project or recent run by name, and **+ New** starts a query, dbt project, schedule, connector, token, user or role from anywhere. Lists have a filter box and sortable columns, and anything that deletes, revokes or removes asks first, in the page. The look and the rules behind it are in the [design system](design-system.md).

- **Home:** a row of figures (workers and coordinators up, query slots in use, queries waiting, queries in the last 24 hours, runs running and failed), each linking to the page behind it; what needs attention (failing projects, connectors that can't be browsed, imports that failed, tokens about to expire); your recent work; and each project's latest run.
- **Queries:** a SQL editor with tabs that stay open in this browser, completion of the tables and columns you can read (Ctrl+Space), Ctrl+Enter to run, Cancel while a query runs, Download CSV, column statistics for the rows shown, and saved queries. Below it, the history of your queries from this page and any SQL client, filtered by outcome and worker. Each query has its own page (who ran it, through which token, on which worker, how long, its error and SQL) with **Open in editor**. Queries run as you, with your grants; see [Security and access control](security.md#how-the-gateway-enforces-grants).
- **Connect a client:** setups for Python, dbt and JDBC tools; see [Connecting a client](security.md#connecting-a-client).
- **Explorer:** the lake's schemas, tables and views as a tree, and the sources outside it (see [Connectors](connectors.md)). Each table has tabs: **Columns**; **Preview**, its first rows read as you, so it shows what your grants allow and no more; **Permissions**, which roles can read or write it; and **Lineage**, what dbt builds it from and what reads it, from the latest run's manifest. **Query** opens it in the editor.
- **Projects:** each dbt project and [scheduled import](connectors.md#on-a-schedule) with its last run, and every schedule. A dbt project's page has tabs:
  - **Runs:** a matrix of every model and test across the last 12 runs, so a model that fails now and then shows as red in its row, and the runs below it;
  - **Schedule:** cron expressions (UTC) with the next run of each;
  - **Lineage:** the models, coloured by the latest run's results;
  - **Settings and webhook:** its Git repository, branch, target schema and service account, and a webhook so a push queues a run;
  - **CI tokens**, for those who manage users; see [below](#triggering-runs-from-ci).

  **Run now** queues a run. The scheduler runs inside the control plane and queues runs in the same `control.runs` table the dbt runners claim from.
- **Runs:** every run, filtered by project and status. A run's page leads with what failed and why, then a timeline of each model, the lineage coloured by result, and the full log and artifacts; a failed run can be retried.
- **Compute:** a live view of what runs SQL and dbt, in tabs, reloading every five seconds until you pause it.
  - **Workers**, the Quack servers that run statements: whether each is up or out of rotation, the statements it is running and its slots in use across all coordinators, its memory in use and spilled to disk, and the coordinators that attach it.
  - **Coordinators**, the gateways in front of them: their workers, query slots in use, statements waiting for a slot, and statements finished since each started.
  - **dbt runners:** whether each is up and the run it is on.
  - **Running queries:** who sent each, on which worker and through which coordinator, for how long and how many rows it has sent, with a button to kill it. You see and kill your own statements; a platform admin sees and kills everyone's, and every kill is in the audit log. See [Live statements and kills](gateway.md#live-statements-and-kills).
- **Users:** local accounts and service accounts, and invite links that let someone choose their own password. Each user has a page with their roles, what those let them do, their tokens and their recent activity. Built-in roles are Platform admin, Security admin, Data engineer, Analyst and Viewer. Passwords and session tokens are stored only as hashes. Only a platform admin can grant or change platform admins, and the last platform admin can't be removed, disabled or demoted.
- **Roles:** built-in and custom roles. A role's page holds its platform permissions, its data grants, a preview of exactly which lake tables those grants let it read or write (with a warning for a grant that matches no table, to catch typos), and the users who have it. See [Security and access control](security.md).
- **Tokens:** personal tokens for SQL clients and CI.
- **Connectors:** databases and buckets outside the lake. See [Connectors](connectors.md).
- **Audit log:** every change to users, roles, grants, tokens, projects, schedules, runs and connectors, and every single sign-on sign-in, with who made it. Filter by kind of change, by who, or by what it touched; each entry links to the user, role or project it is about.
- **Settings:** single sign-on, if set up. People can sign in through an OpenID Connect provider beside local sign-in; see [below](#single-sign-on).

## The API

Each page is also the API: send `Accept: application/json` to get JSON, and post changes as form fields. Permissions are checked the same way for both.

## Single sign-on

Set these on the control plane (in the Helm chart, `control.oidc`):

| Variable | Meaning |
| --- | --- |
| `OIDC_ISSUER` | The provider's issuer URL; it must serve `/.well-known/openid-configuration`. Single sign-on is off while this is empty. |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | The client registered with the provider, whose redirect URL is `https://<edge host>/login/sso/callback`. |
| `OIDC_ROLE_MAP` | Which roles each group gives, as `group=role` pairs: `data-team=analyst,ops=platform_admin`. |
| `OIDC_GROUPS_CLAIM` | The ID token claim that lists the person's groups (default `groups`). |
| `OIDC_SCOPES` | Scopes to ask for (default `openid profile email`). |
| `OIDC_LABEL` | How the sign-in page names the provider (default `single sign-on`). |

- The first sign-in creates an account named after the `preferred_username` claim (or the email address before the `@`), tied to the provider's subject. It has no password, so it can only sign in through the provider.
- Every sign-in sets the account's roles from the groups in the ID token (or, if the ID token has no groups claim, from the provider's userinfo endpoint), so changes made to them in the panel last only until the next sign-in.
- Someone whose groups map to no role is refused, and a disabled account stays disabled.
- If the name is already taken by another account, the sign-in is refused rather than linked to it.

Settings shows the provider and the mapping.

## Triggering runs from CI

A few routes also take a token instead of a session cookie, sent as `Authorization: Bearer <token>`:

- `POST /projects/{id}/run` queues a run;
- `GET /runs/{id}` returns its status and log;
- `GET /runs/{id}/artifacts/{name}` returns `manifest.json`, `run_results.json` or `run.log`.

Every other route refuses a token, so a leaked token can't manage users or projects.

The token can be a personal one from the **Tokens** page, which acts with its user's permissions, or a project's **CI token**, which someone who manages users makes on the project's **CI tokens** tab (`POST /projects/{id}/tokens` with `name` and optional `expires_minutes`). A CI token belongs to the project's service account. It acts with that account's roles, so give the account a role with *Run and retry projects* and *View* beside its write grants, and it reaches only its own project. The control plane reads the token on every request, so a revoked or expired token stops working at once. For example, from GitHub Actions or Airflow:

```bash
run=$(curl -fsS -X POST -H "Authorization: Bearer $LIMNOS_TOKEN" -H "Accept: application/json" https://lake.example.com/projects/3/run | jq .id)
until status=$(curl -fsS -H "Authorization: Bearer $LIMNOS_TOKEN" -H "Accept: application/json" https://lake.example.com/runs/$run | jq -r .run.status); [ "$status" = success ] || [ "$status" = failed ]; do sleep 10; done
[ "$status" = success ]
```

`make control-smoke` tests all of this; see [Testing](testing.md#control-plane-and-access-make-control-smoke).
