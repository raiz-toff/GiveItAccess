# Enterprise Secret Backends

By default, GiveItAccess stores secrets and plain values locally under `/var/lib/giveitaccess/secrets` (encrypted with `systemd-creds` when available). Organizations that already manage secrets centrally can configure GiveItAccess to fetch values on demand from:

- **Bitwarden Secrets Manager** (`bws` CLI)
- **HashiCorp Vault** KV v2 (`vault` CLI)
- **AWS Secrets Manager** (`aws` CLI)

All three backends share the same boundary:

- Credentials for the secret manager belong only to the `giveitaccess` service user and are **never** passed into action subprocesses.
- Action commands receive only the specific `secrets`, `plain` values, and `env` listed for that action in `actions.toml`.
- `secrets` remain write-only in the GiveItAccess window and are redacted from command output.
- `plain` values (such as usernames) are shown as normal text in the window and can be read back.
- If the external token is read-only, actions still run normally; trying to set or delete a value from the window will simply report a CLI error.

---

## Bitwarden Secrets Manager (`secret_backend = "bitwarden"`)

### 1. Prepare Bitwarden
1. Create a dedicated **project** in Bitwarden Secrets Manager (for example, `giveitaccess`).
2. Create a **machine account** scoped only to that project (read-only if Bitwarden is the sole source of truth, or read-write to edit values from the window).
3. Add each secret or plain key using the exact environment variable name from `actions.toml` (for example, `API_TOKEN` or `API_USER`).

### 2. Install `bws` and store the token
Install the official `bws` CLI where the `giveitaccess` user can execute it (for example, `/usr/local/bin/bws`), then store the machine account access token in a `0600` file owned by `giveitaccess`:

```bash
sudo install -o giveitaccess -g giveitaccess -m 0600 /dev/stdin /etc/giveitaccess/bws.token
```

### 3. Configure `/etc/giveitaccess/config.toml`

```toml
secret_backend = "bitwarden"
bws_token_file = "/etc/giveitaccess/bws.token"
bws_project_id = "00000000-0000-0000-0000-000000000000"
# Optional for self-hosted Bitwarden / Vaultwarden:
# bws_server_url = "https://vault.example.com"
# Optional custom path:
# bws_bin = "/usr/local/bin/bws"
```

---

## HashiCorp Vault (`secret_backend = "vault"`)

GiveItAccess reads and writes KV v2 secrets at `<vault_mount>/<vault_path>/<NAME>` using the field `value`.

### 1. Create a scoped policy and token
Example minimal policy (adjust mount/path to match your org):

```hcl
path "secret/data/giveitaccess/*" {
  capabilities = ["read"] # add "create", "update" to edit from the window
}
path "secret/metadata/giveitaccess/*" {
  capabilities = ["read"] # add "delete" to remove from the window
}
```

### 2. Store the token and configure `config.toml`
Write the Vault token to `/etc/giveitaccess/vault.token` owned by `giveitaccess` with mode `0600`, then add:

```toml
secret_backend = "vault"
vault_addr = "https://vault.example.com:8200"
vault_token_file = "/etc/giveitaccess/vault.token"
vault_mount = "secret"
vault_path = "giveitaccess"
# Optional for Vault Enterprise namespaces:
# vault_namespace = "platform"
# Optional custom path:
# vault_bin = "/usr/local/bin/vault"
```

---

## AWS Secrets Manager (`secret_backend = "aws"`)

GiveItAccess reads and writes secrets at `<aws_prefix><NAME>` using standard AWS credential discovery for the `giveitaccess` user (IAM instance role, web identity, or profile).

### 1. Minimal IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "secretsmanager:GetSecretValue",
        "secretsmanager:DescribeSecret"
      ],
      "Resource": "arn:aws:secretsmanager:*:*:secret:giveitaccess/*"
    }
  ]
}
```

Add `secretsmanager:CreateSecret`, `secretsmanager:PutSecretValue`, and `secretsmanager:DeleteSecret` if you want to manage values from the GiveItAccess window.

### 2. Configure `/etc/giveitaccess/config.toml`

```toml
secret_backend = "aws"
aws_prefix = "giveitaccess/"
aws_region = "us-east-1"
# Optional custom path:
# aws_bin = "/usr/local/bin/aws"
```

---

## Writing a custom backend

Any store passed to `Broker(..., secret_store=store)` only needs:

- `backend: str` — name shown in the window and startup log
- `get(name: str) -> str | None`
- `set(name: str, value: str) -> None`
- `delete(name: str) -> None`
- `age_days(name: str) -> int | None`
