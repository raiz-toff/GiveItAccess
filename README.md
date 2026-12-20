# GiveItAccess

GiveItAccess is a small broker that sits between an AI agent and your systems. The agent can read at once. A change waits until you approve it, or until you give access for a fixed time. The agent never holds a password, a token or a key.

**Start with your agent.** Paste this line into an agent that supports skills. The skill tells the agent how to set up GiveItAccess with you and how to use it.

```text
Add this skill to my personal skills: https://github.com/raiz-toff/GiveItAccess/tree/main/skills/giveitaccess
```

![The GiveItAccess window with two requests that wait for a decision](docs/window.png)

> **Status:** version 0.2, an early release. It was tested on one computer with Ubuntu 26.10 and GNOME. Read the code before you trust it with something important.

## The problem

An agent on your computer runs as you. It can read your keys, your `.env` files and your shell history. A rule file that says "ask first" does not stop it, because the agent can edit that file too.

GiveItAccess moves the secrets and the rules to a different Linux user. The agent can only send a request to that user through a socket.

## How it works

```text
 agent (your user)                     broker (user "giveitaccess")           your systems
 -----------------                     ----------------------------           ------------
 gia run server.restart ...   --->     checks the action file           --->  ssh, API, script
                                       read:  runs it now
                                       write: needs a grant, or your approval
 GiveItAccess window          --->     admin calls: polkit asks for your
 (you)                                 password or fingerprint
```

- **You define the actions.** An action is one command with named parameters. Each parameter has a pattern, and a value must match it. No shell reads a value.
- **A read action runs at once.**
- **A write action needs you.** You approve the exact call one time. Or you give a grant: chosen actions, on chosen targets, for a fixed time.
- **Secrets stay in the broker.** The broker gives a secret to the one command that uses it. It removes the value from the output before the caller sees it.
- **Every decision is in a log** that the agent cannot change.

## Install

You need Linux with systemd, polkit and Python 3.11 or later. The window also needs GTK 4 and libadwaita for Python (`python3-gi`, `gir1.2-adw-1` on Debian and Ubuntu).

```bash
git clone https://github.com/raiz-toff/GiveItAccess.git
cd GiveItAccess
sudo ./install.sh
```

The installer makes the user `giveitaccess`, copies the program to `/opt/giveitaccess`, and starts the service. It copies two harmless demo actions, so that you can try it immediately.

## Try it

```bash
gia status --actions
gia run demo.uptime
gia run demo.echo text=hello --reason "first test" --wait 120
```

The third command is a write action. A notification appears. Open **GiveItAccess** from the applications menu, type your password, and select **Approve**. The command then prints the result.

## Write your own actions

Edit the action file as root. The broker reads a changed file again without a restart.

```bash
sudoedit /etc/giveitaccess/actions.toml
```

```toml
[actions."server.restart"]
about = "Restart one service"
access = "write"
argv = ["ssh", "-o", "BatchMode=yes", "deploy@{target}", "sudo", "systemctl", "restart", "{service}"]
params.target = "web1\\.example\\.com|web2\\.example\\.com"
params.service = "nginx|app|worker"
```

| Key | Meaning |
| --- | --- |
| `access` | `"read"` runs at once. `"write"` needs a grant or an approval. |
| `argv` | The command, one list item for each argument. `{name}` takes the value of a parameter. |
| `params` | One pattern for each parameter. The full value must match. |
| `defaults` | Values for parameters that the caller does not give. |
| `secrets` | Names of secrets. Each value goes into the environment of this command only and is never shown. |
| `plain` | Names of values set in the window that are not secret, such as a username. They show as normal text and can be read back. |
| `labels` | Optional short labels for `secrets` and `plain` values shown in the window, such as `{ API_USER = "Username" }`. |
| `env` | Fixed environment values that are not secret, such as a URL. |
| `timeout` | Seconds before the broker stops the command. The default is 120. |

A parameter with the name `target` is special: a grant can be limited to some targets.

More examples are in [examples/actions.toml](examples/actions.toml). For an HTTP API with a token, see [examples/scripts/api-get.sh](examples/scripts/api-get.sh).

For SSH, the broker user needs its own key. Make one, then add the public key to the server:

```bash
sudo -u giveitaccess ssh-keygen -t ed25519 -N "" -f /var/lib/giveitaccess/.ssh/id_ed25519
```

## Tell your agent

The repository has a skill that teaches an agent to use `gia`: [skills/giveitaccess/SKILL.md](skills/giveitaccess/SKILL.md).

The line at the top of this page asks your agent to add it. You can also copy it yourself. This command is for Claude Code. Other agents use a different skills folder.

```bash
mkdir -p ~/.claude/skills/giveitaccess && curl -fsSL https://raw.githubusercontent.com/raiz-toff/GiveItAccess/main/skills/giveitaccess/SKILL.md -o ~/.claude/skills/giveitaccess/SKILL.md
```

If your agent has no skills, put the content of that file in its instruction file (`AGENTS.md`, `CLAUDE.md` or a system prompt).

Then remove the direct ways: keys without a passphrase, tokens in `.env` files, and tool permissions that allow `ssh` or `curl` without a question. The broker protects only what goes through it.

## Write safe actions

The action file is the security boundary. A bad action gives the agent more than you intended.

- Make each pattern as narrow as possible. Use a list of names (`web1|web2`), not `.*`.
- Do not write a "run any command" action with access `"read"`. If you need one, make it `"write"`.
- With `ssh`, the server joins the arguments and gives them to a shell. Do not put a free-text parameter in an SSH command.
- A read action can show data that is itself secret, such as a configuration file. Choose what your read actions print.
- A value cannot start with `-` unless the action sets `allow_leading_dash = true`. This stops a value from becoming an option.

## What it does not protect against

- **Root on your computer.** Root can read everything.
- **Your approval of a bad request.** Read the request before you select Approve.
- **Malware in your desktop session.** It can show a false password window.
- **Other ways to your systems.** If the agent can still use your own keys, it does not need the broker.
- **Actions that are too wide.** See the section above.

Secrets are encrypted with `systemd-creds` when it is available, with a key of this computer. If it is not available, each secret is a file that only the broker user can read. The window shows which of the two is in use.

For organizations using **Bitwarden Secrets Manager**, **HashiCorp Vault**, or **AWS Secrets Manager**, see [docs/enterprise-secrets.md](docs/enterprise-secrets.md).

## Remove

```bash
sudo ./uninstall.sh            # keeps your actions, secrets and log
sudo ./uninstall.sh --purge    # deletes them too
```

## Develop

```bash
pip install pytest ruff
python -m pytest -q
ruff check .
```

The tests need no root, no polkit and no network.

## License

MIT. See [LICENSE](LICENSE).
