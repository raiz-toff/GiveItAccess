---
name: giveitaccess
description: Reach the user's servers, devices and APIs through the GiveItAccess broker with the `gia` command. Use this skill whenever a task needs SSH, a remote command, an API call with a token, a deploy, a restart or any other action on a system outside this repository, and whenever the user mentions GiveItAccess, gia, grants or approvals. Also use it to set up GiveItAccess or to write actions for it.
---

# GiveItAccess

GiveItAccess is a broker on the user's computer. It holds the secrets and runs a fixed set of actions for you. You never hold a password, a token or a key.

- A read action runs at once.
- A write action needs the user: an approval of that exact call, or a grant for a fixed time.

## Rules

1. Use `gia` for every action on a remote system. Do not use `ssh`, `scp`, `curl` with a token, or a stored key directly.
2. Do not read, print or ask for a secret. Do not look in `.env` files, key files or the shell history for one.
3. If a request is denied or expires, stop. Tell the user what you asked for and why. Do not try a different way to the same system.
4. Do not edit `/etc/giveitaccess`, and do not ask the user to approve something that you did not explain.
5. Do not say that a change is done until `gia` returns `"status": "done"` with `"ok": true`.

## Find out what you can do

```bash
gia status --actions
```

The answer is JSON:

- `actions`: each action with its `access` (`read` or `write`), its parameters and the pattern for each value.
- `grants`: active grants, with the actions, the targets and the minutes that remain.
- `pending`: requests that wait for the user.

If `gia` is not found, or the answer says that it cannot reach the broker, go to "Set it up".

## Run an action

```bash
gia run ACTION name=value name=value
```

A value must match the pattern of its parameter. Quote a value that has spaces: `text='hello there'`.

| Exit code | `status` | Meaning | What you do |
| --- | --- | --- | --- |
| 0 | `done` | It ran. `output` has the result. | Continue. |
| 1 | `done` or none | It ran and failed, or the request was not allowed. Read `output` or `error`. | Correct the request, or tell the user. |
| 3 | `approval_required` | A write action, and no grant covers it. | See the next section. |
| 2 | none | The broker is not running. | Tell the user. |

The broker replaces a secret in the output with `[secret]`. That is correct. Do not try to recover the value.

## When a write needs the user

For one change, add a reason and wait:

```bash
gia run server.restart target=web1 service=nginx --reason "apply the new site configuration" --wait 300
```

The user gets a notification, opens the GiveItAccess window, and approves or denies. With `--wait`, the command returns the result when the user decides.

For a task with more than one change, ask for one grant first. One approval then covers the whole task:

```bash
gia request-grant --actions 'server.*' --targets web1 --minutes 60 --reason "roll out version 2.4" --wait 300
```

- Ask for the narrowest grant that does the task: the actions you need, the targets you need, the shortest time.
- Write a reason that a person can check. The user sees it beside the request.
- Tell the user in the chat that a request waits for them.
- After the grant is active, matching write actions run at once. Run `gia status` to see the time that remains.

To read a result later, use the id from the answer:

```bash
gia result REQUEST_ID
```

## If no action does what you need

Do not work around it. Tell the user which action is missing, and offer the text for the action file. The user adds it with `sudoedit /etc/giveitaccess/actions.toml`.

```toml
[actions."server.restart"]
about = "Restart one service"
access = "write"
argv = ["ssh", "-o", "BatchMode=yes", "deploy@{target}", "sudo", "systemctl", "restart", "{service}"]
params.target = "web1\\.example\\.com|web2\\.example\\.com"
params.service = "nginx|app|worker"
```

When you propose an action:

- Use `access = "write"` for everything that changes something. If you are not sure, use `"write"`.
- Make each pattern a short list of allowed values where possible. Do not use `.*`.
- Do not put a free-text parameter in an SSH command, because the server gives the arguments to a shell.
- For a token or a password, add its name to `secrets` and read it from the environment in a script. Do not put the value in the file.

## Set it up

Do this only when the user asks for it. The install needs `sudo`, so the user runs it.

1. Make sure that the system is Linux with systemd and polkit, and that Python is 3.11 or later.
2. Give the user these commands to run in a terminal:
   ```bash
   git clone https://github.com/raiz-toff/GiveItAccess.git
   cd GiveItAccess
   sudo ./install.sh
   ```
3. Test with the two demo actions:
   ```bash
   gia run demo.uptime
   gia run demo.echo text=hello --reason "first test" --wait 120
   ```
   The second command waits until the user approves it in the GiveItAccess window.
4. Ask the user which systems you must reach, and propose actions as shown above.
5. Tell the user that the broker protects only what goes through it. Keys without a passphrase, tokens in `.env` files and tool permissions for `ssh` or `curl` are other ways in.
