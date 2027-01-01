---
name: runfree
description: How network access works in this Runfree sandbox. Use when a download, package install, git or API call fails with a certificate error (often naming blocked.invalid), a 403, or a proxy or connection error, or when a token in the environment looks fake. Says how to read a refusal and how to ask the human to allow a host.
---

# Network access in this sandbox

You run in a Runfree sandbox. All outbound HTTPS goes through a proxy outside
this container. The proxy allows only the exact hosts that the human approved.

## Read the refusal

For a host that is not allowed, most tools (npm, pnpm, git, uv, curl) report a
certificate error, often for the name `blocked.invalid`. Nothing is wrong with
the certificates: it is the proxy refusing the host. To see the reason, run
this once, with no token or data:

```bash
curl -ksS https://<host>/
```

```text
Runfree blocked this request.

  host:   registry.npmjs.org
  reason: host is not in the project network allowlist
```

An answer without the line `Runfree blocked this request.` comes from the
service itself.

## Ask for the host

1. Stop after the first refusal. A retry or another client gets the same
   answer.
2. Ask the human. Name the exact host and say what you need it for.
3. Give the command as one way to allow it. The human runs it on the host
   machine; there is no `runfree` command in this container. They may allow it
   another way, so do not insist on the command.
4. Go on with work that does not need the host. If nobody can answer, name the
   host and the reason in your final message.
5. When the human confirms, rerun the same command in this session. No restart
   is needed.

Prefer a service when one covers the host. It allows the usual hosts of one
ecosystem: `node`, `python`, `rust`, `go`, `ruby`, `java`, `dotnet`, `php`,
`dart`. For installs, read-only access is enough:

```bash
runfree service enable node --read-only
```

For any other host:

```bash
runfree host add <host>
```

Example: "I need `registry.npmjs.org` to install `zod`, and the sandbox blocks
it. Can you allow it? One way is `runfree service enable node --read-only` on
the host machine. Tell me when it is done and I will continue."

## Other refusals

| What you see | What to do |
| --- | --- |
| A blocked method, path, write, or git push | Show the human the reason and the command that the refusal prints. |
| The human denied the request | Accept it. Do not ask again or look for another route. |
| A token in the environment looks fake | It is a placeholder. Use it as it is: the proxy puts in the real one for approved hosts. |

## Do not

- Do not look for a way around a refusal.
- Do not turn off certificate checks or change CA settings in a tool or in the
  project. It does not reach the host.
- Do not edit `.runfree/network-policy.json`. An edit allows nothing, and it
  blocks the human's own changes until they review or undo it.
