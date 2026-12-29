#!/bin/sh
#
# Runs one agent's own MCP OAuth login, for `runfree mcp auth`:
# `mcp-login <claude|codex> <server>`, with no stdin and no terminal.
#
# The host reads the sign-in URL from stdout. Nothing here is an authority:
# a session that replaces this file only breaks, or fakes, its own login, and
# the host treats every byte it prints as untrusted.
#
# Both launchers beside this file supply the session's callback port.

set -eu

if [ "$#" -ne 2 ]; then
  echo "runfree: mcp-login requires an agent and a server name" >&2
  exit 64
fi
agent="$1"
server="$2"
case "$server" in
  ''|-*)
    echo "runfree: mcp-login refused the server name: $server" >&2
    exit 64
    ;;
esac
libexec="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

# The sign-in page opens on the host. A project image may set BROWSER so that
# agents can drive a browser; the login must not open the page there.
BROWSER=/bin/true
export BROWSER

case "$agent" in
  codex)
    exec "$libexec/codex" mcp login "$server"
    ;;
  claude) ;;
  *)
    echo "runfree: mcp-login does not support agent: $agent" >&2
    exit 64
    ;;
esac

# `claude mcp login` does not look in `--mcp-config`, where Runfree puts the
# approved servers, and it refuses to run without a terminal. So it gets a
# throwaway home whose config holds this one server, and a terminal from
# `script`. `.claude` links to the real directory, so the login is stored
# where every other session looks for it. Claude files a login under the
# server's name and config, which are copied unchanged. The real
# `~/.claude.json` is never written: live sessions share it.
mcp_config="${RUNFREE_CLAUDE_MCP_CONFIG:-/runfree/mcp/claude.json}"
real_home="$HOME"
umask 077
login_home="$(mktemp -d "${TMPDIR:-/tmp}/runfree-mcp-login.XXXXXX")"
if ! jq -e --arg server "$server" \
  'if .mcpServers | has($server) then {mcpServers: {($server): .mcpServers[$server]}} else empty end' \
  "$mcp_config" > "$login_home/.claude.json"; then
  echo "runfree: MCP server $server is not in this session's approved Claude config" >&2
  exit 65
fi
mkdir -p "$real_home/.claude"
ln -s "$real_home/.claude" "$login_home/.claude"
# Not the workspace: a project `.mcp.json` entry of the same name would win.
cd "$login_home"

HOME="$login_home"
SHELL=/bin/sh
TERM="${TERM:-xterm}"
RUNFREE_MCP_LOGIN_CLAUDE="$libexec/claude"
RUNFREE_MCP_LOGIN_SERVER="$server"
export HOME SHELL TERM RUNFREE_MCP_LOGIN_CLAUDE RUNFREE_MCP_LOGIN_SERVER
exec script -qec 'exec "$RUNFREE_MCP_LOGIN_CLAUDE" mcp login "$RUNFREE_MCP_LOGIN_SERVER"' /dev/null
