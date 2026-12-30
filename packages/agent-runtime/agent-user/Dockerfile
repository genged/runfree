# The agent image for a Linux host user whose uid is not 1000: the standard
# image (../agent/Dockerfile) with the `agent` user moved to the host user's
# ids. Runfree builds it only for those users (packages/cli/src/agent-user.ts).
#
# It is a separate build, so the large standard image is reused even when
# Docker has dropped its build cache. It goes below the project's own
# Dockerfile, so files that one creates as `agent` get the right owner. It
# needs no network and no file from the build context.

ARG RUNFREE_AGENT_IMAGE
FROM ${RUNFREE_AGENT_IMAGE}

ARG UID
ARG GID

USER root

# An account that already has the uid is removed. A group that already has the
# gid becomes `agent`, because another account can still have it as its primary
# group. The login logs are emptied first: usermod copies the user's entry to
# the offset of the new uid, which for a high uid makes a huge sparse file.
RUN --network=none set -eu \
 && for log in /var/log/lastlog /var/log/faillog; do if [ -e "$log" ]; then : > "$log"; fi; done \
 && existing_user="$(getent passwd "${UID}" | cut -d: -f1 || true)" \
 && if [ -n "$existing_user" ] && [ "$existing_user" != agent ]; then userdel "$existing_user"; fi \
 && existing_group="$(getent group "${GID}" | cut -d: -f1 || true)" \
 && if [ -z "$existing_group" ]; then groupmod --gid "${GID}" agent; \
    elif [ "$existing_group" != agent ]; then \
      usermod --gid "${GID}" agent && groupdel agent && groupmod --new-name agent "$existing_group"; \
    fi \
 && if [ "$(id -u agent)" != "${UID}" ]; then usermod --uid "${UID}" agent; fi \
 && chown -R agent:agent /home/agent /workspaces \
 && test "$(id -u agent):$(id -g agent):$(id -gn agent)" = "${UID}:${GID}:agent"

USER agent
