// Vitest setup for every unit project: the fakes answer for an agent with uid
// 1000, whoever runs the suite. Live suites do not load this; there the agent
// runs as the user that runs the tests.

import { beforeEach } from "vitest";

import { setAgentUserHostForTest } from "../../packages/cli/src/agent-user.ts";

beforeEach(() => {
  setAgentUserHostForTest({ platform: "linux", uid: 1000, gid: 1000, vmBackend: false });
});
