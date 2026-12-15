// Part 4 of 4 of the ingress-forwarder live suite: its own runtime, its own cases.
// The cases are in `ingress-forwarder.live-suite.ts`; `parts.ts` explains the split.
import { defineIngressForwarderSuite } from "./ingress-forwarder.live-suite.ts";

defineIngressForwarderSuite(3);
