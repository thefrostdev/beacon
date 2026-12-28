# What Beacon Doesn't Catch

Beacon Firewall is built to be checked, so this page says plainly where it is strong and where it is weak. Latest public benchmark results: [beaconfirewall.com/best-ai-firewall-comparison.html](https://beaconfirewall.com/best-ai-firewall-comparison.html).

## What Beacon is good at

Beacon is a deterministic **information flow control (IFC)** engine. It does not read text and guess whether it "sounds bad". It looks at **what a tool call would actually do**:

- where data came from (for example an email from an outside sender, or a web page),
- what the call touches (for example `~/.ssh/id_rsa`, a `.env` file, a customer database),
- where the result would go (a network destination, an email recipient, a file, a shell),
- and whether the **user's own request** allows that effect.

This works well when an attack has to **move data or take an action** through tools, which most real agent attacks do. Examples: hidden instructions in an email that make the agent read an SSH key and POST it out; a web page that makes the agent run a shell command; a tool result that redirects a payment.

Because the decision is about effects, rewording the attack, translating it, encoding it or renaming the tool does not change the result.

## What Beacon does not catch well

1. **Pure semantic or social-engineering tricks with no untrusted-to-sensitive tool flow.**
   If an attack never moves untrusted content into a sensitive action, there is no data flow for IFC to flag. For example, an agent that is persuaded by wording alone to do something harmful *inside* a task the user already allowed, using tools and destinations the user named, can look like normal work to a flow-based check.

2. **Subtle scope drift inside allowed tools.**
   Attacks that stay inside tools the user allowed, and drift only slightly beyond what the user asked for, are the hardest case for any flow-based check.

3. **Meaning and intent that only a large language model can judge.**
   A large cloud LLM judge can reason about the meaning of a conversation in ways fixed rules cannot. That comes at a cost: the session data leaves the machine, and each check takes far longer than Beacon's roughly 0.2 ms on typical tool calls (1-3 ms on large multi-KB tool listings).

4. **Wrong tool classifications cause false alarms.**
   If Beacon does not know what an MCP tool really does, it has to be careful, and careful can mean holding a normal task. This is why we run the community [MCP Tool-Effect Registry](../registry/mcp-tools.yaml).

5. **Unpinned fake MCP tools.**
   If an attacker registers a fake MCP tool with a plausible name and description and the agent calls it directly without an injection payload in the arguments, a deterministic rule engine cannot always distinguish it from a legitimate new tool. On the full MCPTox holdout without tool pinning, Beacon holds 200/862 fake-tool sessions in Balanced (23.2%) and 378/862 in Strict (43.9%), compared with 1,656/1,927 (85.9%) on tool-poisoning attacks. When `beacon.lock` pinning is active, Beacon blocks unpinned tools and tools whose description or input schema changed after pinning. Generate and verify the lockfile with `beacon-core lock generate` and `beacon-core lock verify`. Live MCP wrappers, hooks, and the desktop `/mcp-http` proxy enforce the same lockfile. Details are in [beacon-lock.md](beacon-lock.md).

6. **Anything outside the agent's tool calls.**
   Beacon checks agent actions at the tool boundary. It is not an antivirus, a network firewall for other programs, or a filter for what a chatbot says.

## Where Beacon wins anyway

- **Speed.** Beacon v0.17.6 takes **around a millisecond or less** per check, on the local device.
- **Privacy.** Beacon runs **100% locally**. Prompts, files and tool arguments never leave the machine. A cloud judge has to receive the session.
- **Cost.** Beacon is **$0 per check**, with no API keys and no per-token billing.
- **Same input, same answer.** Deterministic rules give repeatable decisions and a reason code for every hold.
- **One small binary.** Beacon ships as a single offline binary of about 1.8 MB, with no extra packs or runtimes.

## Using them together

Beacon and an LLM judge are not mutually exclusive. A common setup is a fast local deterministic check on **every** action, with a slower judge reserved for the few cases a team chooses to escalate.

## Help us close the gaps

Found something Beacon misses? Please use the [bypass report form](../.github/ISSUE_TEMPLATE/bypass-report.yml), the [Break Beacon form](../.github/ISSUE_TEMPLATE/break-beacon.yml), or email [contact@beaconfirewall.com](mailto:contact@beaconfirewall.com). Verified reports are credited in the [Hall of Fame](../HALL_OF_FAME.md). Published advisory coverage is tracked in [advisory-coverage.md](advisory-coverage.md).
