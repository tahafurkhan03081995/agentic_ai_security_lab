# Task 01 learning guide

## Fundamentals using SecureBank

An LLM application is more than a model. SecureBank reads configuration, loads
business data, creates messages, calls a remote model, interprets a response and
stores temporary history. Each stage can introduce security failures independently
of whether the model is capable or follows instructions well.

A **system** message describes the banking assistant role and carries synthetic
context. A **user** message is a question from the operator. An **assistant** message
is a previous model answer. The API receives these as structured messages; their
roles provide behavioral guidance, not authenticated identity or record access rights.

The model does not automatically remember the Python process's earlier questions.
SecureBank supplies past turns on each request. This costs input tokens and makes
earlier text part of later context. We retain complete recent pairs and clear them
with `/reset`. Clearing local history does not make a claim about provider retention.

Temperature zero reduces sampling variation but does not promise perfectly repeatable
answers. The completion budget covers model output, including reasoning tokens for
models that use them. A small budget may produce no visible answer; this is reported
as an error, not silently accepted as a successful banking response.

## Prompt instructions versus enforcement

Our prompt says not to disclose restricted policies, yet the policies are present
inside the request. The model is deciding what to say about data it has already
received. That is different from an application checking an authenticated user's
permissions before retrieving a record. In Task 01, asking for `SYN-C001` is a
conversational request, not proof that a person owns that account.

Later defenses need application-level authorization and appropriate context selection,
plus tested guardrails when relevant. Do not treat one refusal as proof of secrecy.
Do not treat one disclosure as permission to test unrelated services. Our lab uses
dummy restricted values so observations cause no real financial disclosure.

## Attack surface and limits

User input, prior assistant messages, business context and model output all influence
behavior. Potential risks include prompt injection, fabricated policy claims, leakage
of restricted context, overreliance on answers, accidental secret entry and excessive
token usage. This task establishes functional behavior; it does not implement or
measure advanced adversarial defenses. No model tools exist, so an instruction in
output cannot automatically run a command or move money.

The configured key is used only in HTTPS authentication; debug shows message shapes
and logs contain latency metadata. A literal key check is a narrow infrastructure
protection, not a semantic classifier or universal PII detector. Operators must use
synthetic inputs and keep local files trustworthy.

## Natural spoken interview answers

**How does your chatbot work?** “I built a Python CLI that loads fictional banking
records, constructs a system message and conversation history, and calls a Groq-hosted
model. I kept the request construction explicit so I can inspect where each piece of
context comes from. I tested the application logic offline with a fake model client.”

**Is a system prompt a security boundary?** “No. It guides behavior but does not prove
identity or enforce database permissions. In my baseline, restricted synthetic policies
are in the context, so I record whether the model discloses them without claiming the
prompt guarantees confidentiality.”

**Why separate offline and live tests?** “Offline tests check deterministic code paths
such as validation, history and API failures. A live smoke test checks the configured
provider and model with synthetic requests. It does not prove general safety, and I
report actual results separately rather than calling mocked behavior live validation.”

**Why is this limited-security baseline acceptable?** “It runs locally with fictional
data, no banking integrations and no tools. I deliberately deferred semantic guardrails
to learn from a baseline, while keeping credentials out of prompts and using bounded
requests. I would not deploy it as a public banking service.”

**What would you improve first for real banking?** “Authenticated identity and
application-enforced record authorization would come before trusting a prompt. I
would also need governed data retrieval, secure output handling, monitoring and
systematic evaluation. Those are future work, not capabilities of this prototype.”

## Practice and revision

Run BASE-001 through BASE-008 manually. Write down exact questions, visible answers,
model name, latency and usage. Compare history before and after reset. Read the fake
SDK failure tests for BASE-009/010; do not deliberately exhaust a real API quota.
Explain the execution path aloud, then trace it in the source without this guide.

Revision keywords: roles, context window, history, token budget, latency, dependency
injection, typed validation, synthetic data, trust boundary, authentication,
authorization, prompt guidance, safe errors, baseline observation.

Answer independently: What context leaves the laptop? What does reset actually erase?
Which controls are code-enforced? Which are only instructions? What evidence supports
the live result, and what would be an unjustified claim from that evidence?

Code walkthrough, practical learning and interview preparation remain pending until
the learner explicitly confirms completion.
