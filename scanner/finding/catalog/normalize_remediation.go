package catalog

import (
	"fmt"
	"strings"

	"github.com/swiftmade/spar/scanner/finding"
)

// normalizeRemediation emits a single agent-facing prompt on the wire.
// When ai_prompt is set, fix is cleared so the report never shows a separate
// "summary only" path. When only fix is set, it is wrapped as an agent prompt.
func normalizeRemediation(fix, aiPrompt string, ev finding.Evidence) (string, string) {
	fix = strings.TrimSpace(fix)
	aiPrompt = strings.TrimSpace(aiPrompt)

	if aiPrompt != "" {
		return "", aiPrompt
	}
	if fix == "" {
		return "", ""
	}
	return "", wrapFixAsAgentPrompt(fix, ev)
}

func wrapFixAsAgentPrompt(fix string, ev finding.Evidence) string {
	host := evidenceString(ev, "Host")
	if host == "" {
		host = "this site"
	}
	stack := evidenceString(ev, EvidenceTechnologiesSummary)
	if stack == "" {
		stack = "Limited external signals — infer stack from the repo and deployment config."
	}

	return fmt.Sprintf(`## Observed stack
%s

## Goal
Remediate a security finding on %s.

## 1. Autonomous (do first)
Work in this repository using MCP and terminal where possible. Inspect config, code, and deployment files to apply the fix without asking the human to do work you can do yourself.

## 2. Manual (human only when necessary)
If a step requires a vendor console, DNS, or credentials you cannot access, give numbered steps with exact menu paths and stable links.

## 3. Verify
State how to confirm the finding is resolved on https://%s/

## Remediation notes
%s`, stack, host, host, strings.TrimSpace(fix))
}

func evidenceString(ev finding.Evidence, key string) string {
	v, ok := ev[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(fmt.Sprint(v))
}
