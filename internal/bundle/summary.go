package bundle

import (
	"fmt"
	"strings"
	"time"
)

// Summary is the narrative half of the bundle: the file whoever opens the
// archive reads first, and often the only one they read.
//
// It is written for a reader with no context and no ability to ask a follow-up
// question — which describes both an off-site analyst and a model. Two
// consequences shape the layout:
//
//   - **Evidence sits next to every conclusion.** A reader who disagrees with
//     narc needs the numbers to disagree with, and sometimes they should: narc
//     is confident about what it measured and only inferring what it means.
//   - **The unknowns get their own section, near the top, never a footnote.**
//     Anyone deciding "do we send someone out again?" is really asking "what
//     don't we know yet?", and that question deserves a heading.
type Summary struct {
	Host      string
	Version   string
	Collected time.Time
	Verdict   string
	Sections  []Section
	Unknowns  []Unknown
	Redacted  bool
	Policy    string
}

// Section is one collector's contribution to the narrative.
type Section struct {
	Title string
	// Lead is a sentence stating the outcome, before any detail.
	Lead  string
	Items []Item
}

// Item is one finding, with everything a reader needs to act or to disagree.
type Item struct {
	Severity string
	Title    string
	Detail   string
	Evidence string
	Remedy   string
}

// Render produces the markdown.
func (s Summary) Render() string {
	var b strings.Builder

	fmt.Fprintf(&b, "# narc bundle — %s\n\n", nonEmpty(s.Host, "unknown host"))
	fmt.Fprintf(&b, "Collected %s by narc %s.\n\n",
		s.Collected.Format(time.RFC3339), nonEmpty(s.Version, "(dev)"))

	b.WriteString("> **If you are reading this cold:** this is a diagnostic snapshot from a\n")
	b.WriteString("> machine that may have had no analyst and no network access. It was\n")
	b.WriteString("> produced by one command and cannot be added to without another site\n")
	b.WriteString("> visit, so *What narc could not determine* below is as important as the\n")
	b.WriteString("> findings — it is the list of things a second visit would need to answer.\n\n")

	fmt.Fprintf(&b, "## Verdict\n\n%s\n\n", nonEmpty(s.Verdict, "no verdict recorded"))

	// The unknowns come before the findings on purpose. A reader who stops
	// early should still have seen what narc couldn't see.
	b.WriteString("## What narc could not determine\n\n")
	if len(s.Unknowns) == 0 {
		b.WriteString("Nothing — every check narc knows how to run, ran.\n\n")
	} else {
		b.WriteString("Each line is a fact narc did **not** establish. None of these mean\n")
		b.WriteString("\"healthy\"; they mean \"unmeasured\".\n\n")
		for _, u := range s.Unknowns {
			fmt.Fprintf(&b, "- **%s** — %s\n", u.What, u.Why)
			if u.Fix != "" {
				fmt.Fprintf(&b, "  - to answer it next time: `%s`\n", u.Fix)
			}
		}
		b.WriteString("\n")
	}

	for _, sec := range s.Sections {
		fmt.Fprintf(&b, "## %s\n\n", sec.Title)
		if sec.Lead != "" {
			fmt.Fprintf(&b, "%s\n\n", sec.Lead)
		}
		for _, it := range sec.Items {
			fmt.Fprintf(&b, "### %s — %s\n\n", severityWord(it.Severity), it.Title)
			if it.Detail != "" {
				fmt.Fprintf(&b, "%s\n\n", it.Detail)
			}
			if it.Evidence != "" {
				fmt.Fprintf(&b, "- evidence: `%s`\n", it.Evidence)
			}
			if it.Remedy != "" {
				fmt.Fprintf(&b, "- suggested fix: `%s`\n", it.Remedy)
			}
			b.WriteString("\n")
		}
	}

	b.WriteString("## About this bundle\n\n")
	if s.Redacted {
		fmt.Fprintf(&b, "**Redacted.** %s\n\n", s.Policy)
		b.WriteString("If a masked address matters to the diagnosis, ask the site to re-run\n")
		b.WriteString("`narc bundle --no-redact` rather than guessing at it.\n\n")
	} else {
		b.WriteString("**Not redacted** (`--no-redact`). Credentials were still stripped, but\n")
		b.WriteString("addresses, hostnames and MACs are verbatim. Treat this file as sensitive.\n\n")
	}
	b.WriteString("The machine-readable data is alongside this file: `manifest.json` lists\n")
	b.WriteString("every collector that ran, and each `<collector>.json` holds its full output\n")
	b.WriteString("including counters and fields not summarised here.\n")

	return b.String()
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// severityWord is the heading for a severity: the level JSON calls "info"
// reads NOTE to a person, as it does in every terminal report.
func severityWord(s string) string {
	if strings.EqualFold(s, "info") {
		return "NOTE"
	}
	return strings.ToUpper(s)
}
