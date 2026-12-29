# The only place that decides whether a build is blocked.
package devsec_gate

import rego.v1

result := {
	"decision": decision,
	"strict": input.strict,
	"settings": input.settings,
	"findings": findings,
}

default decision := "pass"

decision := "block" if {
	some finding in findings
	finding.status == "block"
}

findings := [object.union(finding, verdict) |
	some finding in input.findings
	why := reason(finding)
	exception := latest_exception(finding)
	verdict := {
		"reason": why,
		"exception": exception,
		"status": status(finding, why, exception),
	}
]

# The first reason that applies wins.
reason(finding) := "known_exploited" if {
	finding.kev
} else := "likely_exploited" if {
	finding.severity in {"CRITICAL", "HIGH"}
	finding.epss != null
	finding.epss >= input.settings.epss_threshold
} else := "strict_rule" if {
	input.strict
	strict_applies(finding)
} else := "deadline_unknown" if {
	fixable_critical(finding)
	finding.days_open == null
} else := "deadline_passed" if {
	fixable_critical(finding)
	overdue(finding)
} else := "none"

strict_applies(finding) if finding.severity == "CRITICAL"

strict_applies(finding) if {
	finding.severity == "HIGH"
	finding.cvss >= 7.0
}

fixable_critical(finding) if {
	finding.severity == "CRITICAL"
	finding.fixed_version != ""
}

overdue(finding) if {
	finding.days_open != null
	finding.days_open >= input.settings.deadline_days[finding.severity]
}

status(finding, why, exception) := "exception" if {
	why != "none"
	exception != null
	exception.expires >= input.today
} else := "block" if {
	why != "none"
} else := "overdue" if {
	overdue(finding)
} else := "recorded"

# Expired exceptions are returned too, so the report can say they expired.
latest_exception(finding) := {"reason": latest.reason, "expires": latest.expires} if {
	matching := [e |
		some e in input.settings.exceptions
		e.id == finding.id
		e.package == finding.package
	]
	newest := max([e.expires | some e in matching])
	latest := [e | some e in matching; e.expires == newest][0]
} else := null
