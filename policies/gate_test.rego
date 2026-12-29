# Run with: opa test policies/ -v
package devsec_gate_test

import data.devsec_gate
import rego.v1

settings := {
	"epss_threshold": 0.10,
	"deadline_days": {"CRITICAL": 3, "HIGH": 7, "MEDIUM": 14, "LOW": 30},
	"exceptions": [],
}

base := {
	"id": "CVE-2024-0001",
	"package": "lib",
	"version": "1.0.0",
	"fixed_version": "1.0.1",
	"severity": "LOW",
	"cvss": 2.0,
	"title": "test",
	"kev": false,
	"epss": null,
	"days_open": 0,
}

decide(finding, extra) := result if {
	policy_input := object.union(
		{
			"today": "2026-12-29",
			"strict": false,
			"settings": settings,
			"findings": [object.union(base, finding)],
		},
		extra,
	)
	result := devsec_gate.result with input as policy_input
}

is(result, decision, status, reason) if {
	result.decision == decision
	count(result.findings) == 1
	result.findings[0].status == status
	result.findings[0].reason == reason
}

test_known_exploited_blocks_at_any_severity if {
	is(decide({"kev": true}, {}), "block", "block", "known_exploited")
}

test_high_at_the_epss_threshold_blocks if {
	is(decide({"severity": "HIGH", "epss": 0.10}, {}), "block", "block", "likely_exploited")
}

test_high_just_under_the_epss_threshold_is_recorded if {
	is(decide({"severity": "HIGH", "epss": 0.0999}, {}), "pass", "recorded", "none")
}

test_medium_with_high_epss_is_recorded if {
	is(decide({"severity": "MEDIUM", "epss": 0.95}, {}), "pass", "recorded", "none")
}

test_missing_epss_never_counts_as_likely if {
	zero := {"settings": {"epss_threshold": 0}}
	is(decide({"severity": "HIGH", "epss": null}, zero), "pass", "recorded", "none")
}

test_critical_inside_its_deadline_is_recorded if {
	is(decide({"severity": "CRITICAL", "days_open": 2}, {}), "pass", "recorded", "none")
}

test_critical_at_its_deadline_blocks if {
	is(decide({"severity": "CRITICAL", "days_open": 3}, {}), "block", "block", "deadline_passed")
}

test_deadline_of_zero_blocks_at_once if {
	zero := {"settings": {"deadline_days": {"CRITICAL": 0}}}
	is(decide({"severity": "CRITICAL", "days_open": 0}, zero), "block", "block", "deadline_passed")
}

test_critical_with_unknown_first_seen_date_blocks if {
	is(decide({"severity": "CRITICAL", "days_open": null}, {}), "block", "block", "deadline_unknown")
}

test_critical_without_a_fix_is_only_overdue if {
	finding := {"severity": "CRITICAL", "fixed_version": "", "days_open": 90}
	is(decide(finding, {}), "pass", "overdue", "none")
}

test_high_past_its_deadline_is_only_overdue if {
	is(decide({"severity": "HIGH", "days_open": 7}, {}), "pass", "overdue", "none")
}

test_high_with_unknown_date_is_recorded if {
	is(decide({"severity": "HIGH", "days_open": null}, {}), "pass", "recorded", "none")
}

test_strict_blocks_every_critical if {
	finding := {"severity": "CRITICAL", "cvss": 4.0, "fixed_version": ""}
	is(decide(finding, {"strict": true}), "block", "block", "strict_rule")
}

test_strict_blocks_high_from_cvss_7 if {
	is(decide({"severity": "HIGH", "cvss": 7.0}, {"strict": true}), "block", "block", "strict_rule")
}

test_strict_records_high_under_cvss_7 if {
	is(decide({"severity": "HIGH", "cvss": 6.9}, {"strict": true}), "pass", "recorded", "none")
}

test_strict_still_uses_known_exploited if {
	finding := {"severity": "MEDIUM", "kev": true}
	is(decide(finding, {"strict": true}), "block", "block", "known_exploited")
}

excepted(changes) := {"settings": {"exceptions": [object.union(
	{"id": "CVE-2024-0001", "package": "lib", "reason": "why", "expires": "2026-12-29"},
	changes,
)]}}

test_exception_works_through_its_last_day if {
	result := decide({"kev": true}, excepted({}))
	is(result, "pass", "exception", "known_exploited")
	result.findings[0].exception == {"reason": "why", "expires": "2026-12-29"}
}

test_expired_exception_blocks_and_is_still_reported if {
	result := decide({"kev": true}, excepted({"expires": "2026-12-28"}))
	is(result, "block", "block", "known_exploited")
	result.findings[0].exception.expires == "2026-12-28"
}

test_exception_for_another_package_does_nothing if {
	result := decide({"kev": true}, excepted({"package": "other"}))
	is(result, "block", "block", "known_exploited")
	result.findings[0].exception == null
}

test_exception_for_another_id_does_nothing if {
	is(decide({"kev": true}, excepted({"id": "CVE-2024-0002"})), "block", "block", "known_exploited")
}

test_latest_of_several_exceptions_is_used if {
	both := {"settings": {"exceptions": [
		{"id": "CVE-2024-0001", "package": "lib", "reason": "old", "expires": "2026-01-01"},
		{"id": "CVE-2024-0001", "package": "lib", "reason": "new", "expires": "2027-01-01"},
	]}}
	result := decide({"kev": true}, both)
	is(result, "pass", "exception", "known_exploited")
	result.findings[0].exception.reason == "new"
}

test_one_blocking_finding_among_others_blocks if {
	result := decide({}, {"findings": [base, object.union(base, {"kev": true}), base]})
	result.decision == "block"
	[f.status | some f in result.findings] == ["recorded", "block", "recorded"]
}

test_no_findings_passes if {
	result := decide({}, {"findings": []})
	result.decision == "pass"
	result.findings == []
}

test_result_carries_the_settings_that_decided if {
	decide({}, {}).settings.deadline_days.CRITICAL == 3
}
