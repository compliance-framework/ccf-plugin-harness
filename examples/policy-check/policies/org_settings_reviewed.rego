package compliance_framework.org_settings_reviewed

title := "The settings of an organization were reviewed in the last five days"

description := "On a Saturday there is one day more"

skip_reason := "an archived organization is not reviewed" if input.archived_at != null

one_day := ((24 * 60) * 60) * 1000000000

days := 6 if time.weekday(time.now_ns()) == "Saturday"

else := 5

violation contains {"id": "review_overdue"} if {
	time.parse_rfc3339_ns(input.updated_at) < time.now_ns() - (days * one_day)
}
