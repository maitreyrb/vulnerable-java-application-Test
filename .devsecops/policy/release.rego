package devsecops.release

import rego.v1

default allow := false

violations contains message if {
    some tool in input.coverage
    tool.required
    tool.status != "success"
    message := sprintf("Required scan %s did not complete successfully: %s", [tool.tool, tool.status])
}

violations contains message if {
    some finding in input.findings
    finding.severity in input.blocked_severities
    message := sprintf("%s %s: %s (%s:%d)", [finding.severity, finding.tool, finding.rule_id, finding.file, finding.line])
}

allow if {
    count(violations) == 0
}
