package container_audit_test

import rego.v1

test_clean_allows if {
    result := data.container_audit.assessment with input as {"containers": [], "findings": []}
    result.decision == "ALLOW"
    result.grade == "A"
}

test_critical_denies if {
    result := data.container_audit.assessment with input as {
        "containers": [], "findings": [{"severity": "Critical", "container": "api", "id": "CVE-X", "package": "lib", "kev": false}]
    }
    result.decision == "DENY"
}
