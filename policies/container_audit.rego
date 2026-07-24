package container_audit

import rego.v1

violations contains {"code": "VULN-CRITICAL", "message": msg, "container": f.container} if {
    some f in input.findings
    f.severity == "Critical"
    msg := sprintf("%s contains critical vulnerability %s in %s", [f.container, f.id, f.package])
}

violations contains {"code": "VULN-KEV", "message": msg, "container": f.container} if {
    some f in input.findings
    f.kev
    msg := sprintf("%s contains known-exploited vulnerability %s", [f.container, f.id])
}

violations contains {"code": "RUNTIME-PRIVILEGED", "message": msg, "container": c.name} if {
    some c in input.containers
    c.privileged
    msg := sprintf("%s runs in privileged mode", [c.name])
}

violations contains {"code": "RUNTIME-ROOT", "message": msg, "container": c.name} if {
    some c in input.containers
    c.user == ""
    msg := sprintf("%s does not declare a non-root user", [c.name])
}

violations contains {"code": "RUNTIME-WRITABLE", "message": msg, "container": c.name} if {
    some c in input.containers
    not c.readonly_rootfs
    msg := sprintf("%s has a writable root filesystem", [c.name])
}

deny if count(violations) > 0
score := max([0, 100 - count(violations) * 12])
decision := "DENY" if deny
decision := "ALLOW" if not deny
grade := "A" if score >= 90
grade := "B" if { score >= 80; score < 90 }
grade := "C" if { score >= 70; score < 80 }
grade := "D" if { score >= 60; score < 70 }
grade := "F" if score < 60

assessment := {
    "decision": decision,
    "score": score,
    "grade": grade,
    "violations": violations,
}
