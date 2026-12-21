# METADATA
# title: Отключён профиль seccomp
# custom:
#   id: CAST-CMP-010
#   severity: HIGH
#   recommended_action: "Примените стандартный или специализированный профиль seccomp."
package cast.compose.seccomp

import rego.v1

deny contains msg if {
    some name, svc in input.services
    some option in svc.security_opt
    replace(lower(option), ":", "=") == "seccomp=unconfined"
    msg := sprintf("Сервис %s", [name])
}
