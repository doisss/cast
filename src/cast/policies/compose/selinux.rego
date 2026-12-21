# METADATA
# title: Отключена маркировка SELinux
# custom:
#   id: CAST-CMP-012
#   severity: HIGH
#   recommended_action: "Уберите label=disable, если SELinux используется на хосте."
package cast.compose.selinux

import rego.v1

deny contains msg if {
    some name, svc in input.services
    some option in svc.security_opt
    replace(lower(option), ":", "=") == "label=disable"
    msg := sprintf("Сервис %s", [name])
}
