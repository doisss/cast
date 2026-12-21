# METADATA
# title: Доступ к имени хоста через UTS
# custom:
#   id: CAST-CMP-008
#   severity: MEDIUM
#   recommended_action: "Уберите uts: host."
package cast.compose.host_uts

import rego.v1

deny contains msg if {
    some name, svc in input.services
    svc.uts == "host"
    msg := sprintf("Сервис %s", [name])
}
