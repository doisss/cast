# METADATA
# title: Доступ к процессам хоста
# custom:
#   id: CAST-CMP-004
#   severity: HIGH
#   recommended_action: "Уберите pid: host."
package cast.compose.host_pid

import rego.v1

deny contains msg if {
    some name, svc in input.services
    svc.pid == "host"
    msg := sprintf("Сервис %s", [name])
}
