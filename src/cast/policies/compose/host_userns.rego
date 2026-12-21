# METADATA
# title: Использование пространства пользователей хоста
# custom:
#   id: CAST-CMP-007
#   severity: MEDIUM
#   recommended_action: "Проверьте необходимость userns_mode: host."
package cast.compose.host_userns

import rego.v1

deny contains msg if {
    some name, svc in input.services
    svc.userns_mode == "host"
    msg := sprintf("Сервис %s", [name])
}
