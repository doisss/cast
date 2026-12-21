# METADATA
# title: Сетевая изоляция отключена
# custom:
#   id: CAST-CMP-003
#   severity: MEDIUM
#   recommended_action: "Уберите network_mode: host, если доступ к сети хоста не требуется."
package cast.compose.host_network

import rego.v1

deny contains msg if {
    some name, svc in input.services
    svc.network_mode == "host"
    msg := sprintf("Сервис %s", [name])
}
