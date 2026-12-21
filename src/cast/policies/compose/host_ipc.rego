# METADATA
# title: Общее пространство IPC с хостом
# custom:
#   id: CAST-CMP-006
#   severity: HIGH
#   recommended_action: "Уберите ipc: host."
package cast.compose.host_ipc

import rego.v1

deny contains msg if {
    some name, svc in input.services
    svc.ipc == "host"
    msg := sprintf("Сервис %s", [name])
}
