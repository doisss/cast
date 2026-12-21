# METADATA
# title: Пространство cgroup хоста
# custom:
#   id: CAST-CMP-019
#   severity: MEDIUM
#   recommended_action: "Используйте изолированное пространство cgroup."
package cast.compose.host_cgroup

import rego.v1

deny contains msg if {
    some name, svc in input.services
    svc.cgroup == "host"
    msg := sprintf("Сервис %s", [name])
}
