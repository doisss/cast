# METADATA
# title: Избыточные полномочия контейнера
# custom:
#   id: CAST-CMP-005
#   severity: HIGH
#   recommended_action: "Оставьте в cap_add только необходимые полномочия."
package cast.compose.sys_admin

import rego.v1

deny contains msg if {
    some name, svc in input.services
    some cap in svc.cap_add
    upper(cap) in {"SYS_ADMIN", "CAP_SYS_ADMIN", "ALL"}
    msg := sprintf("Сервис %s", [name])
}
