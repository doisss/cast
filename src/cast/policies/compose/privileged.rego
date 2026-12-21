# METADATA
# title: Привилегированный режим
# custom:
#   id: CAST-CMP-001
#   severity: HIGH
#   recommended_action: "Уберите privileged или задайте false."
package cast.compose.privileged

import rego.v1

deny contains msg if {
    some name, svc in input.services
    lower(sprintf("%v", [svc.privileged])) == "true"
    msg := sprintf("Сервис %s", [name])
}

deny contains msg if {
    some name, svc in input.services
    some hook in {"post_start", "pre_stop"}
    some action in svc[hook]
    action.privileged == true
    msg := sprintf("Сервис %s, действие %s", [name, hook])
}
