# METADATA
# title: Образ с изменяемым тегом latest или без тега
# custom:
#   id: CAST-CMP-016
#   severity: LOW
#   recommended_action: "Закрепите проверенную версию или digest."
package cast.compose.latest

import rego.v1

floating(tag) if { not contains(tag, ":") }
floating(tag) if { endswith(tag, ":latest") }

deny contains msg if {
    some name, svc in input.services
    not contains(svc.image, "@")
    parts := split(svc.image, "/")
    last := parts[count(parts)-1]
    floating(last)
    msg := sprintf("Сервис %s", [name])
}
