# METADATA
# title: Отключён профиль AppArmor
# custom:
#   id: CAST-CMP-011
#   severity: HIGH
#   recommended_action: "Проверьте и включите профиль AppArmor."
package cast.compose.apparmor

import rego.v1

deny contains msg if {
    some name, svc in input.services
    some option in svc.security_opt
    replace(lower(option), ":", "=") == "apparmor=unconfined"
    msg := sprintf("Сервис %s", [name])
}
