# METADATA
# title: Прямой доступ к устройствам
# custom:
#   id: CAST-CMP-015
#   severity: MEDIUM
#   recommended_action: "Проверьте необходимость проброса каждого устройства."
package cast.compose.devices

import rego.v1

deny contains msg if {
    some name, svc in input.services
    count(svc.devices) > 0
    msg := sprintf("Сервис %s", [name])
}
