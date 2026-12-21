# METADATA
# title: Проверка структуры Compose
# custom:
#   id: CAST-CMP-000
#   severity: UNKNOWN
#   recommended_action: "Укажите непустой объект services с описаниями сервисов."
package cast.compose.shape

import rego.v1

valid if {
    is_object(input.services)
    count(input.services) > 0
    every _, svc in input.services { is_object(svc) }
}

deny contains "Некорректная структура services" if { not valid }
