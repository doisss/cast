# METADATA
# title: Явный запуск от root
# custom:
#   id: CAST-CMP-009
#   severity: MEDIUM
#   recommended_action: "Укажите непривилегированного пользователя."
package cast.compose.root

import rego.v1

deny contains msg if {
    some name, svc in input.services
    split(sprintf("%v", [svc.user]), ":")[0] in {"0", "root"}
    msg := sprintf("Сервис %s", [name])
}
