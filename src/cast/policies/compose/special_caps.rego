# METADATA
# title: Дополнительные системные привилегии
# custom:
#   id: CAST-CMP-017
#   severity: HIGH
#   recommended_action: "Уберите ненужные capabilities из cap_add."
package cast.compose.special_caps

import rego.v1

deny contains msg if {
    some name, svc in input.services
    some cap in svc.cap_add
    trim_prefix(upper(cap), "CAP_") in {"SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "SYS_BOOT", "NET_ADMIN", "DAC_READ_SEARCH", "SYS_TIME", "BPF", "PERFMON"}
    msg := sprintf("Сервис %s", [name])
}
