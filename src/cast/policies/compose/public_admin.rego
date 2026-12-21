# METADATA
# title: Служебный порт опубликован на всех интерфейсах
# custom:
#   id: CAST-CMP-018
#   severity: MEDIUM
#   recommended_action: "Ограничьте публикацию порта интерфейсом или внутренней сетью."
package cast.compose.public_admin

import rego.v1

admin_ports := {"22", "2375", "2376", "3306", "5432", "6379", "9200", "27017"}

public_admin(port) if {
    is_object(port)
    object.get(port, "host_ip", "") in {"", "0.0.0.0", "::"}
    sprintf("%v", [port.target]) in admin_ports
}

public_admin(port) if {
    is_string(port)
    regex.match("^(0[.]0[.]0[.]0:|\\[::\\]:)?[0-9]+:[0-9]+(/tcp|/udp)?$", port)
    parts := split(split(port, "/")[0], ":")
    parts[count(parts)-1] in admin_ports
}

deny contains msg if {
    some name, svc in input.services
    some port in svc.ports
    public_admin(port)
    msg := sprintf("Сервис %s", [name])
}
