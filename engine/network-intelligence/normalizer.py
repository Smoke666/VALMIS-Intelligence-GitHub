import re
import ipaddress

ACTION = re.compile(
    r"\b(ACCEPT|DROP|REJECT)\s+IN="
)

FIELDS = re.compile(
    r"\b([A-Z][A-Z0-9_]*)=([^\s]*)"
)

def valid_ip(value):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None

def valid_port(value):
    try:
        port = int(value)
        return port if 0 <= port <= 65535 else None
    except (ValueError, TypeError):
        return None

def normalize(line, wan=("eth0",), lan=("br0",)):
    match = ACTION.search(line)

    if not match:
        return None

    fields = dict(FIELDS.findall(line[match.start():]))

    source = valid_ip(fields.get("SRC", ""))
    destination = valid_ip(fields.get("DST", ""))

    if source is None or destination is None:
        return None

    incoming = fields.get("IN", "")
    outgoing = fields.get("OUT", "")

    if incoming in wan and outgoing in lan:
        direction = "WAN_FORWARD"

    elif incoming in wan and not outgoing:
        direction = "WAN_INPUT"

    elif incoming in lan and outgoing in wan:
        direction = "LAN_OUTBOUND"

    elif incoming in lan and outgoing in lan:
        direction = "LAN_INTERNAL"

    elif incoming in lan and not outgoing:
        direction = "LAN_INPUT"

    else:
        direction = "UNKNOWN"

    return {
        "action": match.group(1),
        "direction": direction,
        "interface_in": incoming,
        "interface_out": outgoing,
        "source_ip": str(source),
        "destination_ip": str(destination),
        "source_global": int(
            source.is_global and not source.is_multicast
        ),
        "protocol": fields.get("PROTO", "UNKNOWN"),
        "source_port": valid_port(fields.get("SPT")),
        "destination_port": valid_port(fields.get("DPT"))
    }
