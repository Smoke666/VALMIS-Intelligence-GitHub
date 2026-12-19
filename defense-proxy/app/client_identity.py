import ipaddress

from policy import canonical


def client_identity(peer, values):
    transport = ipaddress.ip_address(peer)

    if not transport.is_loopback:
        raise ValueError("Transport non autorise")

    if len(values) != 1:
        raise ValueError("Identite cliente absente ou multiple")

    value = values[0]

    if not isinstance(value, str):
        raise ValueError("Identite invalide")

    if "," in value or len(value) > 45:
        raise ValueError("Identite invalide")

    return str(canonical(value))
