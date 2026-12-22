"""Per-user client IP policy using nginx's X-Real-IP header, see also project entra."""
from ipaddress import ip_address
from flask import request
from flask_login import current_user


# nginx must overwrite X-Real-IP; only nginx should reach the backend.
def get_client_ip():
    return request.headers.get("X-Real-IP", request.remote_addr)


def is_private_ip(address):
    try:
        ip = ip_address(address)
        # ::ffff:a.b.c.d, python would always consider this private
        ip = getattr(ip, 'ipv4_mapped', None) or ip
        return ip.is_private
    except (ValueError, TypeError):
        return False


def is_local_request():
    return is_private_ip(get_client_ip())


# From a public ip address, only logged in users with the remote-flag set have access
def is_access_allowed():
    return is_local_request() or (current_user.is_authenticated and bool(current_user.remote))
