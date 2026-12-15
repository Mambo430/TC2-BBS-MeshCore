import re


def normalize_public_key(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError("A full 64-character hexadecimal MeshCore public key is required")
    return value.lower()


def normalize_contact_prefix(prefix):
    if not isinstance(prefix, str) or not re.fullmatch(r"[0-9a-fA-F]{12}", prefix):
        raise ValueError("A 12-character hexadecimal MeshCore contact prefix is required")
    return prefix.lower()


def matching_contacts(contacts, prefix):
    prefix = normalize_contact_prefix(prefix)
    matches = []
    for contact in contacts.values():
        try:
            key = normalize_public_key(contact.get("public_key"))
        except ValueError:
            continue
        if key.startswith(prefix):
            matches.append(contact)
    return matches
